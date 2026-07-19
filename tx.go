package janus

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"
)

// txState is the TX state-machine cursor.
type txState int

const (
	xsendFname txState = iota
	xrcvFnack
	xsendBlk
	xrcvEofAck
	xsendFreqNak
	xrcvFrnakAck
	xdone
)

// maxDeferredFreqs caps the deferred-FREQ queue. The peer's RX has no FREQ
// retry timer, so we don't strictly lose anything by overflowing — but a
// peer that floods FREQs while we're sending blocks shouldn't be allowed to
// grow this slice unbounded. Drop-oldest on overflow keeps the most recent
// request, which is what the peer will eventually re-emit anyway.
const maxDeferredFreqs = 4

// txWorker drives the TX half of the session.
type txWorker struct {
	sess  *Session
	state txState

	// Per-file state, valid for the duration of one file's transfer.
	offer    *FileOffer
	reader   io.Reader
	seeker   io.Seeker // nil if Reader is not seekable; only relevant for resume
	info     FileInfo  // mirror of the offer for callbacks
	txPos    int64     // next byte we'll send
	fileSize int64     // mirror of offer.Size

	// Block sizing — see SPEC §7.
	blklen     int
	maxBlklen  int
	minBlklen  int
	goodBlks   int
	goodNeeded int

	// RPOS dedup — TX side ignores RPOS with timestamps it has already
	// acted on (qico janus.c:423-ish).
	lastRposTs uint32

	// Consecutive-RPOS counter for BinkleyTerm's answerer TX inhibit.
	rposCount int
	inhibited bool

	// Retransmit state. lastFnamePayload and lastBlkPayload are kept so
	// FNAMEPKT / BLKPKT can be re-emitted byte-identically when the
	// matching ack (FNACK / EOFACK) doesn't arrive within Config.Timeout.
	// fnackRetries / eofackRetries count consecutive timeouts; both
	// reset on a successful packet receive.
	lastFnamePayload []byte
	lastBlkPayload   []byte
	fnackRetries     int
	eofackRetries    int

	// FREQ state — see PLAN-FREQ.md.
	//
	// pendingOffers holds offers produced by handler.ResolveRequest in
	// response to inbound FREQs; doSendFname pops the head before
	// touching handler.NextFile.
	//
	// deferredFreqs holds parsed FREQ packets that arrived while the
	// state/offer guard rejected them (state ∉ {xrcvFnack, xdone} or
	// tx.offer != nil); doSendFname drains them via serveFreq before
	// touching pendingOffers / NextFile.
	//
	// lastFreqName tracks the most-recently-processed FREQ name for
	// duplicate suppression. Cleared each time TX emits an end-of-batch
	// FNAMEPKT.
	//
	// normalBatchExhausted goes true the first time NextFile returns nil.
	// Once true, NextFile is never called again; the only way to send a
	// non-EOB FNAMEPKT is via pendingOffers (FREQ-resolved files).
	//
	// frnakAckRetries counts consecutive xrcvFrnakAck timeouts.
	pendingOffers        []*FileOffer
	deferredFreqs        []FreqPkt
	lastFreqName         string
	normalBatchExhausted bool
	frnakAckRetries      int
}

func newTxWorker(s *Session) *txWorker {
	// SPEC §7: initial txblklen = effbaud/300*128, capped at BUFMAX.
	// On TCP/IP transports (EffectiveBaud unset or 0) start at the cap
	// because there's no serial-line cost to large initial blocks.
	// qico clamps sub-300 baud to 300 — without that clamp the integer
	// division yields 0 and we'd silently start at MaxBlockSize on
	// terrible links.
	initial := s.config.MaxBlockSize
	if s.config.EffectiveBaud > 0 {
		eb := s.config.EffectiveBaud
		if eb < 300 {
			eb = 300
		}
		fromBaud := (eb / 300) * 128
		if fromBaud < initial {
			initial = fromBaud
		}
		if initial < s.config.MinBlockSize {
			initial = s.config.MinBlockSize
		}
	}
	return &txWorker{
		sess:       s,
		state:      xsendFname,
		maxBlklen:  s.config.MaxBlockSize,
		minBlklen:  s.config.MinBlockSize,
		blklen:     initial,
		goodNeeded: defaultGoodNeeded,
		// A nil SendHandler means "nothing to offer" — behave as if
		// NextFile had already returned nil.
		normalBatchExhausted: s.send == nil,
	}
}

// completeCurrent fires FileCompleted for the in-flight offer and closes
// it. No-op when no offer is in flight. tx.offer is nilled before the
// callback so re-entrant paths cannot double-complete; closeOffer's
// nil-once semantics guarantee Close runs exactly once.
func (tx *txWorker) completeCurrent(n int64, err error) {
	if tx.offer == nil {
		return
	}
	o := tx.offer
	tx.offer = nil
	tx.sess.sendFileCompleted(tx.info, n, err)
	closeOffer(o)
}

// closeOffer invokes o.Close exactly once (nil-safe on both o and Close).
func closeOffer(o *FileOffer) {
	if o == nil || o.Close == nil {
		return
	}
	c := o.Close
	o.Close = nil
	_ = c()
}

// run drives the TX state machine until the session aborts. With FREQ
// support, xdone is no longer a terminal state — it is an idle wait that
// an incoming FREQ can resurrect into xsendFname / xsendFreqNak.
// Goroutine exit happens only via ctx cancellation or session abort.
func (tx *txWorker) run(ctx context.Context) (err error) {
	// Completion-on-teardown: an in-flight offer must not vanish from
	// the caller's accounting, and every offer handed to the library
	// must have its Close run. Normal completion paths nil tx.offer, so
	// anything still set here was interrupted — teardown, cancellation,
	// or a fatal write-error return.
	defer func() {
		cause := err
		if cause == nil || errors.Is(cause, errAbort) {
			cause = ErrSessionAborted
		}
		tx.completeCurrent(tx.txPos, cause)
		for _, o := range tx.pendingOffers {
			closeOffer(o)
		}
		tx.pendingOffers = nil
	}()
	for {
		select {
		case <-ctx.Done():
			// If we were in xdone we need to clear the gate so the
			// shutdown machinery doesn't latch us into a state we
			// can never satisfy from a cancelled context.
			if tx.state == xdone {
				tx.sess.setTxBatchDone(false)
			}
			return ctx.Err()
		case <-tx.sess.abortCh:
			if tx.state == xdone {
				tx.sess.setTxBatchDone(false)
			}
			return nil
		default:
		}

		prevState := tx.state
		var err error
		switch tx.state {
		case xsendFname:
			err = tx.doSendFname(ctx)
		case xrcvFnack:
			err = tx.doRecvFnack(ctx)
		case xsendBlk:
			err = tx.doSendBlk(ctx)
		case xrcvEofAck:
			err = tx.doRecvEofAck(ctx)
		case xsendFreqNak:
			err = tx.doSendFreqNak(ctx)
		case xrcvFrnakAck:
			err = tx.doRecvFrnakAck(ctx)
		case xdone:
			err = tx.doIdleWait(ctx)
		}
		if err != nil {
			// If we leave xdone with an error, clear the gate.
			if prevState == xdone {
				tx.sess.setTxBatchDone(false)
			}
			return err
		}

		// Track entry / exit transitions for the EOB grace gate.
		switch {
		case prevState != xdone && tx.state == xdone:
			tx.sess.setTxBatchDone(true)
		case prevState == xdone && tx.state != xdone:
			tx.sess.setTxBatchDone(false)
		}
	}
}

// doIdleWait is the xdone state's behaviour. TX has nothing more to send
// for the moment but may be resurrected by an incoming FREQ. Block on
// txPktCh / ctx.Done / abortCh; on FREQ, route through onFreqPkt which
// may transition state to xsendFname or xsendFreqNak.
func (tx *txWorker) doIdleWait(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-tx.sess.abortCh:
		return nil
	case pkt, ok := <-tx.sess.txPktCh:
		if !ok {
			return nil
		}
		if pkt.typ == packetFREQ {
			tx.onFreqPkt(pkt.payload)
		}
		// Any other packet type in xdone is stale (the batch is
		// finished) — drop it silently.
		return nil
	}
}

// doSendFname is the TX state entered between files. New ordering with FREQ:
//
//  1. Drain deferredFreqs via serveFreq. The drain context is xsendFname
//     with tx.offer == nil — equivalent to a guard-pass — so calling
//     serveFreq directly (not onFreqPkt) is safe. serveFreq may flip
//     state to xsendFreqNak or, on success, leave us at xsendFname with
//     pendingOffers populated. A false return means serveFreq dropped the
//     FREQ because the session is halting; bail immediately rather than
//     fall through to pendingOffers / NextFile / EOB.
//  2. If state moved off xsendFname, return; next run() iteration handles
//     the new state.
//  3. If pendingOffers is non-empty, pop one and send its FNAMEPKT.
//  4. If the normal batch hasn't been exhausted, call NextFile. Non-nil →
//     send FNAMEPKT. Nil → mark normalBatchExhausted and fall through.
//  5. Emit the end-of-batch FNAMEPKT, clear lastFreqName.
func (tx *txWorker) doSendFname(_ context.Context) error {
	tx.fnackRetries = 0

	// (1) Drain any deferred FREQs first.
	for len(tx.deferredFreqs) > 0 && tx.state == xsendFname {
		freq := tx.deferredFreqs[0]
		tx.deferredFreqs = tx.deferredFreqs[1:]
		if !tx.serveFreq(freq) {
			// Session is halting — stop before emitting anything.
			return nil
		}
	}

	// (2) Did a drained FREQ flip the state?
	if tx.state != xsendFname {
		return nil
	}

	// (3) FREQ-resolved offers come first so the requester doesn't
	// have to wait through the rest of our normal batch.
	if len(tx.pendingOffers) > 0 {
		next := tx.pendingOffers[0]
		tx.pendingOffers = tx.pendingOffers[1:]
		return tx.sendOfferFname(next)
	}

	// (4) Normal-batch offer, if the caller still has any.
	if !tx.normalBatchExhausted {
		offer := tx.sess.send.NextFile()
		if offer != nil {
			return tx.sendOfferFname(offer)
		}
		tx.normalBatchExhausted = true
	}

	// (5) Nothing left — emit the end-of-batch sentinel.
	tx.offer = nil
	tx.lastFreqName = "" // new EOB is the only legitimate trigger for a fresh peer FREQ
	eob := FnamePkt{Caps: tx.sess.config.localCaps()}
	tx.lastFnamePayload = eob.marshal()
	if err := tx.sess.write(packetFNAME, tx.lastFnamePayload); err != nil {
		return err
	}
	tx.state = xrcvFnack
	return nil
}

// sendOfferFname prepares per-file state for offer and sends its FNAMEPKT.
// Locally fails the offer with ErrFileTooLarge / ErrHandlerContract if the
// pre-wire validation rejects it; state stays at xsendFname so the loop
// picks the next offer (from pendingOffers or NextFile).
func (tx *txWorker) sendOfferFname(offer *FileOffer) error {
	tx.offer = offer

	// Defence in depth — ResolveRequest validates too, but NextFile
	// callers haven't been through that filter.
	if tx.offer.Size < 0 || tx.offer.Size > tx.sess.config.MaxFileSize {
		tx.info = offerToInfo(tx.offer)
		tx.completeCurrent(0, ErrFileTooLarge)
		return nil
	}
	if tx.offer.Reader == nil {
		tx.info = offerToInfo(tx.offer)
		tx.completeCurrent(0, ErrHandlerContract)
		return nil
	}

	tx.info = offerToInfo(tx.offer)
	tx.reader = tx.offer.Reader
	if s, ok := tx.offer.Reader.(io.Seeker); ok {
		tx.seeker = s
	} else {
		tx.seeker = nil
	}
	tx.fileSize = tx.offer.Size
	// Baseline until the FNACK round-trip sets the real start offset —
	// keeps the teardown completion's byte count sane for a file whose
	// transfer never started.
	tx.txPos = 0

	fn := FnamePkt{
		Name:  SanitizeFilename(tx.offer.Name), // never send a path component
		Size:  tx.offer.Size,
		Mtime: tx.offer.ModTime.Unix(),
		Mode:  tx.offer.Mode,
		Caps:  tx.sess.config.localCaps(),
	}
	tx.lastFnamePayload = fn.marshal()
	if err := tx.sess.write(packetFNAME, tx.lastFnamePayload); err != nil {
		return err
	}
	tx.state = xrcvFnack
	return nil
}

// doRecvFnack waits for the FNACKPKT response to our FNAMEPKT, retransmitting
// the FNAMEPKT after Config.Timeout if no ack arrives. Up to MaxRetries
// timeouts before giving up on this file (or on the end-of-batch sentinel,
// in which case we transition to xdone — the peer is gone but we've nothing
// left to send).
func (tx *txWorker) doRecvFnack(ctx context.Context) error {
	pkt, got, err := tx.recvPacketTimeout(ctx, tx.sess.config.Timeout)
	if err != nil {
		return err
	}
	if !got {
		tx.fnackRetries++
		if tx.fnackRetries > tx.sess.config.MaxRetries {
			// Retry exhaustion is session-fatal. The peer's RX may
			// still be in RRCVBLK for the old file (if we already
			// began XSENDBLK and looped back here on EOFACK retry),
			// or may have FNACKed without us seeing it. Either way,
			// sending another FNAMEPKT would race against an out-of-
			// sync receiver — the duplicate-FNAME-while-receiving
			// handler in rx.go would echo FNACK(old offset) and our
			// next file's blocks could land in the wrong writer.
			tx.completeCurrent(0, ErrMaxRetries)
			return ErrMaxRetries
		}
		// Retransmit byte-identical FNAMEPKT.
		return tx.sess.write(packetFNAME, tx.lastFnamePayload)
	}
	tx.fnackRetries = 0

	switch pkt.typ {
	case packetFNACK:
		fn, err := parseFnackPkt(pkt.payload)
		if err != nil {
			return err
		}
		if fn.HasCaps {
			tx.sess.observePeerCaps(fn.Caps)
		}

		// End-of-batch ACK: an empty FNAMEPKT (no file) gets FNACK(0)
		// back. We're done sending.
		if tx.offer == nil {
			tx.state = xdone
			return nil
		}

		if fn.Offset < 0 {
			// Peer skipped this file.
			tx.completeCurrent(0, ErrSkip)
			tx.state = xsendFname
			return nil
		}

		if fn.Offset > tx.fileSize {
			// Peer asked to resume past EOF — treat as skip.
			tx.completeCurrent(0, ErrResumeOutOfRange)
			tx.state = xsendFname
			return nil
		}

		if fn.Offset == tx.fileSize && tx.fileSize > 0 {
			// Peer already has the whole file. Don't send anything,
			// don't wait for EOFACKPKT — there's nothing to ack.
			tx.completeCurrent(0, nil)
			tx.state = xsendFname
			return nil
		}

		// Resume case — seek the source.
		if fn.Offset > 0 {
			if tx.seeker == nil {
				// Source isn't seekable; we can't honour the resume.
				tx.completeCurrent(0, errors.New("janus: resume requested but reader is not io.Seeker"))
				tx.state = xsendFname
				return nil
			}
			if _, err := tx.seeker.Seek(fn.Offset, io.SeekStart); err != nil {
				tx.completeCurrent(0, fmt.Errorf("janus: seek %d: %w", fn.Offset, err))
				tx.state = xsendFname
				return nil
			}
		}

		tx.txPos = fn.Offset
		tx.rposCount = 0
		tx.lastRposTs = 0
		tx.goodBlks = 0
		tx.goodNeeded = defaultGoodNeeded
		tx.state = xsendBlk
		return nil

	case packetFREQ:
		// Peer sent FREQPKT while we were waiting for FNACK. If we sent
		// an EOB (tx.offer == nil) this is a guard-pass and is normally
		// served right here; if we sent a real file's FNAMEPKT this is
		// deferred. onFreqPkt picks the right path.
		tx.onFreqPkt(pkt.payload)
		return nil

	case packetHALT, packetHALTACK:
		// Session-level — ignore here; dispatcher manages shutdown.
		return nil

	default:
		// Spurious packets while waiting for FNACK — ignore. qico
		// drains stray packets without state changes too.
		return nil
	}
}

// doSendBlk reads one chunk from the source and emits a BLKPKT. After each
// block we drain any pending TX-relevant packets (mainly RPOS) without
// blocking, so RPOS recovery is reactive.
func (tx *txWorker) doSendBlk(ctx context.Context) error {
	if tx.inhibited {
		// Answerer 5-RPOS TX inhibit — back off briefly to let the
		// peer's RX catch up.
		t := time.NewTimer(tx.sess.config.Timeout / 4)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tx.sess.abortCh:
			return nil
		case pkt, ok := <-tx.sess.txPktCh:
			if !ok {
				return nil
			}
			return tx.handleAsyncPkt(pkt)
		case <-t.C:
			tx.inhibited = false
		}
	}

	remaining := tx.fileSize - tx.txPos
	if remaining <= 0 {
		// Nothing left to send — wait for EOFACKPKT.
		tx.state = xrcvEofAck
		return nil
	}

	bsz := tx.blklen
	if int64(bsz) > remaining {
		bsz = int(remaining)
	}

	data := make([]byte, 4+bsz)
	// Offset prefix.
	data[0] = byte(tx.txPos)
	data[1] = byte(tx.txPos >> 8)
	data[2] = byte(tx.txPos >> 16)
	data[3] = byte(tx.txPos >> 24)

	n, err := io.ReadFull(tx.reader, data[4:])
	if err == io.EOF && n == 0 {
		// Source EOF before we expected — adjust fileSize so we
		// finalise cleanly.
		tx.fileSize = tx.txPos
		tx.state = xrcvEofAck
		return nil
	}
	if err != nil && err != io.ErrUnexpectedEOF {
		// I/O error on the source — fail this file.
		tx.completeCurrent(tx.txPos, err)
		tx.state = xsendFname
		return nil
	}

	tx.lastBlkPayload = data[:4+n]
	if err := tx.sess.write(packetBLK, tx.lastBlkPayload); err != nil {
		return err
	}

	tx.txPos += int64(n)
	tx.eofackRetries = 0
	tx.sess.sendFileProgress(tx.info, tx.txPos)
	tx.sess.watchdogProgress() // qico:166 — XSENDBLK is the TX forward-progress event

	// Block-size growth — see SPEC §7.
	if tx.blklen < tx.maxBlklen {
		tx.goodBlks++
		if tx.goodBlks > tx.goodNeeded {
			tx.blklen *= 2
			if tx.blklen > tx.maxBlklen {
				tx.blklen = tx.maxBlklen
			}
			tx.goodBlks = 0
		}
	}

	// Reset consecutive-RPOS counter on a clean send. qico does this
	// implicitly because rpos_count only increments inside RPOS handling.
	tx.rposCount = 0

	if tx.txPos >= tx.fileSize {
		tx.state = xrcvEofAck
	}

	// Drain pending TX-relevant packets without blocking.
	return tx.drainPending(ctx)
}

// doRecvEofAck waits for EOFACKPKT (or RPOSPKT pulling us back). If the
// ack doesn't arrive within Config.Timeout we retransmit the last BLKPKT —
// the receiver will either accept it (if it was lost) or re-echo EOFACK
// (if our previous EOFACK was lost). After MaxRetries timeouts the file
// is failed with ErrMaxRetries.
func (tx *txWorker) doRecvEofAck(ctx context.Context) error {
	pkt, got, err := tx.recvPacketTimeout(ctx, tx.sess.config.Timeout)
	if err != nil {
		return err
	}
	if !got {
		tx.eofackRetries++
		if tx.eofackRetries > tx.sess.config.MaxRetries {
			// Session-fatal — see the matching comment in doRecvFnack.
			// Moving on to the next file would write its data into the
			// peer's still-open RRCVBLK writer.
			tx.completeCurrent(tx.txPos, ErrMaxRetries)
			return ErrMaxRetries
		}
		if tx.lastBlkPayload != nil {
			return tx.sess.write(packetBLK, tx.lastBlkPayload)
		}
		return nil
	}
	tx.eofackRetries = 0

	switch pkt.typ {
	case packetEOFACK:
		tx.completeCurrent(tx.txPos, nil)
		tx.state = xsendFname
		return nil

	case packetRPOS:
		return tx.handleRpos(pkt)

	case packetFNACK:
		// Stale FNACK from a previous file — ignore.
		return nil

	case packetFREQ:
		// State/offer guard will fail (tx.offer != nil), so this is
		// deferred and processed on the next xsendFname entry.
		tx.onFreqPkt(pkt.payload)
		return nil

	default:
		return nil
	}
}

func (tx *txWorker) drainPending(ctx context.Context) error {
	for {
		select {
		case pkt, ok := <-tx.sess.txPktCh:
			if !ok {
				return nil
			}
			if err := tx.handleAsyncPkt(pkt); err != nil {
				return err
			}
		case <-ctx.Done():
			return ctx.Err()
		case <-tx.sess.abortCh:
			return nil
		default:
			return nil
		}
	}
}

func (tx *txWorker) handleAsyncPkt(pkt packet) error {
	switch pkt.typ {
	case packetRPOS:
		return tx.handleRpos(pkt)
	case packetEOFACK:
		// Peer says they've got the whole file already. Skip ahead.
		if tx.offer != nil {
			tx.completeCurrent(tx.txPos, nil)
			tx.state = xsendFname
		}
		return nil
	case packetFREQ:
		// Mid-block (or inhibited-state) FREQ. State/offer guard
		// always fails here (state == xsendBlk or tx.offer != nil), so
		// onFreqPkt will defer it.
		tx.onFreqPkt(pkt.payload)
		return nil
	default:
		return nil
	}
}

func (tx *txWorker) handleRpos(pkt packet) error {
	rp, err := parseRposPkt(pkt.payload)
	if err != nil {
		return nil
	}

	// Dedup: a retried RPOS keeps the same timestamp.
	if rp.Timestamp != 0 && rp.Timestamp == tx.lastRposTs {
		return nil
	}
	tx.lastRposTs = rp.Timestamp

	if tx.offer == nil || tx.reader == nil {
		// Stale RPOS — no active file to seek.
		return nil
	}

	// Halve the block size; raise the goodneeded bar.
	tx.blklen /= 2
	if tx.blklen < tx.minBlklen {
		tx.blklen = tx.minBlklen
	}
	tx.goodNeeded = (tx.goodNeeded << 1) | 1
	tx.goodBlks = 0

	// BinkleyTerm: answerer suspends TX after 5 consecutive RPOS.
	tx.rposCount++
	if !tx.sess.config.Originator && tx.rposCount > 4 {
		tx.inhibited = true
		tx.rposCount = 0
	}

	target := int64(rp.Offset)
	if target < 0 || target > tx.fileSize {
		// Bogus RPOS — best we can do is skip the file.
		tx.completeCurrent(tx.txPos, ErrResumeOutOfRange)
		tx.state = xsendFname
		return nil
	}

	if tx.seeker == nil {
		// Can't honour RPOS without a seekable source — fail the file.
		tx.completeCurrent(tx.txPos, errors.New("janus: RPOS requires io.Seeker"))
		tx.state = xsendFname
		return nil
	}
	if _, err := tx.seeker.Seek(target, io.SeekStart); err != nil {
		tx.completeCurrent(tx.txPos, fmt.Errorf("janus: seek %d: %w", target, err))
		tx.state = xsendFname
		return nil
	}

	tx.txPos = target
	if tx.state == xrcvEofAck {
		// We were waiting for EOFACK but RPOS pulled us back.
		tx.state = xsendBlk
	}
	return nil
}

// doSendFreqNak emits FREQNAKPKT and transitions to xrcvFrnakAck. Called
// repeatedly during a retransmit handshake — each entry re-emits the same
// payload. frnakAckRetries is bumped in doRecvFrnakAck on timeout, then we
// re-enter here.
func (tx *txWorker) doSendFreqNak(_ context.Context) error {
	if err := tx.sess.write(packetFREQNAK, nil); err != nil {
		return err
	}
	tx.state = xrcvFrnakAck
	return nil
}

// doRecvFrnakAck waits for FRNAKACKPKT. On timeout we increment
// frnakAckRetries and re-enter xsendFreqNak (which re-emits the FREQNAK);
// after MaxRetries the session aborts with ErrMaxRetries. FREQ packets
// arriving here are routed through onFreqPkt — typically deferred because
// the state/offer guard fails (state == xrcvFrnakAck).
func (tx *txWorker) doRecvFrnakAck(ctx context.Context) error {
	pkt, got, err := tx.recvPacketTimeout(ctx, tx.sess.config.Timeout)
	if err != nil {
		return err
	}
	if !got {
		tx.frnakAckRetries++
		if tx.frnakAckRetries > tx.sess.config.MaxRetries {
			// Session-fatal — same terminal behaviour as
			// doRecvFnack / doRecvEofAck retry exhaustion. The
			// request belongs to the peer, not us, so there is no
			// per-request callback to fire.
			return ErrMaxRetries
		}
		tx.state = xsendFreqNak
		return nil
	}

	switch pkt.typ {
	case packetFRNAKACK:
		tx.frnakAckRetries = 0
		tx.state = xsendFname
		return nil

	case packetFREQ:
		tx.onFreqPkt(pkt.payload)
		return nil

	case packetHALT, packetHALTACK:
		// Session-level — dispatcher manages shutdown.
		return nil

	default:
		// Spurious packet — ignore and keep waiting (the timer is
		// rearmed on the next loop iteration).
		return nil
	}
}

// onFreqPkt is the entry point for FREQPKT packets pulled off txPktCh. It
// parses the payload, observes peer caps unconditionally (FREQ may be the
// first packet that carries them), then applies the state/offer guard.
// On a guard-pass it calls serveFreq; on a guard-fail it appends to
// deferredFreqs for later drain by doSendFname.
//
// Step 1 is an atomic combined halt-check + (when in xdone) grace-cancel
// done under a single doneMu acquisition. The halt check is unconditional
// (covers FREQs queued in txPktCh before HALT was claimed locally or
// observed from the peer, regardless of TX state). The grace cancel is
// conditional on state==xdone because grace is only ever armed there —
// it covers the specific race where a FREQ was queued in txPktCh before
// TX entered xdone, so dispatch's atomic clear was a no-op (txBatchDone
// was false at the time), and then TX entered xdone and armed grace with
// the FREQ still sitting in the channel.
//
// At the end of the function we *restore* txBatchDone if state stayed at
// xdone (the FREQ didn't actually resurrect TX — parse-errored, deferred,
// deduped, or empty-name-NAK'd straight back to xdone). This keeps the
// grace-arm path eligible for re-firing.
func (tx *txWorker) onFreqPkt(payload []byte) {
	// (1) Atomic halt-check + (xdone-only) grace cancel.
	tx.sess.doneMu.Lock()
	if tx.sess.haltInit || tx.sess.peerHalted {
		tx.sess.doneMu.Unlock()
		return
	}
	if tx.state == xdone {
		tx.sess.setTxBatchDoneLocked(false)
	}
	tx.sess.doneMu.Unlock()

	startedAtXdone := tx.state == xdone

	freq, err := parseFreqPkt(payload)
	if err != nil {
		// Malformed FREQ — drop. Restore txBatchDone if needed.
		if startedAtXdone && tx.state == xdone {
			tx.sess.setTxBatchDone(true)
		}
		return
	}

	// (2) Caps observation must happen before any dedup / guard
	// rejection so the peer's caps stay current even when the request
	// itself is dropped.
	tx.sess.observePeerCaps(freq.Caps)

	// (3) State/offer guard.
	guardPass := (tx.state == xrcvFnack || tx.state == xdone) && tx.offer == nil
	if !guardPass {
		if len(tx.deferredFreqs) >= maxDeferredFreqs {
			tx.deferredFreqs = tx.deferredFreqs[1:]
		}
		tx.deferredFreqs = append(tx.deferredFreqs, freq)
		// Defer didn't move state. Restore if needed.
		if startedAtXdone && tx.state == xdone {
			tx.sess.setTxBatchDone(true)
		}
		return
	}

	// (4) Common processing path. serveFreq may flip state.
	tx.serveFreq(freq)

	// (5) Restore txBatchDone if the FREQ didn't move us off xdone.
	if startedAtXdone && tx.state == xdone {
		tx.sess.setTxBatchDone(true)
	}
}

// serveFreq is the common FREQ processing path, invoked both by onFreqPkt
// (guard-pass case) and by doSendFname's drain of deferredFreqs. It has no
// state guard: serveFreq trusts its caller to invoke it in a context where
// state mutation is safe.
//
// Returns false only when it dropped because the session is halting
// (haltInit || peerHalted). True for every other outcome — duplicate drop,
// empty-name NAK, NAK because handler can't serve, or successful enqueue.
//
// The false return lets the deferred-drain loop in doSendFname bail without
// falling through to pendingOffers / NextFile / EOB emission.
func (tx *txWorker) serveFreq(freq FreqPkt) bool {
	// Unconditional halt-drop. Covers the deferred-drain path
	// specifically: a FREQ deferred while TX was in xsendBlk may still
	// sit in deferredFreqs when peer-initiated HALT is observed; without
	// this check we'd call ResolveRequest and enqueue offers after HALT.
	tx.sess.doneMu.Lock()
	halting := tx.sess.haltInit || tx.sess.peerHalted
	tx.sess.doneMu.Unlock()
	if halting {
		return false
	}

	// Empty-name FREQ: malformed. NAK without touching the dedup slot
	// (an attacker mustn't be able to poison lastFreqName with "").
	if freq.Name == "" {
		tx.state = xsendFreqNak
		return true
	}

	// Duplicate suppression: peer re-emits the same FREQ on every EOB
	// they see until we send a new file or NAK. Dedup runs both here
	// (deferred drain) and via onFreqPkt (inline serve), so a single
	// implementation covers both call sites.
	if freq.Name == tx.lastFreqName {
		return true
	}
	tx.lastFreqName = freq.Name

	// Either FREQ wasn't advertised or no FreqHandler was supplied — NAK.
	freqHandler := tx.sess.freq
	if !tx.sess.config.SupportFreq || freqHandler == nil {
		tx.state = xsendFreqNak
		return true
	}

	offers := freqHandler.ResolveRequest(freq.Name)

	// Pre-validate so we never enqueue offers that would later force
	// us back here (or, worse, send a new EOB with no real file in
	// between, causing an infinite FREQ loop on the peer side).
	validated := offers[:0:0]
	for _, o := range offers {
		if o == nil {
			// Handler-contract violation; no FileOffer to attach
			// an error to. Drop silently.
			continue
		}
		if o.Size < 0 || o.Size > tx.sess.config.MaxFileSize {
			tx.sess.sendFileCompleted(offerToInfo(o), 0, ErrFileTooLarge)
			closeOffer(o)
			continue
		}
		if o.Reader == nil {
			tx.sess.sendFileCompleted(offerToInfo(o), 0, ErrHandlerContract)
			closeOffer(o)
			continue
		}
		validated = append(validated, o)
	}

	if len(validated) == 0 {
		tx.state = xsendFreqNak
		return true
	}

	tx.pendingOffers = append(tx.pendingOffers, validated...)
	tx.state = xsendFname
	return true
}

func (tx *txWorker) recvPacket(ctx context.Context) (packet, error) {
	select {
	case pkt, ok := <-tx.sess.txPktCh:
		if !ok {
			return packet{}, io.EOF
		}
		return pkt, nil
	case <-ctx.Done():
		return packet{}, ctx.Err()
	case <-tx.sess.abortCh:
		return packet{}, errAbort
	}
}

// recvPacketTimeout waits for the next TX-targeted packet but returns
// (zero, false, nil) if d elapses with no packet. Used by doRecvFnack /
// doRecvEofAck to implement xmit_retry.
func (tx *txWorker) recvPacketTimeout(ctx context.Context, d time.Duration) (packet, bool, error) {
	// Prefer an already-queued packet over a concurrent abort: when the
	// peer's last data packet and its HALT race into the session (e.g.
	// the FNACK(-1)+HALT pair an ErrRefuseBatch peer emits), the Go
	// select below would drop the queued packet nondeterministically.
	// The run loop re-checks abortCh at its top, so this consumes at
	// most one packet per iteration during shutdown.
	select {
	case pkt, ok := <-tx.sess.txPktCh:
		if !ok {
			return packet{}, false, io.EOF
		}
		return pkt, true, nil
	default:
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case pkt, ok := <-tx.sess.txPktCh:
		if !ok {
			return packet{}, false, io.EOF
		}
		return pkt, true, nil
	case <-timer.C:
		return packet{}, false, nil
	case <-ctx.Done():
		return packet{}, false, ctx.Err()
	case <-tx.sess.abortCh:
		return packet{}, false, errAbort
	}
}

var errAbort = errors.New("janus: session aborted (internal)")

func offerToInfo(o *FileOffer) FileInfo {
	if o == nil {
		return FileInfo{}
	}
	return FileInfo{
		Name:    o.Name,
		Size:    o.Size,
		ModTime: o.ModTime,
		Mode:    o.Mode,
	}
}
