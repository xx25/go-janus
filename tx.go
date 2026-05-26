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
	xdone
)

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
	}
}

// run drives the TX state machine until it reaches xdone or the session
// aborts.
func (tx *txWorker) run(ctx context.Context) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tx.sess.abortCh:
			return nil
		default:
		}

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
		case xdone:
			tx.sess.markTxDone()
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// doSendFname picks the next file (or end-of-batch sentinel) and sends the
// FNAMEPKT.
func (tx *txWorker) doSendFname(_ context.Context) error {
	tx.offer = tx.sess.handler.NextFile()
	tx.fnackRetries = 0

	// End-of-batch sentinel.
	if tx.offer == nil {
		eob := FnamePkt{Caps: tx.sess.config.localCaps()}
		tx.lastFnamePayload = eob.marshal()
		if err := tx.sess.write(packetFNAME, tx.lastFnamePayload); err != nil {
			return err
		}
		tx.state = xrcvFnack
		return nil
	}

	// Local-side size validation before we ever touch the wire.
	if tx.offer.Size < 0 || tx.offer.Size > tx.sess.config.MaxFileSize {
		tx.info = offerToInfo(tx.offer)
		tx.sess.handler.FileCompleted(tx.info, 0, ErrFileTooLarge)
		tx.offer = nil
		// Stay in xsendFname; loop picks the next offer.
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
			if tx.offer != nil {
				tx.sess.handler.FileCompleted(tx.info, 0, ErrMaxRetries)
				tx.offer = nil
			}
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
			tx.sess.handler.FileCompleted(tx.info, 0, ErrSkip)
			tx.offer = nil
			tx.state = xsendFname
			return nil
		}

		if fn.Offset > tx.fileSize {
			// Peer asked to resume past EOF — treat as skip.
			tx.sess.handler.FileCompleted(tx.info, 0, ErrResumeOutOfRange)
			tx.offer = nil
			tx.state = xsendFname
			return nil
		}

		if fn.Offset == tx.fileSize && tx.fileSize > 0 {
			// Peer already has the whole file. Don't send anything,
			// don't wait for EOFACKPKT — there's nothing to ack.
			tx.sess.handler.FileCompleted(tx.info, 0, nil)
			tx.offer = nil
			tx.state = xsendFname
			return nil
		}

		// Resume case — seek the source.
		if fn.Offset > 0 {
			if tx.seeker == nil {
				// Source isn't seekable; we can't honour the resume.
				tx.sess.handler.FileCompleted(tx.info, 0, errors.New("janus: resume requested but reader is not io.Seeker"))
				tx.offer = nil
				tx.state = xsendFname
				return nil
			}
			if _, err := tx.seeker.Seek(fn.Offset, io.SeekStart); err != nil {
				tx.sess.handler.FileCompleted(tx.info, 0, fmt.Errorf("janus: seek %d: %w", fn.Offset, err))
				tx.offer = nil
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
		tx.sess.handler.FileCompleted(tx.info, tx.txPos, err)
		tx.offer = nil
		tx.state = xsendFname
		return nil
	}

	tx.lastBlkPayload = data[:4+n]
	if err := tx.sess.write(packetBLK, tx.lastBlkPayload); err != nil {
		return err
	}

	tx.txPos += int64(n)
	tx.eofackRetries = 0
	tx.sess.handler.FileProgress(tx.info, tx.txPos)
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
			tx.sess.handler.FileCompleted(tx.info, tx.txPos, ErrMaxRetries)
			tx.offer = nil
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
		tx.sess.handler.FileCompleted(tx.info, tx.txPos, nil)
		tx.offer = nil
		tx.state = xsendFname
		return nil

	case packetRPOS:
		return tx.handleRpos(pkt)

	case packetFNACK:
		// Stale FNACK from a previous file — ignore.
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
			tx.sess.handler.FileCompleted(tx.info, tx.txPos, nil)
			tx.offer = nil
			tx.state = xsendFname
		}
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
		tx.sess.handler.FileCompleted(tx.info, tx.txPos, ErrResumeOutOfRange)
		tx.offer = nil
		tx.state = xsendFname
		return nil
	}

	if tx.seeker == nil {
		// Can't honour RPOS without a seekable source — fail the file.
		tx.sess.handler.FileCompleted(tx.info, tx.txPos, errors.New("janus: RPOS requires io.Seeker"))
		tx.offer = nil
		tx.state = xsendFname
		return nil
	}
	if _, err := tx.seeker.Seek(target, io.SeekStart); err != nil {
		tx.sess.handler.FileCompleted(tx.info, tx.txPos, fmt.Errorf("janus: seek %d: %w", target, err))
		tx.offer = nil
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
