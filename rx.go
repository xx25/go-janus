package janus

import (
	"context"
	"errors"
	"io"
	"time"
)

// rxState is the RX state-machine cursor.
type rxState int

const (
	rrcvFname rxState = iota
	rrcvBlk
	rdone
)

// rxWorker drives the RX half of the session.
type rxWorker struct {
	sess  *Session
	state rxState

	// Per-file state, valid only while state == rrcvBlk.
	writer   io.WriteCloser
	info     FileInfo
	expected uint32 // next BLKPKT offset we'll accept
	written  int64  // bytes written since the file opened (used for progress)
	totalGot int64  // absolute byte position (== expected, but in int64)

	// RPOS timestamp dedup: when we send RPOS for the same offset,
	// reuse the timestamp so the TX side knows it's a retry.
	lastRposOffset    uint32
	lastRposTimestamp uint32
	haveLastRpos      bool

	// FREQ-originator state. pendingReqName is the filename we most
	// recently sent via FREQPKT; empty when no request is in flight.
	// pendingReqCaps is the caps byte we transmitted with that FREQ —
	// stored so the W1.3 retransmit path can re-emit the same FREQPKT
	// byte-identically, even if the negotiated caps later change.
	// See PLAN-FREQ.md W1/W4/W5. The library does NOT call
	// FreqHandler.NextRequest again until the in-flight request is
	// resolved (W5: peer sent a non-EOB FNAMEPKT) or denied (W4: peer
	// sent FREQNAKPKT). Peer-EOB-driven retransmits are handled
	// internally and never trigger NextRequest.
	pendingReqName string
	pendingReqCaps byte
}

func newRxWorker(s *Session) *rxWorker {
	return &rxWorker{sess: s, state: rrcvFname}
}

// run is the RX loop. Exits when the local RX reaches RDONE or the session
// aborts. Drives an rpos_retry timer when waiting at a known RPOS offset:
// if no BLKPKT arrives within Config.Timeout/2 the same-timestamp RPOSPKT
// is resent so a lost RPOS or BLKPKT doesn't stall the file.
func (rx *rxWorker) run(ctx context.Context) (err error) {
	// Completion-on-teardown: a file mid-receive when the session comes
	// down must not vanish from the caller's accounting. Normal
	// completion paths close the writer in-line and nil it, so a non-nil
	// writer here means the receive was interrupted — close it first,
	// then fire the file's terminal callback.
	defer func() {
		if rx.writer == nil {
			return
		}
		rx.closeWriter(nil)
		cause := err
		if cause == nil || errors.Is(cause, errAbort) {
			cause = ErrSessionAborted
		}
		rx.sess.recvFileCompleted(rx.info, rx.totalGot, cause)
	}()
	for {
		var rposRetryCh <-chan time.Time
		var rposTimer *time.Timer
		if rx.state == rrcvBlk && rx.haveLastRpos {
			rposTimer = time.NewTimer(rx.sess.config.Timeout / 2)
			rposRetryCh = rposTimer.C
		}

		select {
		case <-ctx.Done():
			if rposTimer != nil {
				rposTimer.Stop()
			}
			return ctx.Err()
		case <-rx.sess.abortCh:
			if rposTimer != nil {
				rposTimer.Stop()
			}
			return nil
		case pkt, ok := <-rx.sess.rxPktCh:
			if rposTimer != nil {
				rposTimer.Stop()
			}
			if !ok {
				return nil
			}
			if err := rx.dispatch(pkt); err != nil {
				return err
			}
			if rx.state == rdone {
				return nil
			}
		case <-rposRetryCh:
			// Timer already drained by the channel receive.
			if err := rx.resendRpos(); err != nil {
				return err
			}
		}
	}
}

// resendRpos retransmits the last RPOSPKT byte-identically (same offset,
// same timestamp). The TX-side dedup logic ignores duplicates by timestamp,
// so this nudge only acts if the TX missed the original.
func (rx *rxWorker) resendRpos() error {
	if !rx.haveLastRpos {
		return nil
	}
	return rx.sess.write(packetRPOS, RposPkt{
		Offset:    rx.lastRposOffset,
		Timestamp: rx.lastRposTimestamp,
	}.marshal())
}

func (rx *rxWorker) dispatch(pkt packet) error {
	switch rx.state {
	case rrcvFname:
		return rx.handleInFname(pkt)
	case rrcvBlk:
		return rx.handleInBlk(pkt)
	}
	return nil
}

func (rx *rxWorker) handleInFname(pkt packet) error {
	switch pkt.typ {
	case packetFNAME:
		return rx.handleFname(pkt)
	case packetFREQNAK:
		return rx.handleFreqNak()
	default:
		// BLKPKT / BADPKT / RPOSPKT in this state are stale leftovers
		// from the previous file. Acknowledge a stale BLKPKT/BADPKT
		// with EOFACKPKT in case the peer missed our EOFACKPKT — qico
		// does the same (janus.c:245-248).
		if pkt.typ == packetBLK || pkt.typ == packetBAD {
			return rx.sess.write(packetEOFACK, nil)
		}
		return nil
	}
}

func (rx *rxWorker) handleFname(pkt packet) error {
	fn, err := parseFnamePkt(pkt.payload)
	if err != nil {
		// Unparseable FNAMEPKT — RPOS-style recovery would be wrong.
		// Treat as a transient framing error and continue.
		return nil
	}

	// First FNAMEPKT we see contributes the peer caps.
	rx.sess.observePeerCaps(fn.Caps)

	if fn.Name == "" {
		return rx.handleEOBFname()
	}

	// W5 (non-empty FNAMEPKT after we sent a FREQ): peer is responding,
	// possibly with the requested file, possibly with a renamed/related
	// file. The wire has no marker that says "this is the response", so
	// we can't reliably correlate; just clear pendingReqName so the next
	// peer EOB triggers a fresh NextRequest call. No callback fires
	// because we can't be sure the incoming file is the answer.
	if rx.pendingReqName != "" {
		rx.pendingReqName = ""
		rx.pendingReqCaps = 0
	}

	info := FileInfo{
		Name:    fn.Name,
		Size:    fn.Size,
		ModTime: time.Unix(fn.Mtime, 0),
		Mode:    fn.Mode,
	}

	// Pre-validate before involving the handler — file too big to
	// receive cleanly (would force us to send a wire offset we cannot
	// represent).
	if fn.Size > SafeMaxOffset || fn.Size < 0 {
		rx.sess.recvFileCompleted(info, 0, ErrFileTooLarge)
		return rx.sess.write(packetFNACK, FnackPkt{Offset: -1, Caps: rx.sess.effectiveCaps()}.marshal())
	}

	// A nil RecvHandler skips everything — see NewSession.
	if rx.sess.recv == nil {
		return rx.sess.write(packetFNACK, FnackPkt{Offset: -1, Caps: rx.sess.effectiveCaps()}.marshal())
	}

	w, offset, herr := rx.sess.recv.AcceptFile(info)

	if herr == nil && w == nil {
		// Handler contract violation.
		rx.sess.recvFileCompleted(info, 0, ErrHandlerContract)
		return rx.sess.write(packetFNACK, FnackPkt{Offset: -1, Caps: rx.sess.effectiveCaps()}.marshal())
	}

	if herr != nil {
		// Includes ErrSkip / ErrRefuseBatch and any other application
		// error.
		if w != nil {
			_ = w.Close()
		}
		rx.sess.recvFileCompleted(info, 0, herr)
		if errors.Is(herr, ErrRefuseBatch) {
			// Batch-fatal refusal: send NO FNACK for the refused
			// file — HALT alone. FNACK(-1) means "skip: count this
			// file handled" and the peer would clear its queue row;
			// leaving the offer unacknowledged makes the peer's
			// in-flight file end via its abort teardown instead —
			// aborted and requeued, the RefuseRN semantics.
			_ = rx.sess.Abort()
			return errAbort
		}
		return rx.sess.write(packetFNACK, FnackPkt{Offset: -1, Caps: rx.sess.effectiveCaps()}.marshal())
	}

	if offset < 0 || offset > SafeMaxOffset {
		_ = w.Close()
		rx.sess.recvFileCompleted(info, 0, ErrResumeOutOfRange)
		return rx.sess.write(packetFNACK, FnackPkt{Offset: -1, Caps: rx.sess.effectiveCaps()}.marshal())
	}

	if offset > fn.Size {
		// Caller asked to resume past EOF — treat like a complete file.
		_ = w.Close()
		rx.sess.recvFileCompleted(info, fn.Size, nil)
		return rx.sess.write(packetFNACK, FnackPkt{Offset: -1, Caps: rx.sess.effectiveCaps()}.marshal())
	}

	rx.writer = w
	rx.info = info
	rx.expected = uint32(offset)
	rx.totalGot = offset
	rx.written = 0
	rx.haveLastRpos = false

	// Send FNACKPKT(offset) and switch to RRCVBLK.
	if err := rx.sess.write(packetFNACK, FnackPkt{Offset: offset, Caps: rx.sess.effectiveCaps()}.marshal()); err != nil {
		rx.closeWriter(err)
		return err
	}

	if offset == fn.Size {
		// File already complete (resume past EOF, or zero-size file).
		// Per SPEC §4.5, EOFACKPKT is sent "including the case where
		// the announced size was 0". Send it so the TX side's xrcvEofAck
		// wait unblocks.
		rx.closeWriter(nil)
		rx.sess.recvFileCompleted(info, fn.Size, nil)
		return rx.sess.write(packetEOFACK, nil)
	}

	rx.state = rrcvBlk
	return nil
}

func (rx *rxWorker) handleInBlk(pkt packet) error {
	switch pkt.typ {
	case packetBLK:
		return rx.handleBlk(pkt)
	case packetBAD:
		return rx.sendRpos(time.Now())
	case packetFNAME:
		// Duplicate FNAMEPKT during an active receive almost always
		// means the TX side retransmitted because our previous FNACK
		// was lost. qico (janus.c:255-305) does NOT re-open the file
		// or touch state in this case — it just observes any peer
		// caps and re-sends FNACKPKT(rxpos) with the current expected
		// offset, leaving rxstate=RRCVBLK so the existing transfer
		// continues. Mirror that behaviour.
		if fn, err := parseFnamePkt(pkt.payload); err == nil {
			rx.sess.observePeerCaps(fn.Caps)
		}
		return rx.sess.write(packetFNACK, FnackPkt{
			Offset: int64(rx.expected),
			Caps:   rx.sess.effectiveCaps(),
		}.marshal())
	case packetHALT, packetHALTACK:
		// Session-level events — dispatcher handles these already
		return nil
	default:
		return nil
	}
}

func (rx *rxWorker) handleBlk(pkt packet) error {
	bp, err := parseBlkPkt(pkt.payload)
	if err != nil {
		return rx.sendRpos(time.Now())
	}

	if bp.Offset != rx.expected {
		return rx.sendRpos(time.Now())
	}

	if _, err := rx.writer.Write(bp.Data); err != nil {
		// I/O failure on the destination is fatal for this file.
		rx.closeWriter(err)
		rx.sess.recvFileCompleted(rx.info, rx.totalGot, err)
		// Tell the peer we don't want any more by sending a RPOS to
		// the EOF position — but the cleanest recovery is to abort the
		// whole session, since we can't keep up.
		return err
	}

	rx.expected += uint32(len(bp.Data))
	rx.totalGot += int64(len(bp.Data))
	rx.written += int64(len(bp.Data))

	// Forward-progress signal for the brain_dead watchdog (qico:228).
	rx.sess.watchdogProgress()

	// Clear RPOS dedup state — we made progress.
	rx.haveLastRpos = false

	rx.sess.recvFileProgress(rx.info, rx.totalGot)

	if rx.totalGot >= rx.info.Size {
		// File complete.
		rx.closeWriter(nil)
		rx.sess.recvFileCompleted(rx.info, rx.totalGot, nil)
		if err := rx.sess.write(packetEOFACK, nil); err != nil {
			return err
		}
		rx.state = rrcvFname
	}
	return nil
}

// handleEOBFname implements PLAN-FREQ.md W1: the empty-name FNAMEPKT
// branch. Replaces the unconditional "FNACK(0) → RDONE" of v1 with the
// FREQ-aware checklist.
//
// Order matters — the peer-cap gate must run before any handler
// invocation so we don't consume the caller's request queue when the
// peer can't honour FREQs.
func (rx *rxWorker) handleEOBFname() error {
	noFreq := func() error {
		if err := rx.sess.write(packetFNACK, FnackPkt{
			Offset: 0,
			Caps:   rx.sess.effectiveCaps(),
		}.marshal()); err != nil {
			return err
		}
		rx.state = rdone
		return nil
	}

	// W1.1 — peer-cap gate.
	rx.sess.capsMu.RLock()
	peerCaps := rx.sess.peerCaps
	rx.sess.capsMu.RUnlock()
	if peerCaps&JCAP_FREQ == 0 {
		return noFreq()
	}

	// W1.2 — local must support FREQ and a FreqHandler must exist. The
	// Run-time precondition guarantees these go together when
	// SupportFreq=true, but we keep the defensive check so a
	// misconfigured SupportFreq=false caller never accidentally issues
	// a FREQ.
	freqHandler := rx.sess.freq
	if !rx.sess.config.SupportFreq || freqHandler == nil {
		return noFreq()
	}

	// W1.3 — peer retransmitted EOB before we saw FREQNAK or a non-EOB
	// FNAMEPKT. Re-emit the same FREQPKT byte-identically (same name,
	// same caps) so the peer's TX dedup recognises it as the same
	// logical request; do not advance the caller's queue.
	if rx.pendingReqName != "" {
		return rx.sess.write(packetFREQ, FreqPkt{
			Name: rx.pendingReqName,
			Caps: rx.pendingReqCaps,
		}.marshal())
	}

	// W1.4 — ask the caller for the next request name. The caps byte
	// on the FREQPKT is the negotiated/effective set, not raw local
	// support — FREQPKT replaces the EOB FNACKPKT and the peer will
	// observePeerCaps() against it, so advertising bits the peer
	// didn't ack would back-update its shared caps incorrectly.
	name := freqHandler.NextRequest()
	if name == "" {
		return noFreq()
	}
	rx.pendingReqName = name
	rx.pendingReqCaps = rx.sess.effectiveCaps()
	return rx.sess.write(packetFREQ, FreqPkt{
		Name: name,
		Caps: rx.pendingReqCaps,
	}.marshal())
	// state stays rrcvFname — peer will either FREQNAK (W4) or send a
	// non-EOB FNAMEPKT (W5).
}

// handleFreqNak implements PLAN-FREQ.md W4: peer denied our request.
// The library answers FRNAKACKPKT idempotently (the peer's TX
// xrcvFrnakAck retransmits FREQNAKPKT on FRNAKACK timeout, so our
// FRNAKACK can arrive after the peer's retry window expired and we may
// see duplicate FREQNAKPKTs for the same logical denial).
func (rx *rxWorker) handleFreqNak() error {
	if rx.pendingReqName == "" {
		// Duplicate FREQNAK — ack idempotently, no callback.
		return rx.sess.write(packetFRNAKACK, nil)
	}
	denied := rx.pendingReqName
	rx.pendingReqName = ""
	rx.pendingReqCaps = 0
	if rx.sess.freq != nil {
		rx.sess.freq.RequestDenied(denied)
	}
	return rx.sess.write(packetFRNAKACK, nil)
}

// sendRpos transmits a RPOSPKT for the current expected offset. If we have
// previously sent one for the same offset, reuse its timestamp so the TX
// side recognises this as a retransmit and doesn't double-act on it.
func (rx *rxWorker) sendRpos(now time.Time) error {
	ts := uint32(now.Unix())
	if rx.haveLastRpos && rx.lastRposOffset == rx.expected {
		ts = rx.lastRposTimestamp
	} else {
		rx.lastRposOffset = rx.expected
		rx.lastRposTimestamp = ts
		rx.haveLastRpos = true
	}
	return rx.sess.write(packetRPOS, RposPkt{Offset: rx.expected, Timestamp: ts}.marshal())
}

func (rx *rxWorker) closeWriter(_ error) {
	if rx.writer == nil {
		return
	}
	w := rx.writer
	rx.writer = nil
	if cerr := w.Close(); cerr != nil && !errors.Is(cerr, io.ErrClosedPipe) {
		// No place to log; drop.
	}
}
