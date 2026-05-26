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
}

func newRxWorker(s *Session) *rxWorker {
	return &rxWorker{sess: s, state: rrcvFname}
}

// run is the RX loop. Exits when the local RX reaches RDONE or the session
// aborts. Drives an rpos_retry timer when waiting at a known RPOS offset:
// if no BLKPKT arrives within Config.Timeout/2 the same-timestamp RPOSPKT
// is resent so a lost RPOS or BLKPKT doesn't stall the file.
func (rx *rxWorker) run(ctx context.Context) error {
	defer rx.closeWriter(nil) // safety net — usually closed in-line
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
	case packetFREQ:
		// FREQ in v1: NAK every request.
		return rx.sess.write(packetFREQNAK, nil)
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
		// End-of-batch sentinel.
		if err := rx.sess.write(packetFNACK, FnackPkt{Offset: 0, Caps: rx.sess.effectiveCaps()}.marshal()); err != nil {
			return err
		}
		rx.state = rdone
		return nil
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
		rx.sess.handler.FileCompleted(info, 0, ErrFileTooLarge)
		return rx.sess.write(packetFNACK, FnackPkt{Offset: -1, Caps: rx.sess.effectiveCaps()}.marshal())
	}

	w, offset, herr := rx.sess.handler.AcceptFile(info)

	if herr == nil && w == nil {
		// Handler contract violation.
		rx.sess.handler.FileCompleted(info, 0, ErrHandlerContract)
		return rx.sess.write(packetFNACK, FnackPkt{Offset: -1, Caps: rx.sess.effectiveCaps()}.marshal())
	}

	if herr != nil {
		// Includes ErrSkip and any other application error.
		if w != nil {
			_ = w.Close()
		}
		rx.sess.handler.FileCompleted(info, 0, herr)
		return rx.sess.write(packetFNACK, FnackPkt{Offset: -1, Caps: rx.sess.effectiveCaps()}.marshal())
	}

	if offset < 0 || offset > SafeMaxOffset {
		_ = w.Close()
		rx.sess.handler.FileCompleted(info, 0, ErrResumeOutOfRange)
		return rx.sess.write(packetFNACK, FnackPkt{Offset: -1, Caps: rx.sess.effectiveCaps()}.marshal())
	}

	if offset > fn.Size {
		// Caller asked to resume past EOF — treat like a complete file.
		_ = w.Close()
		rx.sess.handler.FileCompleted(info, fn.Size, nil)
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
		rx.sess.handler.FileCompleted(info, fn.Size, nil)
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
		rx.sess.handler.FileCompleted(rx.info, rx.totalGot, err)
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

	rx.sess.handler.FileProgress(rx.info, rx.totalGot)

	if rx.totalGot >= rx.info.Size {
		// File complete.
		rx.closeWriter(nil)
		rx.sess.handler.FileCompleted(rx.info, rx.totalGot, nil)
		if err := rx.sess.write(packetEOFACK, nil); err != nil {
			return err
		}
		rx.state = rrcvFname
	}
	return nil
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
