package janus

import (
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

// Session is one bidirectional JANUS conversation. Create via NewSession,
// drive via Run, optionally interrupt via Abort.
type Session struct {
	config    *Config
	send      SendHandler
	recv      RecvHandler
	freq      FreqHandler
	transport io.ReadWriter

	reader *transportReader
	writer *transportWriter

	closer io.Closer

	// txPktCh carries packets the TX worker cares about
	// (FNACK / EOFACK / RPOS / FRNAKACK / FREQ).
	// rxPktCh carries packets the RX worker cares about
	// (FNAME / BLK / BAD / FREQNAK).
	txPktCh chan packet
	rxPktCh chan packet

	abortCh   chan struct{}
	abortOnce sync.Once

	err     error
	errOnce sync.Once

	wg sync.WaitGroup

	// asyncWg tracks best-effort write goroutines (currently the
	// post-HALT HALTACK echo). The main Run loop lets them drain for a
	// bounded window, then poisons the writer (writeClosed) and joins
	// them before returning, so no goroutine of ours can touch the
	// transport after Run.
	asyncWg sync.WaitGroup

	// writeClosed, once set, makes Session.write fail fast without
	// touching the transport. Set during Run teardown after the HALTACK
	// drain window so a still-blocked async writer cannot emit bytes
	// onto a transport the caller may reuse.
	writeClosed atomic.Bool

	// Caps negotiation — peerCaps is observed from any incoming
	// FNAMEPKT or FNACKPKT carrying a caps byte.
	capsMu   sync.RWMutex
	peerCaps byte
	peerSeen bool

	// Half-done tracking. Used to decide when to initiate the clean
	// HALT handshake.
	//
	// txBatchDone is "TX has nothing more to send right now" — gets
	// flipped on whenever TX enters xdone and back off whenever an
	// incoming FREQ resurrects TX into xsendFname/xsendFreqNak. The
	// pair (txBatchDone && rxBatchDone) is what arms the EOB grace
	// timer; only after the grace timer fires uncancelled does the
	// session initiate HALT.
	//
	// rxBatchDone is sticky — RX in v1 cannot resurrect (only TX can,
	// via FREQ). Once markRxDone is called, rxBatchDone stays true.
	//
	// eobGraceTimer is non-nil iff a grace timer is currently armed.
	// eobGraceGen is incremented under doneMu on every arm AND every
	// cancel, so a fired timer callback can tell whether it was
	// superseded — see onGraceFire.
	doneMu        sync.Mutex
	txBatchDone   bool
	rxBatchDone   bool
	haltInit      bool
	peerHalted    bool
	eobGraceTimer *time.Timer
	eobGraceGen   uint64

	// Watchdog timer (brain_dead) — reset only on TX successful XSENDBLK
	// or RX good BLKPKT at expected offset (qico janus.c:166, 228).
	watchdog *time.Timer
}

// NewSession constructs a Session bound to the given transport and
// handlers. send drives the TX half (nil = nothing to offer), recv drives
// the RX half (nil = skip all incoming files), freq serves FREQPKT
// file requests (nil unless Config.SupportFreq). cfg may be nil —
// defaults are then applied.
//
// The transport is owned by the session for the lifetime of Run. After Run
// returns (with any error other than ErrTransportNotClosable or
// ErrFreqHandlerRequired), the transport has been closed and must not be
// reused.
func NewSession(transport io.ReadWriter, send SendHandler, recv RecvHandler,
	freq FreqHandler, cfg *Config) *Session {
	c := cfg
	if c == nil {
		c = &Config{}
	}
	c = c.defaults()
	return &Session{
		config:    c,
		send:      send,
		recv:      recv,
		freq:      freq,
		transport: transport,
	}
}

// Direction-safe callback helpers — nil handlers are legal (see
// NewSession) and must be inert.

func (s *Session) sendFileProgress(info FileInfo, n int64) {
	if s.send != nil {
		s.send.FileProgress(info, n)
	}
}

func (s *Session) sendFileCompleted(info FileInfo, n int64, err error) {
	if s.send != nil {
		s.send.FileCompleted(info, n, err)
	}
}

func (s *Session) recvFileProgress(info FileInfo, n int64) {
	if s.recv != nil {
		s.recv.FileProgress(info, n)
	}
}

func (s *Session) recvFileCompleted(info FileInfo, n int64, err error) {
	if s.recv != nil {
		s.recv.FileCompleted(info, n, err)
	}
}

// Run drives both halves of the session until each terminates (clean or
// otherwise). The transport is closed before Run returns.
//
// ErrTransportNotClosable is returned without touching the transport when
// the transport is neither io.Closer itself nor backed by Config.Closer.
func (s *Session) Run(ctx context.Context) error {
	// Resolve the effective closer up front. No goroutines and no I/O
	// before this check passes.
	if s.config.Closer != nil {
		s.closer = s.config.Closer
	} else if cl, ok := s.transport.(io.Closer); ok {
		s.closer = cl
	} else {
		return ErrTransportNotClosable
	}

	// SupportFreq requires a FreqHandler. Refuse before any I/O so the
	// caller is not left with a half-set-up session.
	if s.config.SupportFreq && s.freq == nil {
		return ErrFreqHandlerRequired
	}

	s.reader = newTransportReader(s.transport)
	s.writer = newTransportWriter(s.transport)
	s.txPktCh = make(chan packet, 64)
	s.rxPktCh = make(chan packet, 64)
	s.abortCh = make(chan struct{})
	s.watchdog = time.NewTimer(s.config.BrainDead)

	tx := newTxWorker(s)
	rx := newRxWorker(s)

	s.wg.Add(4) // reader, tx, rx, watchdog
	go s.readerLoop()
	go func() {
		defer s.wg.Done()
		err := tx.run(ctx)
		if err != nil && !errors.Is(err, errAbort) && !errors.Is(err, context.Canceled) {
			// Fatal — tear down the whole session rather than letting
			// the peer-half stall waiting for events that will never
			// come.
			s.recordError(err)
			s.triggerAbort()
			return
		}
		// TX exited cleanly — already flipped txBatchDone via its
		// xdone-entry transition. No marker call needed.
	}()
	go func() {
		defer s.wg.Done()
		err := rx.run(ctx)
		if err != nil && !errors.Is(err, errAbort) && !errors.Is(err, context.Canceled) {
			s.recordError(err)
			s.triggerAbort()
			return
		}
		s.markRxDone()
	}()
	go s.watchdogLoop(ctx)

	// Wait for ctx cancellation, abort, or both halves done.
	select {
	case <-ctx.Done():
		s.recordError(ctx.Err())
		s.triggerAbort()
	case <-s.abortCh:
	}

	// Give async writers (post-HALT HALTACK echo) a brief window to
	// flush before we close the transport. Bounded by haltAckDrainTimeout
	// so a wedged peer can't keep us alive forever.
	drained := make(chan struct{})
	go func() { s.asyncWg.Wait(); close(drained) }()
	select {
	case <-drained:
	case <-time.After(haltAckDrainTimeout):
	}

	// Poison the writer so an async writer that outlived the drain
	// window fails fast instead of emitting bytes onto a transport the
	// caller may reuse after Run returns.
	s.writeClosed.Store(true)

	// Closing the transport is what unblocks the reader (and, on real
	// io.Closer transports, a blocked writer); safe to call multiple
	// times since closers usually tolerate it.
	_ = s.closer.Close()

	// Join the async writers too — nothing of ours may touch the
	// transport after Run returns. A writer blocked inside
	// transport.Write is unblocked by the Close above (io.Closer
	// transports) or by the caller's Config.Closer expiring the write
	// deadline; the poison flag stops it resuming afterwards.
	s.asyncWg.Wait()

	s.wg.Wait()

	if s.watchdog != nil {
		s.watchdog.Stop()
	}
	s.doneMu.Lock()
	if s.eobGraceTimer != nil {
		s.eobGraceTimer.Stop()
		s.eobGraceTimer = nil
		s.eobGraceGen++
	}
	s.doneMu.Unlock()

	return s.err
}

// Abort initiates a clean shutdown by sending HALTPKT and tearing down.
// It is safe to call from any goroutine, including handler callbacks.
// Returns nil; the asynchronous Run will return ErrSessionAborted (or
// the underlying error if shutdown already started).
func (s *Session) Abort() error {
	s.recordError(ErrSessionAborted)
	// Best-effort HALT — if the transport is wedged this just errors,
	// which is fine because triggerAbort will close it.
	_ = s.write(packetHALT, nil)
	s.triggerAbort()
	return nil
}

// write encodes one packet and sends it on the transport using the
// negotiated CRC kind. FNAMEPKT is always CRC-16 regardless of
// negotiation (SPEC §4.1 / pitfall #9). Fails fast once Run's teardown
// has poisoned the writer.
func (s *Session) write(typ byte, payload []byte) error {
	if s.writeClosed.Load() {
		return errWriterClosed
	}
	kind := s.crcKindFor(typ)
	return s.writer.writePacket(typ, payload, kind)
}

var errWriterClosed = errors.New("janus: session writer closed (internal)")

func (s *Session) crcKindFor(typ byte) frameKind {
	if typ == packetFNAME {
		return frame16
	}
	if s.effectiveCaps()&JCAP_CRC32 != 0 {
		return frame32
	}
	return frame16
}

// effectiveCaps returns local & peer caps. Returns local caps until the
// peer's caps byte has been observed (this only matters for the *first*
// packet we send, which is FNAMEPKT, always CRC-16).
func (s *Session) effectiveCaps() byte {
	s.capsMu.RLock()
	defer s.capsMu.RUnlock()
	if !s.peerSeen {
		// Haven't seen peer caps yet — assume nothing common except
		// our local caps. This causes us to use CRC-16 until the
		// FNACK round-trip confirms CRC-32.
		return 0
	}
	return s.config.localCaps() & s.peerCaps
}

func (s *Session) observePeerCaps(caps byte) {
	s.capsMu.Lock()
	defer s.capsMu.Unlock()
	s.peerCaps = caps
	s.peerSeen = true
}

// readerLoop reads packets from the transport and dispatches them by type
// to the TX or RX channels. HALT-family packets are handled in-line.
func (s *Session) readerLoop() {
	defer s.wg.Done()
	for {
		pkt, err := s.reader.readPacket()
		if err != nil {
			if errors.Is(err, errBadCRC) {
				// Surface as BADPKT so RX can react with RPOS.
				if !s.dispatch(packet{typ: packetBAD}) {
					return
				}
				continue
			}
			// Transient framing errors are recoverable — keep
			// reading. EOF / transport-closed are fatal.
			if errors.Is(err, errEmptyBody) ||
				errors.Is(err, errUnexpectedStart) ||
				errors.Is(err, errBadEscape) ||
				errors.Is(err, errPayloadOverflow) {
				continue
			}
			// Closed transport: just exit. The abort signal that
			// caused the close is already recorded elsewhere.
			select {
			case <-s.abortCh:
			default:
				// Clean-shutdown suppression: once the HALT handshake
				// has been reached (we initiated HALT, or the peer
				// did), the peer dropping the link is a normal end of
				// session — think a modem hanging up right after a
				// clean batch — not an error worth failing the
				// session over.
				s.doneMu.Lock()
				shuttingDown := s.haltInit || s.peerHalted
				s.doneMu.Unlock()
				if !shuttingDown {
					s.recordError(err)
				}
				s.triggerAbort()
			}
			return
		}
		if !s.dispatch(pkt) {
			return
		}
	}
}

// dispatch routes one packet. Returns false if the session is shutting
// down and the reader should exit.
func (s *Session) dispatch(pkt packet) bool {
	switch pkt.typ {
	case packetHALT:
		s.handlePeerHalt()
		return false
	case packetHALTACK:
		// Peer acknowledged our HALT — clean shutdown.
		s.triggerAbort()
		return false
	case packetFREQ:
		// Atomic under doneMu: drop if we are already halting
		// (initiated locally or by the peer), otherwise cancel any
		// armed EOB grace timer in the same lock acquisition before
		// forwarding the FREQ. Splitting the halt check from the
		// grace cancel would race onGraceFire — see PLAN-FREQ.md
		// "Dispatch-time grace cancel + post-HALT drop".
		s.doneMu.Lock()
		if s.haltInit || s.peerHalted {
			s.doneMu.Unlock()
			return true
		}
		s.setTxBatchDoneLocked(false)
		s.doneMu.Unlock()
		return s.sendOrAbort(s.txPktCh, pkt)
	case packetFNAME, packetBLK, packetBAD, packetFREQNAK:
		return s.sendOrAbort(s.rxPktCh, pkt)
	case packetFNACK, packetEOFACK, packetRPOS, packetFRNAKACK:
		return s.sendOrAbort(s.txPktCh, pkt)
	default:
		// Unknown packet type — log/drop.
		return true
	}
}

func (s *Session) sendOrAbort(ch chan packet, pkt packet) bool {
	select {
	case ch <- pkt:
		return true
	case <-s.abortCh:
		return false
	}
}

func (s *Session) handlePeerHalt() {
	s.doneMu.Lock()
	s.peerHalted = true
	weAlreadyInitiated := s.haltInit
	s.doneMu.Unlock()

	// HALT is the spec's clean-shutdown signal — don't record an error.
	// SPEC §12 calls for the receiver to emit several HALTACKPKTs
	// (qico: 10). We track the write goroutine via asyncWg so the main
	// Run loop drains it before closing the transport.
	//
	// In the simultaneous-HALT case (we already initiated HALT ourselves)
	// the peer's reader is also in this code path and has stopped
	// reading the pipe — sending HALTACK would deadlock forever waiting
	// for a read that never comes. The peer doesn't need our ACK in
	// that case because they've reached the same shutdown point
	// independently, so we skip the echo.
	if !weAlreadyInitiated {
		s.asyncWg.Add(1)
		go func() {
			defer s.asyncWg.Done()
			for i := 0; i < haltAckCount; i++ {
				if err := s.write(packetHALTACK, nil); err != nil {
					return
				}
			}
		}()
	}
	s.triggerAbort()
}

// setTxBatchDone is the lock-acquiring public wrapper around
// setTxBatchDoneLocked. Used by callers that do not already hold doneMu —
// the TX state machine, primarily.
func (s *Session) setTxBatchDone(v bool) {
	s.doneMu.Lock()
	s.setTxBatchDoneLocked(v)
	s.doneMu.Unlock()
}

// setTxBatchDoneLocked flips txBatchDone and refreshes the EOB grace timer.
// Caller must hold doneMu.
func (s *Session) setTxBatchDoneLocked(v bool) {
	if s.txBatchDone == v {
		return
	}
	s.txBatchDone = v
	s.refreshEOBGraceLocked()
}

// markRxDone is RX's signal that it has reached rdone. RX in v1 cannot
// resurrect — only TX does, via FREQ — so rxBatchDone is sticky.
func (s *Session) markRxDone() {
	s.doneMu.Lock()
	defer s.doneMu.Unlock()
	if s.rxBatchDone {
		return
	}
	s.rxBatchDone = true
	s.refreshEOBGraceLocked()
}

// bothDone reports whether both halves are currently flagged done. Caller
// must hold doneMu.
func (s *Session) bothDone() bool {
	return s.txBatchDone && s.rxBatchDone
}

// refreshEOBGraceLocked owns the EOB grace timer arm/cancel policy. Caller
// must hold doneMu.
//
//   - If both halves are done AND no timer is armed AND no HALT is in
//     flight: arm a fresh timer. eobGraceGen is bumped so any in-flight
//     callback of a *previous* timer (cancelled then re-armed at the same
//     address) will see the gen mismatch and bail.
//   - If both halves are NOT done AND a timer is armed: cancel and bump
//     gen so an in-flight callback of the cancelled timer bails too.
//   - If both halves are done but we are already halting (haltInit or
//     peerHalted), do NOT arm — a fresh grace cycle would just be
//     discarded by onGraceFire's tryInitiateHaltLocked no-op.
func (s *Session) refreshEOBGraceLocked() {
	if s.bothDone() && s.eobGraceTimer == nil && !s.haltInit && !s.peerHalted {
		s.eobGraceGen++
		gen := s.eobGraceGen
		s.eobGraceTimer = time.AfterFunc(s.config.Timeout/4, func() {
			s.onGraceFire(gen)
		})
		return
	}
	if !s.bothDone() && s.eobGraceTimer != nil {
		s.eobGraceGen++
		s.eobGraceTimer.Stop()
		s.eobGraceTimer = nil
	}
}

// onGraceFire is the grace-timer callback. Does the entire HALT claim
// under one doneMu acquisition so there is no window where two callers
// can both observe (bothDone && !haltInit) and both write HALT.
func (s *Session) onGraceFire(gen uint64) {
	s.doneMu.Lock()
	if gen != s.eobGraceGen {
		// Stale: this timer was cancelled or superseded between the
		// fire and our lock acquisition. Bail silently.
		s.doneMu.Unlock()
		return
	}
	s.eobGraceTimer = nil
	claimed := s.tryInitiateHaltLocked()
	s.doneMu.Unlock()
	if claimed {
		s.sendHaltAndArmFallback()
	}
}

// tryInitiateHaltLocked checks the HALT-claim predicate and, if it holds,
// flips haltInit. Caller must hold doneMu. Returns true iff this caller
// won the claim and should now do the I/O via sendHaltAndArmFallback.
func (s *Session) tryInitiateHaltLocked() bool {
	if !s.bothDone() || s.haltInit || s.peerHalted {
		return false
	}
	s.haltInit = true
	return true
}

// sendHaltAndArmFallback writes HALTPKT and arms the existing 2-second
// post-HALT abort timer. No locking — haltInit was already set under
// doneMu by the caller (tryInitiateHaltLocked), so no other initiator can
// race with us.
func (s *Session) sendHaltAndArmFallback() {
	_ = s.write(packetHALT, nil)
	go func() {
		t := time.NewTimer(2 * time.Second)
		defer t.Stop()
		select {
		case <-s.abortCh:
		case <-t.C:
			s.triggerAbort()
		}
	}()
}

func (s *Session) watchdogLoop(ctx context.Context) {
	defer s.wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.abortCh:
			return
		case <-s.watchdog.C:
			s.recordError(ErrBrainDead)
			s.triggerAbort()
			return
		}
	}
}

// watchdogProgress resets the brain_dead timer. Only called from TX after
// a successful XSENDBLK (qico:166) and from RX after a good BLKPKT at the
// expected offset (qico:228).
func (s *Session) watchdogProgress() {
	if s.watchdog == nil {
		return
	}
	// time.Timer.Reset must be preceded by Stop+drain when the timer
	// has already fired. Here the worst case is a benign race where the
	// timer expires concurrently with progress — we accept that because
	// the alternative (serialising every BLKPKT through a lock) is
	// expensive and the brain_dead trigger sets ErrBrainDead, which is
	// the correct outcome anyway.
	if !s.watchdog.Stop() {
		select {
		case <-s.watchdog.C:
		default:
		}
	}
	s.watchdog.Reset(s.config.BrainDead)
}

func (s *Session) recordError(err error) {
	if err == nil {
		return
	}
	s.errOnce.Do(func() { s.err = err })
}

func (s *Session) triggerAbort() {
	s.abortOnce.Do(func() { close(s.abortCh) })
}
