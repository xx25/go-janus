package janus

import (
	"context"
	"errors"
	"io"
	"sync"
	"time"
)

// Session is one bidirectional JANUS conversation. Create via NewSession,
// drive via Run, optionally interrupt via Abort.
type Session struct {
	config    *Config
	handler   FileHandler
	transport io.ReadWriter

	reader *transportReader
	writer *transportWriter

	closer io.Closer

	// txPktCh carries packets the TX worker cares about
	// (FNACK / EOFACK / RPOS / FREQNAK / FRNAKACK).
	// rxPktCh carries packets the RX worker cares about
	// (FNAME / BLK / BAD / FREQ).
	txPktCh chan packet
	rxPktCh chan packet

	abortCh   chan struct{}
	abortOnce sync.Once

	err     error
	errOnce sync.Once

	wg sync.WaitGroup

	// asyncWg tracks best-effort write goroutines (currently the
	// post-HALT HALTACK echo) so the main Run loop can let them
	// drain before closing the transport.
	asyncWg sync.WaitGroup

	// Caps negotiation — peerCaps is observed from any incoming
	// FNAMEPKT or FNACKPKT carrying a caps byte.
	capsMu   sync.RWMutex
	peerCaps byte
	peerSeen bool

	// Half-done tracking. Used to decide when to initiate the clean
	// HALT handshake.
	doneMu     sync.Mutex
	txDone     bool
	rxDone     bool
	haltInit   bool
	peerHalted bool

	// Watchdog timer (brain_dead) — reset only on TX successful XSENDBLK
	// or RX good BLKPKT at expected offset (qico janus.c:166, 228).
	watchdog *time.Timer
}

// NewSession constructs a Session bound to the given transport and handler.
// cfg may be nil — defaults are then applied.
//
// The transport is owned by the session for the lifetime of Run. After Run
// returns (with any error other than ErrTransportNotClosable), the
// transport has been closed and must not be reused.
func NewSession(transport io.ReadWriter, handler FileHandler, cfg *Config) *Session {
	c := cfg
	if c == nil {
		c = &Config{}
	}
	c = c.defaults()
	return &Session{
		config:    c,
		handler:   handler,
		transport: transport,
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
		s.markTxDone()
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

	// Closing the transport is what unblocks the reader; safe to call
	// multiple times since closers usually tolerate it.
	_ = s.closer.Close()

	s.wg.Wait()

	if s.watchdog != nil {
		s.watchdog.Stop()
	}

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
// negotiation (SPEC §4.1 / pitfall #9).
func (s *Session) write(typ byte, payload []byte) error {
	kind := s.crcKindFor(typ)
	return s.writer.writePacket(typ, payload, kind)
}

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
				s.recordError(err)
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
	case packetFNAME, packetBLK, packetBAD, packetFREQ:
		return s.sendOrAbort(s.rxPktCh, pkt)
	case packetFNACK, packetEOFACK, packetRPOS, packetFRNAKACK, packetFREQNAK:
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

func (s *Session) markTxDone() {
	s.doneMu.Lock()
	if s.txDone {
		s.doneMu.Unlock()
		return
	}
	s.txDone = true
	both := s.rxDone
	s.doneMu.Unlock()
	if both {
		s.initiateHalt()
	}
}

func (s *Session) markRxDone() {
	s.doneMu.Lock()
	if s.rxDone {
		s.doneMu.Unlock()
		return
	}
	s.rxDone = true
	both := s.txDone
	s.doneMu.Unlock()
	if both {
		s.initiateHalt()
	}
}

// initiateHalt is called once both local halves are done. It sends HALTPKT
// and arranges for the session to wind down whether or not the peer
// acknowledges.
func (s *Session) initiateHalt() {
	s.doneMu.Lock()
	if s.haltInit || s.peerHalted {
		s.doneMu.Unlock()
		return
	}
	s.haltInit = true
	s.doneMu.Unlock()

	_ = s.write(packetHALT, nil)

	// Give the peer a moment to ACK, then close regardless. The reader
	// will catch HALTACK and trigger abort sooner if it arrives.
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
