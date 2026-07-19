package janus

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// freqInjector wires a Session up against a net.Pipe and lets the test play
// the role of the peer: inject raw packets, observe outgoing frames, etc.
// It is the scaffolding for the PR 1 / PR 3 synthetic-FREQ tests where there
// is no real second Session on the other end.
type freqInjector struct {
	sessConn net.Conn // hand to the Session
	peerConn net.Conn // we keep

	mu       sync.Mutex
	cond     *sync.Cond
	captured []packet
	closed   bool
	readErr  error

	peerWriter *transportWriter
}

func newFreqInjector(t *testing.T) *freqInjector {
	t.Helper()
	sess, peer := net.Pipe()
	inj := &freqInjector{
		sessConn:   sess,
		peerConn:   peer,
		peerWriter: newTransportWriter(peer),
	}
	inj.cond = sync.NewCond(&inj.mu)
	go inj.captureLoop()
	return inj
}

// captureLoop continuously reads packets the Session writes (so the pipe
// stays drained and the Session never blocks on Write) and appends them to
// the captured log.
func (i *freqInjector) captureLoop() {
	r := newTransportReader(i.peerConn)
	for {
		pkt, err := r.readPacket()
		if err != nil {
			// Recoverable framing errors don't stop capture.
			if errors.Is(err, errBadCRC) ||
				errors.Is(err, errEmptyBody) ||
				errors.Is(err, errUnexpectedStart) ||
				errors.Is(err, errBadEscape) ||
				errors.Is(err, errPayloadOverflow) {
				continue
			}
			i.mu.Lock()
			i.readErr = err
			i.closed = true
			i.cond.Broadcast()
			i.mu.Unlock()
			return
		}
		i.mu.Lock()
		i.captured = append(i.captured, pkt)
		i.cond.Broadcast()
		i.mu.Unlock()
	}
}

// inject writes one packet to the peer side of the pipe so the Session's
// reader picks it up. The session reader handles both CRC kinds; we use
// frame16 for everything except where a test wants to force CRC-32.
func (i *freqInjector) inject(t *testing.T, typ byte, payload []byte, kind frameKind) {
	t.Helper()
	if err := i.peerWriter.writePacket(typ, payload, kind); err != nil {
		t.Fatalf("inject packet %#x: %v", typ, err)
	}
}

// waitForSince returns the first captured packet of any of the requested
// types whose log index is >= since. Returns (packet, idx+1) so the caller
// can pass the second value back as the next call's since argument.
func (i *freqInjector) waitForSince(t *testing.T, timeout time.Duration, since int, types ...byte) (packet, int) {
	t.Helper()
	deadline := time.Now().Add(timeout)

	// Watchdog: cancel the Cond.Wait when the deadline elapses.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-done:
		case <-time.After(timeout):
			i.mu.Lock()
			i.cond.Broadcast()
			i.mu.Unlock()
		}
	}()

	i.mu.Lock()
	defer i.mu.Unlock()
	for {
		for idx := since; idx < len(i.captured); idx++ {
			for _, want := range types {
				if i.captured[idx].typ == want {
					return i.captured[idx], idx + 1
				}
			}
		}
		if i.closed {
			t.Fatalf("injector closed while waiting for %v (read err: %v)", types, i.readErr)
		}
		if time.Now().After(deadline) {
			t.Fatalf("timeout %s waiting for %v since idx %d (have %d packets)", timeout, types, since, len(i.captured))
		}
		i.cond.Wait()
	}
}

// countSince returns the number of captured packets of typ at log index >= since.
func (i *freqInjector) countSince(typ byte, since int) int {
	i.mu.Lock()
	defer i.mu.Unlock()
	n := 0
	for idx := since; idx < len(i.captured); idx++ {
		if i.captured[idx].typ == typ {
			n++
		}
	}
	return n
}

// totalCaptured returns the current length of the captured log — useful as
// a "since" base when a test wants to start watching from the present.
func (i *freqInjector) totalCaptured() int {
	i.mu.Lock()
	defer i.mu.Unlock()
	return len(i.captured)
}

func (i *freqInjector) close() {
	_ = i.sessConn.Close()
	_ = i.peerConn.Close()
}

// freqTestHandler is a FileHandler that also implements FreqHandler. It
// records every callback so tests can assert on call patterns.
type freqTestHandler struct {
	mu sync.Mutex

	pending      []*FileOffer // NextFile queue
	nextFileCall int          // total NextFile invocations

	requestQueue []string // NextRequest queue
	requestCalls int      // total NextRequest invocations

	resolve      func(name string) []*FileOffer // ResolveRequest behaviour
	resolveCalls []string                       // names passed to ResolveRequest

	received map[string][]byte // AcceptFile destinations

	completed []FileInfo // FileCompleted info
	errs      []error    // FileCompleted err

	deniedNames []string // RequestDenied calls

	skip       map[string]bool
	resumeFrom map[string]int64
}

func newFreqTestHandler() *freqTestHandler {
	return &freqTestHandler{
		received:   map[string][]byte{},
		skip:       map[string]bool{},
		resumeFrom: map[string]int64{},
	}
}

func (h *freqTestHandler) NextFile() *FileOffer {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.nextFileCall++
	if len(h.pending) == 0 {
		return nil
	}
	o := h.pending[0]
	h.pending = h.pending[1:]
	return o
}

func (h *freqTestHandler) AcceptFile(info FileInfo) (io.WriteCloser, int64, error) {
	h.mu.Lock()
	if h.skip[info.Name] {
		h.mu.Unlock()
		return nil, 0, ErrSkip
	}
	offset := h.resumeFrom[info.Name]
	h.mu.Unlock()
	bw := &bufferWriteCloser{h: nil, name: info.Name, freqH: h}
	if offset > 0 {
		h.mu.Lock()
		bw.buf = append(bw.buf, h.received[info.Name][:offset]...)
		h.mu.Unlock()
	}
	return bw, offset, nil
}

func (h *freqTestHandler) FileProgress(_ FileInfo, _ int64) {}

func (h *freqTestHandler) FileCompleted(info FileInfo, _ int64, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.completed = append(h.completed, info)
	h.errs = append(h.errs, err)
}

func (h *freqTestHandler) NextRequest() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.requestCalls++
	if len(h.requestQueue) == 0 {
		return ""
	}
	next := h.requestQueue[0]
	h.requestQueue = h.requestQueue[1:]
	return next
}

func (h *freqTestHandler) ResolveRequest(name string) []*FileOffer {
	h.mu.Lock()
	h.resolveCalls = append(h.resolveCalls, name)
	fn := h.resolve
	h.mu.Unlock()
	if fn != nil {
		return fn(name)
	}
	return nil
}

func (h *freqTestHandler) RequestDenied(name string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.deniedNames = append(h.deniedNames, name)
}

// runSessionAlone starts sess.Run on a fresh goroutine bound to the given
// context and returns a wait-fn that blocks until Run returns.
func runSessionAlone(t *testing.T, sess *Session, ctx context.Context) func() error {
	t.Helper()
	errCh := make(chan error, 1)
	go func() {
		errCh <- sess.Run(ctx)
	}()
	return func() error {
		select {
		case err := <-errCh:
			return err
		case <-time.After(15 * time.Second):
			t.Fatalf("Run did not return")
			return nil
		}
	}
}

// expectShutdown accepts the bag of "this is fine" Run errors.
func expectShutdown(t *testing.T, label string, err error, alsoOk ...error) {
	t.Helper()
	switch {
	case err == nil:
		return
	case errors.Is(err, ErrPeerHalt):
	case errors.Is(err, io.EOF):
	case errors.Is(err, io.ErrClosedPipe):
	case errors.Is(err, context.Canceled):
	case errors.Is(err, context.DeadlineExceeded):
	default:
		for _, a := range alsoOk {
			if errors.Is(err, a) {
				return
			}
		}
		t.Errorf("%s: unexpected Run error: %v", label, err)
	}
}

// ---------------------------------------------------------------------------
// PR 1 — handler-required + dispatch reroute
// ---------------------------------------------------------------------------

func TestFreqHandlerRequired(t *testing.T) {
	// SupportFreq=true with a plain FileHandler (no FreqHandler) must be
	// refused at Run startup.
	plain := newTestHandler(nil)
	c1, _ := net.Pipe()
	defer c1.Close()
	sess := NewSession(c1, plain, plain, nil, &Config{SupportFreq: true})
	err := sess.Run(context.Background())
	if !errors.Is(err, ErrFreqHandlerRequired) {
		t.Errorf("Run err = %v, want ErrFreqHandlerRequired", err)
	}
}

// ---------------------------------------------------------------------------
// PR 1 — synthetic-injection tests for the TX FREQ side
// ---------------------------------------------------------------------------

// debugTrace lets a test instrument the session via a build-tag hook —
// here it's a simple no-op slot. Currently used to add Println for
// flake hunting.
var debugTrace = false

// driveTxFreqScript is a helper for tests that need the standard prologue:
//   1. Run starts; TX has no files in its batch so it immediately emits an
//      EOB FNAMEPKT and waits in xrcvFnack.
//   2. RX is in rrcvFname waiting for FNAMEPKT — we inject an EOB so RX
//      goes straight to rdone and answers FNACK(0) on the outbound wire.
//   3. The test body runs its FREQ-injection scenario via the supplied fn.
//   4. We respond FNACK(0) to the latest EOB FNAMEPKT, drain HALT/HALTACK,
//      and assert Run returned cleanly.
//
// The since cursor returned from waitForSince keeps successive scans from
// re-matching old packets.
func driveTxFreqScript(t *testing.T, h dualHandler, cfg *Config, body func(t *testing.T, inj *freqInjector, sinceAfterPrologue int)) error {
	t.Helper()
	inj := newFreqInjector(t)
	defer inj.close()

	if cfg == nil {
		cfg = &Config{Timeout: 200 * time.Millisecond, BrainDead: 5 * time.Second}
	}
	sess := NewSession(inj.sessConn, h, h, freqOf(h), cfg)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	wait := runSessionAlone(t, sess, ctx)

	// (1) Wait for the Session's first outgoing FNAMEPKT (the EOB).
	firstFname, since := inj.waitForSince(t, 2*time.Second, 0, packetFNAME)
	if fn, err := parseFnamePkt(firstFname.payload); err == nil {
		if fn.Name != "" {
			t.Fatalf("expected first FNAMEPKT to be EOB (Name==\"\"), got %q", fn.Name)
		}
	}

	// (2) Inject EOB FNAMEPKT to RX so it terminates cleanly.
	inj.inject(t, packetFNAME, FnamePkt{Caps: cfg.localCaps()}.marshal(), frame16)

	// Wait for RX to ACK that EOB so we know RX is done.
	_, since = inj.waitForSince(t, 2*time.Second, since, packetFNACK)

	// (3) Test body runs while TX is still in xrcvFnack-for-EOB.
	body(t, inj, since)

	// (4) Wait for TX to emit a *new* EOB FNAMEPKT before injecting
	// FNACK. Sending FNACK while TX is still mid-block (xsendBlk) is
	// harmful: doSendBlk's drainPending pulls the FNACK off txPktCh and
	// silently drops it via handleAsyncPkt's default branch. (In real
	// sessions that's fine — peer never sends FNACK early — but here the
	// test injects FNACK out of band, so we have to time it past the
	// EOB.) The new EOB is the FNAMEPKT TX emits when its batch is
	// exhausted; once we see it, TX is guaranteed to be in xrcvFnack.
	beforeCleanup := inj.totalCaptured()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		inj.mu.Lock()
		found := false
		for idx := beforeCleanup; idx < len(inj.captured); idx++ {
			if inj.captured[idx].typ == packetFNAME {
				found = true
				break
			}
		}
		inj.mu.Unlock()
		if found {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	inj.inject(t, packetFNACK, FnackPkt{Offset: 0, Caps: cfg.localCaps()}.marshal(), frame16)

	// Drain HALT and ack so Run returns cleanly.
	deadline = time.Now().Add(3 * time.Second)
	saw := false
	pos := 0
	for time.Now().Before(deadline) {
		inj.mu.Lock()
		for ; pos < len(inj.captured); pos++ {
			if inj.captured[pos].typ == packetHALT {
				saw = true
				break
			}
		}
		inj.mu.Unlock()
		if saw {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if saw {
		inj.inject(t, packetHALTACK, nil, frame16)
	}

	return wait()
}

func TestFreqDisabledNAKsAll(t *testing.T) {
	// SupportFreq=false: local advertises no FREQ cap. A peer wouldn't
	// normally send FREQ in that case, but if one does (synthetic
	// injection), TX must NAK via the full FREQNAK → FRNAKACK handshake.
	h := newFreqTestHandler()
	cfg := &Config{
		Timeout:     500 * time.Millisecond,
		BrainDead:   5 * time.Second,
		SupportFreq: false,
	}

	err := driveTxFreqScript(t, h, cfg, func(t *testing.T, inj *freqInjector, since int) {
		// Inject a FREQ for "wanted.bin".
		inj.inject(t, packetFREQ, FreqPkt{Name: "wanted.bin"}.marshal(), frame16)

		// Expect FREQNAKPKT.
		_, since = inj.waitForSince(t, 2*time.Second, since, packetFREQNAK)

		// Reply with FRNAKACK so the handshake completes.
		inj.inject(t, packetFRNAKACK, nil, frame16)
	})
	expectShutdown(t, "session", err)

	// ResolveRequest must NEVER be called because the handler doesn't
	// even implement FreqHandler — actually wait, freqTestHandler DOES
	// implement FreqHandler. Bug in design? No — SupportFreq=false
	// short-circuits before checking the type assertion. So we assert
	// resolveCalls is empty.
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.resolveCalls) != 0 {
		t.Errorf("ResolveRequest called when SupportFreq=false: %v", h.resolveCalls)
	}
}

func TestFreqDuplicateSuppressed(t *testing.T) {
	// Two FREQs with the same name back-to-back: ResolveRequest fires
	// exactly once, and the second FREQ is dropped after the dedup check.
	h := newFreqTestHandler()
	resolveCount := 0
	body := []byte("freq response payload")
	h.resolve = func(name string) []*FileOffer {
		resolveCount++
		return []*FileOffer{{
			Name:    name,
			Size:    int64(len(body)),
			ModTime: time.Unix(1700000000, 0),
			Mode:    0644,
			Reader:  bytes.NewReader(body),
		}}
	}
	cfg := &Config{
		Timeout:     500 * time.Millisecond,
		BrainDead:   5 * time.Second,
		SupportFreq: true,
	}

	err := driveTxFreqScript(t, h, cfg, func(t *testing.T, inj *freqInjector, since int) {
		// FREQ #1 — should produce a FNAMEPKT-for-file response.
		inj.inject(t, packetFREQ, FreqPkt{Name: "dup.bin"}.marshal(), frame16)

		fnamePkt, since := inj.waitForSince(t, 2*time.Second, since, packetFNAME)
		fn, err := parseFnamePkt(fnamePkt.payload)
		if err != nil {
			t.Fatalf("parse FNAMEPKT: %v", err)
		}
		if fn.Name != "dup.bin" {
			t.Errorf("first FNAMEPKT Name=%q, want dup.bin", fn.Name)
		}

		// Inject FREQ #2 NOW — TX is in xrcvFnack with tx.offer != nil
		// for "dup.bin". State/offer guard fails → deferred. Dedup
		// will be applied when the deferred FREQ is drained at the
		// next xsendFname entry.
		inj.inject(t, packetFREQ, FreqPkt{Name: "dup.bin"}.marshal(), frame16)

		// Reply FNACK(0) so TX sends the body.
		inj.inject(t, packetFNACK, FnackPkt{Offset: 0, Caps: cfg.localCaps()}.marshal(), frame16)

		// Wait for a BLKPKT then EOFACK it.
		_, since = inj.waitForSince(t, 2*time.Second, since, packetBLK)
		inj.inject(t, packetEOFACK, nil, frame16)

		// TX now emits the next EOB FNAMEPKT. After the EOB,
		// lastFreqName is cleared — but the deferred FREQ #2 was
		// already drained before the EOB.
		_, since = inj.waitForSince(t, 2*time.Second, since, packetFNAME)

		// Give a beat for any straggler dispatch.
		time.Sleep(50 * time.Millisecond)

		// Verify ResolveRequest fired exactly once.
		h.mu.Lock()
		got := len(h.resolveCalls)
		h.mu.Unlock()
		if got != 1 {
			t.Errorf("ResolveRequest call count = %d, want 1", got)
		}
		if resolveCount != 1 {
			t.Errorf("resolveCount = %d, want 1", resolveCount)
		}
	})
	expectShutdown(t, "session", err)
}

func TestFreqEmptyNameNak(t *testing.T) {
	// FREQ with Name=="" is malformed → NAK without updating lastFreqName.
	h := newFreqTestHandler()
	resolveCalled := false
	h.resolve = func(name string) []*FileOffer {
		resolveCalled = true
		return nil
	}
	cfg := &Config{
		Timeout:     500 * time.Millisecond,
		BrainDead:   5 * time.Second,
		SupportFreq: true,
	}

	err := driveTxFreqScript(t, h, cfg, func(t *testing.T, inj *freqInjector, since int) {
		// Construct empty-name FREQ payload manually: single NUL +
		// caps byte.
		inj.inject(t, packetFREQ, []byte{0x00, 0x00}, frame16)

		// Expect FREQNAK.
		_, since = inj.waitForSince(t, 2*time.Second, since, packetFREQNAK)
		inj.inject(t, packetFRNAKACK, nil, frame16)

		// ResolveRequest must NOT have been called.
		h.mu.Lock()
		called := resolveCalled
		h.mu.Unlock()
		if called {
			t.Errorf("ResolveRequest called for empty-name FREQ")
		}
	})
	expectShutdown(t, "session", err)
}

func TestFreqAllOffersInvalid(t *testing.T) {
	// ResolveRequest returns two offers, both oversized. Both should be
	// reported via FileCompleted(ErrFileTooLarge); session NAKs because
	// the validated subset is empty.
	h := newFreqTestHandler()
	h.resolve = func(name string) []*FileOffer {
		return []*FileOffer{
			{Name: "huge1.bin", Size: SafeMaxOffset + 1, Reader: bytes.NewReader(nil)},
			{Name: "huge2.bin", Size: SafeMaxOffset + 1, Reader: bytes.NewReader(nil)},
		}
	}
	cfg := &Config{
		Timeout:     500 * time.Millisecond,
		BrainDead:   5 * time.Second,
		SupportFreq: true,
	}

	err := driveTxFreqScript(t, h, cfg, func(t *testing.T, inj *freqInjector, since int) {
		inj.inject(t, packetFREQ, FreqPkt{Name: "anything"}.marshal(), frame16)

		// Expect FREQNAK.
		_, since = inj.waitForSince(t, 2*time.Second, since, packetFREQNAK)
		inj.inject(t, packetFRNAKACK, nil, frame16)
	})
	expectShutdown(t, "session", err)

	h.mu.Lock()
	defer h.mu.Unlock()
	gotErrs := 0
	for i, info := range h.completed {
		if info.Name != "huge1.bin" && info.Name != "huge2.bin" {
			continue
		}
		if errors.Is(h.errs[i], ErrFileTooLarge) {
			gotErrs++
		}
	}
	if gotErrs != 2 {
		t.Errorf("ErrFileTooLarge completions = %d, want 2", gotErrs)
	}
}

func TestFreqCapsObserved(t *testing.T) {
	// Inject a FREQ with JCAP_CRC32 set. After processing, subsequent
	// non-FNAMEPKT outgoing frames should be CRC-32 encoded.
	h := newFreqTestHandler()
	body := []byte("crc32 test body bytes")
	h.resolve = func(name string) []*FileOffer {
		return []*FileOffer{{
			Name:    name,
			Size:    int64(len(body)),
			ModTime: time.Unix(1700000000, 0),
			Mode:    0644,
			Reader:  bytes.NewReader(body),
		}}
	}
	cfg := &Config{
		Timeout:     500 * time.Millisecond,
		BrainDead:   5 * time.Second,
		SupportFreq: true,
		// Local advertises CRC32 by default.
	}

	err := driveTxFreqScript(t, h, cfg, func(t *testing.T, inj *freqInjector, since int) {
		// FREQ with CRC32 cap. Force frame16 framing for the FREQ
		// itself (caps inside the payload, not the frame's CRC kind).
		inj.inject(t, packetFREQ, FreqPkt{Name: "crc.bin", Caps: JCAP_CRC32 | JCAP_FREQ}.marshal(), frame16)

		// Wait for FNAMEPKT-for-file (always frame16) then the BLK
		// that follows.
		_, since = inj.waitForSince(t, 2*time.Second, since, packetFNAME)
		// Echo the peer's advertised caps so the FNACK doesn't reset
		// what we observed via the FREQ payload.
		inj.inject(t, packetFNACK, FnackPkt{Offset: 0, Caps: JCAP_CRC32 | JCAP_FREQ}.marshal(), frame16)

		blk, since := inj.waitForSince(t, 2*time.Second, since, packetBLK)
		if blk.kind != frame32 {
			t.Errorf("BLKPKT kind = %v, want frame32 (caps should have been observed from FREQ)", blk.kind)
		}
		inj.inject(t, packetEOFACK, nil, frame16)
		_ = since
	})
	expectShutdown(t, "session", err)
}

func TestFreqDeferredDuringInFlightOffer(t *testing.T) {
	// Inject FREQ while TX has a real-file FNAMEPKT in flight (state ==
	// xrcvFnack, tx.offer != nil). State/offer guard fails → FREQ is
	// deferred. After EOFACK, doSendFname drains deferredFreqs and serves
	// the FREQ.
	h := newFreqTestHandler()
	primary := []byte("primary file data — gets sent first")
	h.pending = []*FileOffer{{
		Name:    "primary.bin",
		Size:    int64(len(primary)),
		ModTime: time.Unix(1700000000, 0),
		Mode:    0644,
		Reader:  bytes.NewReader(primary),
	}}
	freqBody := []byte("served from FREQ deferred drain")
	h.resolve = func(name string) []*FileOffer {
		return []*FileOffer{{
			Name:    name,
			Size:    int64(len(freqBody)),
			ModTime: time.Unix(1700000000, 0),
			Mode:    0644,
			Reader:  bytes.NewReader(freqBody),
		}}
	}
	cfg := &Config{
		Timeout:     500 * time.Millisecond,
		BrainDead:   5 * time.Second,
		SupportFreq: true,
	}

	// Skip the standard prologue's "TX has nothing → EOB" assumption.
	// Custom drive sequence.
	inj := newFreqInjector(t)
	defer inj.close()
	sess := NewSession(inj.sessConn, h, h, freqOf(h), cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	wait := runSessionAlone(t, sess, ctx)

	// 1. Session's TX has primary.bin in queue — first outgoing FNAMEPKT
	//    is for primary.bin, not EOB.
	fnamePkt, since := inj.waitForSince(t, 2*time.Second, 0, packetFNAME)
	fn, err := parseFnamePkt(fnamePkt.payload)
	if err != nil || fn.Name != "primary.bin" {
		t.Fatalf("first FNAMEPKT = %q, want primary.bin", fn.Name)
	}

	// 2. INJECT FREQ NOW — while TX is in xrcvFnack waiting for FNACK
	//    for primary.bin (tx.offer != nil → guard fails → deferred).
	inj.inject(t, packetFREQ, FreqPkt{Name: "later.bin"}.marshal(), frame16)

	// 3. Inject EOB FNAMEPKT for RX so it goes to rdone.
	inj.inject(t, packetFNAME, FnamePkt{Caps: cfg.localCaps()}.marshal(), frame16)
	_, since = inj.waitForSince(t, 2*time.Second, since, packetFNACK)

	// 4. Reply FNACK(0) for primary.bin. TX → xsendBlk → BLKPKT → wait for EOFACK.
	inj.inject(t, packetFNACK, FnackPkt{Offset: 0}.marshal(), frame16)
	_, since = inj.waitForSince(t, 2*time.Second, since, packetBLK)
	inj.inject(t, packetEOFACK, nil, frame16)

	// 5. TX → xsendFname. Drains deferredFreqs (serveFreq for "later.bin")
	//    → pendingOffers populated → pops → sends FNAMEPKT for "later.bin".
	deferredFn, since := inj.waitForSince(t, 2*time.Second, since, packetFNAME)
	df, _ := parseFnamePkt(deferredFn.payload)
	if df.Name != "later.bin" {
		t.Errorf("deferred FREQ served file = %q, want later.bin", df.Name)
	}
	inj.inject(t, packetFNACK, FnackPkt{Offset: 0}.marshal(), frame16)
	_, since = inj.waitForSince(t, 2*time.Second, since, packetBLK)
	inj.inject(t, packetEOFACK, nil, frame16)

	// 6. EOB FNAMEPKT. Inject FNACK(0) to finish.
	_, since = inj.waitForSince(t, 2*time.Second, since, packetFNAME)
	inj.inject(t, packetFNACK, FnackPkt{Offset: 0}.marshal(), frame16)

	// 7. Drain HALT/HALTACK.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		inj.mu.Lock()
		var saw bool
		for idx := 0; idx < len(inj.captured); idx++ {
			if inj.captured[idx].typ == packetHALT {
				saw = true
				break
			}
		}
		inj.mu.Unlock()
		if saw {
			inj.inject(t, packetHALTACK, nil, frame16)
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	expectShutdown(t, "session", wait())
}

func TestFreqDeferredDuringBlockSend(t *testing.T) {
	// Inject FREQ while TX is in xsendBlk (multi-block file). FREQ is
	// deferred by onFreqPkt; drained at the next xsendFname entry.
	h := newFreqTestHandler()
	// Force multiple blocks by exceeding the default block size.
	primary := bytes.Repeat([]byte("xyz"), BufMax)
	h.pending = []*FileOffer{{
		Name:    "multi.bin",
		Size:    int64(len(primary)),
		ModTime: time.Unix(1700000000, 0),
		Mode:    0644,
		Reader:  bytes.NewReader(primary),
	}}
	freqBody := []byte("served late")
	h.resolve = func(name string) []*FileOffer {
		return []*FileOffer{{
			Name:    name,
			Size:    int64(len(freqBody)),
			ModTime: time.Unix(1700000000, 0),
			Mode:    0644,
			Reader:  bytes.NewReader(freqBody),
		}}
	}
	cfg := &Config{
		Timeout:     500 * time.Millisecond,
		BrainDead:   5 * time.Second,
		SupportFreq: true,
	}

	inj := newFreqInjector(t)
	defer inj.close()
	sess := NewSession(inj.sessConn, h, h, freqOf(h), cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	wait := runSessionAlone(t, sess, ctx)

	// Sync to RX rdone first.
	inj.inject(t, packetFNAME, FnamePkt{Caps: cfg.localCaps()}.marshal(), frame16)

	// FNAMEPKT for multi.bin.
	_, since := inj.waitForSince(t, 2*time.Second, 0, packetFNAME)
	inj.inject(t, packetFNACK, FnackPkt{Offset: 0}.marshal(), frame16)

	// Wait for the FIRST BLKPKT to know we're in xsendBlk, then inject FREQ.
	_, since = inj.waitForSince(t, 2*time.Second, since, packetBLK)
	inj.inject(t, packetFREQ, FreqPkt{Name: "drain.bin"}.marshal(), frame16)

	// EOFACK the file eventually — let it stream out, ack at the end.
	// We don't strictly need every BLK; EOFACK from us signals "got all".
	inj.inject(t, packetEOFACK, nil, frame16)

	// Next FNAMEPKT should be for the deferred FREQ "drain.bin".
	deferredFn, since := inj.waitForSince(t, 2*time.Second, since, packetFNAME)
	df, _ := parseFnamePkt(deferredFn.payload)
	if df.Name != "drain.bin" {
		t.Errorf("post-deferred FNAMEPKT = %q, want drain.bin", df.Name)
	}
	inj.inject(t, packetFNACK, FnackPkt{Offset: 0}.marshal(), frame16)
	_, since = inj.waitForSince(t, 2*time.Second, since, packetBLK)
	inj.inject(t, packetEOFACK, nil, frame16)

	// EOB.
	_, since = inj.waitForSince(t, 2*time.Second, since, packetFNAME)
	inj.inject(t, packetFNACK, FnackPkt{Offset: 0}.marshal(), frame16)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		inj.mu.Lock()
		var saw bool
		for idx := 0; idx < len(inj.captured); idx++ {
			if inj.captured[idx].typ == packetHALT {
				saw = true
				break
			}
		}
		inj.mu.Unlock()
		if saw {
			inj.inject(t, packetHALTACK, nil, frame16)
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	expectShutdown(t, "session", wait())
}

func TestFreqDeferredDuringEofAck(t *testing.T) {
	// FREQ arriving while TX is in xrcvEofAck (waiting for EOFACKPKT
	// for the last BLKPKT of a file).
	h := newFreqTestHandler()
	primary := []byte("tiny file content")
	h.pending = []*FileOffer{{
		Name:    "tiny.bin",
		Size:    int64(len(primary)),
		ModTime: time.Unix(1700000000, 0),
		Mode:    0644,
		Reader:  bytes.NewReader(primary),
	}}
	h.resolve = func(name string) []*FileOffer {
		return []*FileOffer{{
			Name:    name,
			Size:    8,
			ModTime: time.Unix(1700000000, 0),
			Mode:    0644,
			Reader:  bytes.NewReader([]byte("ABCDEFGH")),
		}}
	}
	cfg := &Config{
		Timeout:     500 * time.Millisecond,
		BrainDead:   5 * time.Second,
		SupportFreq: true,
	}

	inj := newFreqInjector(t)
	defer inj.close()
	sess := NewSession(inj.sessConn, h, h, freqOf(h), cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	wait := runSessionAlone(t, sess, ctx)

	inj.inject(t, packetFNAME, FnamePkt{Caps: cfg.localCaps()}.marshal(), frame16)

	_, since := inj.waitForSince(t, 2*time.Second, 0, packetFNAME)
	inj.inject(t, packetFNACK, FnackPkt{Offset: 0}.marshal(), frame16)
	_, since = inj.waitForSince(t, 2*time.Second, since, packetBLK)

	// TX is now in xrcvEofAck waiting for our EOFACK. Inject FREQ.
	inj.inject(t, packetFREQ, FreqPkt{Name: "eof-deferred.bin"}.marshal(), frame16)

	// Send EOFACK — TX moves to xsendFname, drains deferred.
	inj.inject(t, packetEOFACK, nil, frame16)

	served, since := inj.waitForSince(t, 2*time.Second, since, packetFNAME)
	sv, _ := parseFnamePkt(served.payload)
	if sv.Name != "eof-deferred.bin" {
		t.Errorf("post-deferred FNAMEPKT = %q, want eof-deferred.bin", sv.Name)
	}
	inj.inject(t, packetFNACK, FnackPkt{Offset: 0}.marshal(), frame16)
	_, since = inj.waitForSince(t, 2*time.Second, since, packetBLK)
	inj.inject(t, packetEOFACK, nil, frame16)

	_, since = inj.waitForSince(t, 2*time.Second, since, packetFNAME)
	inj.inject(t, packetFNACK, FnackPkt{Offset: 0}.marshal(), frame16)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		inj.mu.Lock()
		var saw bool
		for idx := 0; idx < len(inj.captured); idx++ {
			if inj.captured[idx].typ == packetHALT {
				saw = true
				break
			}
		}
		inj.mu.Unlock()
		if saw {
			inj.inject(t, packetHALTACK, nil, frame16)
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	expectShutdown(t, "session", wait())
}

func TestFreqDeferredDuringFrnakAckWait(t *testing.T) {
	// FREQ arriving while TX is in xrcvFrnakAck. Plan: the FREQ is
	// deferred; FRNAKACK handshake completes; deferred FREQ is processed
	// when we return to xsendFname.
	h := newFreqTestHandler()
	body := []byte("served later")
	first := true
	h.resolve = func(name string) []*FileOffer {
		if first {
			first = false
			return nil // forces NAK
		}
		return []*FileOffer{{
			Name:    name,
			Size:    int64(len(body)),
			ModTime: time.Unix(1700000000, 0),
			Mode:    0644,
			Reader:  bytes.NewReader(body),
		}}
	}
	cfg := &Config{
		Timeout:     500 * time.Millisecond,
		BrainDead:   15 * time.Second,
		SupportFreq: true,
	}

	err := driveTxFreqScript(t, h, cfg, func(t *testing.T, inj *freqInjector, since int) {
		// FREQ #1 — handler returns no offers, TX → xsendFreqNak →
		// emits FREQNAKPKT → xrcvFrnakAck.
		inj.inject(t, packetFREQ, FreqPkt{Name: "first.bin"}.marshal(), frame16)
		_, since = inj.waitForSince(t, 2*time.Second, since, packetFREQNAK)

		// While TX waits for FRNAKACK, inject FREQ #2.
		inj.inject(t, packetFREQ, FreqPkt{Name: "second.bin"}.marshal(), frame16)

		// Give the worker time to defer #2 then complete the FRNAKACK
		// handshake.
		time.Sleep(50 * time.Millisecond)
		inj.inject(t, packetFRNAKACK, nil, frame16)

		// TX → xsendFname → drain deferredFreqs → serveFreq for
		// "second.bin" → state = xsendFname with pendingOffers.
		// Next outgoing FNAMEPKT should be for "second.bin".
		served, since := inj.waitForSince(t, 2*time.Second, since, packetFNAME)
		sv, _ := parseFnamePkt(served.payload)
		if sv.Name != "second.bin" {
			t.Errorf("deferred FREQ served = %q, want second.bin", sv.Name)
		}
		inj.inject(t, packetFNACK, FnackPkt{Offset: 0, Caps: cfg.localCaps()}.marshal(), frame16)
		_, since = inj.waitForSince(t, 2*time.Second, since, packetBLK)
		inj.inject(t, packetEOFACK, nil, frame16)
	})
	expectShutdown(t, "session", err)
}

func TestFreqTxNakRetry(t *testing.T) {
	// Inject FREQ; TX NAKs. Don't send FRNAKACK on the first FREQNAKPKT;
	// after Timeout, TX should retransmit. Verify exactly 2 FREQNAKPKTs
	// before sending FRNAKACK to complete the handshake.
	h := newFreqTestHandler()
	h.resolve = func(name string) []*FileOffer { return nil } // always NAK
	cfg := &Config{
		Timeout:     150 * time.Millisecond,
		MaxRetries:  3,
		BrainDead:   5 * time.Second,
		SupportFreq: true,
	}

	err := driveTxFreqScript(t, h, cfg, func(t *testing.T, inj *freqInjector, since int) {
		inj.inject(t, packetFREQ, FreqPkt{Name: "nope.bin"}.marshal(), frame16)

		// First FREQNAKPKT.
		_, since1 := inj.waitForSince(t, 2*time.Second, since, packetFREQNAK)

		// Don't send FRNAKACK yet — wait for retransmit.
		_, since2 := inj.waitForSince(t, 2*time.Second, since1, packetFREQNAK)
		_ = since2

		// Now send FRNAKACK so handshake completes.
		inj.inject(t, packetFRNAKACK, nil, frame16)

		nakCount := inj.countSince(packetFREQNAK, since)
		if nakCount < 2 {
			t.Errorf("FREQNAKPKT count = %d, want >= 2", nakCount)
		}
	})
	expectShutdown(t, "session", err)
}

func TestFreqNakRetryExhausted(t *testing.T) {
	// Never send FRNAKACK; verify Run returns ErrMaxRetries after
	// MaxRetries+1 FREQNAKPKT emissions.
	h := newFreqTestHandler()
	h.resolve = func(name string) []*FileOffer { return nil }
	cfg := &Config{
		Timeout:     100 * time.Millisecond,
		MaxRetries:  2,
		BrainDead:   5 * time.Second,
		SupportFreq: true,
	}

	inj := newFreqInjector(t)
	defer inj.close()
	sess := NewSession(inj.sessConn, h, h, freqOf(h), cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	wait := runSessionAlone(t, sess, ctx)

	// Sync RX to rdone.
	inj.inject(t, packetFNAME, FnamePkt{Caps: cfg.localCaps()}.marshal(), frame16)
	// Wait for first FNAMEPKT (EOB) from TX.
	_, since := inj.waitForSince(t, 2*time.Second, 0, packetFNAME)

	// Inject FREQ → TX starts the NAK/retry loop.
	inj.inject(t, packetFREQ, FreqPkt{Name: "lost.bin"}.marshal(), frame16)

	// Wait for FREQNAKPKTs to accumulate; eventually Run returns ErrMaxRetries.
	err := wait()
	if !errors.Is(err, ErrMaxRetries) {
		t.Errorf("Run err = %v, want ErrMaxRetries", err)
	}
	naks := inj.countSince(packetFREQNAK, since)
	if naks < cfg.MaxRetries+1 {
		t.Errorf("FREQNAKPKT count = %d, want >= %d", naks, cfg.MaxRetries+1)
	}
}

// ---------------------------------------------------------------------------
// PR 2 — real bidirectional FREQ flow
// ---------------------------------------------------------------------------

// runBidirectionalFreq mirrors runBidirectional in loopback_test.go but works
// with freqTestHandler on both sides. cfgA/cfgB default to SupportFreq=true.
func runBidirectionalFreq(t *testing.T, hA, hB dualHandler, cfgA, cfgB *Config) (errA, errB error) {
	t.Helper()
	connA, connB := net.Pipe()
	return runBidirectionalFreqWithConns(t, connA, connB, hA, hB, cfgA, cfgB)
}

// runBidirectionalFreqWithConns is the same as runBidirectionalFreq but lets
// the caller pre-wrap the connections (e.g., with droppingTransport).
func runBidirectionalFreqWithConns(t *testing.T, connA, connB net.Conn, hA, hB dualHandler, cfgA, cfgB *Config) (errA, errB error) {
	t.Helper()
	if cfgA == nil {
		cfgA = &Config{Originator: true, SupportFreq: true, BrainDead: 5 * time.Second, Timeout: 500 * time.Millisecond}
	}
	if cfgB == nil {
		cfgB = &Config{Originator: false, SupportFreq: true, BrainDead: 5 * time.Second, Timeout: 500 * time.Millisecond}
	}

	sa := NewSession(connA, hA, hA, freqOf(hA), cfgA)
	sb := NewSession(connB, hB, hB, freqOf(hB), cfgB)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		errA = sa.Run(ctx)
	}()
	go func() {
		defer wg.Done()
		errB = sb.Run(ctx)
	}()
	wg.Wait()
	return errA, errB
}

func TestFreqOutgoingSingle(t *testing.T) {
	hA := newFreqTestHandler()
	hA.requestQueue = []string{"wanted.bin"}

	hB := newFreqTestHandler()
	wantBody := []byte("contents of wanted.bin")
	hB.resolve = func(name string) []*FileOffer {
		return []*FileOffer{{
			Name:    name,
			Size:    int64(len(wantBody)),
			ModTime: time.Unix(1700000000, 0),
			Mode:    0644,
			Reader:  bytes.NewReader(wantBody),
		}}
	}

	errA, errB := runBidirectionalFreq(t, hA, hB, nil, nil)
	expectShutdown(t, "A", errA)
	expectShutdown(t, "B", errB)

	hA.mu.Lock()
	got := hA.received["wanted.bin"]
	denied := append([]string(nil), hA.deniedNames...)
	hA.mu.Unlock()
	if !bytes.Equal(got, wantBody) {
		t.Errorf("A received wanted.bin = %q, want %q", got, wantBody)
	}
	if len(denied) != 0 {
		t.Errorf("unexpected RequestDenied: %v", denied)
	}
}

func TestFreqOutgoingMulti(t *testing.T) {
	hA := newFreqTestHandler()
	hA.requestQueue = []string{"FILES"}

	hB := newFreqTestHandler()
	bodies := map[string][]byte{
		"first.bin":  []byte("first body bytes"),
		"second.bin": []byte("second body data"),
		"third.bin":  []byte("third body content"),
	}
	hB.resolve = func(name string) []*FileOffer {
		out := []*FileOffer{}
		for _, n := range []string{"first.bin", "second.bin", "third.bin"} {
			body := bodies[n]
			out = append(out, &FileOffer{
				Name:    n,
				Size:    int64(len(body)),
				ModTime: time.Unix(1700000000, 0),
				Mode:    0644,
				Reader:  bytes.NewReader(body),
			})
		}
		return out
	}

	errA, errB := runBidirectionalFreq(t, hA, hB, nil, nil)
	expectShutdown(t, "A", errA)
	expectShutdown(t, "B", errB)

	hA.mu.Lock()
	defer hA.mu.Unlock()
	for n, want := range bodies {
		got := hA.received[n]
		if !bytes.Equal(got, want) {
			t.Errorf("A received %s = %q, want %q", n, got, want)
		}
	}
}

func TestFreqDenied(t *testing.T) {
	hA := newFreqTestHandler()
	hA.requestQueue = []string{"missing.bin"}

	hB := newFreqTestHandler()
	hB.resolve = func(name string) []*FileOffer { return nil }

	errA, errB := runBidirectionalFreq(t, hA, hB, nil, nil)
	expectShutdown(t, "A", errA)
	expectShutdown(t, "B", errB)

	hA.mu.Lock()
	defer hA.mu.Unlock()
	if len(hA.deniedNames) != 1 || hA.deniedNames[0] != "missing.bin" {
		t.Errorf("deniedNames = %v, want [missing.bin]", hA.deniedNames)
	}
}

func TestFreqRequestLost(t *testing.T) {
	// Drop the first FREQPKT A sends. A's RX must retransmit the SAME
	// FREQ on B's EOB retransmit, without calling NextRequest a second
	// time.
	connA, connB := net.Pipe()
	droppedA := &droppingTransport{Conn: connA, dropTypeOnce: packetFREQ}

	hA := newFreqTestHandler()
	hA.requestQueue = []string{"lost.bin"}

	hB := newFreqTestHandler()
	body := []byte("lost-then-found body")
	hB.resolve = func(name string) []*FileOffer {
		return []*FileOffer{{
			Name:    name,
			Size:    int64(len(body)),
			ModTime: time.Unix(1700000000, 0),
			Mode:    0644,
			Reader:  bytes.NewReader(body),
		}}
	}

	cfg := &Config{
		Timeout:     300 * time.Millisecond,
		BrainDead:   10 * time.Second,
		SupportFreq: true,
	}
	cfgB := &Config{
		Timeout:     300 * time.Millisecond,
		BrainDead:   10 * time.Second,
		SupportFreq: true,
		Originator:  false,
	}
	cfgA := *cfg
	cfgA.Originator = true

	errA, errB := runBidirectionalFreqWithConns(t, droppedA, connB, hA, hB, &cfgA, cfgB)
	expectShutdown(t, "A", errA)
	expectShutdown(t, "B", errB)

	if !droppedA.dropped {
		t.Errorf("expected first FREQ to be dropped — drop path not exercised")
	}

	hA.mu.Lock()
	defer hA.mu.Unlock()
	// The retransmit must NOT consume a second queue entry, so the
	// queue should be empty (popped exactly once for "lost.bin"). The
	// peer may issue another EOB after delivering the response, which
	// is allowed to trigger one trailing NextRequest call returning ""
	// — that's the natural end-of-batch path, not a queue advance.
	if len(hA.requestQueue) != 0 {
		t.Errorf("requestQueue not exhausted: %v", hA.requestQueue)
	}
	if hA.requestCalls > 2 {
		t.Errorf("NextRequest called %d times, want at most 2 (one pop + optional trailing empty)", hA.requestCalls)
	}
	if got := hA.received["lost.bin"]; !bytes.Equal(got, body) {
		t.Errorf("A received lost.bin = %q, want %q", got, body)
	}
}

func TestFreqRenamedResponse(t *testing.T) {
	hA := newFreqTestHandler()
	hA.requestQueue = []string{"ALIAS"}

	hB := newFreqTestHandler()
	body := []byte("aliased file body")
	hB.resolve = func(name string) []*FileOffer {
		// Peer satisfies "ALIAS" with a different filename.
		return []*FileOffer{{
			Name:    "resolved.bin",
			Size:    int64(len(body)),
			ModTime: time.Unix(1700000000, 0),
			Mode:    0644,
			Reader:  bytes.NewReader(body),
		}}
	}

	errA, errB := runBidirectionalFreq(t, hA, hB, nil, nil)
	expectShutdown(t, "A", errA)
	expectShutdown(t, "B", errB)

	hA.mu.Lock()
	defer hA.mu.Unlock()
	if got, ok := hA.received["resolved.bin"]; !ok || !bytes.Equal(got, body) {
		t.Errorf("A did not receive resolved.bin (got=%q ok=%v)", got, ok)
	}
	if _, ok := hA.received["ALIAS"]; ok {
		t.Errorf("A unexpectedly received a file literally named ALIAS — should be resolved.bin")
	}
}

func TestFreqPeerNoFreqCap(t *testing.T) {
	// A has SupportFreq=true with a FreqHandler, but B advertises no
	// JCAP_FREQ. A's RX must NOT call NextRequest — peer-cap gate stops
	// it before consuming the caller's queue.
	hA := newFreqTestHandler()
	hA.requestQueue = []string{"wanted.bin"}

	hB := newFreqTestHandler() // no requests, no resolve

	cfgA := &Config{SupportFreq: true, Originator: true, BrainDead: 5 * time.Second, Timeout: 500 * time.Millisecond}
	cfgB := &Config{SupportFreq: false, Originator: false, BrainDead: 5 * time.Second, Timeout: 500 * time.Millisecond}

	errA, errB := runBidirectionalFreq(t, hA, hB, cfgA, cfgB)
	expectShutdown(t, "A", errA)
	expectShutdown(t, "B", errB)

	hA.mu.Lock()
	defer hA.mu.Unlock()
	if hA.requestCalls != 0 {
		t.Errorf("NextRequest called %d times, want 0 (peer-cap gate should block it)", hA.requestCalls)
	}
}

func TestFreqAfterNormalBatchEoB(t *testing.T) {
	// B's normal batch is empty. A requests "wanted.bin" via FREQ. B's
	// TX serves it via pendingOffers, then emits a new EOB. NextFile
	// must not be called a second time (normalBatchExhausted gate).
	hA := newFreqTestHandler()
	hA.requestQueue = []string{"wanted.bin"}

	hB := newFreqTestHandler()
	body := []byte("post-EOB freq body")
	hB.resolve = func(name string) []*FileOffer {
		return []*FileOffer{{
			Name:    name,
			Size:    int64(len(body)),
			ModTime: time.Unix(1700000000, 0),
			Mode:    0644,
			Reader:  bytes.NewReader(body),
		}}
	}

	errA, errB := runBidirectionalFreq(t, hA, hB, nil, nil)
	expectShutdown(t, "A", errA)
	expectShutdown(t, "B", errB)

	hA.mu.Lock()
	got := hA.received["wanted.bin"]
	hA.mu.Unlock()
	if !bytes.Equal(got, body) {
		t.Errorf("A received wanted.bin = %q, want %q", got, body)
	}

	hB.mu.Lock()
	defer hB.mu.Unlock()
	if hB.nextFileCall > 1 {
		t.Errorf("NextFile called %d times, want exactly 1 (normalBatchExhausted should suppress further calls)", hB.nextFileCall)
	}
}

func TestFreqNakRetry(t *testing.T) {
	// Drop A's first FRNAKACK on the wire so B's TX retransmits
	// FREQNAKPKT. A's RX must call RequestDenied exactly once even
	// though FREQNAKPKT is received twice (the W4 duplicate idempotency).
	connA, connB := net.Pipe()
	droppedA := &droppingTransport{Conn: connA, dropTypeOnce: packetFRNAKACK}

	hA := newFreqTestHandler()
	hA.requestQueue = []string{"missing.bin"}

	hB := newFreqTestHandler()
	hB.resolve = func(name string) []*FileOffer { return nil }

	cfg := &Config{
		Timeout:     250 * time.Millisecond,
		BrainDead:   10 * time.Second,
		SupportFreq: true,
		MaxRetries:  5,
	}
	cfgA := *cfg
	cfgA.Originator = true
	cfgB := *cfg
	cfgB.Originator = false

	errA, errB := runBidirectionalFreqWithConns(t, droppedA, connB, hA, hB, &cfgA, &cfgB)
	expectShutdown(t, "A", errA)
	expectShutdown(t, "B", errB)

	if !droppedA.dropped {
		t.Errorf("expected first FRNAKACK to be dropped — drop path not exercised")
	}

	hA.mu.Lock()
	defer hA.mu.Unlock()
	if len(hA.deniedNames) != 1 || hA.deniedNames[0] != "missing.bin" {
		t.Errorf("deniedNames = %v, want exactly one [missing.bin]", hA.deniedNames)
	}
}

// ---------------------------------------------------------------------------
// PR 3 — shutdown gate, races, and grace timer
// ---------------------------------------------------------------------------

func TestFreqMixed(t *testing.T) {
	// Both sides have outgoing batches AND outgoing requests. End-to-end
	// natural flow.
	hA := newFreqTestHandler()
	aBody := []byte("file from A's batch")
	hA.pending = []*FileOffer{{
		Name: "a.bin", Size: int64(len(aBody)), Reader: bytes.NewReader(aBody),
		ModTime: time.Unix(1700000000, 0), Mode: 0644,
	}}
	hA.requestQueue = []string{"want-from-b.bin"}
	resolvedByA := []byte("file A resolved for B's request")
	hA.resolve = func(name string) []*FileOffer {
		return []*FileOffer{{
			Name: "responseA.bin", Size: int64(len(resolvedByA)), Reader: bytes.NewReader(resolvedByA),
			ModTime: time.Unix(1700000000, 0), Mode: 0644,
		}}
	}

	hB := newFreqTestHandler()
	bBody := []byte("file from B's batch")
	hB.pending = []*FileOffer{{
		Name: "b.bin", Size: int64(len(bBody)), Reader: bytes.NewReader(bBody),
		ModTime: time.Unix(1700000000, 0), Mode: 0644,
	}}
	hB.requestQueue = []string{"want-from-a.bin"}
	resolvedByB := []byte("file B resolved for A's request")
	hB.resolve = func(name string) []*FileOffer {
		return []*FileOffer{{
			Name: "responseB.bin", Size: int64(len(resolvedByB)), Reader: bytes.NewReader(resolvedByB),
			ModTime: time.Unix(1700000000, 0), Mode: 0644,
		}}
	}

	errA, errB := runBidirectionalFreq(t, hA, hB, nil, nil)
	expectShutdown(t, "A", errA)
	expectShutdown(t, "B", errB)

	hA.mu.Lock()
	if !bytes.Equal(hA.received["b.bin"], bBody) {
		t.Errorf("A: b.bin missing/wrong")
	}
	if !bytes.Equal(hA.received["responseB.bin"], resolvedByB) {
		t.Errorf("A: responseB.bin missing/wrong")
	}
	hA.mu.Unlock()

	hB.mu.Lock()
	if !bytes.Equal(hB.received["a.bin"], aBody) {
		t.Errorf("B: a.bin missing/wrong")
	}
	if !bytes.Equal(hB.received["responseA.bin"], resolvedByA) {
		t.Errorf("B: responseA.bin missing/wrong")
	}
	hB.mu.Unlock()
}

// TestFreqShutdownRefusesArmDuringHalt directly tests refreshEOBGraceLocked's
// no-arm rule when haltInit or peerHalted is set. Both TX and RX paths
// (setTxBatchDone, markRxDone) feed into the same refresh helper, so the
// same predicate gates both.
func TestFreqShutdownRefusesArmDuringHalt(t *testing.T) {
	for _, tc := range []struct {
		name   string
		setup  func(s *Session)
	}{
		{"haltInit", func(s *Session) { s.haltInit = true }},
		{"peerHalted", func(s *Session) { s.peerHalted = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Session{config: (&Config{Timeout: 100 * time.Millisecond}).defaults()}
			s.doneMu.Lock()
			tc.setup(s)
			s.txBatchDone = true
			s.rxBatchDone = true
			s.refreshEOBGraceLocked()
			armed := s.eobGraceTimer != nil
			s.doneMu.Unlock()
			if armed {
				t.Errorf("eobGraceTimer was armed with %s — refresh must refuse to arm while halting", tc.name)
			}
		})
	}
}

func TestFreqPostHaltDropped(t *testing.T) {
	// Drive a session to clean shutdown (so haltInit is set when HALT is
	// emitted), then inject a FREQ during the post-HALT window and
	// verify it's dropped by dispatch before ResolveRequest is reached.
	h := newFreqTestHandler()
	resolveCount := 0
	h.resolve = func(name string) []*FileOffer {
		resolveCount++
		return nil
	}

	inj := newFreqInjector(t)
	defer inj.close()
	cfg := &Config{
		Timeout:     200 * time.Millisecond,
		BrainDead:   5 * time.Second,
		SupportFreq: true,
	}
	sess := NewSession(inj.sessConn, h, h, freqOf(h), cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	wait := runSessionAlone(t, sess, ctx)

	// Sync RX to rdone via injected EOB.
	_, since := inj.waitForSince(t, 2*time.Second, 0, packetFNAME)
	inj.inject(t, packetFNAME, FnamePkt{Caps: cfg.localCaps()}.marshal(), frame16)
	_, since = inj.waitForSince(t, 2*time.Second, since, packetFNACK)

	// FNACK for TX's EOB → TX enters xdone → setTxBatchDone(true) →
	// grace armed → grace fires Timeout/4 later → HALT.
	inj.inject(t, packetFNACK, FnackPkt{Offset: 0, Caps: cfg.localCaps()}.marshal(), frame16)
	_, since = inj.waitForSince(t, 3*time.Second, since, packetHALT)

	// Now haltInit is true. Inject a FREQ — dispatch should drop it.
	inj.inject(t, packetFREQ, FreqPkt{Name: "post-halt.bin"}.marshal(), frame16)
	time.Sleep(100 * time.Millisecond)
	if resolveCount != 0 {
		t.Errorf("ResolveRequest called %d times during post-HALT, want 0", resolveCount)
	}

	// Complete shutdown.
	inj.inject(t, packetHALTACK, nil, frame16)
	if err := wait(); err != nil {
		t.Errorf("Run err = %v, want nil", err)
	}
}

func TestFreqXdoneResurrectionOrdering(t *testing.T) {
	// When a FREQ arrives at TX-in-xdone, the dispatch-time atomic
	// halt-check + grace-cancel must clear txBatchDone BEFORE the FREQ
	// is forwarded to TX. By the time onFreqPkt runs serveFreq /
	// ResolveRequest, txBatchDone must already be false so bothDone()
	// returns false.
	var sess *Session
	bothDoneAtResolve := true
	h := newFreqTestHandler()
	body := []byte("resurrected body")
	h.resolve = func(name string) []*FileOffer {
		sess.doneMu.Lock()
		bothDoneAtResolve = sess.bothDone()
		sess.doneMu.Unlock()
		return []*FileOffer{{
			Name: name, Size: int64(len(body)), Reader: bytes.NewReader(body),
			ModTime: time.Unix(1700000000, 0), Mode: 0644,
		}}
	}

	inj := newFreqInjector(t)
	defer inj.close()
	cfg := &Config{
		Timeout:     500 * time.Millisecond,
		BrainDead:   5 * time.Second,
		SupportFreq: true,
	}
	sess = NewSession(inj.sessConn, h, h, freqOf(h), cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	wait := runSessionAlone(t, sess, ctx)

	// Sync RX to rdone.
	_, since := inj.waitForSince(t, 2*time.Second, 0, packetFNAME)
	inj.inject(t, packetFNAME, FnamePkt{Caps: cfg.localCaps()}.marshal(), frame16)
	_, since = inj.waitForSince(t, 2*time.Second, since, packetFNACK)

	// FNACK TX's EOB → TX enters xdone.
	inj.inject(t, packetFNACK, FnackPkt{Offset: 0, Caps: cfg.localCaps()}.marshal(), frame16)

	// Wait until txBatchDone is set so we are racing the grace timer.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		sess.doneMu.Lock()
		ok := sess.bothDone()
		sess.doneMu.Unlock()
		if ok {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	sess.doneMu.Lock()
	ok := sess.bothDone()
	sess.doneMu.Unlock()
	if !ok {
		t.Fatalf("bothDone not set after FNACK for EOB")
	}

	// Inject FREQ — dispatch's atomic cancel clears txBatchDone before
	// forwarding.
	inj.inject(t, packetFREQ, FreqPkt{Name: "resurrect.bin"}.marshal(), frame16)
	_, since = inj.waitForSince(t, 3*time.Second, since, packetFNAME)

	if bothDoneAtResolve {
		t.Errorf("txBatchDone was still set when ResolveRequest ran — clear must precede the handler call")
	}

	// Drive the resolved file to completion.
	inj.inject(t, packetFNACK, FnackPkt{Offset: 0, Caps: cfg.localCaps()}.marshal(), frame16)
	_, since = inj.waitForSince(t, 2*time.Second, since, packetBLK)
	inj.inject(t, packetEOFACK, nil, frame16)

	// New EOB from TX → FNACK back → xdone again → grace → HALT.
	_, since = inj.waitForSince(t, 2*time.Second, since, packetFNAME)
	inj.inject(t, packetFNACK, FnackPkt{Offset: 0, Caps: cfg.localCaps()}.marshal(), frame16)
	_, since = inj.waitForSince(t, 3*time.Second, since, packetHALT)
	inj.inject(t, packetHALTACK, nil, frame16)

	if err := wait(); err != nil {
		t.Errorf("Run err = %v, want nil", err)
	}
}

func TestFreqDeferredBeforePeerHalt(t *testing.T) {
	// TX is in xsendBlk; we defer a FREQ via injection; then inject a
	// real HALTPKT. The session should wind down cleanly without
	// running serveFreq on the deferred FREQ (ResolveRequest must NOT
	// be called).
	h := newFreqTestHandler()
	primary := bytes.Repeat([]byte("xyz"), BufMax) // forces multiple blocks
	h.pending = []*FileOffer{{
		Name: "primary.bin", Size: int64(len(primary)), Reader: bytes.NewReader(primary),
		ModTime: time.Unix(1700000000, 0), Mode: 0644,
	}}
	resolveCount := 0
	h.resolve = func(name string) []*FileOffer {
		resolveCount++
		return nil
	}

	inj := newFreqInjector(t)
	defer inj.close()
	cfg := &Config{
		Timeout:     500 * time.Millisecond,
		BrainDead:   10 * time.Second,
		SupportFreq: true,
	}
	sess := NewSession(inj.sessConn, h, h, freqOf(h), cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	wait := runSessionAlone(t, sess, ctx)

	// Sync RX.
	inj.inject(t, packetFNAME, FnamePkt{Caps: cfg.localCaps()}.marshal(), frame16)

	// Wait for primary.bin's FNAMEPKT, FNACK it.
	fn, since := inj.waitForSince(t, 2*time.Second, 0, packetFNAME)
	parsed, _ := parseFnamePkt(fn.payload)
	if parsed.Name != "primary.bin" {
		t.Fatalf("first non-EOB FNAMEPKT = %q", parsed.Name)
	}
	inj.inject(t, packetFNACK, FnackPkt{Offset: 0, Caps: cfg.localCaps()}.marshal(), frame16)

	// Wait for first BLK → TX is in xsendBlk.
	_, since = inj.waitForSince(t, 2*time.Second, since, packetBLK)
	_ = since

	// Inject FREQ — onFreqPkt defers it (state guard fails).
	inj.inject(t, packetFREQ, FreqPkt{Name: "deferred.bin"}.marshal(), frame16)

	// Now send real HALTPKT.
	inj.inject(t, packetHALT, nil, frame16)

	// Wait for session to wind down.
	_ = wait()

	if resolveCount != 0 {
		t.Errorf("ResolveRequest called %d times despite peer HALT, want 0", resolveCount)
	}
}

func TestFreqOutgoingCapsAreEffective(t *testing.T) {
	// Outgoing FREQPKT must carry the negotiated caps, not the raw
	// local set. With a peer that advertises JCAP_FREQ but not
	// JCAP_CRC32, our FREQ should have caps == JCAP_FREQ (not
	// JCAP_CRC32|JCAP_FREQ). And the W1.3 retransmit on peer EOB
	// retransmit must be byte-identical to the original FREQ.
	inj := newFreqInjector(t)
	defer inj.close()

	h := newFreqTestHandler()
	h.requestQueue = []string{"want.bin"}

	cfg := &Config{
		Timeout:     200 * time.Millisecond,
		BrainDead:   5 * time.Second,
		SupportFreq: true,
	}
	sess := NewSession(inj.sessConn, h, h, freqOf(h), cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	wait := runSessionAlone(t, sess, ctx)

	// Wait for TX's own EOB FNAMEPKT first so we know TX is parked.
	_, since := inj.waitForSince(t, 2*time.Second, 0, packetFNAME)

	// Inject a peer EOB FNAMEPKT that advertises only JCAP_FREQ —
	// crucially, NO JCAP_CRC32 — so the negotiated effective caps
	// shrink to JCAP_FREQ.
	peerCaps := JCAP_FREQ
	inj.inject(t, packetFNAME, FnamePkt{Caps: peerCaps}.marshal(), frame16)

	// RX should respond with a FREQPKT for "want.bin".
	freq1, since := inj.waitForSince(t, 2*time.Second, since, packetFREQ)
	parsed1, err := parseFreqPkt(freq1.payload)
	if err != nil {
		t.Fatalf("parse FREQ #1: %v", err)
	}
	if parsed1.Name != "want.bin" {
		t.Errorf("FREQ #1 Name = %q, want want.bin", parsed1.Name)
	}
	if parsed1.Caps != JCAP_FREQ {
		t.Errorf("FREQ #1 Caps = %#x, want %#x (must be effective caps, not raw local)", parsed1.Caps, JCAP_FREQ)
	}

	// Re-inject the same peer EOB to simulate the peer's EOB
	// retransmit (our FNACK / FREQ may have been lost on their side).
	// W1.3 must re-emit the SAME FREQPKT byte-identically — no fresh
	// NextRequest, and crucially caps == pendingReqCaps not a
	// freshly-recomputed effectiveCaps.
	inj.inject(t, packetFNAME, FnamePkt{Caps: peerCaps}.marshal(), frame16)

	freq2, since := inj.waitForSince(t, 2*time.Second, since, packetFREQ)
	parsed2, err := parseFreqPkt(freq2.payload)
	if err != nil {
		t.Fatalf("parse FREQ #2: %v", err)
	}
	if parsed2.Name != parsed1.Name || parsed2.Caps != parsed1.Caps {
		t.Errorf("retransmit FREQ {%q,%#x} != original {%q,%#x} — W1.3 must be byte-identical",
			parsed2.Name, parsed2.Caps, parsed1.Name, parsed1.Caps)
	}

	h.mu.Lock()
	if h.requestCalls != 1 {
		t.Errorf("NextRequest calls = %d, want 1 (retransmit must not advance the queue)", h.requestCalls)
	}
	h.mu.Unlock()

	// Wind down cleanly: peer NAKs the request, we ack, peer FNACKs
	// our EOB, HALT exchange.
	inj.inject(t, packetFREQNAK, nil, frame16)
	_, since = inj.waitForSince(t, 2*time.Second, since, packetFRNAKACK)
	// After FRNAKACK, our RX is still in rrcvFname. The peer would
	// normally send another EOB; do so. With NextRequest now returning
	// "", RX falls into noFreq and sends FNACK(0)→rdone.
	inj.inject(t, packetFNAME, FnamePkt{Caps: peerCaps}.marshal(), frame16)
	_, since = inj.waitForSince(t, 2*time.Second, since, packetFNACK)
	// FNACK for our EOB → TX → xdone → grace → HALT.
	inj.inject(t, packetFNACK, FnackPkt{Offset: 0, Caps: peerCaps}.marshal(), frame16)
	_, since = inj.waitForSince(t, 3*time.Second, since, packetHALT)
	inj.inject(t, packetHALTACK, nil, frame16)

	if err := wait(); err != nil {
		t.Errorf("Run err = %v, want nil", err)
	}
}
