package janus

// Regression pins for the library-contract guarantees added alongside the
// SendHandler/RecvHandler split (see JANUS-FIDOMAIL.md Phase A):
//
//   1. completion-on-teardown — an in-flight file in either direction gets
//      exactly one FileCompleted when the session comes down;
//   2. FileOffer.Close runs exactly once per offer, on every outcome;
//   3. ErrRefuseBatch orders FNACK(-1) before HALT on the wire;
//   4. the post-HALT HALTACK writer is joined (and the writer poisoned)
//      before Run returns;
//   5. a peer that drops the link during the HALT/HALTACK window after a
//      clean session is not recorded as a session error;
//   6. nil Send/Recv handlers are legal and inert.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// countingOffer builds a FileOffer whose Close increments cnt.
func countingOffer(name string, data []byte, size int64, cnt *atomic.Int32) *FileOffer {
	return &FileOffer{
		Name:    name,
		Size:    size,
		ModTime: time.Unix(1700000000, 0),
		Mode:    0644,
		Reader:  bytes.NewReader(data),
		Close:   func() error { cnt.Add(1); return nil },
	}
}

// --- 1a. completion-on-teardown, TX side ---------------------------------

func TestTeardownCompletesInFlightTxOffer(t *testing.T) {
	inj := newFreqInjector(t)
	defer inj.close()

	var closes atomic.Int32
	h := newTestHandler(nil)
	data := bytes.Repeat([]byte{0xAA}, 64)
	h.pending = append(h.pending, countingOffer("tx.dat", data, 64, &closes))

	cfg := &Config{Timeout: 5 * time.Second, BrainDead: 30 * time.Second}
	sess := NewSession(inj.sessConn, h, h, nil, cfg)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	wait := runSessionAlone(t, sess, ctx)

	// Let the file transfer start: FNAME → FNACK(0) → one BLK, after
	// which TX parks in xrcvEofAck waiting for an EOFACK we never send.
	_, since := inj.waitForSince(t, 5*time.Second, 0, packetFNAME)
	inj.inject(t, packetFNACK, FnackPkt{Offset: 0}.marshal(), frame16)
	_, _ = inj.waitForSince(t, 5*time.Second, since, packetBLK)

	cancel()
	if err := wait(); !errors.Is(err, context.Canceled) {
		t.Errorf("Run err = %v, want context.Canceled", err)
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.completed) != 1 || h.completed[0].Name != "tx.dat" {
		t.Fatalf("completed = %v, want exactly one entry for tx.dat", h.completed)
	}
	if h.errs[0] == nil {
		t.Errorf("in-flight offer completed with nil err, want teardown cause")
	}
	if got := closes.Load(); got != 1 {
		t.Errorf("offer Close ran %d times, want 1", got)
	}
}

// --- 1b. completion-on-teardown, RX side ---------------------------------

// signalWriter closes wrote on its first Write so the test knows the RX
// worker has consumed a block.
type signalWriter struct {
	wrote chan struct{}
	once  sync.Once
}

func (w *signalWriter) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.wrote) })
	return len(p), nil
}
func (w *signalWriter) Close() error { return nil }

// signalRecv accepts every file into a shared signalWriter.
type signalRecv struct {
	*testHandler
	w *signalWriter
}

func (h *signalRecv) AcceptFile(FileInfo) (io.WriteCloser, int64, error) {
	return h.w, 0, nil
}

func TestTeardownCompletesInFlightRxFile(t *testing.T) {
	inj := newFreqInjector(t)
	defer inj.close()

	w := &signalWriter{wrote: make(chan struct{})}
	h := &signalRecv{testHandler: newTestHandler(nil), w: w}
	cfg := &Config{Timeout: 5 * time.Second, BrainDead: 30 * time.Second}
	sess := NewSession(inj.sessConn, h, h, nil, cfg)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	wait := runSessionAlone(t, sess, ctx)

	// Offer the session a 1000-byte file, deliver only the first 100
	// bytes, then tear the session down mid-receive.
	inj.inject(t, packetFNAME, FnamePkt{
		Name: "in.dat", Size: 1000, Mtime: 1700000000, Mode: 0644,
	}.marshal(), frame16)
	_, _ = inj.waitForSince(t, 5*time.Second, 0, packetFNACK)

	blk := make([]byte, 4+100)
	copy(blk[4:], bytes.Repeat([]byte{0x55}, 100))
	inj.inject(t, packetBLK, blk, frame16)

	select {
	case <-w.wrote: // block landed; file is genuinely mid-receive
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for the block to land")
	}

	cancel()
	if err := wait(); !errors.Is(err, context.Canceled) {
		t.Errorf("Run err = %v, want context.Canceled", err)
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.completed) != 1 || h.completed[0].Name != "in.dat" {
		t.Fatalf("completed = %v, want exactly one entry for in.dat", h.completed)
	}
	if h.errs[0] == nil {
		t.Errorf("in-flight receive completed with nil err, want teardown cause")
	}
}

// --- 3. ErrRefuseBatch wire ordering -------------------------------------

// refusingHandler refuses every incoming file batch-fatally.
type refusingHandler struct {
	*testHandler
}

func (h *refusingHandler) AcceptFile(FileInfo) (io.WriteCloser, int64, error) {
	return nil, 0, ErrRefuseBatch
}

func TestRefuseBatchHaltsWithoutFnack(t *testing.T) {
	inj := newFreqInjector(t)
	defer inj.close()

	h := &refusingHandler{testHandler: newTestHandler(nil)}
	cfg := &Config{Timeout: 5 * time.Second, BrainDead: 30 * time.Second}
	sess := NewSession(inj.sessConn, h, h, nil, cfg)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	wait := runSessionAlone(t, sess, ctx)

	inj.inject(t, packetFNAME, FnamePkt{
		Name: "refuse.me", Size: 10, Mtime: 1700000000, Mode: 0644,
	}.marshal(), frame16)

	// The refusal must reach the wire as HALT with NO FNACK for the
	// refused file: FNACK(-1) would mean "skip — count it handled" and
	// the peer would clear its queue row (silent data loss); the
	// unacknowledged offer instead ends via the peer's abort teardown,
	// requeued.
	_, _ = inj.waitForSince(t, 5*time.Second, 0, packetHALT)
	if n := inj.countSince(packetFNACK, 0); n != 0 {
		t.Errorf("captured %d FNACK(s) for a batch-fatal refusal, want none", n)
	}

	if err := wait(); !errors.Is(err, ErrSessionAborted) {
		t.Errorf("Run err = %v, want ErrSessionAborted", err)
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.completed) != 1 || !errors.Is(h.errs[0], ErrRefuseBatch) {
		t.Errorf("completed = %v errs = %v, want one ErrRefuseBatch entry",
			h.completed, h.errs)
	}
}

// --- 4. HALTACK writer joined + poisoned ---------------------------------

// haltFeedConn serves one encoded HALT packet, then blocks reads until
// closed. Writes block until closed and then "succeed", modelling a
// transport where Close is what unblocks I/O. writeCalls counts the writes
// that reached the transport.
type haltFeedConn struct {
	mu         sync.Mutex
	readBuf    bytes.Buffer
	closed     chan struct{}
	closeOnce  sync.Once
	writeCalls atomic.Int32
}

func newHaltFeedConn(t *testing.T) *haltFeedConn {
	t.Helper()
	c := &haltFeedConn{closed: make(chan struct{})}
	w := newTransportWriter(&c.readBuf)
	if err := w.writePacket(packetHALT, nil, frame16); err != nil {
		t.Fatalf("encode HALT: %v", err)
	}
	return c
}

func (c *haltFeedConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	if c.readBuf.Len() > 0 {
		n, _ := c.readBuf.Read(p)
		c.mu.Unlock()
		return n, nil
	}
	c.mu.Unlock()
	<-c.closed
	return 0, io.EOF
}

func (c *haltFeedConn) Write(p []byte) (int, error) {
	c.writeCalls.Add(1)
	select {
	case <-c.closed:
	default:
		<-c.closed
	}
	return len(p), nil
}

func (c *haltFeedConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

func TestHaltAckWriterJoinedBeforeRunReturns(t *testing.T) {
	conn := newHaltFeedConn(t)
	sess := NewSession(conn, nil, nil, nil, &Config{
		Timeout: 1 * time.Second, BrainDead: 10 * time.Second,
	})

	done := make(chan error, 1)
	go func() { done <- sess.Run(context.Background()) }()

	var err error
	select {
	case err = <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("Run did not return — HALTACK writer not joined?")
	}
	if err != nil {
		t.Errorf("Run err = %v, want nil (peer HALT is a clean shutdown)", err)
	}

	// No goroutine of the session's may touch the transport after Run:
	// the write-call count must be stable. A leaked HALTACK writer would
	// keep emitting its remaining echoes here.
	before := conn.writeCalls.Load()
	time.Sleep(100 * time.Millisecond)
	if after := conn.writeCalls.Load(); after != before {
		t.Errorf("transport written after Run returned (%d → %d writes)", before, after)
	}
}

// --- 5. clean-shutdown suppression ---------------------------------------

func TestCleanShutdownPeerDropDuringHaltAck(t *testing.T) {
	inj := newFreqInjector(t)
	defer inj.close()

	h := newTestHandler(nil) // nothing to send, nothing offered
	cfg := &Config{Timeout: 200 * time.Millisecond, BrainDead: 10 * time.Second}
	sess := NewSession(inj.sessConn, h, h, nil, cfg)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	wait := runSessionAlone(t, sess, ctx)

	// Drive a fully clean empty session: ack the session's EOB, send our
	// own EOB, wait for its FNACK, then let the EOB grace timer elapse
	// and the session send HALT.
	_, since := inj.waitForSince(t, 5*time.Second, 0, packetFNAME)
	inj.inject(t, packetFNACK, FnackPkt{Offset: 0}.marshal(), frame16)
	inj.inject(t, packetFNAME, FnamePkt{}.marshal(), frame16)
	_, since = inj.waitForSince(t, 5*time.Second, since, packetFNACK)
	_, _ = inj.waitForSince(t, 5*time.Second, since, packetHALT)

	// Drop the link instead of answering HALTACK — a modem peer hanging
	// up straight after a clean session. This must not surface as a
	// session error.
	_ = inj.peerConn.Close()

	if err := wait(); err != nil {
		t.Errorf("Run err = %v, want nil for clean-session peer drop", err)
	}
}

// --- 2. Close-once across outcomes ---------------------------------------

func TestOfferCloseExactlyOnceAcrossOutcomes(t *testing.T) {
	var okC, skipC, bigC atomic.Int32
	data := bytes.Repeat([]byte{0x42}, 64)

	hA := newTestHandler(nil)
	hA.pending = append(hA.pending,
		countingOffer("ok.dat", data, 64, &okC),
		countingOffer("skipme.dat", data, 64, &skipC),
		countingOffer("big.dat", data, SafeMaxOffset+1, &bigC),
	)
	hB := newTestHandler(nil)
	hB.skip["skipme.dat"] = true

	errA, errB := runBidirectional(t, hA, hB, nil, nil)
	if errA != nil || errB != nil {
		t.Fatalf("Run errs = %v / %v, want nil", errA, errB)
	}

	hA.mu.Lock()
	errsByName := map[string]error{}
	for i, info := range hA.completed {
		errsByName[info.Name] = hA.errs[i]
	}
	hA.mu.Unlock()

	if err := errsByName["ok.dat"]; err != nil {
		t.Errorf("ok.dat err = %v, want nil", err)
	}
	if err := errsByName["skipme.dat"]; !errors.Is(err, ErrSkip) {
		t.Errorf("skipme.dat err = %v, want ErrSkip", err)
	}
	if err := errsByName["big.dat"]; !errors.Is(err, ErrFileTooLarge) {
		t.Errorf("big.dat err = %v, want ErrFileTooLarge", err)
	}
	for name, c := range map[string]*atomic.Int32{
		"ok.dat": &okC, "skipme.dat": &skipC, "big.dat": &bigC,
	} {
		if got := c.Load(); got != 1 {
			t.Errorf("%s Close ran %d times, want 1", name, got)
		}
	}
}

// --- 6. nil handlers ------------------------------------------------------

func TestNilRecvSkipsAll(t *testing.T) {
	connA, connB := net.Pipe()

	var c1, c2 atomic.Int32
	data := bytes.Repeat([]byte{0x37}, 64)
	hA := newTestHandler(nil)
	hA.pending = append(hA.pending,
		countingOffer("a.dat", data, 64, &c1),
		countingOffer("b.dat", data, 64, &c2),
	)

	cfgA := &Config{Originator: true, BrainDead: 5 * time.Second, Timeout: 500 * time.Millisecond}
	cfgB := &Config{Originator: false, BrainDead: 5 * time.Second, Timeout: 500 * time.Millisecond}
	sa := NewSession(connA, hA, nil, nil, cfgA)
	sb := NewSession(connB, nil, nil, nil, cfgB)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	var errA, errB error
	wg.Add(2)
	go func() { defer wg.Done(); errA = sa.Run(ctx) }()
	go func() { defer wg.Done(); errB = sb.Run(ctx) }()
	wg.Wait()

	if errA != nil || errB != nil {
		t.Fatalf("Run errs = %v / %v, want nil", errA, errB)
	}
	hA.mu.Lock()
	defer hA.mu.Unlock()
	if len(hA.completed) != 2 {
		t.Fatalf("completed %d files, want 2", len(hA.completed))
	}
	for i, err := range hA.errs {
		if !errors.Is(err, ErrSkip) {
			t.Errorf("%s err = %v, want ErrSkip (nil recv skips all)",
				hA.completed[i].Name, err)
		}
	}
	if c1.Load() != 1 || c2.Load() != 1 {
		t.Errorf("Close counts = %d/%d, want 1/1", c1.Load(), c2.Load())
	}
}

func TestNilSendEmptyBatch(t *testing.T) {
	connA, connB := net.Pipe()
	hA, hB := newTestHandler(nil), newTestHandler(nil)

	cfgA := &Config{Originator: true, BrainDead: 5 * time.Second, Timeout: 500 * time.Millisecond}
	cfgB := &Config{Originator: false, BrainDead: 5 * time.Second, Timeout: 500 * time.Millisecond}
	sa := NewSession(connA, nil, hA, nil, cfgA)
	sb := NewSession(connB, nil, hB, nil, cfgB)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	var errA, errB error
	wg.Add(2)
	go func() { defer wg.Done(); errA = sa.Run(ctx) }()
	go func() { defer wg.Done(); errB = sb.Run(ctx) }()
	wg.Wait()

	if errA != nil || errB != nil {
		t.Fatalf("Run errs = %v / %v, want nil", errA, errB)
	}
	if len(hA.received) != 0 || len(hB.received) != 0 {
		t.Errorf("received %d/%d files, want 0/0", len(hA.received), len(hB.received))
	}
}
