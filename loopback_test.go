package janus

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// testFile is one entry in a test handler's input or output set.
type testFile struct {
	name string
	data []byte
}

// dualHandler is the combined shape most loopback-style tests use: one
// object implementing both directions' handler interfaces.
type dualHandler interface {
	SendHandler
	RecvHandler
}

// freqOf extracts the FreqHandler side of a combined test handler,
// mirroring the pre-split library behaviour of type-asserting the
// (then-unified) FileHandler.
func freqOf(h any) FreqHandler {
	f, _ := h.(FreqHandler)
	return f
}

// testHandler implements SendHandler + RecvHandler for both sides of a
// loopback session.
type testHandler struct {
	mu sync.Mutex

	// outgoing files: NextFile pops one at a time.
	pending []*FileOffer

	// received files: AcceptFile records into this map.
	received map[string][]byte

	// behaviour knobs.
	skip       map[string]bool // skip these incoming names
	resumeFrom map[string]int64

	completed []FileInfo
	errs      []error
}

func newTestHandler(out []testFile) *testHandler {
	h := &testHandler{
		received:   make(map[string][]byte),
		skip:       make(map[string]bool),
		resumeFrom: make(map[string]int64),
	}
	for _, f := range out {
		h.pending = append(h.pending, &FileOffer{
			Name:    f.name,
			Size:    int64(len(f.data)),
			ModTime: time.Unix(1700000000, 0),
			Mode:    0644,
			Reader:  bytes.NewReader(f.data),
		})
	}
	return h
}

func (h *testHandler) NextFile() *FileOffer {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.pending) == 0 {
		return nil
	}
	o := h.pending[0]
	h.pending = h.pending[1:]
	return o
}

func (h *testHandler) AcceptFile(info FileInfo) (io.WriteCloser, int64, error) {
	h.mu.Lock()
	if h.skip[info.Name] {
		h.mu.Unlock()
		return nil, 0, ErrSkip
	}
	offset := h.resumeFrom[info.Name]
	h.mu.Unlock()
	bw := &bufferWriteCloser{h: h, name: info.Name}
	if offset > 0 {
		h.mu.Lock()
		bw.buf = append(bw.buf, h.received[info.Name][:offset]...)
		h.mu.Unlock()
	}
	return bw, offset, nil
}

func (h *testHandler) FileProgress(_ FileInfo, _ int64) {}

func (h *testHandler) FileCompleted(info FileInfo, _ int64, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.completed = append(h.completed, info)
	h.errs = append(h.errs, err)
}

type bufferWriteCloser struct {
	h     *testHandler
	freqH *freqTestHandler // alternative target — see freq_test.go
	name  string
	buf   []byte
}

func (b *bufferWriteCloser) Write(p []byte) (int, error) {
	b.buf = append(b.buf, p...)
	return len(p), nil
}

func (b *bufferWriteCloser) Close() error {
	if b.h != nil {
		b.h.mu.Lock()
		b.h.received[b.name] = b.buf
		b.h.mu.Unlock()
	}
	if b.freqH != nil {
		b.freqH.mu.Lock()
		b.freqH.received[b.name] = b.buf
		b.freqH.mu.Unlock()
	}
	return nil
}

func runBidirectional(t *testing.T, hA, hB *testHandler, cfgA, cfgB *Config) (errA, errB error) {
	t.Helper()
	connA, connB := net.Pipe()

	if cfgA == nil {
		cfgA = &Config{DisableCRC32: false, Originator: true, BrainDead: 5 * time.Second, Timeout: 500 * time.Millisecond}
	}
	if cfgB == nil {
		cfgB = &Config{DisableCRC32: false, Originator: false, BrainDead: 5 * time.Second, Timeout: 500 * time.Millisecond}
	}

	sa := NewSession(connA, hA, hA, nil, cfgA)
	sb := NewSession(connB, hB, hB, nil, cfgB)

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

// expectCleanShutdown accepts the normal termination errors. ErrPeerHalt
// is what one side typically sees when the other completes first; nil is
// what the initiator sees.
func expectCleanShutdown(t *testing.T, label string, err error) {
	t.Helper()
	switch {
	case err == nil:
	case errors.Is(err, ErrPeerHalt):
	case errors.Is(err, io.EOF):
	case errors.Is(err, io.ErrClosedPipe):
	default:
		t.Errorf("%s: unexpected Run error: %v", label, err)
	}
}

func TestLoopbackSingleFileEachDirection(t *testing.T) {
	hA := newTestHandler([]testFile{{"a.txt", []byte("from A to B")}})
	hB := newTestHandler([]testFile{{"b.txt", []byte("from B to A")}})
	errA, errB := runBidirectional(t, hA, hB, nil, nil)
	expectCleanShutdown(t, "A", errA)
	expectCleanShutdown(t, "B", errB)

	if got := hA.received["b.txt"]; !bytes.Equal(got, []byte("from B to A")) {
		t.Errorf("A received b.txt = %q, want %q", got, "from B to A")
	}
	if got := hB.received["a.txt"]; !bytes.Equal(got, []byte("from A to B")) {
		t.Errorf("B received a.txt = %q, want %q", got, "from A to B")
	}
}

func TestLoopbackAsymmetricBatch(t *testing.T) {
	var aFiles, bFiles []testFile
	for i := 0; i < 5; i++ {
		aFiles = append(aFiles, testFile{
			name: fmt.Sprintf("a%d.bin", i),
			data: randomData(t, 1000+i*100),
		})
	}
	for i := 0; i < 2; i++ {
		bFiles = append(bFiles, testFile{
			name: fmt.Sprintf("b%d.bin", i),
			data: randomData(t, 2000+i*50),
		})
	}

	hA := newTestHandler(aFiles)
	hB := newTestHandler(bFiles)
	errA, errB := runBidirectional(t, hA, hB, nil, nil)
	expectCleanShutdown(t, "A", errA)
	expectCleanShutdown(t, "B", errB)

	for _, f := range aFiles {
		if got := hB.received[f.name]; !bytes.Equal(got, f.data) {
			t.Errorf("B received %s mismatch (got %d bytes, want %d)", f.name, len(got), len(f.data))
		}
	}
	for _, f := range bFiles {
		if got := hA.received[f.name]; !bytes.Equal(got, f.data) {
			t.Errorf("A received %s mismatch (got %d bytes, want %d)", f.name, len(got), len(f.data))
		}
	}
}

func TestLoopbackSkip(t *testing.T) {
	hA := newTestHandler([]testFile{
		{"keep.txt", []byte("keep me")},
		{"skip.txt", []byte("skip me")},
		{"keep2.txt", []byte("keep me too")},
	})
	hB := newTestHandler(nil)
	hB.skip["skip.txt"] = true

	errA, errB := runBidirectional(t, hA, hB, nil, nil)
	expectCleanShutdown(t, "A", errA)
	expectCleanShutdown(t, "B", errB)

	if got := hB.received["keep.txt"]; !bytes.Equal(got, []byte("keep me")) {
		t.Errorf("keep.txt mismatch: %q", got)
	}
	if _, ok := hB.received["skip.txt"]; ok {
		t.Errorf("skip.txt should not be received")
	}
	if got := hB.received["keep2.txt"]; !bytes.Equal(got, []byte("keep me too")) {
		t.Errorf("keep2.txt mismatch: %q", got)
	}

	// On A side, the skipped file should be reported with ErrSkip.
	var sawSkip bool
	hA.mu.Lock()
	for i, info := range hA.completed {
		if info.Name == "skip.txt" && errors.Is(hA.errs[i], ErrSkip) {
			sawSkip = true
		}
	}
	hA.mu.Unlock()
	if !sawSkip {
		t.Errorf("expected FileCompleted(ErrSkip) for skip.txt on A side")
	}
}

func TestLoopbackResume(t *testing.T) {
	full := randomData(t, 4000)
	const resumeAt = 1500

	hA := newTestHandler([]testFile{{"resume.bin", full}})
	hB := newTestHandler(nil)
	hB.resumeFrom["resume.bin"] = resumeAt
	// Pre-seed B's received state so the resume offset matches existing data.
	hB.received["resume.bin"] = full[:resumeAt]

	errA, errB := runBidirectional(t, hA, hB, nil, nil)
	expectCleanShutdown(t, "A", errA)
	expectCleanShutdown(t, "B", errB)

	if got := hB.received["resume.bin"]; !bytes.Equal(got, full) {
		t.Errorf("resume.bin mismatch: got %d bytes, want %d", len(got), len(full))
	}
}

func TestLoopbackEmptyFile(t *testing.T) {
	hA := newTestHandler([]testFile{{"empty.dat", []byte{}}})
	hB := newTestHandler(nil)

	errA, errB := runBidirectional(t, hA, hB, nil, nil)
	expectCleanShutdown(t, "A", errA)
	expectCleanShutdown(t, "B", errB)

	if got, ok := hB.received["empty.dat"]; !ok || len(got) != 0 {
		t.Errorf("empty.dat received = %v, ok=%v", got, ok)
	}
}

func TestLoopbackLargerFile(t *testing.T) {
	// Force at least several BLKPKTs at BufMax.
	data := randomData(t, BufMax*7+123)
	hA := newTestHandler([]testFile{{"big.bin", data}})
	hB := newTestHandler(nil)

	errA, errB := runBidirectional(t, hA, hB, nil, nil)
	expectCleanShutdown(t, "A", errA)
	expectCleanShutdown(t, "B", errB)

	if got := hB.received["big.bin"]; !bytes.Equal(got, data) {
		t.Errorf("big.bin mismatch: got %d bytes, want %d", len(got), len(data))
	}
}

func TestLoopbackCRC32Negotiation(t *testing.T) {
	data := randomData(t, BufMax*2)
	hA := newTestHandler([]testFile{{"crc32.bin", data}})
	hB := newTestHandler(nil)

	cfgA := &Config{DisableCRC32: false, Originator: true, BrainDead: 5 * time.Second}
	cfgB := &Config{DisableCRC32: false, Originator: false, BrainDead: 5 * time.Second}
	errA, errB := runBidirectional(t, hA, hB, cfgA, cfgB)
	expectCleanShutdown(t, "A", errA)
	expectCleanShutdown(t, "B", errB)

	if got := hB.received["crc32.bin"]; !bytes.Equal(got, data) {
		t.Errorf("crc32.bin mismatch: got %d bytes, want %d", len(got), len(data))
	}
}

func TestLoopbackCRC16Only(t *testing.T) {
	data := randomData(t, 5000)
	hA := newTestHandler([]testFile{{"crc16.bin", data}})
	hB := newTestHandler(nil)

	cfgA := &Config{DisableCRC32: true, Originator: true, BrainDead: 5 * time.Second}
	cfgB := &Config{DisableCRC32: true, Originator: false, BrainDead: 5 * time.Second}
	errA, errB := runBidirectional(t, hA, hB, cfgA, cfgB)
	expectCleanShutdown(t, "A", errA)
	expectCleanShutdown(t, "B", errB)

	if got := hB.received["crc16.bin"]; !bytes.Equal(got, data) {
		t.Errorf("crc16.bin mismatch: got %d bytes, want %d", len(got), len(data))
	}
}

func TestLoopbackBothEmptyBatch(t *testing.T) {
	// Both sides have nothing to send. Should still terminate cleanly.
	hA := newTestHandler(nil)
	hB := newTestHandler(nil)

	errA, errB := runBidirectional(t, hA, hB, nil, nil)
	expectCleanShutdown(t, "A", errA)
	expectCleanShutdown(t, "B", errB)
}

func TestSanitizeFilename(t *testing.T) {
	cases := []struct{ in, want string }{
		{"file.txt", "file.txt"},
		{"../etc/passwd", "passwd"},
		{"/abs/path", "path"},
		{"a/b/c", "c"},
		{"", "_"},
		{".", "_"},
		{"..", "_"},
		{"a\x00b", "a_b"},
		{"..\\windows\\system32", "system32"},
		{".bashrc", ".bashrc"},
	}
	for _, c := range cases {
		if got := SanitizeFilename(c.in); got != c.want {
			t.Errorf("SanitizeFilename(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestCRC32EnabledByDefault(t *testing.T) {
	// Passing nil Config OR &Config{} should both leave CRC-32
	// advertised — DisableCRC32's zero value means "enabled".
	for _, cfg := range []*Config{nil, {}} {
		c := cfg
		if c == nil {
			c = &Config{}
		}
		c = c.defaults()
		if c.localCaps()&JCAP_CRC32 == 0 {
			t.Errorf("localCaps for %+v missing JCAP_CRC32", cfg)
		}
	}
}

func TestDisableCRC32(t *testing.T) {
	data := randomData(t, 500)
	hA := newTestHandler([]testFile{{"x.bin", data}})
	hB := newTestHandler(nil)
	cfg := &Config{DisableCRC32: true, BrainDead: 5 * time.Second}
	errA, errB := runBidirectional(t, hA, hB, cfg, cfg)
	expectCleanShutdown(t, "A", errA)
	expectCleanShutdown(t, "B", errB)
	if got := hB.received["x.bin"]; !bytes.Equal(got, data) {
		t.Errorf("x.bin mismatch with CRC-32 disabled")
	}
}

// brokenAfter wraps a net.Pipe end and forces Read to return an error after
// the underlying pipe has delivered at least breakAfter bytes — used to
// simulate a transport that dies mid-transfer.
type brokenAfter struct {
	net.Conn
	mu          sync.Mutex
	breakAfter  int
	bytesRead   int
	failed      bool
}

func (b *brokenAfter) Read(p []byte) (int, error) {
	b.mu.Lock()
	if b.failed {
		b.mu.Unlock()
		return 0, io.ErrUnexpectedEOF
	}
	b.mu.Unlock()
	n, err := b.Conn.Read(p)
	b.mu.Lock()
	b.bytesRead += n
	if b.bytesRead >= b.breakAfter && !b.failed {
		b.failed = true
	}
	b.mu.Unlock()
	if err != nil {
		return n, err
	}
	return n, nil
}

func TestWorkerErrorAbortsSession(t *testing.T) {
	// Side A is given a large file. Side B's transport is configured to
	// die mid-stream — A's TX should observe the broken pipe, record an
	// error, and trigger abort instead of leaving Run blocked on
	// ctx.Done.
	connA, connB := net.Pipe()
	wrapped := &brokenAfter{Conn: connB, breakAfter: 200}

	data := make([]byte, BufMax*4)
	for i := range data {
		data[i] = byte(i)
	}
	hA := newTestHandler([]testFile{{"big.bin", data}})
	hB := newTestHandler(nil)

	sa := NewSession(connA, hA, hA, nil, &Config{BrainDead: 30 * time.Second})
	sb := NewSession(wrapped, hB, hB, nil, &Config{BrainDead: 30 * time.Second})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var errA, errB error
	var wg sync.WaitGroup
	wg.Add(2)
	start := time.Now()
	go func() { defer wg.Done(); errA = sa.Run(ctx) }()
	go func() { defer wg.Done(); errB = sb.Run(ctx) }()
	wg.Wait()
	elapsed := time.Since(start)

	if elapsed > 4*time.Second {
		t.Errorf("session took %v to abort — worker error did not propagate", elapsed)
	}
	if errA == nil && errB == nil {
		t.Errorf("expected at least one side to surface a transport error, both nil")
	}
}

// droppingTransport wraps a net.Conn and silently drops outgoing frames
// matching a per-type policy. Used to simulate control-packet loss so the
// retransmit / duplicate-handling / retry-exhaustion code paths get
// exercised.
type droppingTransport struct {
	net.Conn
	mu sync.Mutex
	// dropTypeOnce drops at most one frame of this type, then forwards.
	dropTypeOnce byte
	// dropAllOfType drops every frame of this type (no upper bound).
	dropAllOfType byte
	dropped       bool // set once dropTypeOnce has fired
	droppedCount  int  // total frames dropped (both modes)
}

func (d *droppingTransport) Write(p []byte) (int, error) {
	t := frameType(p)
	d.mu.Lock()
	var shouldDrop bool
	if !d.dropped && d.dropTypeOnce != 0 && t == d.dropTypeOnce {
		d.dropped = true
		shouldDrop = true
	} else if d.dropAllOfType != 0 && t == d.dropAllOfType {
		shouldDrop = true
	}
	if shouldDrop {
		d.droppedCount++
	}
	d.mu.Unlock()
	if shouldDrop {
		return len(p), nil
	}
	return d.Conn.Write(p)
}

// frameType extracts the packet type byte from one full encoded frame.
// Returns 0 if the bytes don't look like a single janus frame.
// (The transport writer flushes one packet per Write, so this works.)
func frameType(frame []byte) byte {
	if len(frame) < 5 {
		return 0
	}
	if frame[0] != DLE || (frame[1] != markerStart16 && frame[1] != markerStart32) {
		return 0
	}
	// Walk the body, unescaping, until we hit the DLE 0x22 end marker.
	// The most recent unescaped byte at that point is the type byte.
	var last byte
	for i := 2; i < len(frame); {
		b := frame[i]
		if b == DLE {
			if i+1 >= len(frame) {
				return 0
			}
			next := frame[i+1]
			if next == markerEnd {
				return last
			}
			last = next ^ 0x40
			i += 2
			continue
		}
		last = b
		i++
	}
	return 0
}

func TestLoopbackDuplicateFnameAfterLostFnack(t *testing.T) {
	// Regression: TX retransmits FNAMEPKT after FNACK timeout; the
	// receiver, already in RRCVBLK, must answer with FNACK(rxpos) and
	// keep the in-flight file alive — qico janus.c:255-305. The earlier
	// implementation tore the writer down with io.ErrUnexpectedEOF.
	connA, connB := net.Pipe()
	droppedB := &droppingTransport{Conn: connB, dropTypeOnce: packetFNACK}

	data := randomData(t, 2000)
	hA := newTestHandler([]testFile{{"resilient.bin", data}})
	hB := newTestHandler(nil)

	// Short Timeout so the retransmit fires quickly without dragging
	// the test out.
	cfg := &Config{
		Timeout:   200 * time.Millisecond,
		BrainDead: 15 * time.Second,
	}

	sa := NewSession(connA, hA, hA, nil, cfg)
	sb := NewSession(droppedB, hB, hB, nil, cfg)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	var errA, errB error
	wg.Add(2)
	go func() { defer wg.Done(); errA = sa.Run(ctx) }()
	go func() { defer wg.Done(); errB = sb.Run(ctx) }()
	wg.Wait()

	expectCleanShutdown(t, "A", errA)
	expectCleanShutdown(t, "B", errB)

	if !droppedB.dropped {
		t.Errorf("expected first FNACK to be dropped; test didn't exercise the retransmit path")
	}
	if got := hB.received["resilient.bin"]; !bytes.Equal(got, data) {
		t.Errorf("file mismatch after FNACK loss: got %d bytes, want %d", len(got), len(data))
	}

	// FileCompleted on B should NOT carry io.ErrUnexpectedEOF for the
	// resilient file. Verify the success path was taken.
	hB.mu.Lock()
	defer hB.mu.Unlock()
	for i, info := range hB.completed {
		if info.Name != "resilient.bin" {
			continue
		}
		if hB.errs[i] != nil {
			t.Errorf("resilient.bin completed with error %v, want nil", hB.errs[i])
		}
	}
}

func TestLoopbackMaxRetriesAbortsSession(t *testing.T) {
	// Regression: when TX exhausts MaxRetries on FNACK, the session must
	// abort — not move on to the next file. Otherwise the next FNAMEPKT
	// arrives at a peer still in RRCVBLK; the duplicate-FNAME handler
	// (rx.go:229) echoes FNACK(old offset) and subsequent blocks of the
	// NEW file would be written into the OLD writer.
	connA, connB := net.Pipe()
	// Drop *every* FNACK from B so A's TX can never make progress.
	droppedB := &droppingTransport{Conn: connB, dropAllOfType: packetFNACK}

	files := []testFile{
		{"first.bin", randomData(t, 200)},
		{"second.bin", randomData(t, 200)},
	}
	hA := newTestHandler(files)
	hB := newTestHandler(nil)

	// Short timeout, low retry budget — fail fast.
	cfg := &Config{
		Timeout:    50 * time.Millisecond,
		MaxRetries: 2,
		BrainDead:  15 * time.Second,
	}

	sa := NewSession(connA, hA, hA, nil, cfg)
	sb := NewSession(droppedB, hB, hB, nil, cfg)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	var errA, errB error
	wg.Add(2)
	go func() { defer wg.Done(); errA = sa.Run(ctx) }()
	go func() { defer wg.Done(); errB = sb.Run(ctx) }()
	wg.Wait()

	if !errors.Is(errA, ErrMaxRetries) {
		t.Errorf("A: want ErrMaxRetries, got %v", errA)
	}
	// B should also exit (transport closed or peer halted) — anything
	// in the expected-shutdown set is fine.
	expectCleanShutdown(t, "B", errB)

	// Either zero or one file partial — but never both, and never any
	// file appearing fully and correctly in B's received set, because
	// FNACK is jammed.
	if _, ok := hB.received["second.bin"]; ok {
		t.Errorf("second.bin must not be received once FNACK is jammed")
	}

	// On A side, exactly the FIRST file should be reported failed with
	// ErrMaxRetries. The SECOND file must NOT be reported completed —
	// the session aborted before TX could move on (the corruption path
	// the reviewer flagged).
	hA.mu.Lock()
	defer hA.mu.Unlock()
	if len(hA.completed) != 1 {
		t.Errorf("A: completed callbacks = %d, want 1", len(hA.completed))
	} else {
		if hA.completed[0].Name != "first.bin" {
			t.Errorf("A: first completion was %q, want first.bin", hA.completed[0].Name)
		}
		if !errors.Is(hA.errs[0], ErrMaxRetries) {
			t.Errorf("A: first.bin completion err = %v, want ErrMaxRetries", hA.errs[0])
		}
	}
}

func TestEffectiveBaudClampedBelow300(t *testing.T) {
	cases := []struct {
		baud      int
		wantBlock int
	}{
		{0, BufMax},        // unset → fast-link default
		{150, 128},         // clamped to 300 → 128
		{300, 128},         // 1 * 128
		{2400, 1024},       // 8 * 128
		{4800, 2048},       // 16 * 128, capped at BufMax
		{1_000_000, BufMax},
	}
	for _, c := range cases {
		cfg := (&Config{EffectiveBaud: c.baud}).defaults()
		s := &Session{config: cfg}
		tx := newTxWorker(s)
		if tx.blklen != c.wantBlock {
			t.Errorf("EffectiveBaud=%d blklen=%d, want %d", c.baud, tx.blklen, c.wantBlock)
		}
	}
}

func TestErrTransportNotClosable(t *testing.T) {
	// io.Pipe halves implement io.ReadWriteCloser, but using a manually
	// composed io.ReadWriter that does NOT implement Closer and with no
	// Config.Closer must fail at Run startup.
	pr, pw := io.Pipe()
	defer pr.Close()
	defer pw.Close()

	transport := struct {
		io.Reader
		io.Writer
	}{Reader: pr, Writer: pw}

	h := newTestHandler(nil)
	sess := NewSession(transport, h, h, nil, &Config{})
	err := sess.Run(context.Background())
	if !errors.Is(err, ErrTransportNotClosable) {
		t.Errorf("err = %v, want ErrTransportNotClosable", err)
	}
}

func randomData(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}
