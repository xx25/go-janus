package janus

import (
	"bufio"
	"io"
	"sync"
)

// transportWriter is the shared, mutex-protected writer used by both the TX
// and RX state machines (RX writes RPOSPKT / FNACKPKT / EOFACKPKT / HALT
// while TX writes the file flow). The mutex guarantees that frames never
// interleave on the wire AND that lastByte stays consistent across
// concurrent writers.
//
// lastByte persists across packets so the CR-after-'@' escape rule works
// even when the '@' lands at the end of one packet's payload and the CR is
// in the next packet's payload. qico's `txlastc` is a global with the same
// lifetime — see janus.c:564.
type transportWriter struct {
	mu       sync.Mutex
	w        *bufio.Writer
	lastByte byte
}

func newTransportWriter(w io.Writer) *transportWriter {
	return &transportWriter{w: bufio.NewWriterSize(w, 8192)}
}

// writePacket encodes the given packet and pushes it onto the transport,
// flushing the underlying buffer so the peer sees it promptly. Returns the
// first write or flush error.
func (w *transportWriter) writePacket(typ byte, payload []byte, kind frameKind) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	frame, lastByte, err := encodeFrame(payload, typ, kind, w.lastByte)
	if err != nil {
		return err
	}
	if _, err := w.w.Write(frame); err != nil {
		return err
	}
	w.lastByte = lastByte
	return w.w.Flush()
}
