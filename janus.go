// Package janus is a pure-Go implementation of the JANUS bidirectional file
// transfer protocol. See SPEC.md for the wire-format details.
package janus

import (
	"errors"
	"io"
	"path/filepath"
	"strings"
	"time"
)

// Public sentinel errors. See PLAN.md "Public sentinels".
var (
	// ErrSkip is returned by FileHandler.AcceptFile to refuse a single
	// incoming file. The library answers FNACKPKT(-1) on the wire; the
	// batch continues with the next FNAMEPKT.
	ErrSkip = errors.New("janus: skip file")

	// ErrTransportNotClosable is returned by Session.Run when neither the
	// transport implements io.Closer nor Config.Closer is supplied.
	// Returned before any goroutine is spawned and before the transport
	// is touched, so the caller still owns the transport.
	ErrTransportNotClosable = errors.New("janus: transport is not closable")

	// ErrFileTooLarge is delivered to FileHandler.FileCompleted when a
	// FileOffer.Size exceeds Config.MaxFileSize (default 0x7FFFFFFE).
	// The file is never sent on the wire.
	ErrFileTooLarge = errors.New("janus: file size exceeds 0x7FFFFFFE")

	// ErrResumeOutOfRange is delivered to FileHandler.FileCompleted when
	// AcceptFile returns a resume offset outside [0, 0x7FFFFFFE]. The
	// library answers FNACKPKT(-1) on the wire; the batch continues.
	ErrResumeOutOfRange = errors.New("janus: resume offset outside [0, 0x7FFFFFFE]")

	// ErrHandlerContract is delivered to FileHandler.FileCompleted when
	// AcceptFile returns (nil, _, nil) — a handler must return either a
	// non-nil io.WriteCloser or a non-nil error. The library answers
	// FNACKPKT(-1) on the wire; the batch continues.
	ErrHandlerContract = errors.New("janus: handler returned nil writer with nil error")

	// ErrBrainDead is returned by Run when the brain_dead watchdog
	// expires (no protocol forward progress for Config.BrainDead).
	ErrBrainDead = errors.New("janus: brain_dead timeout (no progress)")

	// ErrSessionAborted is returned by Run after Abort.
	ErrSessionAborted = errors.New("janus: session aborted")

	// ErrPeerHalt is the sentinel for peer-initiated HALTPKT. The
	// library no longer records it automatically (peer-initiated HALT
	// is the normal shutdown path), but it remains exposed for callers
	// that wish to surface the cause themselves via the Session API.
	ErrPeerHalt = errors.New("janus: peer halted")

	// ErrMaxRetries is delivered to FileHandler.FileCompleted when a
	// TX-side retransmission of FNAMEPKT or BLKPKT exceeds
	// Config.MaxRetries with no acknowledgement.
	ErrMaxRetries = errors.New("janus: retransmit limit exceeded")

	// ErrFreqHandlerRequired is returned by Session.Run at startup when
	// Config.SupportFreq is true but the supplied FileHandler does not
	// also implement FreqHandler. Advertising JCAP_FREQ without a way
	// to satisfy or originate requests is a configuration error.
	ErrFreqHandlerRequired = errors.New("janus: Config.SupportFreq=true requires the FileHandler to implement FreqHandler")
)

// FileOffer describes one file the sender wants to push to the peer.
// Reader provides the file data. If Reader also implements io.ReadSeeker,
// the library can honour a non-zero resume offset returned by the peer's
// AcceptFile; otherwise a non-zero resume causes the file to be skipped.
type FileOffer struct {
	Name    string
	Size    int64
	ModTime time.Time
	Mode    uint32
	Reader  io.Reader
}

// FileInfo describes an incoming file (parsed from FNAMEPKT).
type FileInfo struct {
	Name    string
	Size    int64
	ModTime time.Time
	Mode    uint32
}

// FileHandler is the application callback interface. The same handler is
// used by both halves of a bidirectional session.
type FileHandler interface {
	// NextFile returns the next file to send, or nil when the local TX
	// batch is finished. It will be called repeatedly until it returns
	// nil — at that point the library emits an end-of-batch FNAMEPKT.
	NextFile() *FileOffer

	// AcceptFile is invoked for every incoming file. The handler returns
	//   (writer, offset, nil)         -- accept, resume at offset
	//   (nil,    0,      ErrSkip)     -- refuse this one file
	//   (_,      _,      err)         -- refuse with a custom error
	//
	// On any non-nil error (including ErrSkip) the library answers
	// FNACKPKT(-1) on the wire; the batch continues. Custom errors are
	// surfaced verbatim via FileCompleted.
	//
	// SECURITY: incoming filenames are untrusted. Call SanitizeFilename
	// before using info.Name as a path component.
	AcceptFile(info FileInfo) (io.WriteCloser, int64, error)

	// FileProgress is called periodically during transfer with the
	// current byte count. The library makes no guarantee about cadence.
	FileProgress(info FileInfo, bytesTransferred int64)

	// FileCompleted is invoked exactly once per file (in either
	// direction) when the transfer ends. err is nil on success.
	FileCompleted(info FileInfo, bytesTransferred int64, err error)
}

// FreqHandler is the optional extension of FileHandler that enables
// FREQPKT (file-request) support. A FileHandler that also implements
// FreqHandler will be queried for outgoing requests and asked to resolve
// incoming ones. Session.Run returns ErrFreqHandlerRequired when
// Config.SupportFreq is true but the supplied FileHandler does not also
// implement FreqHandler.
type FreqHandler interface {
	// NextRequest returns the next filename the local side wants to
	// request from the peer, or "" when no more requests are pending.
	// The call is destructive — the library treats each non-empty return
	// value as one request attempt and will not call NextRequest again
	// until that attempt has resolved (peer sent a non-EOB FNAMEPKT in
	// response) or been denied (peer sent FREQNAKPKT). FREQPKT
	// retransmits caused by peer EOB retransmits are handled internally
	// and do NOT trigger additional NextRequest calls.
	NextRequest() string

	// ResolveRequest is called when the peer sends FREQPKT. Return zero
	// or more FileOffers to satisfy the request; the library will
	// transmit each as a regular file in the local TX batch. Returning
	// a nil or empty slice causes the library to NAK with FREQNAKPKT.
	// The name argument is the peer's raw request string — wildcard or
	// magic-alias resolution is the handler's concern.
	ResolveRequest(name string) []*FileOffer

	// RequestDenied is fired when the peer responds to our outgoing
	// request with FREQNAKPKT. There is no positive-ack callback:
	// successful responses arrive as ordinary AcceptFile invocations,
	// and the protocol provides no wire-level way to correlate which
	// incoming file (or files) satisfy which request.
	RequestDenied(name string)
}

// Config controls Session behaviour. nil is acceptable and selects defaults.
type Config struct {
	// Originator is true on the side that initiated the connection. Used
	// as a tiebreaker for the 5-consecutive-RPOS TX inhibit (BinkleyTerm
	// behaviour layered on top of qico's wire spec — SPEC §14.3).
	Originator bool

	// EffectiveBaud feeds the timer/blocksize defaults. 0 means "treat
	// as a fast link" — use BUFMAX and the 10 s timeout floor.
	EffectiveBaud int

	// MaxBlockSize caps the per-block payload. Default BufMax (2048).
	MaxBlockSize int

	// MinBlockSize is the floor after RPOS backoff. Default 128 (qico
	// value).
	MinBlockSize int

	// DisableCRC32 opts out of advertising JCAP_CRC32. CRC-32 is enabled
	// by default — set this true to fall back to CRC-16 for non-FNAMEPKT
	// frames (useful for testing or for talking to a peer that mis-handles
	// CRC-32 negotiation).
	DisableCRC32 bool

	// SupportFreq advertises JCAP_FREQ. Default false — FREQ is
	// recognised on the wire but not driven from the library in v1.
	SupportFreq bool

	// Timeout governs TX ack waits. Default max(10s, 40960/baud).
	Timeout time.Duration

	// BrainDead is the no-progress watchdog. Default 120s. Resets only
	// on TX successful XSENDBLK or RX good BLKPKT at the expected
	// offset (qico janus.c:166, 228).
	BrainDead time.Duration

	// MaxRetries caps consecutive TX retransmits (FNAMEPKT after a lost
	// FNACK, or the last BLKPKT after a lost EOFACK) before the file
	// is failed with ErrMaxRetries and the session aborts. Default 10.
	MaxRetries int

	// MaxFileSize is the largest file the library is willing to send.
	// Default SafeMaxOffset (0x7FFFFFFE). Larger offers are skipped at
	// TX-time with ErrFileTooLarge.
	MaxFileSize int64

	// Closer, if non-nil, is closed during Run shutdown to unblock the
	// reader goroutine on transports whose Read cannot otherwise be
	// interrupted. If nil, the library type-asserts the transport for
	// io.Closer; if neither is reachable, Run returns
	// ErrTransportNotClosable at startup.
	Closer io.Closer
}

func (c *Config) defaults() *Config {
	if c == nil {
		c = &Config{}
	}
	if c.MaxBlockSize <= 0 || c.MaxBlockSize > BufMax {
		c.MaxBlockSize = defaultMaxBlockSize
	}
	if c.MinBlockSize <= 0 {
		c.MinBlockSize = defaultMinBlockSize
	}
	if c.MaxRetries <= 0 {
		c.MaxRetries = defaultMaxRetries
	}
	if c.MaxFileSize <= 0 || c.MaxFileSize > SafeMaxOffset {
		c.MaxFileSize = SafeMaxOffset
	}
	if c.BrainDead <= 0 {
		c.BrainDead = defaultBrainDead
	}
	if c.Timeout <= 0 {
		t := defaultTimeout
		if c.EffectiveBaud > 0 {
			calc := time.Duration(40960/c.EffectiveBaud) * time.Second
			if calc > t {
				t = calc
			}
		}
		c.Timeout = t
	}
	return c
}

// localCaps returns the capability byte this session will advertise in its
// outgoing FNAMEPKTs.
func (c *Config) localCaps() byte {
	var caps byte
	if !c.DisableCRC32 {
		caps |= JCAP_CRC32
	}
	if c.SupportFreq {
		caps |= JCAP_FREQ
	}
	return caps
}

// SanitizeFilename strips path components from a peer-provided filename so it
// is safe to pass to os.Create or os.OpenFile in the current working
// directory. Behaviour:
//
//   - filepath.Base on the raw name (strips any directory path)
//   - leading dots and slashes are removed
//   - if the result is "" or "." or "..", returns "_"
//   - NUL bytes and path separators inside the base are replaced with "_"
//
// This is intentionally aggressive — applications that need richer
// destination-path policy should ignore this helper and implement their own.
func SanitizeFilename(name string) string {
	// Normalise Windows-style separators so filepath.Base on Linux
	// also strips them.
	name = strings.ReplaceAll(name, "\\", "/")
	name = filepath.Base(name)
	name = strings.ReplaceAll(name, "\x00", "_")
	if name == "" || name == "." || name == ".." {
		return "_"
	}
	return name
}
