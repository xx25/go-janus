# janus

Pure Go implementation of the JANUS bidirectional file transfer protocol.

This is a library package — there is no CLI. Users import the `janus` package and provide a `FileHandler` interface implementation to drive simultaneous send-and-receive file transfers over any `io.ReadWriter` transport that is also closable (TCP sockets, serial ports, PTYs, etc.).

JANUS was originally written by Rick Huebner at Bit Bucket Software for Opus Janus (1988) and BinkleyTerm 0.31 (1989). This implementation follows the qico reference (2005), with selected behavioural enhancements from BinkleyTerm/Ravel.

## Features

- Full-duplex bidirectional file transfer (send and receive simultaneously)
- CRC-16 (default) and CRC-32 with capability negotiation via `JCAP_CRC32`
- Adaptive block sizing with Janus overdrive (up to 2048 bytes)
- Resume (crash recovery) via FNACKPKT offset, up to the Janus wire limit (`0x7FFFFFFE`)
- File requests (FREQ) — fully implemented via the optional `FreqHandler` interface, advertised via `JCAP_FREQ`
- DLE-escape transport encoding (XON/XOFF safe, CR-after-`@` Telenet-safe)
- Answerer-side TX inhibit after 5 consecutive RPOS to break full-duplex livelock on noisy links
- Interoperable with qico, BinkleyTerm XE, and Ravel

## Install

```
go get github.com/xx25/go-janus
```

## Usage

JANUS is fully bidirectional. A single `Session.Run` call drives both transmit and receive concurrently. Both peers use the same API; the only difference is `Config.Originator` — set `true` on the side that initiated the connection.

### Bidirectional session

```go
package main

import (
	"context"
	"io"
	"log"
	"net"
	"os"

	"github.com/xx25/go-janus"
)

// handler implements janus.FileHandler for both directions.
type handler struct {
	files []*janus.FileOffer
	idx   int
}

func (h *handler) NextFile() *janus.FileOffer {
	if h.idx >= len(h.files) {
		return nil
	}
	f := h.files[h.idx]
	h.idx++
	return f
}

func (h *handler) AcceptFile(info janus.FileInfo) (io.WriteCloser, int64, error) {
	// IMPORTANT: always sanitize the filename to prevent path traversal.
	safeName := janus.SanitizeFilename(info.Name)

	f, err := os.Create(safeName)
	if err != nil {
		return nil, 0, err
	}
	return f, 0, nil // offset 0 = receive from start
}

func (h *handler) FileProgress(info janus.FileInfo, bytesTransferred int64) {
	log.Printf("%s: %d / %d bytes", info.Name, bytesTransferred, info.Size)
}

func (h *handler) FileCompleted(info janus.FileInfo, bytesTransferred int64, err error) {
	if err != nil {
		log.Printf("failed %s: %v", info.Name, err)
	} else {
		log.Printf("done %s: %d bytes", info.Name, bytesTransferred)
	}
}

func main() {
	conn, err := net.Dial("tcp", "remote.example:24554")
	if err != nil {
		log.Fatal(err)
	}

	f, err := os.Open("document.txt")
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()

	fi, _ := f.Stat()

	h := &handler{
		files: []*janus.FileOffer{{
			Name:    fi.Name(),
			Size:    fi.Size(),
			ModTime: fi.ModTime(),
			Reader:  f, // io.ReadSeeker enables resume on the sending side
		}},
	}

	sess := janus.NewSession(conn, h, &janus.Config{
		Originator: true, // we initiated the connection
	})

	if err := sess.Run(context.Background()); err != nil {
		log.Fatal(err)
	}
}
```

The answerer side is identical except `Originator: false` and `net.Listen`/`Accept` instead of `Dial`.

### Skipping files

Return `janus.ErrSkip` from `AcceptFile` to refuse an incoming file. The library sends `FNACKPKT(-1)` on the wire and the peer advances to the next file.

```go
func (h *handler) AcceptFile(info janus.FileInfo) (io.WriteCloser, int64, error) {
	if info.Size > 50*1024*1024 {
		return nil, 0, janus.ErrSkip
	}
	// ...
}
```

### Resuming transfers

Return a non-zero offset from `AcceptFile` to resume a partially received file. The sender's `FileOffer.Reader` must implement `io.ReadSeeker` for the matching send-side resume to work.

```go
func (h *handler) AcceptFile(info janus.FileInfo) (io.WriteCloser, int64, error) {
	safeName := janus.SanitizeFilename(info.Name)

	fi, err := os.Stat(safeName)
	if err == nil && fi.Size() > 0 {
		// Resume: open for append, start at existing size
		f, err := os.OpenFile(safeName, os.O_WRONLY|os.O_APPEND, 0644)
		if err != nil {
			return nil, 0, err
		}
		return f, fi.Size(), nil
	}

	f, err := os.Create(safeName)
	if err != nil {
		return nil, 0, err
	}
	return f, 0, nil
}
```

Resume offsets must lie in `[0, 0x7FFFFFFE]` (Janus wire format limitation — the sender's resume check is signed 32-bit). Values outside this range are rejected with `janus.ErrResumeOutOfRange`.

## Configuration

`Config` controls session behavior:

| Field             | Default                | Description                                                       |
|-------------------|------------------------|-------------------------------------------------------------------|
| `Originator`      | false                  | True on the side that initiated the connection                    |
| `EffectiveBaud`   | 0                      | Link speed for timer/blocksize formulas; 0 = fast link            |
| `MaxBlockSize`    | 2048                   | Maximum data block (`BUFMAX`)                                     |
| `MinBlockSize`    | 128                    | Minimum block after RPOS backoff                                  |
| `DisableCRC32`    | false (CRC-32 on)      | Opt out of `JCAP_CRC32` advertisement (CRC-32 is on by default)   |
| `SupportFreq`     | false                  | Advertise `JCAP_FREQ` and enable the `FreqHandler` interface (see *File requests* below) |
| `Timeout`         | `max(10s, 40960/baud)` | TX retransmit timer for FNAMEPKT / last BLKPKT ack waits          |
| `BrainDead`       | 120s                   | Inactivity watchdog (hard abort)                                  |
| `MaxRetries`      | 10                     | Consecutive TX retransmits before failing a file with `ErrMaxRetries` |
| `MaxFileSize`     | `0x7FFFFFFE`           | Maximum file size on wire (~2 GiB)                                |
| `Closer`          | nil                    | Optional `io.Closer` used to unblock the reader on shutdown       |

Pass `nil` for `Config` to use defaults.

### Transport ownership

The transport must be closable: it must implement `io.Closer`, or you must supply `Config.Closer`. If neither is available, `Run` returns `janus.ErrTransportNotClosable` at startup without touching the transport.

Once `Run` enters its main loop, the session takes ownership of the transport for the rest of `Run` and closes it on return. The transport must not be reused for a subsequent session — construct a new one.

### Sentinel errors

| Error                            | Source                                        |
|----------------------------------|-----------------------------------------------|
| `ErrSkip`                        | Handler → library: refuse one incoming file   |
| `ErrTransportNotClosable`        | `Run` startup: no closer reachable            |
| `ErrFileTooLarge`                | `FileCompleted`: outgoing offer > MaxFileSize |
| `ErrResumeOutOfRange`            | `FileCompleted`: resume offset out of range   |
| `ErrHandlerContract`             | `FileCompleted`: handler returned `(nil, _, nil)` |
| `ErrFreqHandlerRequired`         | `Run` startup: `Config.SupportFreq=true` but the handler does not implement `FreqHandler` |
| `ErrMaxRetries`                  | `FileCompleted` or `Run`: retransmit budget exhausted |

### File requests (FREQ)

To originate file requests or serve incoming ones, set `Config.SupportFreq=true` and implement `FreqHandler` in addition to `FileHandler`. The library queries `NextRequest()` to obtain the next filename to ask the peer for, calls `ResolveRequest(name)` when the peer sends `FREQPKT`, and fires `RequestDenied(name)` when the peer responds with `FREQNAKPKT`. A successful response arrives as ordinary `AcceptFile` invocations — the protocol carries no wire-level marker to correlate which incoming file satisfies which request, so peer-side renames (e.g. `FILES` → `files.bbs`) are normal.

```go
type FreqHandler interface {
    NextRequest() string
    ResolveRequest(name string) []*FileOffer
    RequestDenied(name string)
}
```

If `SupportFreq=true` but the handler does not also implement `FreqHandler`, `Run` returns `ErrFreqHandlerRequired` at startup.

## Security

- **Path traversal**: incoming filenames may contain `../`. The library does **not** sanitize automatically. Use `janus.SanitizeFilename()` in your `AcceptFile` implementation.
- **File size limits**: `Config.MaxFileSize` defaults to the maximum safe Janus wire offset (`0x7FFFFFFE`, ~2 GiB) and rejects larger offers before they reach the wire.
- **Resume offset limits**: resume offsets outside `[0, 0x7FFFFFFE]` are rejected as `ErrResumeOutOfRange`; the library sends `FNACKPKT(-1)` so the peer advances cleanly.

## License

See [LICENSE](LICENSE) for details.
