package janus

import (
	"bufio"
	"errors"
	"fmt"
	"io"
)

// Sentinel values returned by transportReader.readRaw to flag framing
// markers (DLE-prefixed bytes that aren't escaped data).
const (
	rawByteMask  = 0xFF
	tokStartFlag = 0x100
	tokStart16   = 0x101
	tokStart32   = 0x102
	tokEnd       = 0x103
)

// transportReader streams bytes off the transport, decodes packets, and
// emits them via readPacket. It tracks garbage bytes (anything between a
// packet end and the next valid start marker) for diagnostics, mirroring
// go-zmodem's policy.
type transportReader struct {
	r            *bufio.Reader
	garbageBytes int
	// maxBody is the largest body (payload + type) the reader will accept
	// before declaring a framing error.
	maxBody int
}

func newTransportReader(r io.Reader) *transportReader {
	return &transportReader{
		r:       bufio.NewReaderSize(r, 8192),
		maxBody: maxPayloadSize + 1, // payload + type byte
	}
}

// readPacket blocks until one complete, CRC-valid packet has been read off
// the transport, or an error occurs. Bytes before the start marker are
// counted as garbage but otherwise ignored (qico does the same — `sline("Bad
// packet or CRC error")` is purely diagnostic). Bad-CRC packets are surfaced
// as errBadCRC so the state machine can decide whether to RPOS, count them,
// or ignore.
func (r *transportReader) readPacket() (packet, error) {
	// Phase 1: find a start marker. Anything else is garbage.
	var kind frameKind
	for {
		tok, err := r.readToken()
		if err != nil {
			return packet{}, err
		}
		switch tok {
		case tokStart16:
			kind = frame16
		case tokStart32:
			kind = frame32
		case tokEnd:
			// Stray end marker — garbage.
			r.garbageBytes++
			continue
		default:
			// Data byte before any start marker is garbage.
			r.garbageBytes++
			continue
		}
		break
	}

	// Phase 2: collect body bytes (payload + type) until end marker or
	// premature start marker.
	body := make([]byte, 0, 256)
	for {
		tok, err := r.readToken()
		if err != nil {
			return packet{}, err
		}
		switch tok {
		case tokEnd:
			goto haveBody
		case tokStart16, tokStart32:
			return packet{}, errUnexpectedStart
		default:
			if len(body) >= r.maxBody {
				return packet{}, errPayloadOverflow
			}
			body = append(body, byte(tok))
		}
	}

haveBody:
	if len(body) == 0 {
		return packet{}, errEmptyBody
	}

	// Phase 3: read the CRC bytes (DLE-escaped on the wire, MSB first).
	crcLen := 2
	if kind == frame32 {
		crcLen = 4
	}
	crcBytes := make([]byte, crcLen)
	for i := 0; i < crcLen; i++ {
		tok, err := r.readToken()
		if err != nil {
			return packet{}, err
		}
		if tok&tokStartFlag != 0 {
			return packet{}, fmt.Errorf("janus: framing marker inside CRC bytes")
		}
		crcBytes[i] = byte(tok)
	}

	if err := validateCRC(body, crcBytes, kind); err != nil {
		return packet{}, err
	}

	// Last body byte is the packet type. Everything before it is payload.
	typ := body[len(body)-1]
	payload := body[:len(body)-1]
	return packet{typ: typ, payload: payload, kind: kind}, nil
}

// readToken returns either a data byte (0..0xFF) or one of the tokStart16 /
// tokStart32 / tokEnd marker sentinels. EOF or other transport error is
// propagated as a Go error.
func (r *transportReader) readToken() (int, error) {
	b, err := r.r.ReadByte()
	if err != nil {
		return 0, err
	}
	if b != DLE {
		return int(b), nil
	}
	b2, err := r.r.ReadByte()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return 0, io.ErrUnexpectedEOF
		}
		return 0, err
	}
	switch b2 {
	case markerStart16:
		return tokStart16, nil
	case markerStart32:
		return tokStart32, nil
	case markerEnd:
		return tokEnd, nil
	default:
		// All other DLE-prefixed bytes are escape sequences; recover the
		// original byte by XOR 0x40. qico's rcvbyte does the same — it
		// doesn't validate the escape against a known set.
		return int(b2 ^ 0x40), nil
	}
}
