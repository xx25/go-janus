package janus

import (
	"errors"
	"fmt"
)

// Errors raised by the framing layer.
var (
	errBadCRC          = errors.New("janus: CRC mismatch")
	errPayloadOverflow = errors.New("janus: payload exceeds maxPayloadSize")
	errEmptyBody       = errors.New("janus: packet body is empty (missing type byte)")
	errBadEscape       = errors.New("janus: invalid DLE escape sequence")
	errUnexpectedStart = errors.New("janus: unexpected start marker mid-packet")
)

// frameKind selects between CRC-16 and CRC-32 wire encoding.
type frameKind int

const (
	frame16 frameKind = iota
	frame32
)

// encodeFrame serialises one packet to a byte slice using the given CRC kind.
// lastByte tracks the previously transmitted byte for the CR-after-'@'
// escape rule (must persist across packets within a session). The updated
// lastByte is returned.
//
// The encoded sequence is:
//
//	DLE startMarker
//	  escaped(payload)
//	  type            (raw — type bytes are always 0x40..0x4A, never escaped)
//	DLE endMarker
//	  escaped(crc bytes, MSB first)
func encodeFrame(payload []byte, typ byte, kind frameKind, lastByte byte) ([]byte, byte, error) {
	if len(payload) > maxPayloadSize {
		return nil, lastByte, errPayloadOverflow
	}

	// Worst case: every byte gets escaped, plus markers and CRC framing.
	bodySize := len(payload) + 1 // payload + type
	crcLen := 2
	startMark := markerStart16
	if kind == frame32 {
		crcLen = 4
		startMark = markerStart32
	}

	out := make([]byte, 0, 2+bodySize*2+2+crcLen*2)

	out = append(out, DLE, startMark)

	for _, b := range payload {
		out, lastByte = appendEscaped(out, b, lastByte)
	}

	// type byte: raw. qico's BUFCHAR(type) does not pass through txbyte and
	// does not update txlastc.
	out = append(out, typ)

	out = append(out, DLE, markerEnd)

	// CRC: computed over payload||type (pre-escape). Bytes go through the
	// escape codec and may update lastByte.
	if kind == frame16 {
		crc := crc16USDInit
		for _, b := range payload {
			crc = crc16Update(crc, b)
		}
		crc = crc16Update(crc, typ)
		out, lastByte = appendEscaped(out, byte(crc>>8), lastByte)
		out, lastByte = appendEscaped(out, byte(crc), lastByte)
	} else {
		crc := crc32Init
		for _, b := range payload {
			crc = crc32Update(crc, b)
		}
		crc = crc32Update(crc, typ)
		out, lastByte = appendEscaped(out, byte(crc>>24), lastByte)
		out, lastByte = appendEscaped(out, byte(crc>>16), lastByte)
		out, lastByte = appendEscaped(out, byte(crc>>8), lastByte)
		out, lastByte = appendEscaped(out, byte(crc), lastByte)
	}

	return out, lastByte, nil
}

// appendEscaped appends one logical byte to out, applying the qico escape
// rules. Returns the new lastByte.
//
// Bytes escaped:
//
//	DLE  (0x10) -> DLE 0x50
//	XON  (0x11) -> DLE 0x51
//	XOFF (0x13) -> DLE 0x53
//	CR   (0x0D) -> DLE 0x4D  iff lastByte == '@' (0x40)
func appendEscaped(out []byte, b, lastByte byte) ([]byte, byte) {
	switch {
	case b == DLE, b == XON, b == XOFF:
		out = append(out, DLE, b^0x40)
	case b == CR && lastByte == AT:
		out = append(out, DLE, b^0x40)
	default:
		out = append(out, b)
	}
	return out, b
}

// decodeFrame parses one already-framed packet body (everything *after* the
// start marker and *up to* the trailing CRC bytes, all post-unescape). It is
// used by tests; the live reader streams bytes from the transport and
// reconstructs packets incrementally.
//
// body is payload||type; crcBytes is the unescaped CRC, MSB-first.
func validateCRC(body, crcBytes []byte, kind frameKind) error {
	switch kind {
	case frame16:
		if len(crcBytes) != 2 {
			return fmt.Errorf("janus: CRC-16 needs 2 bytes, got %d", len(crcBytes))
		}
		got := crc16Compute(body)
		want := uint16(crcBytes[0])<<8 | uint16(crcBytes[1])
		if got != want {
			return errBadCRC
		}
		return nil
	case frame32:
		if len(crcBytes) != 4 {
			return fmt.Errorf("janus: CRC-32 needs 4 bytes, got %d", len(crcBytes))
		}
		got := crc32Compute(body)
		want := uint32(crcBytes[0])<<24 | uint32(crcBytes[1])<<16 |
			uint32(crcBytes[2])<<8 | uint32(crcBytes[3])
		if got != want {
			return errBadCRC
		}
		return nil
	default:
		return fmt.Errorf("janus: unknown frame kind %d", kind)
	}
}
