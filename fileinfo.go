package janus

import (
	"bytes"
	"fmt"
	"strconv"
)

// encodeFileinfo marshals an FNAMEPKT payload:
//
//	filename '\0' "size mtime mode" '\0' caps
//
// size is decimal; mtime and mode are octal (per qico janus.c:797 and
// SPEC §4.1, §10). An empty Name signals end-of-batch — the payload is
// "\0\0caps" (3 bytes).
func encodeFileinfo(p FnamePkt) []byte {
	if p.Name == "" {
		return []byte{0, 0, p.Caps}
	}
	info := fmt.Sprintf("%d %o %o", p.Size, p.Mtime, p.Mode)
	buf := make([]byte, 0, len(p.Name)+1+len(info)+1+1)
	buf = append(buf, []byte(p.Name)...)
	buf = append(buf, 0)
	buf = append(buf, []byte(info)...)
	buf = append(buf, 0)
	buf = append(buf, p.Caps)
	return buf
}

// decodeFileinfo parses an FNAMEPKT payload. Permissive: tolerates the
// trailing snprintf NUL that qico emits, missing mode field, and falls back
// to decimal mtime if octal parsing fails (Open Question #4 in PLAN.md).
func decodeFileinfo(payload []byte) (FnamePkt, error) {
	if len(payload) < 3 {
		return FnamePkt{}, fmt.Errorf("janus: FNAMEPKT payload too short (%d)", len(payload))
	}

	// Find the first NUL (end of filename).
	n1 := bytes.IndexByte(payload, 0)
	if n1 < 0 {
		return FnamePkt{}, fmt.Errorf("janus: FNAMEPKT missing first NUL")
	}
	name := string(payload[:n1])

	rest := payload[n1+1:]
	n2 := bytes.IndexByte(rest, 0)
	if n2 < 0 {
		return FnamePkt{}, fmt.Errorf("janus: FNAMEPKT missing second NUL")
	}
	info := string(rest[:n2])

	caps := byte(0)
	after := rest[n2+1:]
	if len(after) > 0 {
		caps = after[0]
	}

	if name == "" {
		// End-of-batch sentinel: no size/mtime/mode to parse.
		return FnamePkt{Caps: caps}, nil
	}

	size, mtime, mode, err := parseInfoFields(info)
	if err != nil {
		return FnamePkt{}, err
	}
	return FnamePkt{
		Name:  name,
		Size:  size,
		Mtime: mtime,
		Mode:  mode,
		Caps:  caps,
	}, nil
}

// parseInfoFields parses "<size> <mtime> <mode>" — size decimal, the other
// two octal (mode may be absent in some historical encodings).
func parseInfoFields(info string) (size int64, mtime int64, mode uint32, err error) {
	fields := splitFields(info)
	if len(fields) < 2 {
		return 0, 0, 0, fmt.Errorf("janus: FNAMEPKT info needs at least 2 fields, got %q", info)
	}
	size, err = strconv.ParseInt(fields[0], 10, 64)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("janus: FNAMEPKT size parse: %w", err)
	}
	mtime, err = parseOctalOrDecimal(fields[1])
	if err != nil {
		return 0, 0, 0, fmt.Errorf("janus: FNAMEPKT mtime parse: %w", err)
	}
	if len(fields) >= 3 {
		m, e := strconv.ParseUint(fields[2], 8, 32)
		if e != nil {
			// Some receivers ignore mode; tolerate parse errors.
			mode = 0
		} else {
			mode = uint32(m)
		}
	}
	return size, mtime, mode, nil
}

// parseOctalOrDecimal tries octal first, then decimal. The spec says octal,
// but a sloppy implementation might emit decimal.
func parseOctalOrDecimal(s string) (int64, error) {
	v, err := strconv.ParseInt(s, 8, 64)
	if err == nil {
		return v, nil
	}
	v, err = strconv.ParseInt(s, 10, 64)
	if err == nil {
		return v, nil
	}
	return 0, fmt.Errorf("not a valid octal or decimal integer: %q", s)
}

// splitFields splits on any run of spaces. Avoid strings.Fields to be
// explicit about ASCII-space-only behaviour (the wire is ASCII).
func splitFields(s string) []string {
	out := []string{}
	start := -1
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' {
			if start >= 0 {
				out = append(out, s[start:i])
				start = -1
			}
		} else {
			if start < 0 {
				start = i
			}
		}
	}
	if start >= 0 {
		out = append(out, s[start:])
	}
	return out
}
