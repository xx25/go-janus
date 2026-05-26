package janus

import (
	"encoding/binary"
	"fmt"
)

// packet is the raw decoded form produced by the reader and consumed by the
// state machines. It carries the type byte, the unescaped payload bytes
// (NOT including the type), and the CRC kind it arrived with.
type packet struct {
	typ     byte
	payload []byte
	kind    frameKind
}

// FnamePkt is the parsed FNAMEPKT body: filename + size/mtime/mode + caps.
// An empty name signals end-of-batch.
type FnamePkt struct {
	Name  string
	Size  int64
	Mtime int64 // Unix seconds (octal on the wire)
	Mode  uint32
	Caps  byte
}

func (p FnamePkt) marshal() []byte { return encodeFileinfo(p) }

func parseFnamePkt(payload []byte) (FnamePkt, error) {
	return decodeFileinfo(payload)
}

// FnackPkt is the FNACKPKT body: 4-byte LE signed offset (interpreted via
// uint32 → int64), optionally followed by a 1-byte caps echo (present iff
// payload length ≥ 5). Offset 0xFFFFFFFF means "skip this file".
type FnackPkt struct {
	Offset  int64 // -1 means skip
	HasCaps bool
	Caps    byte
}

func (p FnackPkt) marshal() []byte {
	buf := make([]byte, 5)
	if p.Offset < 0 {
		binary.LittleEndian.PutUint32(buf[:4], skipSentinel)
	} else {
		binary.LittleEndian.PutUint32(buf[:4], uint32(p.Offset))
	}
	buf[4] = p.Caps
	return buf
}

func parseFnackPkt(payload []byte) (FnackPkt, error) {
	if len(payload) < 4 {
		return FnackPkt{}, fmt.Errorf("janus: FNACKPKT payload too short (%d)", len(payload))
	}
	raw := binary.LittleEndian.Uint32(payload[:4])
	p := FnackPkt{}
	if raw == skipSentinel {
		p.Offset = -1
	} else {
		p.Offset = int64(int32(raw))
	}
	if len(payload) >= 5 {
		p.HasCaps = true
		p.Caps = payload[4]
	}
	return p, nil
}

// BlkPkt is the BLKPKT body: 4-byte LE offset + 1..BufMax data bytes.
type BlkPkt struct {
	Offset uint32
	Data   []byte
}

func (p BlkPkt) marshal() []byte {
	buf := make([]byte, 4+len(p.Data))
	binary.LittleEndian.PutUint32(buf[:4], p.Offset)
	copy(buf[4:], p.Data)
	return buf
}

func parseBlkPkt(payload []byte) (BlkPkt, error) {
	// SPEC §4.3 requires 1..2048 bytes of data after the 4-byte offset.
	// A zero-data BLKPKT carries no progress; accepting it would let a
	// peer reset the brain_dead watchdog with empty packets indefinitely.
	if len(payload) <= 4 {
		return BlkPkt{}, fmt.Errorf("janus: BLKPKT payload missing data (len=%d)", len(payload))
	}
	if len(payload) > maxPayloadSize {
		return BlkPkt{}, fmt.Errorf("janus: BLKPKT payload too large (%d)", len(payload))
	}
	return BlkPkt{
		Offset: binary.LittleEndian.Uint32(payload[:4]),
		Data:   payload[4:],
	}, nil
}

// RposPkt is the RPOSPKT body: expected offset + Unix timestamp (used for
// dedup — see SPEC §4.4).
type RposPkt struct {
	Offset    uint32
	Timestamp uint32
}

func (p RposPkt) marshal() []byte {
	buf := make([]byte, 8)
	binary.LittleEndian.PutUint32(buf[:4], p.Offset)
	binary.LittleEndian.PutUint32(buf[4:8], p.Timestamp)
	return buf
}

func parseRposPkt(payload []byte) (RposPkt, error) {
	if len(payload) < 8 {
		return RposPkt{}, fmt.Errorf("janus: RPOSPKT payload too short (%d)", len(payload))
	}
	return RposPkt{
		Offset:    binary.LittleEndian.Uint32(payload[:4]),
		Timestamp: binary.LittleEndian.Uint32(payload[4:8]),
	}, nil
}

// FreqPkt is the FREQPKT body: requested filename + caps byte.
// Spec: payload is "request_name\0caps".
type FreqPkt struct {
	Name string
	Caps byte
}

func (p FreqPkt) marshal() []byte {
	buf := make([]byte, 0, len(p.Name)+2)
	buf = append(buf, []byte(p.Name)...)
	buf = append(buf, 0)
	buf = append(buf, p.Caps)
	return buf
}

func parseFreqPkt(payload []byte) (FreqPkt, error) {
	for i, b := range payload {
		if b == 0 {
			caps := byte(0)
			if i+1 < len(payload) {
				caps = payload[i+1]
			}
			return FreqPkt{Name: string(payload[:i]), Caps: caps}, nil
		}
	}
	return FreqPkt{}, fmt.Errorf("janus: FREQPKT missing NUL terminator")
}
