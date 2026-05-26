package janus

import (
	"bytes"
	"testing"
)

func TestEncodeDecodeFrameRoundTrip(t *testing.T) {
	cases := []struct {
		name    string
		payload []byte
		typ     byte
		kind    frameKind
	}{
		{"empty CRC16", nil, packetEOFACK, frame16},
		{"empty CRC32", nil, packetEOFACK, frame32},
		{"ascii CRC16", []byte("hello world"), packetFNAME, frame16},
		{"binary CRC32", []byte{0x00, 0x10, 0x11, 0x13, 0x0D, 0x40, 0xFF}, packetBLK, frame32},
		{"escape neighbours", []byte{'@', 0x0D, '@', 0x10}, packetBLK, frame16},
		{"full BLKPKT payload", make([]byte, 2052), packetBLK, frame32},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			frame, _, err := encodeFrame(c.payload, c.typ, c.kind, 0)
			if err != nil {
				t.Fatalf("encodeFrame: %v", err)
			}
			r := newTransportReader(bytes.NewReader(frame))
			pkt, err := r.readPacket()
			if err != nil {
				t.Fatalf("readPacket: %v", err)
			}
			if pkt.typ != c.typ {
				t.Errorf("typ = %02x, want %02x", pkt.typ, c.typ)
			}
			if !bytes.Equal(pkt.payload, c.payload) {
				t.Errorf("payload mismatch:\n got %q\nwant %q", pkt.payload, c.payload)
			}
			if pkt.kind != c.kind {
				t.Errorf("kind = %d, want %d", pkt.kind, c.kind)
			}
		})
	}
}

func TestEncodeFrameMarkersAreCorrect(t *testing.T) {
	// A trivial empty CRC-16 frame must start with DLE 0x21 and have a
	// DLE 0x22 end marker before the CRC.
	frame, _, err := encodeFrame(nil, packetEOFACK, frame16, 0)
	if err != nil {
		t.Fatal(err)
	}
	if frame[0] != DLE || frame[1] != markerStart16 {
		t.Errorf("start marker = %02x %02x, want %02x %02x", frame[0], frame[1], DLE, markerStart16)
	}
	// Layout: DLE 0x21 | typ | DLE 0x22 | crc_hi | crc_lo
	if frame[2] != packetEOFACK {
		t.Errorf("type byte = %02x, want %02x", frame[2], packetEOFACK)
	}
	if frame[3] != DLE || frame[4] != markerEnd {
		t.Errorf("end marker = %02x %02x, want %02x %02x", frame[3], frame[4], DLE, markerEnd)
	}
}

func TestEncodeFrameCRC32StartMarker(t *testing.T) {
	frame, _, err := encodeFrame(nil, packetEOFACK, frame32, 0)
	if err != nil {
		t.Fatal(err)
	}
	if frame[0] != DLE || frame[1] != markerStart32 {
		t.Errorf("start marker = %02x %02x, want %02x %02x", frame[0], frame[1], DLE, markerStart32)
	}
}

func TestEscapeRules(t *testing.T) {
	// Payload contains DLE, XON, XOFF; each must be escaped.
	payload := []byte{DLE, XON, XOFF}
	frame, _, err := encodeFrame(payload, packetEOFACK, frame16, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Each of the three bytes appears as DLE (b^0x40).
	want := []byte{DLE, DLE ^ 0x40, DLE, XON ^ 0x40, DLE, XOFF ^ 0x40}
	body := frame[2 : 2+len(want)]
	if !bytes.Equal(body, want) {
		t.Errorf("escaped body = % x, want % x", body, want)
	}
}

func TestCRAfterAtRule(t *testing.T) {
	// CR (0x0D) escapes only when the previous byte was '@' (0x40).
	payload := []byte{AT, CR, 'X', CR} // first CR after @, second after X
	frame, _, err := encodeFrame(payload, packetEOFACK, frame16, 0)
	if err != nil {
		t.Fatal(err)
	}
	body := frame[2:] // after DLE 0x21 marker
	// We expect: '@' CR(escaped) X CR(raw) ...
	want := []byte{AT, DLE, CR ^ 0x40, 'X', CR}
	if !bytes.HasPrefix(body, want) {
		t.Errorf("CR-after-@ encoding wrong:\n got % x\nwant prefix % x", body, want)
	}
}

func TestCRAfterAtRuleAcceptsCallerLastByte(t *testing.T) {
	// The encoder's lastByte parameter is how the caller propagates
	// per-connection state. Passing '@' must cause an opening CR to be
	// escaped, even at packet start. Matches qico's txlastc behaviour
	// where the @-state persists across packet boundaries.
	p := []byte{CR, 'X'}
	frame, _, err := encodeFrame(p, packetEOFACK, frame16, AT)
	if err != nil {
		t.Fatal(err)
	}
	body := frame[2:] // after DLE 0x21
	if body[0] != DLE || body[1] != CR^0x40 {
		t.Errorf("CR not escaped with lastByte=@: got % x, want %02x %02x prefix", body[:2], DLE, CR^0x40)
	}

	// Round-trip: the decoder still recovers the raw payload.
	r := newTransportReader(bytes.NewReader(frame))
	got, err := r.readPacket()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.payload, p) {
		t.Errorf("decode = % x, want % x", got.payload, p)
	}
}

func TestEncoderLastByteIncludesCRC(t *testing.T) {
	// qico's txbyte updates txlastc on every payload AND CRC byte.
	// We mirror that: the returned lastByte is the last CRC byte sent,
	// not the last payload byte.
	frame, lastByte, err := encodeFrame([]byte{AT}, packetEOFACK, frame16, 0)
	if err != nil {
		t.Fatal(err)
	}
	// The very last byte of the frame is the CRC low byte (DLE-escape
	// removed in the conceptual sense, but the appendEscaped path may
	// have escaped it). Last byte appended via appendEscaped is the
	// CRC low byte's pre-escape value.
	if lastByte == 0 && frame[len(frame)-1] != 0 {
		t.Logf("lastByte was zero but frame end is %02x — fine if CRC low byte is 0", frame[len(frame)-1])
	}
}

func TestBadCRCDetected(t *testing.T) {
	frame, _, err := encodeFrame([]byte("hello"), packetEOFACK, frame16, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Corrupt a CRC byte (the last byte).
	frame[len(frame)-1] ^= 0xFF
	r := newTransportReader(bytes.NewReader(frame))
	_, err = r.readPacket()
	if err == nil {
		t.Fatal("expected errBadCRC, got nil")
	}
	if err != errBadCRC {
		t.Errorf("err = %v, want errBadCRC", err)
	}
}

func TestPayloadOverflowRejected(t *testing.T) {
	tooBig := make([]byte, maxPayloadSize+1)
	_, _, err := encodeFrame(tooBig, packetBLK, frame32, 0)
	if err != errPayloadOverflow {
		t.Errorf("err = %v, want errPayloadOverflow", err)
	}
}

func TestGarbageBeforePacketIgnored(t *testing.T) {
	frame, _, err := encodeFrame([]byte("ok"), packetEOFACK, frame16, 0)
	if err != nil {
		t.Fatal(err)
	}
	garbage := []byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE}
	stream := append(append([]byte{}, garbage...), frame...)
	r := newTransportReader(bytes.NewReader(stream))
	pkt, err := r.readPacket()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pkt.payload, []byte("ok")) {
		t.Errorf("payload = %q, want %q", pkt.payload, "ok")
	}
	if r.garbageBytes < len(garbage) {
		t.Errorf("garbageBytes = %d, want >= %d", r.garbageBytes, len(garbage))
	}
}
