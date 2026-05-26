package janus

import (
	"bytes"
	"testing"
)

func TestFnackPktRoundTrip(t *testing.T) {
	cases := []FnackPkt{
		{Offset: 0, HasCaps: true, Caps: JCAP_CRC32 | JCAP_FREQ},
		{Offset: 12345, HasCaps: true, Caps: JCAP_CRC32},
		{Offset: -1, HasCaps: true, Caps: 0},
		{Offset: SafeMaxOffset, HasCaps: true, Caps: 0},
	}
	for _, c := range cases {
		buf := c.marshal()
		got, err := parseFnackPkt(buf)
		if err != nil {
			t.Fatalf("parseFnackPkt(%v): %v", c, err)
		}
		if got != c {
			t.Errorf("round-trip differs:\n got %+v\nwant %+v", got, c)
		}
	}
}

func TestFnackSkipSentinel(t *testing.T) {
	c := FnackPkt{Offset: -1, HasCaps: true, Caps: 0x80}
	buf := c.marshal()
	want := []byte{0xFF, 0xFF, 0xFF, 0xFF, 0x80}
	if !bytes.Equal(buf, want) {
		t.Errorf("skip marshal = % x, want % x", buf, want)
	}
}

func TestBlkPktRejectsEmpty(t *testing.T) {
	// SPEC §4.3 requires 1..2048 bytes of data. A 4-byte payload (just
	// the offset, no data) must be rejected — otherwise a peer could
	// keep the brain_dead watchdog alive by streaming empty blocks at
	// the expected offset.
	payload := []byte{0, 0, 0, 0}
	if _, err := parseBlkPkt(payload); err == nil {
		t.Fatal("parseBlkPkt(no-data) should error, got nil")
	}
}

func TestBlkPktRoundTrip(t *testing.T) {
	data := []byte("the rain in spain")
	p := BlkPkt{Offset: 0xDEADBEEF, Data: data}
	buf := p.marshal()
	if buf[0] != 0xEF || buf[1] != 0xBE || buf[2] != 0xAD || buf[3] != 0xDE {
		t.Errorf("offset prefix = % x, want little-endian DEADBEEF", buf[:4])
	}
	got, err := parseBlkPkt(buf)
	if err != nil {
		t.Fatal(err)
	}
	if got.Offset != p.Offset || !bytes.Equal(got.Data, p.Data) {
		t.Errorf("round-trip differs:\n got %+v\nwant %+v", got, p)
	}
}

func TestRposPktRoundTrip(t *testing.T) {
	p := RposPkt{Offset: 0x12345678, Timestamp: 0xCAFEBABE}
	buf := p.marshal()
	if len(buf) != 8 {
		t.Errorf("marshal len = %d, want 8", len(buf))
	}
	got, err := parseRposPkt(buf)
	if err != nil {
		t.Fatal(err)
	}
	if got != p {
		t.Errorf("got %+v, want %+v", got, p)
	}
}

func TestFreqPktRoundTrip(t *testing.T) {
	p := FreqPkt{Name: "foo.txt", Caps: JCAP_CRC32}
	buf := p.marshal()
	got, err := parseFreqPkt(buf)
	if err != nil {
		t.Fatal(err)
	}
	if got != p {
		t.Errorf("got %+v, want %+v", got, p)
	}
}
