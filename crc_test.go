package janus

import "testing"

// qicoCRC16Table is the literal first 32 entries of qico's crc16usd_tab[]
// (crc.c). If our generator matches qico byte-for-byte we are
// wire-compatible. Full 256-entry comparison would be over-long; a
// representative subset suffices.
var qicoCRC16Sample = map[int]uint16{
	0:   0x0000,
	1:   0x1021,
	2:   0x2042,
	3:   0x3063,
	15:  0xf1ef,
	16:  0x1231,
	17:  0x0210,
	64:  0x48c4,
	128: 0x9188,
	200: 0x5844, // row 25 col 0 in qico's crc16usd_tab
	161: 0xa5cb, // row 20 col 1 in qico's crc16usd_tab
	255: 0x1ef0,
}

func TestCRC16TableMatchesQico(t *testing.T) {
	for idx, want := range qicoCRC16Sample {
		got := crc16Table[idx]
		if got != want {
			t.Errorf("crc16Table[%d] = 0x%04x, want 0x%04x", idx, got, want)
		}
	}
}

func TestCRC16Compute(t *testing.T) {
	// CRC of empty string starting from init = init = 0x0000.
	if got := crc16Compute(nil); got != 0x0000 {
		t.Errorf("crc16Compute(nil) = 0x%04x, want 0x0000", got)
	}

	// Self-consistency: appending the CRC bytes (MSB first) to the
	// data should make a subsequent CRC over data||crc_msb||crc_lsb
	// yield CRC16USD_TEST = 0x0000.
	data := []byte("hello, world")
	crc := crc16Compute(data)
	combined := append(append([]byte{}, data...), byte(crc>>8), byte(crc))
	if got := crc16Compute(combined); got != crc16USDTest {
		t.Errorf("magic-value test failed: got 0x%04x, want 0x%04x", got, crc16USDTest)
	}
}

func TestCRC32Compute(t *testing.T) {
	// CRC of empty input starting from init = init = 0xFFFFFFFF.
	if got := crc32Compute(nil); got != crc32Init {
		t.Errorf("crc32Compute(nil) = 0x%08x, want 0x%08x", got, crc32Init)
	}

	// qico's receive path computes CRC over body alone and compares
	// against the received CRC bytes (interpreted as big-endian uint32).
	// It does NOT use a magic-value test — see janus.c:653-655. So our
	// self-check mirrors that.
	data := []byte("the quick brown fox")
	crc := crc32Compute(data)
	crcBytes := []byte{byte(crc >> 24), byte(crc >> 16), byte(crc >> 8), byte(crc)}
	if err := validateCRC(data, crcBytes, frame32); err != nil {
		t.Errorf("validateCRC: %v", err)
	}
}

func TestCRC32NotIEEEFinalized(t *testing.T) {
	// hash/crc32.ChecksumIEEE applies the final ^0xFFFFFFFF. Our
	// implementation must NOT. Concretely: for a one-byte input, the
	// running state after one update from init=0xFFFFFFFF must equal
	// crc32Table[byte^0xFF] ^ 0x00FFFFFF.
	for _, b := range []byte{0x00, 0x55, 0xAA, 0xFF} {
		idx := byte(crc32Init&0xFF) ^ b
		want := crc32Table[idx] ^ (crc32Init >> 8)
		got := crc32Compute([]byte{b})
		if got != want {
			t.Errorf("crc32Compute([%02x]) = 0x%08x, want 0x%08x", b, got, want)
		}
	}
}
