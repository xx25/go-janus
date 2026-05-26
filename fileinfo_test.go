package janus

import (
	"bytes"
	"testing"
)

func TestFileinfoRoundTrip(t *testing.T) {
	cases := []FnamePkt{
		{Name: "hello.txt", Size: 100, Mtime: 0o12345670, Mode: 0644, Caps: JCAP_CRC32},
		{Name: "big.bin", Size: SafeMaxOffset, Mtime: 0, Mode: 0644, Caps: 0},
		{Name: "x", Size: 0, Mtime: 1, Mode: 0o755, Caps: JCAP_CRC32 | JCAP_FREQ},
	}
	for _, c := range cases {
		buf := encodeFileinfo(c)
		got, err := decodeFileinfo(buf)
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		if got != c {
			t.Errorf("round-trip differs:\n got %+v\nwant %+v", got, c)
		}
	}
}

func TestFileinfoEndOfBatchEncoding(t *testing.T) {
	// Empty name => 3-byte payload: "\0\0caps".
	c := FnamePkt{Caps: JCAP_CRC32}
	buf := encodeFileinfo(c)
	want := []byte{0, 0, JCAP_CRC32}
	if !bytes.Equal(buf, want) {
		t.Errorf("EOB encoding = % x, want % x", buf, want)
	}
	got, err := decodeFileinfo(buf)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "" || got.Caps != JCAP_CRC32 {
		t.Errorf("EOB decode = %+v, want empty name + caps", got)
	}
}

func TestFileinfoMtimeIsOctal(t *testing.T) {
	// mtime 0o12345670 = decimal 2,739,128 (octal in the wire string).
	c := FnamePkt{Name: "x", Size: 1, Mtime: 0o12345670, Mode: 0644, Caps: 0}
	buf := encodeFileinfo(c)
	// The fileinfo string between the two NULs should contain "12345670"
	// (octal, no leading zero in qico %lo).
	first := bytes.IndexByte(buf, 0)
	second := bytes.IndexByte(buf[first+1:], 0) + first + 1
	info := string(buf[first+1 : second])
	if !bytes.Contains([]byte(info), []byte("12345670")) {
		t.Errorf("mtime not encoded as octal: %q", info)
	}
}

func TestFileinfoTolerateTrailingNUL(t *testing.T) {
	// qico's snprintf emits a trailing NUL beyond the caps byte. The
	// decoder should ignore it.
	c := FnamePkt{Name: "a", Size: 1, Mtime: 0, Mode: 0o644, Caps: 0x80}
	buf := encodeFileinfo(c)
	buf = append(buf, 0)
	got, err := decodeFileinfo(buf)
	if err != nil {
		t.Fatal(err)
	}
	if got != c {
		t.Errorf("decode with trailing NUL = %+v, want %+v", got, c)
	}
}

func TestFileinfoDecimalMtimeFallback(t *testing.T) {
	// Build a payload where mtime is unambiguously decimal — must
	// contain a digit > 7 so octal parsing fails and we fall back.
	payload := []byte("file\x001000 1758900000 644\x00\x80")
	got, err := decodeFileinfo(payload)
	if err != nil {
		t.Fatal(err)
	}
	if got.Mtime != 1758900000 {
		t.Errorf("Mtime = %d, want 1758900000 (decimal fallback)", got.Mtime)
	}
}
