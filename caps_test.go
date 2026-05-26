package janus

import "testing"

func TestNegotiate(t *testing.T) {
	cases := []struct {
		localSup, localDesired, remoteSup byte
		want                              byte
	}{
		{JCAP_CRC32 | JCAP_FREQ, JCAP_CRC32 | JCAP_FREQ, JCAP_CRC32 | JCAP_FREQ, JCAP_CRC32 | JCAP_FREQ},
		{JCAP_CRC32 | JCAP_FREQ, JCAP_CRC32 | JCAP_FREQ, JCAP_CRC32, JCAP_CRC32},
		{JCAP_CRC32 | JCAP_FREQ, JCAP_CRC32, JCAP_CRC32 | JCAP_FREQ, JCAP_CRC32},
		{JCAP_CRC32, JCAP_CRC32, 0, 0},
	}
	for _, c := range cases {
		got := negotiate(c.localSup, c.localDesired, c.remoteSup)
		if got != c.want {
			t.Errorf("negotiate(%02x,%02x,%02x) = %02x, want %02x",
				c.localSup, c.localDesired, c.remoteSup, got, c.want)
		}
	}
}
