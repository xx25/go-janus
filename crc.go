package janus

import "hash/crc32"

// CRC-16: poly 0x1021 used directly (not bit-reflected). qico calls this the
// "upside-down" CRC-16 because the high byte is XORed with the input byte and
// the running state is shifted left rather than right. Init 0x0000, no
// post-XOR (qico crc.h: CRC16USD_INIT=0x0000, CRC16USD_FINISH(crc)=crc).
//
// Magic-value test: feeding payload || type || received_crc through the same
// update produces 0x0000 when the packet is good (qico CRC16USD_TEST).
const (
	crc16USDInit uint16 = 0x0000
	crc16USDTest uint16 = 0x0000
	crc16Poly    uint16 = 0x1021
)

// CRC-32: same polynomial as IEEE (0x04C11DB7 / reflected 0xEDB88320), init
// 0xFFFFFFFF, but qico transmits the *raw running state* without the standard
// post-XOR. hash/crc32.ChecksumIEEE finalizes; we cannot use it directly.
//
// Magic-value test on receive: 0xDEBB20E3 (qico CRC32_TEST).
const (
	crc32Init uint32 = 0xFFFFFFFF
	crc32Test uint32 = 0xDEBB20E3
)

// crc16Table is qico's crc16usd_tab[]: the byte-indexed update table for poly
// 0x1021 in non-reflected form. We generate it at init time and the
// crc_test.go cross-checks the first entries against the literal qico table.
var crc16Table [256]uint16

// crc32Table is the standard IEEE table (matches qico's crc32_tab[]).
// Reflected poly 0xEDB88320 — identical byte-for-byte to the table that
// crc32.MakeTable(crc32.IEEE) returns. The difference from stdlib is in the
// init value (qico: 0xFFFFFFFF, stdlib: 0) and the absence of the post-XOR.
var crc32Table = crc32.MakeTable(crc32.IEEE)

func init() {
	for i := 0; i < 256; i++ {
		c := uint16(i) << 8
		for j := 0; j < 8; j++ {
			if c&0x8000 != 0 {
				c = (c << 1) ^ crc16Poly
			} else {
				c <<= 1
			}
		}
		crc16Table[i] = c
	}
}

// crc16Update advances the CRC-16 running state by one byte using qico's
// upside-down formula:
//
//	crc = (tab[((crc >> 8) ^ b) & 0xff] ^ ((crc & 0xff) << 8)) & 0xffff
func crc16Update(crc uint16, b byte) uint16 {
	return crc16Table[byte(crc>>8)^b] ^ (crc << 8)
}

// crc16Compute runs crc16Update over p starting from init.
func crc16Compute(p []byte) uint16 {
	crc := crc16USDInit
	for _, b := range p {
		crc = crc16Update(crc, b)
	}
	return crc
}

// crc32Update advances the CRC-32 running state by one byte using the
// standard reflected formula but *without* any final inversion.
func crc32Update(crc uint32, b byte) uint32 {
	return crc32Table[byte(crc)^b] ^ (crc >> 8)
}

// crc32Compute runs crc32Update over p starting from init.
// IMPORTANT: returns the raw running state — do NOT XOR with 0xFFFFFFFF,
// otherwise the bytes on the wire will not match qico's sendpkt32.
func crc32Compute(p []byte) uint32 {
	crc := crc32Init
	for _, b := range p {
		crc = crc32Update(crc, b)
	}
	return crc
}
