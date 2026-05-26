package janus

import "time"

// DLE escape framing bytes.
const (
	DLE  byte = 0x10
	XON  byte = 0x11
	XOFF byte = 0x13
	CR   byte = 0x0D
	AT   byte = 0x40
)

// On-the-wire packet framing markers. Each is transmitted as DLE followed by
// the literal byte below. In the qico C reference these are encoded as
// DLE (sym ^ 0x40) where sym is 'a'/'b'/'c'.
const (
	markerStart16 byte = 0x21 // DLE 0x21 — CRC-16 start (PKTSTRTCHR='a')
	markerEnd     byte = 0x22 // DLE 0x22 — packet end   (PKTENDCHR='b')
	markerStart32 byte = 0x23 // DLE 0x23 — CRC-32 start (PKTSTRTCHR32='c')
)

// Packet type bytes (carried raw — none fall in the escape set).
const (
	packetBAD      byte = 0x40 // '@' — CRC error placeholder; never transmitted
	packetFNAME    byte = 0x41 // 'A'
	packetFNACK    byte = 0x42 // 'B'
	packetBLK      byte = 0x43 // 'C'
	packetRPOS     byte = 0x44 // 'D'
	packetEOFACK   byte = 0x45 // 'E'
	packetHALT     byte = 0x46 // 'F'
	packetHALTACK  byte = 0x47 // 'G'
	packetFREQ     byte = 0x48 // 'H'
	packetFREQNAK  byte = 0x49 // 'I'
	packetFRNAKACK byte = 0x4A // 'J'
)

// BufMax is the maximum per-packet data payload (qico BUFMAX).
// BLKPKT carries a 4-byte offset prefix plus up to BufMax data bytes — a
// fully populated BLKPKT payload is therefore 4 + BufMax = 2052 bytes.
const BufMax = 2048

// blkOffsetPrefix is the 4-byte offset prefix on every BLKPKT.
const blkOffsetPrefix = 4

// maxPayloadSize is the largest pre-escape payload length the decoder will
// accept. BLKPKT is the worst case.
const maxPayloadSize = blkOffsetPrefix + BufMax

// Defaults for Config knobs.
const (
	defaultMaxBlockSize = BufMax
	defaultMinBlockSize = 128
	defaultBrainDead    = 120 * time.Second
	defaultTimeout      = 10 * time.Second
	defaultMaxRetries   = 10
	defaultGoodNeeded   = 3
)

// SafeMaxOffset is the largest file size or resume offset the protocol can
// safely carry on the wire. qico's TX-side resume check is signed
// ((txpos = FETCH32(rxbuf)) > -1L), so any value with the top bit set is
// interpreted as the "skip" sentinel rather than a real offset.
const SafeMaxOffset int64 = 0x7FFFFFFE

// skipSentinel is the FNACKPKT value meaning "skip this file".
const skipSentinel uint32 = 0xFFFFFFFF

// haltAckCount is the number of HALTACKPKTs the receiver emits after a
// peer-initiated HALTPKT. SPEC §12 / qico use 10; on a reliable transport
// the first one is sufficient, but the redundancy matches the canonical
// implementation for interop fidelity.
const haltAckCount = 10

// haltAckDrainTimeout bounds how long Run will wait for the post-HALT
// HALTACK echo to flush before closing the transport. Keeps a wedged peer
// from blocking shutdown forever.
const haltAckDrainTimeout = 500 * time.Millisecond
