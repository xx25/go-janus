package janus

// Capability flags carried in the trailing byte of FNAMEPKT (and optionally
// FNACKPKT). Mirrors qico janus.h:54-57.
const (
	JCAP_CRC32   byte = 0x80 // sender can encode CRC-32 on non-FNAMEPKT frames
	JCAP_FREQ    byte = 0x40 // sender supports file requests
	JCAP_CLEAR8  byte = 0x20 // reserved; not implemented anywhere
	JCAP_KNOWN        = JCAP_CRC32 | JCAP_FREQ | JCAP_CLEAR8
)

// negotiate returns the effective shared capability set.
// Effective = (local & remote) & desired. The "desired" mask lets a peer
// advertise a capability it can decode while choosing not to enable it.
func negotiate(localSupported, localDesired, remoteSupported byte) byte {
	return localSupported & remoteSupported & localDesired
}
