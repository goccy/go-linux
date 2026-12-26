package translate

import (
	"encoding/binary"
	"os"
)

// The auxiliary vector's AT_HWCAP and its bits of the optional features
// (Linux's arch/arm64/include/uapi/asm/hwcap.h).
const atHWCAP = 16

var hwcapBits = map[uint64]uint64{
	1 << 3: ISAAES, 1 << 4: ISAPMULL, 1 << 5: ISASHA1, 1 << 6: ISASHA2, 1 << 7: ISACRC32, 1 << 8: ISALSE,
	1 << 17: ISASHA3, 1 << 20: ISADOTPROD, 1 << 21: ISASHA512,
}

// The host's optional features.
func init() {
	h := hwcap()
	for b, bit := range hwcapBits {
		if h&b != 0 {
			hostISA |= bit
		}
	}
	hostISA |= hostJSCVT(hostHasJSCVT())
	const hwcapFLAGM = 1 << 27
	hostFlagM = h&hwcapFLAGM != 0
}

// hostHasJSCVT says whether the host has FEAT_JSCVT (FJCVTZS): AT_HWCAP's
// HWCAP_JSCVT.
func hostHasJSCVT() bool {
	const hwcapJSCVT = 1 << 13
	return hwcap()&hwcapJSCVT != 0
}

// hwcap is the process's AT_HWCAP, or 0 if it cannot be read.
func hwcap() uint64 {
	// The auxiliary vector is a foreign format (pairs of words, type then
	// value, up to AT_NULL); /proc is its only source without cgo.
	auxv, err := os.ReadFile("/proc/self/auxv")
	if err != nil {
		return 0
	}
	for i := 0; i+16 <= len(auxv); i += 16 {
		switch binary.LittleEndian.Uint64(auxv[i:]) {
		case 0: // AT_NULL
			return 0
		case atHWCAP:
			return binary.LittleEndian.Uint64(auxv[i+8:])
		}
	}
	return 0
}
