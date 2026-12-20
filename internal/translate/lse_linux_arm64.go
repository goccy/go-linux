package translate

import (
	"encoding/binary"
	"os"
)

// The auxiliary vector's AT_HWCAP and its FEAT_LSE bit (Linux's
// arch/arm64/include/uapi/asm/hwcap.h).
const (
	atHWCAP      = 16
	hwcapCRC32   = 1 << 7
	hwcapAtomics = 1 << 8
)

func init() {
	h := hwcap()
	lseHost = h&hwcapAtomics != 0
	crcHost = h&hwcapCRC32 != 0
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
