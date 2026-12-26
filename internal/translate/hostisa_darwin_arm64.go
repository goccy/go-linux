package translate

import "syscall"

// The host's optional features, from the system's hw.optional sysctls.
func init() {
	for name, bit := range map[string]uint64{
		"hw.optional.armv8_1_atomics":  ISALSE,
		"hw.optional.armv8_crc32":      ISACRC32,
		"hw.optional.arm.FEAT_AES":     ISAAES,
		"hw.optional.arm.FEAT_PMULL":   ISAPMULL,
		"hw.optional.arm.FEAT_SHA1":    ISASHA1,
		"hw.optional.arm.FEAT_SHA256":  ISASHA2,
		"hw.optional.arm.FEAT_SHA512":  ISASHA512,
		"hw.optional.arm.FEAT_SHA3":    ISASHA3,
		"hw.optional.arm.FEAT_DotProd": ISADOTPROD,
	} {
		if v, err := syscall.SysctlUint32(name); err == nil && v == 1 {
			hostISA |= bit
		}
	}
	hostISA |= hostJSCVT(hostHasJSCVT())
	v, err := syscall.SysctlUint32("hw.optional.arm.FEAT_FlagM")
	hostFlagM = err == nil && v == 1
}

// hostHasJSCVT says whether the host has FEAT_JSCVT (FJCVTZS).
func hostHasJSCVT() bool {
	v, err := syscall.SysctlUint32("hw.optional.arm.FEAT_JSCVT")
	return err == nil && v == 1
}
