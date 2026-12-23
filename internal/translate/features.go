package translate

// The guest's optional instruction set features: unkernel's KW_ISA_*
// bits (include/kw_emu.h), which kw_set_isa enables at boot. kwemu runs
// an instruction of a feature only where the feature is enabled (else
// it raises an illegal instruction), and the translator takes one only
// then too (CPU.features).
const (
	ISAAES    = 1 << 0 // AESE, AESD, AESMC, AESIMC
	ISAPMULL  = 1 << 1 // PMULL, PMULL2 of 64-bit elements
	ISASHA1   = 1 << 2 // SHA1C, SHA1P, SHA1M, SHA1H, SHA1SU0, SHA1SU1
	ISASHA2   = 1 << 3 // SHA256H, SHA256H2, SHA256SU0, SHA256SU1
	ISACRC32  = 1 << 4 // CRC32B ... CRC32CX
	ISALSE    = 1 << 5 // the LSE atomics
	ISASHA512 = 1 << 6 // SHA512H, SHA512H2, SHA512SU0, SHA512SU1 (with SHA2 only)
	ISASHA3   = 1 << 7 // EOR3, BCAX, RAX1, XAR
	ISAJSCVT  = 1 << 8 // FJCVTZS
	// ISADOTPROD is SDOT and UDOT, vector and by element.
	ISADOTPROD = 1 << 9

	// ISAKwemu is the features the guest's kwemu implements (its
	// common.implemented), all enabled unless the kernel's kw.isa=
	// turns some off.
	ISAKwemu = ISAAES | ISAPMULL | ISASHA1 | ISASHA2 | ISACRC32 | ISALSE | ISASHA512 | ISASHA3 | ISAJSCVT | ISADOTPROD
)

// needs is the features instruction i (decoded) is of.
func needs(i insn) uint64 {
	switch {
	case i.op == opAtomic:
		return ISALSE
	case i.op == opCopy && i.word&0x7fe0e000 == 0x1ac04000: // CRC32B ... CRC32CX
		return ISACRC32
	case i.op == opCopy && isFJCVTZS(i.word):
		return ISAJSCVT
	case i.op == opCopy:
		if s, ok := decodeCrypto(i.word); ok {
			return s.feature
		}
		if s, ok := decodeAdv(i.word); ok && s.op == advDot {
			return ISADOTPROD
		}
	}
	return 0
}
