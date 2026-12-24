package translate

// host is the translator of this processor's instruction set.
var host = amd64ISA

func cpuid(leaf, sub uint32) (eax, ebx, ecx, edx uint32)
func xgetbv0() uint32

func init() {
	// The optional features computed: the LSE atomics (x86translate.go,
	// atomic), CRC32 (x86dp.go, crc32), SHA1, SHA2, SHA512 and SHA3,
	// FJCVTZS (x86fpext.go, fpJS) and the dot products (x86advgen.go) in
	// general registers; AES with AES-NI, PMULL with PCLMULQDQ, and SHA256
	// with the SHA extensions where the host has them (crypto.go).
	hostISA = ISALSE | ISACRC32 | ISASHA1 | ISASHA2 | ISASHA512 | ISASHA3 | ISAJSCVT | ISADOTPROD
	// SSE4.1 (ROUNDSD) and FMA (VFMADD231SD, with the system saving the
	// AVX state that VEX instructions use), which the floating-point
	// instructions that need them are translated with (x86fp.go).
	_, _, ecx, _ := cpuid(1, 0)
	x86SSE41 = ecx&(1<<19) != 0
	x86SSSE3 = ecx&(1<<9) != 0
	if ecx&(1<<25) != 0 {
		x86AES = true
		hostISA |= ISAAES
	}
	if ecx&(1<<1) != 0 {
		x86PCLMUL = true
		hostISA |= ISAPMULL
	}
	const osxsave, fma = 1 << 27, 1 << 12
	x86FMA = ecx&osxsave != 0 && ecx&fma != 0 && xgetbv0()&6 == 6
	// The SHA extensions: leaf 7, EBX bit 29.
	if leaves, _, _, _ := cpuid(0, 0); leaves >= 7 {
		_, ebx, _, _ := cpuid(7, 0)
		x86SHA = ebx&(1<<29) != 0 && x86SSSE3 && x86SSE41
	}
}
