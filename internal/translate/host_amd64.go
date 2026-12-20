package translate

// host is the translator of this processor's instruction set.
var host = amd64ISA

func cpuid(leaf, sub uint32) (eax, ebx, ecx, edx uint32)
func xgetbv0() uint32

func init() {
	// The guest's LSE atomics are translated (x86translate.go, atomic).
	lseHost = true
	// And CRC32 (x86dp.go, crc32).
	crcHost = true
	// SSE4.1 (ROUNDSD) and FMA (VFMADD231SD, with the system saving the
	// AVX state that VEX instructions use), which the floating-point
	// instructions that need them are translated with (x86fp.go).
	_, _, ecx, _ := cpuid(1, 0)
	x86SSE41 = ecx&(1<<19) != 0
	x86SSSE3 = ecx&(1<<9) != 0
	const osxsave, fma = 1 << 27, 1 << 12
	x86FMA = ecx&osxsave != 0 && ecx&fma != 0 && xgetbv0()&6 == 6
}
