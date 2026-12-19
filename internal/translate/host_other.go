//go:build !amd64

package translate

// host is the translator of this processor's instruction set: arm64's,
// also where none runs (arena_other.go).
var host = arm64ISA
