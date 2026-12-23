//go:build arm64 || amd64

package translate

// cas128 is a 128-bit compare-and-swap: it stores new0 and new1 at p if
// p holds old0 and old1, as one access, and reports whether it did. A
// failure leaves no exclusive monitor open.
//
//go:noescape
func cas128(p *[2]uint64, old0, old1, new0, new1 uint64) bool
