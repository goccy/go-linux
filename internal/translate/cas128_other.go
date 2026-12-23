//go:build !arm64 && !amd64

package translate

// cas128: translated code runs only on arm64 and amd64 (arena_other.go),
// so nothing calls it here.
func cas128(*[2]uint64, uint64, uint64, uint64, uint64) bool {
	panic("translate: no 128-bit compare-and-swap on this host")
}
