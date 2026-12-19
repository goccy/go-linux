//go:build darwin || linux

package translate

// fill uses up the arena: the next block placed resets it.
func (a *arena) fill() { a.used = len(a.mem) }
