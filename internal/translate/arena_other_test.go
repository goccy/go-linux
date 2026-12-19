//go:build !((arm64 || amd64) && (darwin || linux))

package translate

func (a *arena) fill() {}
