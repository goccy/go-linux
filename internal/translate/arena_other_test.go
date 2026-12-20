//go:build !(arm64 && ((darwin && !ios) || linux))

package translate

func (a *arena) fill() {}
