//go:build !((arm64 || amd64) && (darwin || linux))

package translate

func (c *CPU) evictFirstNext() {}
