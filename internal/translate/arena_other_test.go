//go:build !((arm64 || amd64) && ((darwin && !ios) || linux))

package translate

func (c *CPU) evictFirstNext() {}
