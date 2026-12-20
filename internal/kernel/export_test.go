package kernel

// GuestMemory is k's guest memory, for the tests of package kernel_test
// that look at how the host holds it.
func GuestMemory(k *Kernel) []byte { return k.mod.Memory }
