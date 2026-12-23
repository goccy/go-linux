package kernel

// GuestMemory is k's guest memory, for the tests of package kernel_test
// that look at how the host holds it.
func GuestMemory(k *Kernel) []byte { return k.mod.Memory }

// SnapshotImageErr is the error of the image kernels restored from s map,
// which wraps errors.ErrUnsupported where the host cannot map one (they
// then take a copy of s's memory).
func SnapshotImageErr(s *Snapshot) error {
	s.imageOnce.Do(func() { s.image = s.newImage() })
	return s.image.Err()
}
