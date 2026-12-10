//go:build unix

package kernel_test

// closeReleasesMemory: a kernel's memory is a mapping of its own, which
// Close gives back.
const closeReleasesMemory = true
