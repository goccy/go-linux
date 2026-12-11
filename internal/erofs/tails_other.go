//go:build !unix

package erofs

// removedWhileOpen: a file that is open cannot be removed (Windows).
const removedWhileOpen = false
