//go:build unix

package erofs

// removedWhileOpen: a file that is open can be removed, and is there
// until it is closed.
const removedWhileOpen = true
