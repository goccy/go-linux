package translate

import (
	"fmt"
	"syscall"
)

// reserveCode reserves the arena's address space, inaccessible until the
// translator writes it.
func reserveCode() ([]byte, error) {
	return syscall.Mmap(-1, 0, arenaSize, syscall.PROT_NONE, syscall.MAP_PRIVATE|syscall.MAP_ANON)
}

// writable makes the arena's pages win writable, and not executable,
// for the translator to write them.
func writable(win []byte) error {
	if err := syscall.Mprotect(win, syscall.PROT_READ|syscall.PROT_WRITE); err != nil {
		return fmt.Errorf("translate: making code memory writable: %w", err)
	}
	return nil
}

// executable makes the arena's pages win executable again, and not
// writable.
func executable(win []byte) error {
	if err := syscall.Mprotect(win, syscall.PROT_READ|syscall.PROT_EXEC); err != nil {
		return fmt.Errorf("translate: making code executable: %w", err)
	}
	return nil
}
