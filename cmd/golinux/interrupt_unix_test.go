//go:build unix

package main

import (
	"os"
	"syscall"
	"testing"
)

// runTests runs the tests in this process: it can interrupt itself.
func runTests(m *testing.M) int { return m.Run() }

// interruptSelf interrupts this process, as a user does the command
// with the terminal's interrupt key.
func interruptSelf() error { return syscall.Kill(os.Getpid(), syscall.SIGINT) }
