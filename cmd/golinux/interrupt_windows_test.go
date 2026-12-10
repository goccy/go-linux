package main

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
	"testing"
)

// asGroupLeader is the variable of the process that runs the tests: the
// leader of a process group of its own.
const asGroupLeader = "GOLINUX_TEST_PROCESS_GROUP_LEADER"

// runTests runs the tests in a process that leads a process group of
// its own. A console's interrupt goes to a whole process group, so one
// sent from the process `go test` started would end `go test` and
// whatever started it as well.
func runTests(m *testing.M) int {
	if os.Getenv(asGroupLeader) != "" {
		return m.Run()
	}
	cmd := exec.Command(os.Args[0], os.Args[1:]...)
	cmd.Env = append(os.Environ(), asGroupLeader+"=1")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP}
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &exit):
		return exit.ExitCode()
	default:
		os.Stderr.WriteString("the tests' process: " + err.Error() + "\n")
		return 1
	}
}

var generateConsoleCtrlEvent = syscall.NewLazyDLL("kernel32.dll").NewProc("GenerateConsoleCtrlEvent")

// interruptSelf interrupts this process, as a user does the command
// with the console's break key: Ctrl-C is off in a process group that
// was made as a new one, and Go reports both as os.Interrupt.
func interruptSelf() error {
	if ok, _, err := generateConsoleCtrlEvent.Call(syscall.CTRL_BREAK_EVENT, uintptr(os.Getpid())); ok == 0 {
		return err
	}
	return nil
}
