package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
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
		endWithTheLauncher()
		// A break event comes after interruptSelf has returned, on a
		// thread of its own, maybe once the test that sent it no longer
		// takes interrupts: this process takes every one, so that none
		// ends it. No user sends it one: its group has no Ctrl-C.
		signal.Notify(make(chan os.Signal, 1), os.Interrupt)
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
		// The process did not start, or its end is not known.
		panic(err)
	}
}

// endWithTheLauncher ends this process when the one that started it
// ends: Windows ends no process with the one that made it, and the
// tests would go on alone after `go test` was interrupted or gave up on
// them.
func endWithTheLauncher() {
	launcher, err := os.FindProcess(os.Getppid())
	if err == nil {
		go func() {
			_, err = launcher.Wait()
			fmt.Fprintln(os.Stderr, "the process that started the tests has ended:", err)
			os.Exit(1)
		}()
		return
	}
	fmt.Fprintln(os.Stderr, "the process that started the tests is not there:", err)
	os.Exit(1)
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
