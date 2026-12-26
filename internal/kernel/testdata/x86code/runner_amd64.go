package main

import (
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const protection = syscall.PROT_READ | syscall.PROT_WRITE | syscall.PROT_EXEC

// callUntil calls code, and stores what it returns in got, until stop is
// not 0.
//
//go:noescape
func callUntil(code unsafe.Pointer, got, stop *uint32)

func side(s *shared) error {
	// The other process writes the function first.
	for atomic.LoadUint32((*uint32)(unsafe.Pointer(&s.code[numberAt]))) == 0 {
		time.Sleep(time.Millisecond)
	}
	callUntil(unsafe.Pointer(&s.code[codeStart]), &s.got, &s.stop)
	return nil
}
