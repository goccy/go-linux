package main

import (
	"fmt"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const protection = syscall.PROT_READ | syscall.PROT_WRITE

func side(s *shared) error {
	defer atomic.StoreUint32(&s.stop, 1)
	number := (*uint32)(unsafe.Pointer(&s.code[numberAt]))
	s.code[codeStart], s.code[numberAt+4] = 0xb8, 0xc3
	const changes = 2000
	for n := uint32(1); n <= changes; n++ {
		atomic.StoreUint32(number, n)
		// The wait only bounds a change that is never seen.
		for start := time.Now(); atomic.LoadUint32(&s.got) != n; {
			if time.Since(start) > 10*time.Second {
				return fmt.Errorf("change %d of the code is not seen: the call returns %d", n, atomic.LoadUint32(&s.got))
			}
		}
	}
	fmt.Println("ok")
	return nil
}
