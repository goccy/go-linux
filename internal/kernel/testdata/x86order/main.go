// Command x86order counts how often a CPU sees another's plain stores
// out of the order they were made in, which an x86 processor never lets
// happen.
package main

import (
	"fmt"
	"os"
	"runtime"
)

// words are two words on cache lines of their own.
type words struct {
	data uint64
	_    [15]uint64
	flag uint64
}

// write stores each number up to n in data, then in flag.
//
//go:noescape
func write(w *words, n uint64)

// read loads flag, then data, until flag is n, and counts how often data
// was older.
//
//go:noescape
func read(w *words, n uint64) (older uint64)

func main() {
	// Neither loop can be preempted by the runtime.
	runtime.GOMAXPROCS(4)
	var older uint64
	for range 20 {
		const n = 200_000
		w, done := new(words), make(chan struct{})
		go func() {
			write(w, n)
			close(done)
		}()
		older += read(w, n)
		<-done
	}
	if older != 0 {
		fmt.Printf("%d stores seen out of order\n", older)
		os.Exit(1)
	}
	fmt.Println("ok")
}
