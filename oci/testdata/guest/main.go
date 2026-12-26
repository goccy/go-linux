// Command guest exercises a machine's processor and kernel from a
// program: what it prints depends on neither, apart from its first line,
// which names both processors.
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"math"
	"math/big"
	"math/bits"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "child" {
		fmt.Printf("child %s\n", strings.Join(os.Args[2:], ","))
		os.Exit(7)
	}
	var name syscall.Utsname
	must(syscall.Uname(&name))
	var machine []byte
	for _, c := range name.Machine {
		if c == 0 {
			break
		}
		machine = append(machine, byte(c))
	}
	fmt.Printf("%s %s\n", runtime.GOARCH, machine)

	data := make([]byte, 100_003)
	for i := range data {
		data[i] = byte(i * i >> 3)
	}
	integers(data)
	hashes(data)
	floats()
	threads()
	system(data)
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

// integers prints results of integer instructions: wide multiplication
// and division, rotations, bit counts, and arithmetic with carries.
func integers(data []byte) {
	h, x := uint64(0), uint64(0x9e3779b97f4a7c15)
	for i, b := range data {
		x ^= x<<13 | uint64(b)
		hi, lo := bits.Mul64(x, x|1)
		q, r := bits.Div64(hi%(lo|1), lo, lo|1)
		h = bits.RotateLeft64(h^q, i&63) + r + uint64(bits.OnesCount64(x)+bits.LeadingZeros64(lo)+bits.TrailingZeros32(uint32(hi)))
		h += uint64(int64(x)>>(i&31)) ^ uint64(int32(lo)/int32(b|1))
	}
	f := big.NewInt(1)
	for i := int64(2); i <= 300; i++ {
		f.Mul(f, big.NewInt(i))
	}
	fmt.Printf("integers %x %x\n", h, sha256.Sum256([]byte(f.String())))
}

// hashes prints what the processor's instructions for cryptography and
// checksums compute.
func hashes(data []byte) {
	block, err := aes.NewCipher(data[1:33])
	must(err)
	gcm, err := cipher.NewGCM(block)
	must(err)
	sealed := gcm.Seal(nil, data[:12], data, data[:100])
	opened, err := gcm.Open(nil, data[:12], sealed, data[:100])
	must(err)
	fmt.Printf("hashes %x %x %x %v\n", sha512.Sum512(data), sha256.Sum256(sealed),
		crc32.Checksum(data, crc32.MakeTable(crc32.Castagnoli)), slices.Equal(opened, data))
}

// floats prints the bits of floating-point results that IEEE 754
// determines.
func floats() {
	sum, single := 0.0, float32(0)
	for i := 1; i < 20_000; i++ {
		v := float64(i)
		sum = math.FMA(math.Sqrt(v), 1/v, sum)
		single += float32(1 / float32(i))
	}
	fmt.Printf("floats %x %x %v %v %d\n", math.Float64bits(sum), math.Float32bits(single),
		math.Floor(-2.5), math.IsNaN(math.Inf(1)-math.Inf(1)), int64(math.Trunc(-1e15/7)))
}

// threads prints a count several threads made with atomic additions,
// compare-and-swaps and a lock.
func threads() {
	var added, swapped atomic.Int64
	var mu sync.Mutex
	locked := 0
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			runtime.LockOSThread()
			for range 20_000 {
				added.Add(1)
				for v := swapped.Load(); !swapped.CompareAndSwap(v, v+1); v = swapped.Load() {
				}
				mu.Lock()
				locked++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	fmt.Printf("threads %d %d %d\n", added.Load(), swapped.Load(), locked)
}

// system prints results of system calls whose numbers, flags or
// structures are each architecture's own.
func system(data []byte) {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGUSR1)
	must(syscall.Kill(os.Getpid(), syscall.SIGUSR1))
	fmt.Printf("signal %v\n", <-signals)

	func() {
		defer func() { fmt.Printf("fault %v\n", recover()) }()
		var p *[4]int
		fmt.Println(p[len(os.Args)])
	}()

	out, err := exec.Command("/proc/self/exe", "child", "a", "b").Output()
	fmt.Printf("%sexit %v\n", out, err)

	dir, err := os.MkdirTemp("", "")
	must(err)
	path := dir + "/file"
	must(os.WriteFile(path, data, 0o640))
	when := time.Unix(1_700_000_000, 123_456_789)
	must(os.Chtimes(path, when, when))
	f, err := os.OpenFile(path, os.O_RDWR|os.O_APPEND|syscall.O_NOFOLLOW, 0)
	must(err)
	mapped, err := syscall.Mmap(int(f.Fd()), 0, len(data), syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
	must(err)
	mapped[5] = 'x'
	must(syscall.Munmap(mapped))
	info, err := f.Stat()
	must(err)
	content, err := os.ReadFile(path)
	must(err)
	must(f.Close())
	_, notDirectory := os.OpenFile(path, syscall.O_DIRECTORY, 0)
	fmt.Printf("file %d %v %s %c %v\n", info.Size(), info.Mode(), info.ModTime().UTC().Format("2006-01-02"), content[5], notDirectory != nil)

	var document any
	must(json.Unmarshal([]byte(`{"b":[1,2.5,null],"a":"é"}`), &document))
	text, err := json.Marshal(document)
	must(err)
	fmt.Printf("json %s\n", text)
}
