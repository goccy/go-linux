package kernel_test

import (
	"bufio"
	"encoding/binary"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
	"unsafe"

	"github.com/goccy/go-linux/internal/kernel"
)

// Kernels restored from one snapshot share its memory: each holds of its
// own only the pages it writes, not the pages the snapshot holds. The rest
// of their memory maps no file: a file's holes in a file system in memory
// (tmpfs) would take its room when touched.
func TestRestoredKernelsShareTheSnapshotsMemory(t *testing.T) {
	k := start(t, kernel.Config{})
	root(t, k, "true")
	snap := snapshot(t, k)
	if err := kernel.SnapshotImageErr(snap); errors.Is(err, errors.ErrUnsupported) {
		t.Skip("restored kernels copy the snapshot's memory on this host:", err)
	}
	var held int
	for _, run := range snap.Pages {
		held += len(run.Data)
	}
	for _, restored := range []*kernel.Kernel{restore(t, kernel.Config{}, snap), restore(t, kernel.Config{}, snap)} {
		root(t, restored, "true")
		// A kernel with a copy holds at least what the snapshot holds. A
		// guest write of 4 KiB makes a whole host page its own: a quarter
		// of the snapshot leaves room for hosts of 64 KiB pages.
		if own := privateBytes(t, kernel.GuestMemory(restored)); own >= held*3/4 {
			t.Errorf("a restored kernel holds %d bytes of memory of its own; the snapshot holds %d", own, held)
		}
		// The image may join the snapshot's runs with zeros, a quarter
		// of what it holds at most, and round them out to host pages.
		if mapped := fileBytes(t, kernel.GuestMemory(restored)); mapped > held*3/2 {
			t.Errorf("%d bytes of a restored kernel's memory map a file; the snapshot holds %d", mapped, held)
		}
	}
}

// privateBytes is how much of mem the process holds as memory of its
// own (/proc/self/pagemap, Documentation/admin-guide/mm/pagemap.rst):
// the pages that are present or swapped out and are not pages of a file
// or of shared memory.
func privateBytes(t *testing.T, mem []byte) int {
	t.Helper()
	const (
		present = 1 << 63
		swapped = 1 << 62
		file    = 1 << 61
	)
	f, err := os.Open("/proc/self/pagemap")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck // read only; nothing is lost if closing fails
	page := uintptr(os.Getpagesize())
	start := uintptr(unsafe.Pointer(unsafe.SliceData(mem)))
	pages := (uintptr(len(mem)) + page - 1) / page
	entries := make([]byte, 8*pages)
	if _, err := f.ReadAt(entries, int64(start/page*8)); err != nil {
		t.Fatal(err)
	}
	own := 0
	for i := range pages {
		e := binary.NativeEndian.Uint64(entries[8*i:])
		if e&(present|swapped) != 0 && e&file == 0 {
			own += int(page)
		}
	}
	return own
}

// fileBytes is how much of mem maps a file (/proc/self/maps, whose lines
// are start-end perms offset dev inode [path]; an inode of 0 maps none).
func fileBytes(t *testing.T, mem []byte) int {
	t.Helper()
	f, err := os.Open("/proc/self/maps")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck // read only; nothing is lost if closing fails
	start := uint64(uintptr(unsafe.Pointer(unsafe.SliceData(mem))))
	end := start + uint64(len(mem))
	total := 0
	lines := bufio.NewScanner(f)
	for lines.Scan() {
		fields := strings.Fields(lines.Text())
		if len(fields) < 5 || fields[4] == "0" {
			continue
		}
		from, to, ok := strings.Cut(fields[0], "-")
		if !ok {
			t.Fatalf("a line of /proc/self/maps without a range: %q", lines.Text())
		}
		lo, err1 := strconv.ParseUint(from, 16, 64)
		hi, err2 := strconv.ParseUint(to, 16, 64)
		if err1 != nil || err2 != nil {
			t.Fatalf("a line of /proc/self/maps without a range: %q", lines.Text())
		}
		if lo, hi := max(lo, start), min(hi, end); lo < hi {
			total += int(hi - lo)
		}
	}
	if err := lines.Err(); err != nil {
		t.Fatal(err)
	}
	return total
}
