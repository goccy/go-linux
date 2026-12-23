package kernel

import (
	"sync/atomic"
	"unsafe"

	"github.com/goccy/linuxwasm2go"
	"github.com/goccy/linuxwasm2go/base"
)

// Host interrupt lines: bits of the kernel's wasm_host_irqs word.
const (
	irqNet   = 2
	irqVsock = 6
	// irqSnapshot asks the kernel to bring every task to rest and call
	// wasm_snapshot_point; irqDropCaches, set with it, to write back
	// and drop its file caches first.
	irqSnapshot   = 8
	irqDropCaches = 11
)

// raiseIRQ asks for the interrupt and ends an idle wait. It may be
// called from any goroutine.
func (k *Kernel) raiseIRQ(line uint) { k.raiseIRQs(1 << line) }

// raiseIRQs raises several interrupts so that the kernel sees them
// together. The bits go into wasm_host_irqs, CPU 0's word of pending
// interrupts, at once: the other CPUs set their interprocessor interrupts
// there too, with atomic operations, as the host does. The notify ends
// CPU 0's wait for the word, in the kernel (a lock's wait) or in its idle
// wait (Poll_oneoff). Raised after the kernel has given its memory back,
// they go nowhere.
func (k *Kernel) raiseIRQs(bits uint32) {
	k.irqMu.RLock()
	if k.irqWord != nil {
		// k.mod is CPU 0's instance while the word is there: it is set
		// before takeIRQWord and cleared after dropIRQWord.
		atomic.OrUint32(k.irqWord, bits)
		base.Notify(k.mod, uint64(linuxwasm2go.WasmHostIrqs(k.mod)), -1)
	}
	k.irqMu.RUnlock()
	k.wakeIdle()
}

// takeIRQWord points raiseIRQs at the word of CPU 0's instance m, k.mod.
func (k *Kernel) takeIRQWord(m *base.Module) {
	k.irqMu.Lock()
	k.irqWord = (*uint32)(unsafe.Pointer(&m.Memory[linuxwasm2go.WasmHostIrqs(m)]))
	k.irqMu.Unlock()
}

// clearIRQs clears CPU 0's word: interrupts raised for a saved kernel are
// gone with their host (Restore). A device may raise one meanwhile, so the
// word is cleared atomically, and raiseQueued raises what is queued after.
func (k *Kernel) clearIRQs() {
	k.irqMu.RLock()
	if k.irqWord != nil {
		atomic.StoreUint32(k.irqWord, 0)
	}
	k.irqMu.RUnlock()
}

// raiseQueued raises the interrupts of the devices that have something
// queued for the guest: what they raised before the word was there (New,
// Restore) went nowhere, and they raise again only once the guest has
// emptied their queue.
func (k *Kernel) raiseQueued() {
	if n := k.net; n != nil {
		n.mu.Lock()
		queued := n.count != 0
		n.mu.Unlock()
		if queued {
			k.raiseIRQ(irqNet)
		}
	}
	k.vsock.mu.Lock()
	queued := len(k.vsock.toGuest) != 0
	k.vsock.mu.Unlock()
	if queued {
		k.raiseIRQ(irqVsock)
	}
}

// dropIRQWord stops raiseIRQs before the memory goes.
func (k *Kernel) dropIRQWord() {
	k.irqMu.Lock()
	k.irqWord = nil
	k.irqMu.Unlock()
}

// irqsPending says whether CPU 0 has an interrupt pending.
func (k *Kernel) irqsPending() bool {
	k.irqMu.RLock()
	defer k.irqMu.RUnlock()
	return k.irqWord != nil && atomic.LoadUint32(k.irqWord) != 0
}
