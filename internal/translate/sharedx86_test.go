package translate

import (
	"encoding/binary"
	"testing"
)

// An arm64 program writes code into a page that an x86-64 one has run code
// from, through a write entry of its TLB, and runs it from there. That the
// page still counts as one of x86-64 code must not cost the translator the
// record of it that it is about to use.
func TestARM64CodeInFormerX86Page(t *testing.T) {
	const (
		x86CPU, x86Regs         = 0x4000, 0x5000
		code, data, alias       = 0x400000, 0x10000000, 0x20000000
		nop, svc                = 0xd503201f, 0xd4000001
		strX1X19, brX3          = 0xf9000261, 0xd61f0060
		x86Entry, x86AfterFirst = alias + 0x100, alias + 0x102
	)
	m := newMachine(t)
	s := NewShared()
	var cpus [2]*CPU
	for i := range cpus {
		c, err := s.NewCPU(0)
		if err != nil {
			t.Skip(err)
		}
		c.features = ISAKwemu
		c.OnStores(func(uint64) {})
		cpus[i] = c
	}
	arm, x86 := cpus[0], cpus[1]
	m.cpu = arm
	hot := func(c *CPU, pcs ...uint64) {
		for _, pc := range pcs {
			c.entries[pcHash(pc)>>(64-entryBits)] = threshold - 1
		}
	}
	text, page := m.page(), m.page()
	m.mapPage(code, text, pteR|pteX)
	m.mapPage(data, page, pteR|pteW)
	m.mapPage(alias, page, pteR|pteX)
	le := binary.LittleEndian

	copy(m.mem[page+0x100:], []byte{0x31, 0xc0, 0x0f, 0x05}) // xor %eax, %eax; syscall
	copy(m.mem[x86CPU:x86CPU+0x100], m.mem[testCPU:testCPU+0x100])
	le.PutUint32(m.mem[x86Regs+x64MXCSR:], 0x1f80)
	le.PutUint64(m.mem[x86Regs+x64RFLAGS:], 0x202)
	le.PutUint64(m.mem[x86Regs+x64RIP:], x86Entry)
	le.PutUint64(m.mem[x86CPU+cpuBudget:], 1<<30)
	hot(x86, x86Entry, x86AfterFirst)
	if ev := x86.RunX86(m.mem, x86CPU, x86Regs, func() uint32 { return evSyscall }, func() {}); ev != evSyscall {
		t.Fatalf("the x86-64 program: event %d", ev)
	}
	x86.FlushAll()

	clear(m.mem[page : page+pageSize])
	m.put(text, strX1X19, brX3)
	le.PutUint64(m.mem[testRegs+8:], svc<<32|nop)
	le.PutUint64(m.mem[testRegs+8*3:], alias)
	le.PutUint64(m.mem[testRegs+8*19:], data)
	hot(arm, code, code+4, alias)
	if ev := m.run(code); ev != evSyscall {
		t.Fatalf("the arm64 program: event %d", ev)
	}
}
