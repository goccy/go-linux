package translate

import "syscall"

func init() {
	v, err := syscall.SysctlUint32("hw.optional.armv8_1_atomics")
	lseHost = err == nil && v == 1
	v, err = syscall.SysctlUint32("hw.optional.armv8_crc32")
	crcHost = err == nil && v == 1
}
