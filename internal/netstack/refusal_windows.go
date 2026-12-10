package netstack

import (
	"syscall"
	"unsafe"
)

// datagramRefused is the error of a UDP socket whose datagram the
// remote refused with ICMP port unreachable: Windows reports it as a
// connection that was reset.
const datagramRefused = syscall.WSAECONNRESET

// reportRefusals asks the host to report a refused datagram to conn's
// reads, which Go turns off for every UDP socket it opens on Windows.
// A flow whose end is no host socket, or one the host does not take the
// request for, goes on without: its refusals reach no one, as a
// datagram lost on the way.
func reportRefusals(conn Conn) {
	socket, ok := conn.(syscall.Conn)
	if !ok {
		return
	}
	raw, err := socket.SyscallConn()
	if err != nil {
		return
	}
	raw.Control(func(fd uintptr) { //nolint:errcheck // see above
		report, returned := uint32(1), uint32(0)
		syscall.WSAIoctl(syscall.Handle(fd), syscall.SIO_UDP_CONNRESET, (*byte)(unsafe.Pointer(&report)), uint32(unsafe.Sizeof(report)), nil, 0, &returned, nil, 0) //nolint:errcheck // see above
	})
}
