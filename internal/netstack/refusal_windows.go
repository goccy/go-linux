package netstack

import "syscall"

// datagramRefused is the error of a UDP socket whose datagram the
// remote refused with ICMP port unreachable: Windows reports it as a
// connection that was reset.
const datagramRefused = syscall.WSAECONNRESET
