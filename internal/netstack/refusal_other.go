//go:build !windows

package netstack

import "syscall"

// datagramRefused is the error of a UDP socket whose datagram the
// remote refused with ICMP port unreachable.
const datagramRefused = syscall.ECONNREFUSED
