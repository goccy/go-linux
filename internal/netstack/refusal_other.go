//go:build !windows

package netstack

import "syscall"

// datagramRefused is the error of a UDP socket whose datagram the
// remote refused with ICMP port unreachable.
const datagramRefused = syscall.ECONNREFUSED

// reportRefusals has nothing to ask for: a connected UDP socket of
// these systems reports a refusal as it is.
func reportRefusals(Conn) {}
