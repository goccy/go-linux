package hosterrno

import "syscall"

// Package syscall has these names on Windows too, with numbers of its
// own that the system never gives: the system's are below.
const (
	// AddressInUse is the failure to listen on an address that another
	// socket has: WSAEADDRINUSE.
	AddressInUse syscall.Errno = 10048
	// ConnectionRefused is the failure to connect where nothing
	// listens: WSAECONNREFUSED.
	ConnectionRefused syscall.Errno = 10061
)
