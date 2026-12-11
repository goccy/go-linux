//go:build !windows

package hosterrno

import "syscall"

const (
	// AddressInUse is the failure to listen on an address that another
	// socket has.
	AddressInUse = syscall.EADDRINUSE
	// ConnectionRefused is the failure to connect where nothing
	// listens.
	ConnectionRefused = syscall.ECONNREFUSED
	// ReadOfDirectory is the failure to read a directory as a file is
	// read.
	ReadOfDirectory = syscall.EISDIR
)
