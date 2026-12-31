//go:build !unix

package main

// syncDir does nothing where a directory cannot be synced: a crash may
// lose the last files made or renamed.
func syncDir(string) error { return nil }
