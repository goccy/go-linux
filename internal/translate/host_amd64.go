package translate

// host is the translator of this processor's instruction set.
var host = amd64ISA

// The guest's LSE atomics are translated (x86translate.go, atomic).
func init() { lseHost = true }
