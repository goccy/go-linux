//go:build !((arm64 || amd64) && ((darwin && !ios) || linux))

package translate

import "errors"

type arena struct {
	base  uintptr
	ring  ring
	stubs [numStubs]uintptr
}

func newArena(int) (*arena, error) {
	return nil, errors.New("translate: translated code runs on amd64 and arm64 Linux and macOS only")
}

func (a *arena) place(translation) (uintptr, error) { return 0, nil }

func (a *arena) release() error { return nil }

func (a *arena) newState() (*state, error) {
	return nil, errors.New("translate: no state without an arena")
}

func (a *arena) openLinks(int, int) error { return nil }

func (a *arena) decommit(int) {}

func (a *arena) run(uintptr, *state, int64, bool) int64 { return 0 }

// Available reports whether translated code runs here: never on this
// system or processor.
func Available() error {
	_, err := newArena(minChunks)
	return err
}
