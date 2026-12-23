//go:build !linux && !freebsd && !darwin && !windows

package kernel

import (
	"errors"
	"time"
)

// threadTime returns the processor time the calling thread has used, which
// this package does not read on this system.
func threadTime() (time.Duration, error) { return 0, errors.ErrUnsupported }
