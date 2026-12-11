// Package bindspec reads the host directory of a bind as docker writes
// one: HOSTDIR:PATH[:OPTIONS].
package bindspec

import (
	"path/filepath"
	"strings"
)

// Split cuts spec at the colon that ends the host directory, and the
// rest at its colons. That colon is the first one after the drive's of
// a path that starts with a drive (C:\dir, \\?\C:\dir on Windows): no
// other part of a host directory's path has one of its own, as no share
// of the host's (\\host\share) has one in its name. It is false for a
// spec without that colon.
func Split(spec string) (host string, rest []string, ok bool) {
	start := driveEnd(spec)
	end := strings.IndexByte(spec[start:], ':')
	if end < 0 {
		return "", nil, false
	}
	return spec[:start+end], strings.Split(spec[start+end+1:], ":"), true
}

// driveEnd is the length of the drive spec starts with (C:, \\?\C:),
// or 0 for a spec that starts with none: filepath.VolumeName says what
// the host takes for a volume, whose colon, if any, is a drive's only
// after a letter alone or a device path's prefix.
func driveEnd(spec string) int {
	volume := filepath.VolumeName(spec)
	n := len(volume)
	if n < 2 || volume[n-1] != ':' || !isLetter(volume[n-2]) {
		return 0
	}
	switch filepath.ToSlash(volume[:n-2]) {
	case "", `//?/`, `//./`, `/??/`:
		return n
	}
	return 0
}

func isLetter(c byte) bool { return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' }
