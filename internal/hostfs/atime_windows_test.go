package hostfs

import (
	"os"
	"syscall"
	"time"
)

// accessTime is a host file's access time.
func accessTime(fi os.FileInfo) time.Time {
	return time.Unix(0, fi.Sys().(*syscall.Win32FileAttributeData).LastAccessTime.Nanoseconds())
}
