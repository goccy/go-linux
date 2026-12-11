package p9

import "syscall"

// The error codes of Windows (winerror.h) that its file system calls
// fail with and package syscall does not name.
const (
	errorInvalidFunction     syscall.Errno = 1
	errorTooManyOpenFiles    syscall.Errno = 4
	errorInvalidHandle       syscall.Errno = 6
	errorNotSameDevice       syscall.Errno = 17
	errorWriteProtect        syscall.Errno = 19
	errorSharingViolation    syscall.Errno = 32
	errorLockViolation       syscall.Errno = 33
	errorHandleDiskFull      syscall.Errno = 39
	errorNotSupported        syscall.Errno = 50
	errorInvalidParameter    syscall.Errno = 87
	errorDiskFull            syscall.Errno = 112
	errorInvalidName         syscall.Errno = 123
	errorNegativeSeek        syscall.Errno = 131
	errorBadPathname         syscall.Errno = 161
	errorFilenameExcedRange  syscall.Errno = 206
	errorDeletePending       syscall.Errno = 303
	errorFileTooLarge        syscall.Errno = 223
	errorDirectory           syscall.Errno = 267
	errorTooManyLinks        syscall.Errno = 1142
	errorUserMappedFile      syscall.Errno = 1224
	errorDiskQuotaExceeded   syscall.Errno = 1295
	errorCantResolveFilename syscall.Errno = 1921
	errorNotAReparsePoint    syscall.Errno = 4390
)

// systemErrnos maps the error codes of Windows to Linux's by meaning.
// Package syscall's own error numbers (hostErrnos) are made up on
// Windows, for the few errors the Go library finds itself, except
// ENOENT and ENOTDIR, which are the codes of a file and of a path that
// was not found.
var systemErrnos = map[syscall.Errno]Errno{
	// A path is not found when a directory on the way to the name is
	// missing or is no directory. The server asks for names below
	// directories it has seen, so the directory went away.
	syscall.ERROR_PATH_NOT_FOUND: ENOENT,
	errorTooManyOpenFiles:        EMFILE,
	syscall.ERROR_ACCESS_DENIED:  EACCES,
	errorInvalidHandle:           EBADF,
	errorNotSameDevice:           EXDEV,
	errorWriteProtect:            EROFS,
	// A file another program has open in a way that excludes this use.
	errorSharingViolation:     EBUSY,
	errorLockViolation:        EBUSY,
	errorHandleDiskFull:       ENOSPC,
	errorNotSupported:         EOPNOTSUPP,
	syscall.EWINDOWS:          EOPNOTSUPP,
	syscall.ERROR_FILE_EXISTS: EEXIST,
	errorInvalidParameter:     EINVAL,
	errorDiskFull:             ENOSPC,
	// A name with a character Windows keeps for itself, as on Linux's
	// own file systems for Windows volumes.
	errorInvalidName:                 EINVAL,
	errorNegativeSeek:                EINVAL,
	syscall.ERROR_DIR_NOT_EMPTY:      ENOTEMPTY,
	errorBadPathname:                 EINVAL,
	syscall.ERROR_ALREADY_EXISTS:     EEXIST,
	errorFilenameExcedRange:          ENAMETOOLONG,
	errorFileTooLarge:                EFBIG,
	errorDirectory:                   ENOTDIR,
	errorTooManyLinks:                EMLINK,
	errorUserMappedFile:              EBUSY,
	errorDiskQuotaExceeded:           EDQUOT,
	syscall.ERROR_PRIVILEGE_NOT_HELD: EPERM,
	errorCantResolveFilename:         ELOOP,
	// What is read as a link is none.
	errorNotAReparsePoint: EINVAL,
	// An operation the volume does not have, as a link on FAT, which
	// Linux refuses so too.
	errorInvalidFunction: EPERM,
	// A file removed while it is open, where the volume keeps its name
	// until it is closed: it is gone for every other use.
	errorDeletePending: ENOENT,
}
