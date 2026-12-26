package hostfs

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/goccy/go-linux/internal/p9"
)

// FileEntry is the fixed name under which a single host file is offered
// inside its synthetic 9p root directory.
const FileEntry = "file"

const filePath = "/" + FileEntry

// File is a single regular file of the host for a Mount. Every access
// goes through an os.Root on its parent directory and reaches only that
// one file: sibling entries cannot be listed, opened, created, removed
// or renamed, and a symbolic link put in the file's place afterwards is
// never followed.
type File struct {
	dir  *Dir
	name string
}

// OpenFile opens the host regular file at path (following symbolic
// links in path itself, as docker does for a bind source). Close it
// after the machines that mount it.
func OpenFile(path string) (*File, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, err
	}
	resolved, err = filepath.Abs(resolved)
	if err != nil {
		return nil, err
	}
	fi, err := os.Lstat(resolved)
	if err != nil {
		return nil, err
	}
	if err := checkRegular(path, fi); err != nil {
		return nil, err
	}
	parent, name := filepath.Dir(resolved), filepath.Base(resolved)
	dir, err := OpenDir(parent)
	if err != nil {
		return nil, err
	}
	if _, err := local("/" + name); err != nil {
		return nil, errors.Join(&fs.PathError{Op: "open", Path: path, Err: err}, dir.Close())
	}
	fi, err = dir.root.Lstat(name)
	if err != nil {
		return nil, errors.Join(err, dir.Close())
	}
	if err := checkRegular(path, fi); err != nil {
		return nil, errors.Join(err, dir.Close())
	}
	return &File{dir: dir, name: name}, nil
}

func checkRegular(path string, fi fs.FileInfo) error {
	if fi.IsDir() {
		return &fs.PathError{Op: "open", Path: path, Err: p9.EISDIR}
	}
	if !fi.Mode().IsRegular() {
		return &fs.PathError{Op: "open", Path: path, Err: p9.EINVAL}
	}
	return nil
}

// Close releases the parent directory handle. Mounts of the file fail
// afterwards.
func (f *File) Close() error { return f.dir.Close() }

// Open opens the host file when name is FileEntry, so File satisfies
// io/fs.FS without exposing any sibling in its parent directory.
func (f *File) Open(name string) (fs.File, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	if name != FileEntry {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	if err := (singleFile{f}).ensureRegular(); err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	return f.dir.IOFS().Open(f.name)
}

// FS returns the 9p file system offering only this file at "/file".
func (f *File) FS() p9.FS { return singleFile{f} }

// singleFile is the p9.FS view of a File: a read-only synthetic root
// directory containing only FileEntry.
type singleFile struct {
	file *File
}

func (s singleFile) target() string { return "/" + s.file.name }

func (s singleFile) ensureRegular() error {
	fi, err := s.file.dir.root.Lstat(s.file.name)
	if err != nil {
		return err
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		return p9.ELOOP
	}
	if !fi.Mode().IsRegular() {
		return p9.EPERM
	}
	return nil
}

func (s singleFile) Stat(path string) (p9.Attr, error) {
	switch path {
	case "/":
		return p9.Attr{Type: p9.TypeDir, Mode: 0o555, Nlink: 2, MTime: time.Unix(0, 0)}, nil
	case filePath:
		if err := s.ensureRegular(); err != nil {
			return p9.Attr{}, err
		}
		return s.file.dir.Stat(s.target())
	default:
		return p9.Attr{}, p9.ENOENT
	}
}

func (s singleFile) ReadDir(path string) ([]p9.DirEntry, error) {
	switch path {
	case "/":
		a, err := s.Stat(filePath)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil, nil
			}
			return nil, err
		}
		return []p9.DirEntry{{Name: FileEntry, Type: p9.TypeFile, Ino: a.Ino, Dev: a.Dev}}, nil
	case filePath:
		return nil, p9.ENOTDIR
	default:
		return nil, p9.ENOENT
	}
}

func (s singleFile) Open(path string, flags p9.OpenFlags) (p9.File, error) {
	switch path {
	case "/":
		return nil, p9.EISDIR
	case filePath:
		return s.file.dir.Open(s.target(), flags)
	default:
		return nil, p9.ENOENT
	}
}

func (s singleFile) Create(string, uint32) (p9.File, error) { return nil, p9.EROFS }
func (s singleFile) Mkdir(string, uint32) error             { return p9.EROFS }
func (s singleFile) Symlink(string, string) error           { return p9.EROFS }

func (s singleFile) Readlink(path string) (string, error) {
	if path == "/" || path == filePath {
		return "", p9.EINVAL
	}
	return "", p9.ENOENT
}

func (s singleFile) Remove(string, bool) error   { return p9.EROFS }
func (s singleFile) Rename(string, string) error { return p9.EROFS }
func (s singleFile) Link(string, string) error   { return p9.EROFS }

func (s singleFile) SetAttr(path string, attr p9.SetAttr) error {
	switch path {
	case "/":
		return p9.EROFS
	case filePath:
		if err := s.ensureRegular(); err != nil {
			return err
		}
		return s.file.dir.SetAttr(s.target(), attr)
	default:
		return p9.ENOENT
	}
}

func (s singleFile) StatFS() (p9.StatFS, error) { return s.file.dir.StatFS() }
