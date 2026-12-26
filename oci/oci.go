// Package oci makes OCI images the root file systems of go-linux
// machines: an image of a registry (Pull) or of an archive that docker
// save, podman save or another tool wrote (Load) becomes a
// linux.OCIImage, whose programs run in a machine of their own.
//
//	image, err := oci.Pull(ctx, "alpine:3.22", oci.Options{})
//	vm, err := linux.New(linux.Config{Image: image})
//	res, err := vm.Exec(ctx, "cat", "/etc/os-release")
//
// The image's own program is the machine's Entrypoint, and a server it
// runs is reached from the host through Publish, as with docker run -p:
//
//	image, err := oci.Pull(ctx, "redis:7-alpine", oci.Options{})
//	vm, err := linux.New(linux.Config{Image: image})
//	err = vm.Entrypoint().Start(ctx)
//	port, err := vm.Publish("tcp", "127.0.0.1:0", "127.0.0.1:6379")
//
// A machine runs the programs of 64-bit ARM and of x86-64 (amd64), each
// on an emulated processor, whatever the host's. Of an image with
// several variants the one for linux/arm64 is taken, else the one for
// linux/amd64; Options.Platform asks for one of them.
//
// An image is converted once, into one file of the cache directory: its
// layers laid over each other, as a read-only file system the machine's
// kernel reads directly. Machines share the file and keep their changes
// in their own memory.
//
// WriteTo writes that file out, and Read makes the image of its bytes
// again, with nothing converted and no cache: a program that embeds the
// file carries the container it runs in its own binary.
//
//	//go:embed alpine.img
//	var alpine []byte
//
//	image, err := oci.Read(bytes.NewReader(alpine))
//
// The extended attributes of an image's files are kept (file
// capabilities among them), but for those outside the name spaces
// user, trusted and security and the two of access control lists.
package oci

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	linux "github.com/goccy/go-linux"
	"github.com/goccy/go-linux/internal/erofs"
	"github.com/goccy/go-linux/internal/rootfs"
	"github.com/goccy/go-linux/internal/zstd"
)

// Options says how images are made.
type Options struct {
	// CacheDir is where converted images are kept, a file an image.
	// Empty is the directory go-linux/images in the user's cache
	// directory (os.UserCacheDir).
	CacheDir string
	// Username and Password are sent to the registry's token service by
	// Pull, for images that are not public.
	Username, Password string
	// Platform is the variant of an image that Pull and Load take:
	// LinuxARM64 or LinuxAMD64. Empty is LinuxARM64 where the image has
	// it, else LinuxAMD64. ErrPlatform reports an image without the
	// variant.
	Platform Platform
}

// Platform is the system and the processor a variant of an image is
// for, as docker's --platform names them.
type Platform string

// The platforms whose programs a machine runs.
const (
	// LinuxARM64 is Linux on 64-bit ARM.
	LinuxARM64 Platform = "linux/arm64"
	// LinuxAMD64 is Linux on x86-64.
	LinuxAMD64 Platform = "linux/amd64"
)

// system is the system of a machine, as images name it.
const system = "linux"

// architectures are the processors whose programs a machine runs, the
// one taken where an image has several first.
var architectures = []linux.Architecture{linux.ARM64, linux.AMD64}

// architectures are those of the image variants o asks for, the
// preferred first.
func (o Options) architectures() ([]linux.Architecture, error) {
	if o.Platform == "" {
		return architectures, nil
	}
	for _, a := range architectures {
		if o.Platform == Platform(system+"/"+string(a)) {
			return []linux.Architecture{a}, nil
		}
	}
	return nil, fmt.Errorf("oci: the platform %q is none a machine runs (%s)", o.Platform, platformNames(architectures))
}

// platformNames names the platforms of architectures.
func platformNames(architectures []linux.Architecture) string {
	names := make([]string, len(architectures))
	for i, a := range architectures {
		names[i] = system + "/" + string(a)
	}
	return strings.Join(names, " or ")
}

// noVariant is the ErrPlatform of an image that has none of the
// architectures' variants.
func noVariant(architectures []linux.Architecture) error {
	return fmt.Errorf("%w for %s", ErrPlatform, platformNames(architectures))
}

// platformError is the ErrPlatform of a configuration that is for
// another platform than those of architectures, or nil.
func (c *imageConfig) platformError(architectures []linux.Architecture) error {
	if c.OS == system && slices.Contains(architectures, c.Architecture) {
		return nil
	}
	return fmt.Errorf("%w: it is for %s/%s", noVariant(architectures), c.OS, c.Architecture)
}

// volumeLabel is the name of an image's volume.
const volumeLabel = "go-linux-root"

// Image is an OCI image as the root file system of machines. It
// may be the Image of several machines at once. Close it after them.
type Image struct {
	// r holds the converted image's file: the cache's file, which the
	// image owns and closes, or what Read was given, as a section
	// reader, which it leaves open.
	r      io.ReaderAt
	size   int64
	config linux.ImageConfig
}

// ReadAt reads from the image's file system.
func (i *Image) ReadAt(p []byte, off int64) (int, error) { return i.r.ReadAt(p, off) }

// Size is the size of the image's file system in bytes.
func (i *Image) Size() int64 { return i.size }

// Config is what the image says about the programs run from it.
func (i *Image) Config() linux.ImageConfig { return i.config }

// Close closes the image's file of the cache. An image Read made has
// nothing to close: what it reads stays its caller's.
func (i *Image) Close() error {
	if c, ok := i.r.(io.Closer); ok {
		return c.Close()
	}
	return nil
}

// WriteTo writes the converted image as one file, its file system and
// its configuration, as the cache keeps it: Read makes the image of
// it again without converting anything. A program that embeds the file
// (go:embed) carries the container it runs in its own binary.
func (i *Image) WriteTo(w io.Writer) (int64, error) {
	trailer, err := trailerOf(i.config)
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(w, io.NewSectionReader(i.r, 0, i.size))
	if err != nil {
		return n, fmt.Errorf("oci: %w", err)
	}
	m, err := w.Write(trailer)
	if err != nil {
		err = fmt.Errorf("oci: %w", err)
	}
	return n + int64(m), err
}

// Read makes the image of a converted image's file, as WriteTo writes
// it, that r holds from its start: one embedded in the program
// (go:embed, through bytes.NewReader), or an *os.File, for two. The file
// says where it ends, and what r holds after it is no part of it.
// Nothing is converted and no cache is used. Machines read their file
// system from r while they run, so r must not change while the image is
// in use; Close leaves it open. A file of another version of go-linux,
// which converts images another way, is refused: write it again with
// this one.
func Read(r io.ReaderAt) (*Image, error) {
	image, err := read(r)
	if err != nil {
		return nil, fmt.Errorf("oci: %w", err)
	}
	image.r = io.NewSectionReader(r, 0, image.size)
	return image, nil
}

// digest names a blob of an image by its content: "sha256:" and the
// hash in hexadecimal.
type digest string

// hex is the digest's hash, or an error for a digest of another kind
// or shape: it becomes part of file names and URLs.
func (d digest) hex() (string, error) {
	h, ok := strings.CutPrefix(string(d), "sha256:")
	if raw, err := hex.DecodeString(h); !ok || err != nil || len(raw) != sha256.Size {
		return "", fmt.Errorf("oci: %q is not a sha256 digest", string(d))
	}
	return strings.ToLower(h), nil
}

func digestOf(b []byte) digest {
	sum := sha256.Sum256(b)
	return digest("sha256:" + hex.EncodeToString(sum[:]))
}

// descriptor points to a blob (OCI content descriptor).
type descriptor struct {
	MediaType string `json:"mediaType"`
	Digest    digest `json:"digest"`
	Size      int64  `json:"size"`
	Platform  *struct {
		Architecture linux.Architecture `json:"architecture"`
		OS           string             `json:"os"`
	} `json:"platform"`
}

// manifest is an image manifest, or an index of manifests when it has
// Manifests.
type manifest struct {
	Config    descriptor   `json:"config"`
	Layers    []descriptor `json:"layers"`
	Manifests []descriptor `json:"manifests"`
}

// imageConfig is an image's configuration (OCI image configuration).
type imageConfig struct {
	Architecture linux.Architecture `json:"architecture"`
	OS           string             `json:"os"`
	Config       struct {
		User       string   `json:"User"`
		Env        []string `json:"Env"`
		Entrypoint []string `json:"Entrypoint"`
		Cmd        []string `json:"Cmd"`
		WorkingDir string   `json:"WorkingDir"`
		// The ports and volumes are the names of members: their
		// values say nothing.
		ExposedPorts map[string]struct{} `json:"ExposedPorts"`
		Volumes      map[string]struct{} `json:"Volumes"`
		StopSignal   string              `json:"StopSignal"`
		Healthcheck  *struct {
			Test        []string      `json:"Test"`
			Interval    time.Duration `json:"Interval"`
			Timeout     time.Duration `json:"Timeout"`
			StartPeriod time.Duration `json:"StartPeriod"`
			Retries     int           `json:"Retries"`
		} `json:"Healthcheck"`
	} `json:"config"`
}

// source is where an image comes from: its configuration, and its
// layers from the lowest up, each opened when it is its turn.
type source struct {
	config []byte
	layers []func() (io.ReadCloser, error)
	// architectures are those the configuration may be for: the one an
	// index gave the image for, or else those asked for.
	architectures []linux.Architecture
}

// conversion numbers how images are converted, in the names of the
// cache's files and in the trailer of each (a file WriteTo wrote has no
// name of the cache): an image converted another way is converted again.
// It changes whenever the same image would give another file.
const conversion = 6

// maxDocument bounds the JSON documents of an image.
const maxDocument = 8 << 20

// cached is the Image of a key, converted from its source unless the
// cache has it. The key names the whole image: its configuration and
// the content of each of its layers (the digest of its manifest, which
// names them by their digests).
func cached(key digest, opts Options, from func() (*source, error)) (*Image, error) {
	name, err := key.hex()
	if err != nil {
		return nil, err
	}
	wanted, err := opts.architectures()
	if err != nil {
		return nil, err
	}
	dir, err := cacheDir(opts)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, name+imageSuffix)
	if image, err := open(path); err == nil {
		// A digest may name a variant itself, which the cache then has
		// whatever platform it was made for.
		c := imageConfig{OS: system, Architecture: image.config.Architecture}
		if err := c.platformError(wanted); err != nil {
			return nil, errors.Join(err, image.Close())
		}
		return image, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	src, err := from()
	if err != nil {
		return nil, err
	}
	// Written under another name and given its own when complete: a
	// file of the cache is a whole image.
	out, err := os.CreateTemp(dir, name+".*.part")
	if err != nil {
		return nil, fmt.Errorf("oci: %w", err)
	}
	// A part that does not become the image goes, on every way out
	// (a panic of the conversion's too): after the rename there is no
	// part, and the Remove finds none.
	defer func() {
		out.Close()           //nolint:errcheck // the part is closed by now, or abandoned
		os.Remove(out.Name()) //nolint:errcheck // see above
	}()
	if err := convert(src, out); err != nil {
		return nil, err
	}
	if err := out.Close(); err != nil {
		return nil, fmt.Errorf("oci: %w", err)
	}
	if err := replaceFile(out.Name(), path); err != nil {
		return nil, fmt.Errorf("oci: %w", err)
	}
	return open(path)
}

// trailerMagic begins what follows the file system in the file of a
// converted image (whose superblock says where it ends): then the
// conversion as a u64, so that a file of another conversion is refused,
// the length of the image's configuration as a u64, and the
// configuration as JSON.
const trailerMagic = "go-linux image\n"

// open opens a converted image of the cache.
func open(path string) (*Image, error) {
	file, err := openRemovable(path)
	if err != nil {
		return nil, err
	}
	image, err := read(file)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("oci: %s: %w", path, err), file.Close())
	}
	return image, nil
}

// read makes the image of a converted image's file that r holds from
// its start.
func read(r io.ReaderAt) (*Image, error) {
	size, err := erofs.Size(r)
	if err != nil {
		return nil, fmt.Errorf("not a converted image: %w", err)
	}
	head := make([]byte, len(trailerMagic)+16)
	if err := readFull(r, head, size); err != nil {
		if !errors.Is(err, io.EOF) {
			return nil, err
		}
		// The file system's last byte tells a file system cut short from
		// one nothing follows.
		switch err := readFull(r, make([]byte, 1), size-1); {
		case errors.Is(err, io.EOF):
			return nil, errors.New("not a converted image: its file system is cut short")
		case err != nil:
			return nil, err
		}
		return nil, errors.New("not a converted image: nothing follows the file system")
	}
	if string(head[:len(trailerMagic)]) != trailerMagic {
		if c, ok := earlierConversion(r, size); ok {
			return nil, fmt.Errorf("%w (conversion %d, this go-linux makes %d): convert it again with this go-linux", ErrConversion, c, conversion)
		}
		return nil, errors.New("not a converted image: what follows the file system is no image's configuration")
	}
	if c := leUint64(head[len(trailerMagic):]); c != conversion {
		return nil, fmt.Errorf("%w (conversion %d, this go-linux makes %d): convert it again with this go-linux", ErrConversion, c, conversion)
	}
	length := leUint64(head[len(trailerMagic)+8:])
	if length > maxDocument {
		return nil, errors.New("not a converted image: a configuration larger than any")
	}
	raw := make([]byte, length)
	if err := readFull(r, raw, size+int64(len(head))); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("not a converted image: its configuration is cut short")
		}
		return nil, err
	}
	image := &Image{r: r, size: size}
	if err := json.Unmarshal(raw, &image.config); err != nil {
		return nil, fmt.Errorf("the image's configuration: %w", err)
	}
	// A file from before machines ran more than arm64's programs does
	// not say what its image is for.
	if image.config.Architecture == "" {
		image.config.Architecture = linux.ARM64
	}
	return image, nil
}

// readFull reads len(p) bytes at off: a read that fills p is whole even
// when it says io.EOF, as io.ReaderAt lets it, and one that does not says
// io.EOF where r holds no more.
func readFull(r io.ReaderAt, p []byte, off int64) error {
	n, err := r.ReadAt(p, off)
	switch {
	case n == len(p):
		return nil
	case err == nil:
		return io.ErrUnexpectedEOF
	}
	return err
}

// earlierConversion is the conversion of a file go-linux wrote before
// conversion 6, whose file system the configuration followed as JSON,
// then the JSON's length (u64), the conversion (u64) and trailerMagic.
func earlierConversion(r io.ReaderAt, size int64) (uint64, bool) {
	var raw json.RawMessage
	decoder := json.NewDecoder(io.NewSectionReader(r, size, maxDocument))
	if err := decoder.Decode(&raw); err != nil {
		return 0, false
	}
	length := decoder.InputOffset()
	tail := make([]byte, 16+len(trailerMagic))
	if readFull(r, tail, size+length) != nil || string(tail[16:]) != trailerMagic || leUint64(tail) != uint64(length) {
		return 0, false
	}
	return leUint64(tail[8:]), true
}

func leUint64(b []byte) uint64 {
	var v uint64
	for i := range 8 {
		v |= uint64(b[i]) << (8 * i)
	}
	return v
}

// convert writes the file of a converted image: the file system of the
// source's layers, then its configuration.
func convert(src *source, out *os.File) (err error) {
	var config imageConfig
	if err := json.Unmarshal(src.config, &config); err != nil {
		return fmt.Errorf("oci: the image's configuration: %w", err)
	}
	if err := config.platformError(src.architectures); err != nil {
		return err
	}
	tree, err := rootfs.New(out)
	if err != nil {
		return fmt.Errorf("oci: %w", err)
	}
	defer func() { err = errors.Join(err, tree.Close()) }()
	for i, layer := range src.layers {
		if err := apply(tree, layer); err != nil {
			return fmt.Errorf("oci: layer %d of %d: %w", i+1, len(src.layers), err)
		}
	}
	size, err := tree.Finish(volumeLabel, time.Now())
	if err != nil {
		return fmt.Errorf("oci: %w", err)
	}
	c := config.Config
	said := linux.ImageConfig{
		Architecture: config.Architecture,
		Entrypoint:   c.Entrypoint, Cmd: c.Cmd, Env: c.Env, WorkingDir: c.WorkingDir, User: c.User,
		ExposedPorts: slices.Sorted(maps.Keys(c.ExposedPorts)), Volumes: slices.Sorted(maps.Keys(c.Volumes)),
	}
	// A stop signal that is none of Linux's is left out, as SIGTERM:
	// docker too fails such an image only when it stops it.
	if stop, err := linux.ParseSignal(c.StopSignal); c.StopSignal != "" && err == nil {
		said.StopSignal = stop
	}
	// A check of "NONE" is the image's way of having none.
	if h := c.Healthcheck; h != nil && len(h.Test) > 0 && h.Test[0] != "NONE" {
		said.Healthcheck = &linux.Healthcheck{Test: h.Test, Interval: h.Interval, Timeout: h.Timeout, StartPeriod: h.StartPeriod, Retries: h.Retries}
	}
	trailer, err := trailerOf(said)
	if err != nil {
		return err
	}
	if _, err := out.WriteAt(trailer, size); err != nil {
		return fmt.Errorf("oci: %w", err)
	}
	return out.Truncate(size + int64(len(trailer)))
}

// trailerOf is what follows a converted image's file system:
// trailerMagic, the conversion, the length of the image's configuration,
// and the configuration as JSON.
func trailerOf(config linux.ImageConfig) ([]byte, error) {
	raw, err := json.Marshal(config)
	if err != nil {
		return nil, fmt.Errorf("oci: %w", err)
	}
	trailer := binary.LittleEndian.AppendUint64([]byte(trailerMagic), conversion)
	trailer = binary.LittleEndian.AppendUint64(trailer, uint64(len(raw)))
	return append(trailer, raw...), nil
}

// apply lays one layer over the tree: a tar archive, as it is or
// compressed with gzip or zstd, told by how it starts.
func apply(tree *rootfs.Tree, open func() (io.ReadCloser, error)) (err error) {
	layer, err := open()
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, layer.Close()) }()
	r := bufio.NewReaderSize(layer, 1<<20)
	head, err := r.Peek(4)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	var archive io.Reader = r
	switch {
	case bytes.HasPrefix(head, []byte{0x1f, 0x8b}):
		unzipped, openErr := gzip.NewReader(r)
		if openErr != nil {
			return openErr
		}
		// The deferred close joins apply's own result (a declared err
		// here would be another variable).
		defer func() { err = errors.Join(err, unzipped.Close()) }()
		archive = unzipped
	case bytes.Equal(head, []byte{0x28, 0xb5, 0x2f, 0xfd}):
		archive = zstd.NewReader(r)
	}
	if err := tree.Apply(archive); err != nil {
		return err
	}
	// The rest of the layer is read to its end, through the
	// decompressor, whose checksum is held against what it gave, and
	// as it is, which what checks its digest reads along.
	if _, err := io.Copy(io.Discard, archive); err != nil {
		return err
	}
	_, err = io.Copy(io.Discard, r)
	return err
}

// platformOf picks the manifest of an index for a machine: the one for
// its system and the first of the architectures wanted that the index
// has, or the only one of an index that names no platforms. With it come
// the architectures the image may be for: the one the index names.
func platformOf(index *manifest, wanted []linux.Architecture) (descriptor, []linux.Architecture, error) {
	for i, architecture := range wanted {
		for _, m := range index.Manifests {
			if m.Platform != nil && m.Platform.OS == system && m.Platform.Architecture == architecture {
				return m, wanted[i : i+1], nil
			}
		}
	}
	var unnamed []descriptor
	for _, m := range index.Manifests {
		if m.Platform == nil {
			unnamed = append(unnamed, m)
		}
	}
	if len(unnamed) == 1 {
		return unnamed[0], wanted, nil
	}
	return descriptor{}, nil, noVariant(wanted)
}
