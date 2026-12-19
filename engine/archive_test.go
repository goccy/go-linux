package engine

import (
	"archive/tar"
	"bytes"
	"context"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	linux "github.com/goccy/go-linux"
)

func TestArchiveDownloadStartsBeforeTheLastFileIsRead(t *testing.T) {
	first := bytes.Repeat([]byte("a"), 32<<10)
	started, release := make(chan struct{}), make(chan struct{})
	var signalStart, unblock sync.Once
	finish := func() { unblock.Do(func() { close(release) }) }
	fsys := archiveTestFS{MapFS: fstest.MapFS{
		"first": {Data: first},
		"last":  {Data: []byte("last file")},
	}, name: "last", wait: func() {
		signalStart.Do(func() { close(started) })
		<-release
	}}
	httpServer := serveArchiveTest(t, fsys)
	defer finish()

	// A buffered archive never answers, as the guest stays blocked on
	// the last file until the client has read the first: the deadline
	// only bounds that hang, so it leaves room for a slow runner.
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, httpServer.URL+"/containers/fixture/archive?path=/work/.", nil)
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		response *http.Response
		err      error
	}
	ready := make(chan result, 1)
	go func() {
		response, err := httpServer.Client().Do(r)
		ready <- result{response, err}
	}()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("the guest never began reading the last file")
	}
	var response *http.Response
	select {
	case got := <-ready:
		if got.err != nil {
			t.Fatal(got.err)
		}
		response = got.response
	case <-ctx.Done():
		t.Fatal("no response while the last file is blocked; the archive is buffered")
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			t.Error(err)
		}
	}()
	if response.StatusCode != http.StatusOK || response.Header.Get("X-Docker-Container-Path-Stat") == "" {
		t.Fatalf("archive response: %s %v", response.Status, response.Header)
	}
	archive := tar.NewReader(response.Body)
	for _, name := range []string{"./", "./first", "./last"} {
		if name == "./last" {
			finish()
		}
		header, err := archive.Next()
		if err != nil {
			t.Fatalf("reading %s: %v", name, err)
		}
		if header.Name != name {
			t.Fatalf("entry name: got %q, want %q", header.Name, name)
		}
		if name == "./" {
			continue
		}
		want := first
		if name == "./last" {
			want = []byte("last file")
		}
		data, err := io.ReadAll(archive)
		if err != nil || !bytes.Equal(data, want) {
			t.Fatalf("%s: got %d bytes, want %d, read error: %v", name, len(data), len(want), err)
		}
	}
	if _, err := archive.Next(); err != io.EOF {
		t.Fatalf("archive end: %v", err)
	}
}

// The archive's bytes reach the client as they are written, even a
// small piece the server's response buffer could hold while the guest
// is blocked on the next file.
func TestArchiveResponseSendsEachWrite(t *testing.T) {
	piece := []byte("tail of a file")
	release := make(chan struct{})
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		archive := &archiveResponse{w: w}
		if _, err := archive.Write(piece); err != nil {
			t.Error(err)
		}
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer httpServer.Close()
	defer close(release)

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, httpServer.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := httpServer.Client().Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			t.Error(err)
		}
	}()
	got := make([]byte, len(piece))
	if _, err := io.ReadFull(response.Body, got); err != nil {
		t.Fatalf("reading the written piece while the writer waits: %v", err)
	}
	if !bytes.Equal(got, piece) {
		t.Fatalf("got %q, want %q", got, piece)
	}
}

func TestArchiveDownloadSkipsDisappearingDescendants(t *testing.T) {
	fsys := archiveTestFS{MapFS: fstest.MapFS{
		"first":  {Data: []byte("first file")},
		"middle": {Data: []byte("disappears after listing")},
		"zlast":  {Data: []byte("last file")},
	}, name: "middle", openErr: fs.ErrNotExist}
	server := serveArchiveTest(t, fsys)
	r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+"/containers/fixture/archive?path=/work/.", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := server.Client().Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			t.Error(err)
		}
	}()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("archive response: %s", response.Status)
	}
	archive := tar.NewReader(response.Body)
	for _, name := range []string{"./", "./first", "./zlast"} {
		header, err := archive.Next()
		if err != nil || header.Name != name {
			t.Fatalf("expected %q: got %v, %v", name, header, err)
		}
	}
	if _, err := archive.Next(); err != io.EOF {
		t.Fatalf("archive end: %v", err)
	}
}

func serveArchiveTest(t *testing.T, fsys fs.FS) *httptest.Server {
	t.Helper()
	vm, err := linux.New(linux.Config{Mounts: []linux.Mount{{Path: "/work", FS: fsys, ReadOnly: true}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := vm.Close(); err != nil {
			t.Error(err)
		}
	})
	s := New(Options{})
	s.containers["fixture"] = &container{id: "fixture", vm: vm}
	httpServer := httptest.NewServer(s)
	t.Cleanup(httpServer.Close)
	return httpServer
}

type archiveTestFS struct {
	fstest.MapFS
	name    string
	wait    func()
	openErr error
}

func (f archiveTestFS) Open(name string) (fs.File, error) {
	if name == f.name && f.openErr != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: f.openErr}
	}
	file, err := f.MapFS.Open(name)
	if err != nil || name != f.name || f.wait == nil {
		return file, err
	}
	return archiveTestFile{File: file, wait: f.wait}, nil
}

type archiveTestFile struct {
	fs.File
	wait func()
}

func (f archiveTestFile) Read(p []byte) (int, error) {
	f.wait()
	return f.File.Read(p)
}
