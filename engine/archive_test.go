package engine

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"sync"
	"testing"
	"testing/fstest"
	"testing/synctest"
	"time"

	linux "github.com/goccy/go-linux"
)

// The tests run in a synctest bubble: the server, the client and the
// machine talk over in-process connections, so their timeouts are on
// the bubble's clock, which moves only when everything in the bubble
// is blocked. A timeout then fails a test that is stuck, never one
// that is slow.

func TestArchiveDownloadStartsBeforeTheLastFileIsRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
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
		client := serveArchiveTest(t, fsys)
		defer finish()

		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://engine/containers/fixture/archive?path=/work/.", nil)
		if err != nil {
			t.Fatal(err)
		}
		type result struct {
			response *http.Response
			err      error
		}
		ready := make(chan result, 1)
		go func() {
			response, err := client.Do(r)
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
		case <-time.After(2 * time.Second):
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
	})
}

// The archive's bytes reach the client as they are written: after a
// large piece, the small piece that follows is not held in the
// server's response buffer while the guest is blocked on the next
// file.
func TestArchiveResponseSendsEachWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pieces := [][]byte{bytes.Repeat([]byte("a"), 8<<10), []byte("tail of a file")}
		want := bytes.Join(pieces, nil)
		release := make(chan struct{})
		defer close(release)
		client := servePipe(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			archive := &archiveResponse{w: w}
			for _, piece := range pieces {
				if _, err := archive.Write(piece); err != nil {
					t.Error(err)
				}
			}
			<-release
		}))
		// The client reports to the test, not to t: when the response
		// holds the pieces, it is still reading after the test's end.
		type result struct {
			data []byte
			err  error
		}
		received := make(chan result, 1)
		go func() {
			response, err := client.Get("http://engine/")
			if err != nil {
				received <- result{err: err}
				return
			}
			got := make([]byte, len(want))
			n, err := io.ReadFull(response.Body, got)
			received <- result{data: got[:n], err: errors.Join(err, response.Body.Close())}
		}()
		// Once everything is blocked, the client has had all it will
		// get while the handler waits.
		synctest.Wait()
		select {
		case got := <-received:
			if got.err != nil || !bytes.Equal(got.data, want) {
				t.Errorf("got %d bytes, want %d, error: %v", len(got.data), len(want), got.err)
			}
		default:
			t.Error("the client is still waiting for the written pieces; the response holds their tail")
		}
	})
}

func TestArchiveDownloadSkipsDisappearingDescendants(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fsys := archiveTestFS{MapFS: fstest.MapFS{
			"first":  {Data: []byte("first file")},
			"middle": {Data: []byte("disappears after listing")},
			"zlast":  {Data: []byte("last file")},
		}, name: "middle", openErr: fs.ErrNotExist}
		client := serveArchiveTest(t, fsys)
		r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://engine/containers/fixture/archive?path=/work/.", nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := client.Do(r)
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
	})
}

// serveArchiveTest serves an engine with one container, a machine with
// fsys at /work, and returns a client of it.
func serveArchiveTest(t *testing.T, fsys fs.FS) *http.Client {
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
	return servePipe(t, s)
}

// servePipe serves handler over in-process connections and returns a
// client that dials them, so that the server's and the client's
// blocking stays inside a synctest bubble.
func servePipe(t *testing.T, handler http.Handler) *http.Client {
	t.Helper()
	listener := &pipeListener{conns: make(chan net.Conn), closed: make(chan struct{})}
	server := &http.Server{Handler: handler}
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	transport := &http.Transport{DialContext: listener.dial}
	t.Cleanup(func() {
		transport.CloseIdleConnections()
		if err := server.Close(); err != nil {
			t.Error(err)
		}
		if err := <-served; !errors.Is(err, http.ErrServerClosed) {
			t.Error(err)
		}
	})
	return &http.Client{Transport: transport}
}

// pipeListener is a net.Listener of in-process connections, each made
// by a dial.
type pipeListener struct {
	conns  chan net.Conn
	closed chan struct{}
	close  sync.Once
}

func (l *pipeListener) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	server, client := net.Pipe()
	select {
	case l.conns <- server:
		return client, nil
	case <-l.closed:
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.conns:
		return conn, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.close.Do(func() { close(l.closed) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return pipeAddr{} }

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "pipe" }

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
