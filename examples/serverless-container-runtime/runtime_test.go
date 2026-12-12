package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	linux "github.com/goccy/go-linux"
)

// testImage is the Python image, opened once for every test.
var testImage = sync.OnceValues(func() (linux.Image, error) {
	return openImage(context.Background())
})

func newTestRuntime(t *testing.T, dir string) (*runtime, *httptest.Server) {
	t.Helper()
	image, err := testImage()
	if err != nil {
		t.Fatal(err)
	}
	rt, err := openRuntime(dir, image, linux.CPUConfig{})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(newServer(rt, nil, "localhost"))
	t.Cleanup(func() {
		srv.Close()
		rt.Close()
	})
	return rt, srv
}

// deployed is a space whose app is the example app.
func deployed(t *testing.T, rt *runtime) *space {
	t.Helper()
	s, err := rt.create("a reading list")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.deploy(context.Background(), []byte(exampleApp)); err != nil {
		t.Fatal(err)
	}
	return s
}

// call sends a request to the space's app, as a browser at
// http://ID.localhost/ does.
func call(t *testing.T, srv *httptest.Server, s *space, method, path, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = s.id + ".localhost"
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(resp.Body)
	if err := errors.Join(err, resp.Body.Close()); err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(data)
}

type book struct {
	ID    int    `json:"id"`
	Title string `json:"title"`
	Pages int    `json:"pages"`
	Read  bool   `json:"read"`
}

func books(t *testing.T, srv *httptest.Server, s *space) []book {
	t.Helper()
	code, body := call(t, srv, s, http.MethodGet, "/api/books", "")
	if code != http.StatusOK {
		t.Fatalf("GET /api/books: %d %s", code, body)
	}
	var list []book
	if err := json.Unmarshal([]byte(body), &list); err != nil {
		t.Fatalf("GET /api/books: %v: %s", err, body)
	}
	return list
}

func addBook(t *testing.T, srv *httptest.Server, s *space, title string) {
	t.Helper()
	code, body := call(t, srv, s, http.MethodPost, "/api/books", fmt.Sprintf(`{"title": %q, "pages": 100}`, title))
	if code != http.StatusCreated {
		t.Fatalf("POST /api/books: %d %s", code, body)
	}
}

func titles(list []book) string {
	var names []string
	for _, b := range list {
		names = append(names, b.Title)
	}
	return strings.Join(names, ",")
}

func sleepNow(t *testing.T, s *space) {
	t.Helper()
	s.sleepIfIdle(0)
	if s.statusNow().Running {
		t.Fatal("the app's machine still runs after sleepIfIdle")
	}
}

// Every change is saved before its answer: the machine is closed with
// nothing more to save, and the next request restores the last change.
func TestEveryChangeIsSavedAndWakesFromItsSnapshot(t *testing.T) {
	rt, srv := newTestRuntime(t, t.TempDir())
	s := deployed(t, rt)
	if gen := s.statusNow().Generation; gen != 1 {
		t.Fatalf("generation after the deployment: %d, want 1", gen)
	}
	addBook(t, srv, s, "first")
	// Changes at once are saved one after the other.
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Go(func() { addBook(t, srv, s, fmt.Sprintf("concurrent-%d", i)) })
	}
	wg.Wait()
	// A request that changes nothing is not saved.
	books(t, srv, s)
	st := s.statusNow()
	if st.Generation != 6 || st.Saves != 6 {
		t.Fatalf("generation %d, saves %d after 5 changes; want 6 and 6", st.Generation, st.Saves)
	}
	if st.LastSave == nil || st.LastSave.Bytes == 0 {
		t.Fatalf("last save: %+v", st.LastSave)
	}

	sleepNow(t, s)
	got := books(t, srv, s)
	if len(got) != 5 || got[0].Title != "first" {
		t.Fatalf("after waking: %s, want first and 4 more", titles(got))
	}
	st = s.statusNow()
	if st.LastWake == nil || st.LastWake.From != fromSnapshot {
		t.Fatalf("last wake: %+v, want one from the snapshot", st.LastWake)
	}
	// Only the current generation is kept.
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	var dirs []string
	for _, e := range entries {
		if e.IsDir() {
			dirs = append(dirs, e.Name())
		}
	}
	if len(dirs) != 1 || dirs[0] != filepath.Base(s.genDir(6)) {
		t.Fatalf("generations on disk: %v, want only %s", dirs, filepath.Base(s.genDir(6)))
	}
}

// A snapshot that cannot be restored (another kernel wrote it, or it is
// damaged) does not lose the app: it is started from the generation's
// program and data, and saved again.
func TestWakeFromFilesWhenTheSnapshotCannotBeRestored(t *testing.T) {
	rt, srv := newTestRuntime(t, t.TempDir())
	s := deployed(t, rt)
	addBook(t, srv, s, "kept")
	sleepNow(t, s)
	if err := os.WriteFile(filepath.Join(s.genDir(2), snapshotFile), []byte("not a snapshot"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := books(t, srv, s); titles(got) != "kept" {
		t.Fatalf("after waking from the files: %q, want kept", titles(got))
	}
	st := s.statusNow()
	if st.LastWake == nil || st.LastWake.From != fromFiles || st.Generation != 3 {
		t.Fatalf("last wake %+v, generation %d; want one from the files and generation 3", st.LastWake, st.Generation)
	}
	// The generation saved after the start is a snapshot again.
	sleepNow(t, s)
	books(t, srv, s)
	if st := s.statusNow(); st.LastWake.From != fromSnapshot {
		t.Fatalf("second wake: %+v, want one from the snapshot", st.LastWake)
	}
}

// A change whose save fails is answered with an error and undone: the
// app goes back to the last generation saved.
func TestAChangeThatIsNotSavedIsUndone(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes into a read-only directory")
	}
	rt, srv := newTestRuntime(t, t.TempDir())
	s := deployed(t, rt)
	addBook(t, srv, s, "saved")
	// No generation directory can be made: the save fails.
	if err := os.Chmod(s.dir, 0o555); err != nil {
		t.Fatal(err)
	}
	code, body := call(t, srv, s, http.MethodPost, "/api/books", `{"title": "lost", "pages": 1}`)
	if err := os.Chmod(s.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if code != http.StatusBadGateway {
		t.Fatalf("POST whose save failed: %d %s, want 502", code, body)
	}
	if s.statusNow().Running {
		t.Fatal("the machine with the unsaved change still runs")
	}
	if got := books(t, srv, s); titles(got) != "saved" {
		t.Fatalf("after the failed save: %q, want saved", titles(got))
	}
}

// A new program is tried on a fork; one that fails leaves the app as it
// was, and one that works takes the app's data along.
func TestDeployOnAFork(t *testing.T) {
	rt, srv := newTestRuntime(t, t.TempDir())
	s := deployed(t, rt)
	addBook(t, srv, s, "before")

	err := s.deploy(context.Background(), []byte("import sys\nprint('broken on purpose')\nsys.exit(3)\n"))
	var problem *appProblem
	if !errors.As(err, &problem) || !strings.Contains(problem.text, "broken on purpose") {
		t.Fatalf("deploying a program that exits: %v, want an appProblem with its output", err)
	}
	if gen := s.statusNow().Generation; gen != 2 {
		t.Fatalf("generation after a failed deployment: %d, want 2", gen)
	}
	if got := books(t, srv, s); titles(got) != "before" {
		t.Fatalf("after a failed deployment: %q, want before", titles(got))
	}

	renamed := strings.Replace(exampleApp, "<h1>Reading list</h1>", "<h1>My books</h1>", 1)
	if err := s.deploy(context.Background(), []byte(renamed)); err != nil {
		t.Fatal(err)
	}
	if _, page := call(t, srv, s, http.MethodGet, "/", ""); !strings.Contains(page, "My books") {
		t.Fatal("the new program does not serve the page")
	}
	if got := books(t, srv, s); titles(got) != "before" {
		t.Fatalf("after the deployment: %q, want before", titles(got))
	}

	// A fork of an app whose snapshot cannot be restored is started from
	// the app's files.
	sleepNow(t, s)
	if err := os.WriteFile(filepath.Join(s.genDir(s.statusNow().Generation), snapshotFile), []byte("not a snapshot"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.deploy(context.Background(), []byte(exampleApp)); err != nil {
		t.Fatalf("deploying over a snapshot that cannot be restored: %v", err)
	}
	if got := books(t, srv, s); titles(got) != "before" {
		t.Fatalf("after deploying over the files: %q, want before", titles(got))
	}
}

// The apps outlive the process: a new runtime on the same directory
// serves them as they were.
func TestAppsOutliveTheProcess(t *testing.T) {
	dir := t.TempDir()
	rt, srv := newTestRuntime(t, dir)
	s := deployed(t, rt)
	addBook(t, srv, s, "durable")
	srv.Close()
	rt.Close()
	// A space a crash left without its record does not keep the others
	// from serving.
	if err := os.Mkdir(filepath.Join(dir, "spaces", "damaged"), 0o755); err != nil {
		t.Fatal(err)
	}

	rt2, srv2 := newTestRuntime(t, dir)
	if _, ok := rt2.space("damaged"); ok {
		t.Error("a space without space.json was loaded")
	}
	s2, ok := rt2.space(s.id)
	if !ok {
		t.Fatalf("space %s is gone", s.id)
	}
	if got := books(t, srv2, s2); titles(got) != "durable" {
		t.Fatalf("after a restart: %q, want durable", titles(got))
	}
}

func TestSpaceID(t *testing.T) {
	for _, c := range []struct {
		host string
		id   string
		ok   bool
	}{
		{"ab12cd34.localhost:8080", "ab12cd34", true},
		{"AB12CD34.localhost", "ab12cd34", true},
		{"localhost:8080", "", false},
		{"x.y.localhost:8080", "", false},
		{".localhost", "", false},
		{"example.com", "", false},
	} {
		id, ok := spaceID(c.host, "localhost")
		if id != c.id || ok != c.ok {
			t.Errorf("spaceID(%q) = %q, %v; want %q, %v", c.host, id, ok, c.id, c.ok)
		}
	}
}

func TestPythonBlock(t *testing.T) {
	for _, c := range []struct {
		reply, program string
		ok             bool
	}{
		{"Here:\n```python\nprint(1)\n```\nDone.", "print(1)\n", true},
		{"```\nprint(2)\n```", "print(2)\n", true},
		{"```python\nprint(3)\n", "", false},
		{"no code", "", false},
	} {
		program, ok := pythonBlock(c.reply)
		if program != c.program || ok != c.ok {
			t.Errorf("pythonBlock(%q) = %q, %v; want %q, %v", c.reply, program, ok, c.program, c.ok)
		}
	}
}

// An app whose program had ended when it was saved can still get a new
// program.
func TestDeployOverAProgramThatEnded(t *testing.T) {
	rt, srv := newTestRuntime(t, t.TempDir())
	s := deployed(t, rt)
	addBook(t, srv, s, "kept")
	s.gate.Lock()
	s.mu.Lock()
	err := runScript(context.Background(), s.vm, `kill -9 "$(cat /tmp/app.pid)"; while [ ! -e /tmp/app.exit ]; do sleep 0.05; done`)
	if err == nil {
		err = s.saveLocked(context.Background(), s.vm, s.program)
	}
	s.mu.Unlock()
	s.gate.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.deploy(context.Background(), []byte(exampleApp)); err != nil {
		t.Fatalf("deploying over a program that ended: %v", err)
	}
	if got := books(t, srv, s); titles(got) != "kept" {
		t.Fatalf("after the deployment: %q, want kept", titles(got))
	}
}

// An app whose server keeps HTTP/1.1 connections open, and serves one
// at a time, is not held by a connection the runtime left idle.
func TestAnAppThatKeepsConnectionsOpen(t *testing.T) {
	rt, srv := newTestRuntime(t, t.TempDir())
	s, err := rt.create("a reading list over HTTP/1.1")
	if err != nil {
		t.Fatal(err)
	}
	program := strings.Replace(exampleApp, "class Handler(BaseHTTPRequestHandler):\n",
		"class Handler(BaseHTTPRequestHandler):\n    protocol_version = \"HTTP/1.1\"\n", 1)
	if program == exampleApp {
		t.Fatal("the example app has no Handler class to change")
	}
	if err := s.deploy(context.Background(), []byte(program)); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	for i := range 3 {
		addBook(t, srv, s, fmt.Sprintf("book-%d", i))
		books(t, srv, s)
	}
	if took := time.Since(start); took > 30*time.Second {
		t.Fatalf("6 requests took %v", took)
	}
}
