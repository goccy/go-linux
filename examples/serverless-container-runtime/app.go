package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"strings"
	"time"

	linux "github.com/goccy/go-linux"
	"github.com/goccy/go-linux/oci"
)

// pythonImage is the image every app runs on. It is pinned by its
// digest: a snapshot can be restored only on the image it was taken on.
const pythonImage = "python:3.13-alpine@sha256:b47659d21a60135f52f162f9a9234784dcef99bdbaf6cd57c8486bfd0eddb29d"

// appAddress is where an app's program serves HTTP inside its machine.
const appAddress = "127.0.0.1:8000"

// The app's program and its database, in the machine.
const (
	programPath = "app/app.py" // as vm.FS names it: /app/app.py
	dataDir     = "/data"
)

// openImage opens the Python image from go-linux's cache, and pulls it
// the first time.
func openImage(ctx context.Context) (*oci.Image, error) {
	image, err := oci.Open(pythonImage, oci.Options{})
	if errors.Is(err, oci.ErrNotCached) {
		return oci.Pull(ctx, pythonImage, oci.Options{})
	}
	return image, err
}

// startScript starts the app's program detached from the Exec that runs
// the script: a program that an Exec runs ends with the machine it was
// started in, while one of the guest's own runs on in every machine
// restored from a snapshot. /tmp/app.log takes the program's output,
// /tmp/app.pid holds its process ID, and /tmp/app.exit its exit status
// once it has ended.
const startScript = `mkdir -p /data && rm -f /tmp/app.exit && ` +
	`setsid sh -c 'python3 -u /app/app.py >/tmp/app.log 2>&1 & echo $! >/tmp/app.pid; wait $!; echo $? >/tmp/app.exit' ` +
	`</dev/null >/dev/null 2>&1 &`

// stopScript ends the app's program, if it has not ended, and waits
// until it has: a program that does not end on SIGTERM within 5 s is
// killed.
const stopScript = `pid="$(cat /tmp/app.pid)"; kill "$pid" 2>/dev/null; i=0; ` +
	`while [ ! -e /tmp/app.exit ]; do i=$((i+1)); [ "$i" -eq 100 ] && kill -9 "$pid" 2>/dev/null; sleep 0.05; done`

// startTimeout bounds how long a program may take to take connections.
const startTimeout = 2 * time.Minute

// installProgram writes the app's program into the machine.
func installProgram(ctx context.Context, vm *linux.Machine, program []byte) (err error) {
	fsys, err := vm.FS(ctx)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, fsys.Close()) }()
	if err := fsys.Mkdir("app", 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	return fsys.WriteFile(programPath, program, 0o644)
}

// runScript runs a script of the platform's own in the machine.
func runScript(ctx context.Context, vm *linux.Machine, script string) error {
	res, err := vm.Exec(ctx, "sh", "-c", script)
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("%q exited with %d: %s", script, res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	return nil
}

// appProblem is what went wrong with an app's program, in words for the
// model that wrote it: a program that does not start or does not serve
// its page.
type appProblem struct{ text string }

func (p *appProblem) Error() string { return p.text }

// startApp starts the program installed in the machine and waits until
// it takes connections. A program that ends first is an *appProblem
// with its output.
func startApp(ctx context.Context, vm *linux.Machine) error {
	if err := runScript(ctx, vm, startScript); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, startTimeout)
	defer cancel()
	for {
		conn, err := vm.Dial(ctx, "tcp", appAddress)
		if err == nil {
			return conn.Close()
		}
		res, err := vm.Exec(ctx, "cat", "/tmp/app.exit")
		if err != nil {
			return err
		}
		if res.ExitCode == 0 {
			return &appProblem{fmt.Sprintf("the program ended with exit status %s before it took connections. Its output:\n%s",
				strings.TrimSpace(res.Stdout), appLog(ctx, vm))}
		}
		select {
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return &appProblem{fmt.Sprintf("the program did not take connections on port 8000 within %v. Its output:\n%s",
					startTimeout, appLog(context.WithoutCancel(ctx), vm))}
			}
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// stopTimeout bounds how long ending a program may take.
const stopTimeout = 30 * time.Second

// stopApp ends the app's program.
func stopApp(ctx context.Context, vm *linux.Machine) error {
	ctx, cancel := context.WithTimeout(ctx, stopTimeout)
	defer cancel()
	return runScript(ctx, vm, stopScript)
}

// appLog is the end of the program's output, which holds its errors.
func appLog(ctx context.Context, vm *linux.Machine) string {
	res, err := vm.Exec(ctx, "tail", "-n", "30", "/tmp/app.log")
	if err != nil {
		return "(the output could not be read: " + err.Error() + ")"
	}
	return res.Stdout
}

// machineClient is an HTTP client that reaches the app's program in a
// machine: no port of the host is involved.
func machineClient(vm *linux.Machine) *http.Client {
	return &http.Client{Transport: machineTransport(vm), Timeout: time.Minute}
}

func machineTransport(vm *linux.Machine) *http.Transport {
	return &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return vm.Dial(ctx, "tcp", appAddress)
		},
		ResponseHeaderTimeout: time.Minute,
		// A connection per request: an app's server may serve one
		// connection at a time, and an idle one kept open would hold it.
		DisableKeepAlives: true,
	}
}

// smokeTest asks the running app for its page, as a visitor's browser
// first does. A page that does not come is an *appProblem.
func smokeTest(ctx context.Context, vm *linux.Machine) (err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://app/", nil)
	if err != nil {
		return err
	}
	resp, err := machineClient(vm).Do(req)
	if err != nil {
		return &appProblem{fmt.Sprintf("GET / failed: %v. The program's output:\n%s", err, appLog(ctx, vm))}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if closeErr := resp.Body.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return &appProblem{fmt.Sprintf("GET / failed while reading the page: %v", err)}
	}
	if resp.StatusCode != http.StatusOK {
		return &appProblem{fmt.Sprintf("GET / answered %s, not 200 OK. The program's output:\n%s", resp.Status, appLog(ctx, vm))}
	}
	if media, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil || media != "text/html" {
		return &appProblem{fmt.Sprintf("GET / answered with Content-Type %q, not text/html", resp.Header.Get("Content-Type"))}
	}
	if len(strings.TrimSpace(string(body))) == 0 {
		return &appProblem{"GET / answered an empty page"}
	}
	return nil
}
