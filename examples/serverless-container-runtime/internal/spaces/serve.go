// Package spaces builds Next.js apps from what a user asks for and runs
// each in a Linux machine of its own, in one Go process: a small clone
// of the idea of app "spaces", where a user asks a model for an app in
// a chat and tries it at once, beside the chat.
//
// The model (go-llama) runs in this process, outside every machine. The
// apps run on go-linux, a serverless container runtime of a few hundred
// lines: a machine per app while the app is used, a snapshot per change
// of its data, and nothing but files while it is not used.
package spaces

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"path/filepath"
	goruntime "runtime"
	"sync"
	"time"

	linux "github.com/goccy/go-linux"
)

// Config is what Serve runs with.
type Config struct {
	// Addr is the address to serve the console and the apps at.
	Addr string
	// Data is the directory the apps are kept in.
	Data string
	// Models is the directory the coding model is downloaded to, once.
	Models string
	// Model is a GGUF model to write the apps with, in place of the one
	// downloaded; "" downloads it.
	Model string
	// Idle is how long an app's machine runs on after its last request.
	Idle time.Duration
	// ModelIdle is how long the model stays loaded after the last build.
	ModelIdle time.Duration
	// JIT is whether the machines translate their code to native code
	// with go-linux's BasicBlockJIT (arm64 Linux and macOS hosts).
	JIT bool
}

// DefaultJIT is whether the machines translate their code to native
// code unless told otherwise: on an arm64 host, where go-linux's JIT
// runs (Linux and macOS; elsewhere the machines interpret their code
// whatever Config.JIT says).
var DefaultJIT = goruntime.GOARCH == "arm64"

// Serve downloads the coding model and installs the toolchain, when a
// run before has not, then serves the console and the apps until ctx
// is done.
func Serve(ctx context.Context, c Config) (err error) {
	ctx, stop := context.WithCancel(ctx)
	defer stop()

	// The address is taken first: one in use ends Serve before anything
	// is loaded. The server closes the listener.
	ln, err := net.Listen("tcp", c.Addr)
	if err != nil {
		return err
	}

	// The model downloads while the toolchain installs: on a first run
	// both take minutes, and later runs find both where they left them.
	type modelResult struct {
		path string
		err  error
	}
	fetched := make(chan modelResult, 1)
	go func() {
		if c.Model != "" {
			fetched <- modelResult{path: c.Model}
			return
		}
		path, err := fetchModel(ctx, c.Models, codingModel)
		if err != nil {
			stop() // a failed download ends the start now, not after the toolchain
		}
		fetched <- modelResult{path, err}
	}()
	// waitModel is the model's path, once it is there. Every return
	// below waits for it, so that no download runs on unwatched.
	waitModel := sync.OnceValues(func() (string, error) {
		m := <-fetched
		return m.path, m.err
	})
	// failed ends the start. A failed download is the reason, when there
	// is one: it cancelled what failed after it.
	failed := func(err error) error {
		stop()
		if _, modelErr := waitModel(); modelErr != nil && !errors.Is(modelErr, context.Canceled) {
			err = modelErr
		}
		return errors.Join(err, ln.Close())
	}

	log.Printf("opening %s", nodeImage)
	image, err := openImage(ctx)
	if err != nil {
		return failed(err)
	}
	defer func() { err = errors.Join(err, image.Close()) }()
	modules, err := prepareToolchain(ctx, filepath.Join(c.Data, "toolchain"), image, cpuConfig(c.JIT))
	if err != nil {
		return failed(err)
	}
	toolchain, err := linux.OpenHostDir(modules)
	if err != nil {
		return failed(err)
	}
	// Closed after the runtime has closed the machines that mount it.
	defer func() { err = errors.Join(err, toolchain.Close()) }()
	rt, err := openRuntime(c.Data, image, cpuConfig(c.JIT), toolchain)
	if err != nil {
		return failed(err)
	}
	defer rt.Close()

	modelPath, err := waitModel()
	if err != nil {
		return errors.Join(err, ln.Close())
	}
	// The model is loaded by the first build, not now: a runtime that
	// builds nothing holds none of its memory.
	coder, err := newCoder(modelPath)
	if err != nil {
		return errors.Join(err, ln.Close())
	}
	builder := newBuilder(coder, c.ModelIdle)
	built := make(chan struct{})
	go func() {
		defer close(built)
		builder.run(ctx)
	}()
	go rt.sleepIdle(c.Idle, ctx.Done())

	srv := &http.Server{
		Handler:           newServer(rt, builder, "localhost"),
		ReadHeaderTimeout: 10 * time.Second,
	}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ln) }()
	log.Printf("the console is at http://localhost%s/", portOf(ln.Addr().String()))
	var serveErr error
	select {
	case serveErr = <-served: // the server failed
	case <-ctx.Done():
		// Shutdown waits for the requests in flight, which use the
		// runtime, before the runtime is closed.
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		if err := srv.Shutdown(shutdown); err != nil {
			log.Printf("shutting the server down: %v", err)
		}
		cancel()
		if err := <-served; !errors.Is(err, http.ErrServerClosed) {
			serveErr = err
		}
	}
	// The builder stops, and unloads the model, before the runtime closes.
	stop()
	<-built
	return serveErr
}

// cpuConfig is the processor of the apps' machines.
func cpuConfig(jit bool) linux.CPUConfig {
	if jit {
		return linux.CPUConfig{JIT: linux.BasicBlockJIT}
	}
	return linux.CPUConfig{}
}

// portOf is ":PORT" of a listening address, for the console's URL.
func portOf(addr string) string {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return ""
	}
	return ":" + port
}
