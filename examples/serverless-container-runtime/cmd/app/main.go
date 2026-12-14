// Command app builds Next.js apps from what a user asks for and runs
// each in a Linux machine of its own, in one Go process: a small clone
// of the idea of app "spaces", where a user asks a model for an app in
// a chat and tries it at once, beside the chat.
//
//	go run ./cmd/app   # then open http://localhost:8080/
//
// The first run downloads the coding model from Hugging Face and
// installs Next.js; later runs start from what they left.
//
// The model (go-llama) runs in this process, outside every machine. The
// apps run on go-linux, a serverless container runtime of a few hundred
// lines: a machine per app while the app is used, a snapshot per change
// of its data, and nothing but files while it is not used.
package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	goruntime "runtime"
	"sync"
	"syscall"
	"time"

	linux "github.com/goccy/go-linux"
)

func main() {
	log.SetFlags(log.Ltime)
	// Interrupted while it starts, the command ends as it does once
	// started: without an error.
	if err := run(); err != nil && !errors.Is(err, context.Canceled) {
		log.Fatal(err)
	}
}

func run() (err error) {
	addr := flag.String("addr", "127.0.0.1:8080", "the address to serve the console and the apps at")
	data := flag.String("data", "data", "the directory the apps are kept in")
	models := flag.String("models", "models", "the directory the coding model is downloaded to, once")
	model := flag.String("model", "", "a GGUF model to write the apps with, in place of the one downloaded")
	idle := flag.Duration("idle", 5*time.Second, "how long an app's machine runs on after its last request")
	modelIdle := flag.Duration("model-idle", 5*time.Minute, "how long the model stays loaded after the last build")
	jit := flag.Bool("jit", defaultJIT, "translate the machines' code to native code with go-linux's BasicBlockJIT (arm64 Linux and macOS hosts)")
	flag.Parse()
	if goruntime.GOOS == "darwin" && goruntime.GOARCH == "amd64" {
		log.Printf("this is an amd64 build: on Apple silicon it runs under Rosetta, without go-linux's JIT, and builds apps several times slower (run it with GOARCH=arm64)")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// The address is taken first: one in use ends the command before
	// anything is loaded. Serve closes the listener.
	ln, err := net.Listen("tcp", *addr)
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
		if *model != "" {
			fetched <- modelResult{path: *model}
			return
		}
		path, err := fetchModel(ctx, *models, codingModel)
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
	modules, err := prepareToolchain(ctx, filepath.Join(*data, "toolchain"), image, cpuConfig(*jit))
	if err != nil {
		return failed(err)
	}
	toolchain, err := linux.OpenHostDir(modules)
	if err != nil {
		return failed(err)
	}
	// Closed after the runtime has closed the machines that mount it.
	defer func() { err = errors.Join(err, toolchain.Close()) }()
	rt, err := openRuntime(*data, image, cpuConfig(*jit), toolchain)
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
	builder := newBuilder(coder, *modelIdle)
	built := make(chan struct{})
	go func() {
		defer close(built)
		builder.run(ctx)
	}()
	go rt.sleepIdle(*idle, ctx.Done())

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

// defaultJIT is whether the machines translate their code to native
// code unless told otherwise: on an arm64 host, where go-linux's JIT
// runs (Linux and macOS; elsewhere the machines interpret their code
// whatever the flag says).
var defaultJIT = goruntime.GOARCH == "arm64"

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
