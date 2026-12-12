// Command serverless-container-runtime builds apps from what a user
// asks for and runs each in a Linux machine of its own, in one Go
// process: a small clone of the idea of app "spaces", where a model
// writes the app and the user tries it at once.
//
//	go run . fetch-model   # once: the coding model, from Hugging Face
//	go run . serve         # the console at http://localhost:8080/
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
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	linux "github.com/goccy/go-linux"
)

func main() {
	log.SetFlags(log.Ltime)
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "fetch-model":
		err = fetchModelCommand(os.Args[2:])
	case "serve":
		err = serveCommand(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		log.Fatal(err)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: serverless-container-runtime fetch-model [flags]")
	fmt.Fprintln(os.Stderr, "       serverless-container-runtime serve [flags]")
	os.Exit(2)
}

func fetchModelCommand(args []string) error {
	flags := flag.NewFlagSet("fetch-model", flag.ExitOnError)
	dir := flags.String("dir", "models", "the directory to put the model in")
	if err := flags.Parse(args); err != nil {
		return err
	}
	path, err := fetchModel(context.Background(), *dir, codingModel)
	if err != nil {
		return err
	}
	log.Printf("the model is %s", path)
	return nil
}

func serveCommand(args []string) (err error) {
	flags := flag.NewFlagSet("serve", flag.ExitOnError)
	addr := flags.String("addr", "127.0.0.1:8080", "the address to serve the console and the apps at")
	data := flags.String("data", "data", "the directory the apps are kept in")
	model := flags.String("model", filepath.Join("models", codingModel.file), "the GGUF model that writes the apps")
	idle := flags.Duration("idle", 30*time.Second, "how long an app may go unused before its machine is shut down")
	jit := flags.Bool("jit", false, "compile the machines' hot code to native code (arm64 hosts)")
	if err := flags.Parse(args); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// The address is taken first: one in use ends the command before
	// anything is loaded. Serve closes the listener.
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		return err
	}

	log.Printf("opening %s", pythonImage)
	image, err := openImage(ctx)
	if err != nil {
		return errors.Join(err, ln.Close())
	}
	defer func() { err = errors.Join(err, image.Close()) }()
	rt, err := openRuntime(*data, image, linux.CPUConfig{JIT: *jit})
	if err != nil {
		return errors.Join(err, ln.Close())
	}
	defer rt.Close()

	log.Printf("loading %s", *model)
	coder, err := openCoder(*model)
	if err != nil {
		return errors.Join(fmt.Errorf("%w (run `go run . fetch-model` first)", err), ln.Close())
	}
	defer func() { err = errors.Join(err, coder.Close()) }()
	builder := newBuilder(coder)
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
	// The builder stops, and the coder is closed only after it has.
	stop()
	<-built
	return serveErr
}

// portOf is ":PORT" of a listening address, for the console's URL.
func portOf(addr string) string {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return ""
	}
	return ":" + port
}
