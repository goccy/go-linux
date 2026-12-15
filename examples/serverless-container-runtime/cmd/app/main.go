// Command app builds Next.js apps from what a user asks for and runs
// each in a Linux machine of its own, in one Go process (see package
// spaces):
//
//	go run ./cmd/app   # then open http://localhost:8080/
//
// The first run downloads the coding model from Hugging Face and
// installs Next.js; later runs start from what they left.
package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"github.com/goccy/go-linux/examples/serverless-container-runtime/internal/spaces"
)

func main() {
	log.SetFlags(log.Ltime)
	// Interrupted while it starts, the command ends as it does once
	// started: without an error.
	if err := run(); err != nil && !errors.Is(err, context.Canceled) {
		log.Fatal(err)
	}
}

func run() error {
	var c spaces.Config
	flag.StringVar(&c.Addr, "addr", "127.0.0.1:8080", "the address to serve the console and the apps at")
	flag.StringVar(&c.Data, "data", "data", "the directory the apps are kept in")
	flag.StringVar(&c.Models, "models", "models", "the directory the coding model is downloaded to, once")
	flag.StringVar(&c.Model, "model", "", "a GGUF model to write the apps with, in place of the one downloaded")
	flag.DurationVar(&c.Idle, "idle", 5*time.Second, "how long an app's machine runs on after its last request")
	flag.DurationVar(&c.ModelIdle, "model-idle", 5*time.Minute, "how long the model stays loaded after the last build")
	flag.BoolVar(&c.JIT, "jit", spaces.DefaultJIT, "translate the machines' code to native code with go-linux's BasicBlockJIT (arm64 Linux and macOS hosts)")
	flag.Parse()
	if runtime.GOOS == "darwin" && runtime.GOARCH == "amd64" {
		log.Printf("this is an amd64 build: on Apple silicon it runs under Rosetta, without go-linux's JIT, and builds apps several times slower (run it with GOARCH=arm64)")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return spaces.Serve(ctx, c)
}
