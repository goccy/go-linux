# A serverless container runtime, with apps a model builds

Say what app you want. A coding model, running in this Go process,
writes it. The app runs in a Linux machine of its own, also in this
process, and you try it at once. Ask for a change, and the model
changes it, on a copy of the app's data first.

All of it is one `go run`: no Docker, no daemon, no root, no Python on
the host, no service to call. The model is [go-llama](https://github.com/goccy/go-llama)
(llama.cpp translated to Go); the machines are go-linux's.

```sh
go run . fetch-model   # once: Qwen2.5-Coder-1.5B-Instruct from Hugging Face, 1.9 GB
go run . serve         # then open http://localhost:8080/
```

Each app is at `http://ID.localhost:8080/`. Browsers and curl take any
name under `localhost` to be this machine; elsewhere, send the name in
the `Host` header.

## What the runtime does

The runtime is a few hundred lines (`space.go`, `runtime.go`) over
go-linux's public API.

- **A machine per app, only while it is used.** The first request to an
  app restores its machine from a snapshot file: about 18 ms, against
  4.7 s to start the same Python app in a machine that boots. A machine
  that has served nothing for 30 s (`-idle`) is closed. A thousand apps
  that nobody uses are a thousand directories on disk.
- **Every change is saved before its answer leaves.** A request whose
  method is not one of RFC 9110's safe ones (GET, HEAD, OPTIONS, TRACE)
  is held until the runtime has taken a snapshot of the whole machine,
  every process included, and written it to disk with fsync, as the
  app's next generation. The machine pauses for about 4 ms; writing the
  file (about 40 MiB) takes about 50 ms more. A machine can be closed at
  any moment, or the process can be killed, and no answered change is
  lost. Closing a machine for being idle saves nothing, since nothing is
  unsaved.
- **A change that is not saved is undone.** If the save fails, or the
  app fails while it changes data, the client gets an error and the
  machine is thrown away: the next request restores the last generation
  saved, which does not have the change.
- **Programs are tried on a fork.** A new program, or a changed one, is
  started in a machine restored from the app's last generation, a copy
  of its data, and the runtime asks it for its page. Only when that
  works does the fork become the app's machine; a program that fails
  leaves the app as it was, and its error goes back to the model to fix.
- **Snapshots are a cache, not the only copy.** A snapshot can be
  restored only by the kernel that wrote it, on the image it was taken
  on. So each generation also keeps the program and a tar archive of
  `/data`. After an upgrade of go-linux, an app whose snapshot cannot
  be read is started from those files, and saved again.
- **The apps reach nothing.** An app's machine has the zero `Config` of
  go-linux but for its image: no network, no file of the host. The
  runtime reaches the app's server through `vm.Dial`, with no port of
  the host involved.

Measured on an Apple M5 (macOS, arm64) with `python:3.13-alpine`:

| | |
| --- | ---: |
| Python app started in a machine that boots | 4.7 s |
| the same app woken from its snapshot file (read 7 ms, `Restore` 11 ms) | 18 ms |
| `Snapshot` of the running app (the machine pauses) | 4 ms |
| writing the snapshot (42 MiB) with fsync | 45 to 58 ms |
| a request to the app, through `vm.Dial` | 3 to 5 ms |

## What the model does

`go run . fetch-model` downloads
[Qwen2.5-Coder-1.5B-Instruct](https://huggingface.co/Qwen/Qwen2.5-Coder-1.5B-Instruct-GGUF)
(Apache License 2.0), quantized to 8 bits, and checks its SHA-256. It
runs on the host, outside every machine, at about 20 tokens a second on
an Apple M5: an app takes about a minute to write.

The model is told what an app is (one Python program of the standard
library, an HTML page at `/`, a JSON API under `/api/`, its data in
SQLite at `/data/app.db`, no change on GET) and is shown one example
app, which it changes into the app asked for (`coder.go`). A model this
small follows the example closely: a ToDo list, an expense tracker, a
reading list come out right, while an app far from the example may need
a change or two asked for in the console, and some changes are beyond
it. `-model` takes any other GGUF model that go-llama can load (it has
to fit wasm32's 4 GiB). A larger one writes better apps, but slowly:
go-llama runs on one thread, and Qwen3-4B-Instruct had not finished one
app after 19 minutes on the same machine.

## Files

| | |
| --- | --- |
| `main.go` | the `fetch-model` and `serve` commands |
| `runtime.go` | the spaces on disk, and putting idle machines to sleep |
| `space.go` | one app: waking, saving each change, the proxy, deploying on a fork |
| `app.go` | starting and testing an app's program in a machine |
| `builder.go` | the build loop: write, try on a fork, give the failure back |
| `coder.go` | the model, its instructions and its example app |
| `console.go`, `console.html` | the console |

`go test .` runs the runtime's tests, which need no model: they deploy
the example app and check that every change is saved, that an app
wakes from its snapshot and from its files, that a change that cannot
be saved is undone, that a failed program leaves the app as it was,
and that the apps outlive the process.

## License

This example is under go-linux's MIT license. Every program built with
go-linux carries the Linux kernel, under the GPL-2.0: see go-linux's
README. The model is not part of the example; it is downloaded under
its own license.
