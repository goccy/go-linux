# A serverless container runtime, with Next.js apps a model builds

Say in a chat what app you want. A coding model, running in this Go
process, writes it as a Next.js page. The app is built and served in a
Linux machine of its own, also in this process, and it appears beside
the chat, to try at once. Ask for a change in the chat, and the model
changes the app's page, keeping the app's data.

![A todo list is asked for in the chat, written, built and used beside it; a second message adds a due date to each task, and the tasks already there are kept](demo.gif)

The recording shows one frame per step, so it runs faster than the
real thing: on an Apple M5, the app took about two minutes to write and
build, and the change about two more.

All of it is one `go run`: no Docker, no daemon, no root, no Node.js on
the host, no service to call. The model is
[go-llama](https://github.com/goccy/go-llama) (llama.cpp translated to
Go); the machines are go-linux's.

```sh
go run ./cmd/app   # then open http://localhost:8080/
```

The first run downloads the coding model,
Qwen2.5-Coder-1.5B-Instruct, from Hugging Face (1.9 GB, into
`models/`), and meanwhile installs Next.js 16 and React 19 with npm, in
a machine that may reach the npm registry and nothing else (into
`data/toolchain/`, about two minutes); it also pulls the `node:24-alpine`
image. The page is served once the log says `the console is at
http://localhost:8080/`. Later runs find all of it and start in about a
second.

The page has your apps on the left, the chat in the middle, and the
selected app on the right, with what its machine is doing: running or
asleep, how fast it last woke and how long its last snapshot took. Each
app is also at `http://ID.localhost:8080/`: browsers take any name
under `localhost` to be this machine (with curl, or elsewhere, send the
name in the `Host` header).

On an arm64 host (Linux or macOS) the machines run with go-linux's
`BasicBlockJIT`, which translates the guest's code to native code:
`next build` takes about 55 s with it and 100 s without. `-jit=false`
turns it off. On Apple silicon, the command has to be an arm64 build:
if `go env GOARCH` says `amd64`, run it as `GOARCH=arm64 go run ./cmd/app`,
or it runs under Rosetta, without the JIT.

## What the runtime does

The runtime is a few hundred lines (`space.go`, `runtime.go`) over
go-linux's public API.

- **A machine per app, only while it is used.** An app runs only when
  someone asks for it: the request restores its machine, Next.js server
  running, from a snapshot file (about 150 ms), and the page comes about
  0.6 s after the request; in a browser, a first visit to a sleeping app
  is loaded in 0.7 s. The machine is closed 5 s (`-idle`) after its last
  request: long enough for the requests of one visit, short enough that
  an app nobody uses holds no memory. A thousand apps that nobody uses
  are a thousand directories on disk.
- **Static files come from the host.** A build's `/_next/static` (its
  JavaScript and CSS) is kept on the host with each generation and
  served from there, as a CDN would: a page's assets neither wake the
  app's machine nor wait for it (about 1 ms each).
- **Every change is saved before its answer leaves.** A request whose
  method is not one of RFC 9110's safe ones (GET, HEAD, OPTIONS, TRACE),
  a server action's POST among them, is held until the runtime has taken
  a snapshot of the whole machine, every process included, and written
  it to disk with fsync, as the app's next generation: about 150 to
  200 ms, of which the machine pauses 20 to 40 ms. A server action on a
  sleeping app, woken, run, saved and its page shown again, takes about
  1 s in a browser; on a running one 0.3 to 0.8 s. A machine can be
  closed at any moment, or the process can be killed, and no answered
  change is lost. Closing a machine for being idle saves nothing, since
  nothing is unsaved.
- **Next.js is mounted, not copied.** The toolchain's 340 MB of
  `node_modules` is a directory of the host that every machine mounts
  read-only, so it is in no snapshot: a snapshot of a running app is
  about 170 MiB, against 750 MiB with `node_modules` in the machine.
- **A change that is not saved is undone.** If the save fails, or the
  app fails while it changes data, the client gets an error and the
  machine is thrown away: the next request restores the last generation
  saved, which does not have the change.
- **Programs are built on a fork.** A new program is built (`next
  build`, about a minute) and started in a new machine with the app's
  last data, while the app runs on, and its page is asked for once, so
  that the snapshot saved of it wakes ready to serve.
  Only when the fork serves its page does it become the app's machine,
  and only if no change has been saved meanwhile (otherwise it is built
  again on a newer fork). A program that fails leaves the app as it
  was, and its error goes back to the model to fix.
- **Snapshots are a cache, not the only copy.** A snapshot can be
  restored only by the kernel that wrote it, on the image it was taken
  on. So each generation also keeps the program and a tar archive of
  `/data`. After an upgrade of go-linux, an app whose snapshot cannot
  be read is built and started from those files, and saved again.
- **The apps reach nothing.** An app's machine has no network, and of
  the host only the toolchain, read-only. The runtime reaches the app's
  server through `vm.Dial`, with no port of the host involved.

Measured on an Apple M5 (macOS, arm64), `BasicBlockJIT`:

| | |
| --- | ---: |
| npm install of the toolchain, once | about 100 s |
| `next build` of an app | about 55 s |
| `next start` until it takes connections | 3.5 s |
| an app's machine restored from its snapshot file | about 150 ms |
| a page of a sleeping app / of a running one | about 0.56 s / about 0.2 s |
| a first visit to a sleeping app, in Chrome, until loaded | 0.67 s |
| a static file, from the host | about 1 ms |
| saving a change (the machine pauses 20 to 40 ms) | 150 to 200 ms |
| a server action on a sleeping app, in Chrome, until shown | 0.96 s |

## What the model does

The model is loaded only when an app is built or changed (about 10 s),
and unloaded 5 minutes (`-model-idle`) after the last build: a runtime
that builds nothing holds none of its memory, and go-llama keeps the
loaded model as a file-backed image, from which the next load starts.

The first run downloads
[Qwen2.5-Coder-1.5B-Instruct](https://huggingface.co/Qwen/Qwen2.5-Coder-1.5B-Instruct-GGUF)
(Apache License 2.0), quantized to 8 bits, and checks its SHA-256. It
runs on the host, outside every machine, at about 20 tokens a second on
an Apple M5: a page takes about a minute to write, and an app about two
minutes to write and build.

The model writes one file, `app/page.jsx`: a server component that
reads its data from SQLite (`node:sqlite`, `/data/app.db`) and changes
it in server actions. To build an app, the model is shown one example
page, a reading list, which it changes into the app asked for. To change
an app, it is shown the app's own file instead, with the change and the
tables of the app's database, and it replies with the whole file
changed: every change made before is in that file, and the model is
asked to keep the rest as it is (`coder.go`, `builder.go`). Each table
is made with a small function, `table(name, columns)`, which adds the
columns that a table does not have yet, so a change that adds a field
keeps the rows the app has. A reply that is the app as it was, or a
program that fails on a fork of the app, goes back to the model with
what was wrong, up to three attempts in all.

A model this small follows the file it is shown closely: a ToDo list
and an expense tracker come out right, but it brings along parts of the
example that do not belong (a "Mark read" button), an app far from the
example (a counter, a single value) may not work, and it can misread a
change (asked to show the open tasks first, it put the done ones
first), drop something it was not asked to, or write a change in a
way that does not work: a program is tested by loading its page only,
so a button that does nothing, or a form that calls an action the model
forgot to write, is deployed. Say so in the chat, and the change that
fixes it is tested on a copy of the app's data. `-model` takes any other
GGUF model that go-llama can load (it has to fit wasm32's 4 GiB); a
larger one writes better apps, but slowly, as go-llama runs on one
thread.

## Files

The command is `cmd/app`; the rest is in `internal/spaces`.

| | |
| --- | --- |
| `cmd/app/main.go` | the command: its flags |
| `serve.go` | the start: the model, the toolchain, then the server |
| `model.go` | downloading the model, once |
| `toolchain.go` | installing Next.js and React once, for every app |
| `runtime.go` | the spaces on disk, and putting idle machines to sleep |
| `space.go` | one app: waking, saving each change, the proxy, deploying on a fork |
| `app.go` | building, starting and testing an app in a machine |
| `static.go` | a build's static files, served from the host |
| `builder.go` | the build loop: write, try on a fork, give the failure back |
| `coder.go` | the model, its instructions and its example page |
| `console.go`, `console.html` | the page: the apps, the chat and the app |

`go test -timeout 30m ./...` runs the runtime's tests, which need no model:
they build the example page with a JSON route in machines (in parallel,
about six minutes) and check that every change is saved, that an app
wakes from its snapshot and from its files, that a change that cannot
be saved is undone, that a program that fails leaves the app as it was,
that a program that adds a column keeps the rows, that a change saved
while a program builds is kept, that static files
are served without waking the app, and that the apps outlive the
process. The first run installs the toolchain into the
user's cache directory.

## License

This example is under go-linux's MIT license. Every program built with
go-linux carries the Linux kernel, under the GPL-2.0: see go-linux's
README. The model, Next.js and React are not part of the example; they
are downloaded under their own licenses.
