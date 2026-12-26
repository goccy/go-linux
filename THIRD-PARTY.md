# Third-party software

What the `golinux` binaries of go-linux's releases carry that is not
go-linux's own, under which license, and where its source is. Every
program built with go-linux carries the same. go-linux's own code is
MIT licensed ([LICENSE](LICENSE)).

## The kernel

`github.com/goccy/linuxwasm2go` v0.5.0, the Go module go-linux requires,
is the Linux kernel and initramfs that
[unkernel](https://github.com/pithings/unkernel)'s sources build for
WebAssembly (the wasm64 kernel),
translated into Go by [wasm2go](https://github.com/goccy/wasm2go). It is
licensed GPL-2.0-only as a whole: the full text is
[licenses/unkernel/LICENSE](licenses/unkernel/LICENSE), and unkernel's
own notices for what it carries are
[licenses/unkernel/THIRD-PARTY.md](licenses/unkernel/THIRD-PARTY.md).

It holds:

- **Linux** v7.3.8 with unkernel's patches and its `arch/wasm`, and
  unkernel's own code of the kernel (GPL-2.0).
- **BusyBox** 1.37.0, Alpine Linux's `busybox-static-1.37.0-r32` package,
  in the initramfs (GPL-2.0), linked statically with Alpine's **musl**.
- **unkernel's own programs** of the initramfs, its `kw` layer (`kwbox`,
  `kw-overlay`, `/usr/lib/kw/`, `libvulkan_kw.so`, `kw_drv_video.so` and
  their scripts), GPL-2.0-or-later; the initramfs carries their notice
  (`/usr/share/licenses/unkernel` of its layer). `kwbox` is built with
  Zig 0.16.0 and linked statically with its C library: **musl** 1.2.5
  and **Zig**'s own libc and compiler_rt, which stand in for part of
  musl.
- **musl** is MIT licensed
  ([licenses/musl/COPYRIGHT](licenses/musl/COPYRIGHT), musl 1.2.5's; the
  later releases' differ in a contributor's name), and so is **Zig**
  ([licenses/zig/LICENSE](licenses/zig/LICENSE), Zig 0.16.0's).

Its complete source, at the revisions built:

- unkernel at the commit
  [09fd645](https://github.com/pithings/unkernel/tree/09fd645d9a10afe87959ec5db07e6f04ccc18aac)
  of its branch `x86-exp`
  ([pithings/unkernel#100](https://github.com/pithings/unkernel/pull/100)),
  from which linux-wasm (below) builds the kernel (`vmlinux`, the wasm64
  module, with its `kernel/build.sh smp`) and the initramfs (with its
  `guest/build.sh base`), and translates the kernel once it has routed
  six of its functions (`kw_run`, `kw_x64_run`, `kw_x64_code_written` and
  the TLB's) through entries of its function table. Its tree has the kernel's patches
  (`kernel/patches/linux`), unkernel's own code, and how the kernel and
  its initramfs are built (`kernel/build.sh`, `guest/base/pins.sh`).
- Linux at the stable commit
  [5c986616994475d0e5f56f22dfddd2fadcd2c07b](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/commit/?id=5c986616994475d0e5f56f22dfddd2fadcd2c07b)
  (v7.3.8), from kernel.org, which unkernel's build patches.
- BusyBox 1.37.0: <https://busybox.net>, and Alpine's aports at
  [b52cea3a](https://gitlab.alpinelinux.org/alpine/aports/-/tree/b52cea3aa8201f39769a614bd1a3d422eafc8a1c/main/busybox),
  the package's build of `1.37.0-r32`.
- The build and translation: [linux-wasm](https://github.com/goccy/linux-wasm)
  v0.5.1, which builds the kernel and the initramfs from the source
  above, rewrites the kernel (`cmd/kwslots`), translates it and attests
  its output, and the module it publishes,
  [linuxwasm2go](https://github.com/goccy/linuxwasm2go) v0.5.0.

## Go

`internal/zstd` holds source files of the Go standard library, and every
Go program carries the Go runtime and standard library: they are under
the Go project's BSD-style license,
[licenses/go/LICENSE](licenses/go/LICENSE).
