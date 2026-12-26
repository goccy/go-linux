#!/usr/bin/env bash
# bench.sh times programs in machines of golinux, with each JIT, and
# prints a Markdown table of seconds: each cell is the fastest of ROUNDS
# runs of the whole golinux command (boot, the program, the machine's
# end), the JITs taking turns. The images are files (docker save of
# their variant of PLATFORM, or an OCI layout), so that no registry is
# asked while timing.
#
#   GOLINUX=path/to/golinux ALPINE=alpine.tar [PYTHON=python.tar] \
#     [OPENSSL=1] [DOTNET=sdk.tar] JITS="none basicblock" ROUNDS=3 \
#     [PLATFORM=linux/amd64] tools/bench.sh
#
# PLATFORM is that of the images, linux/arm64 unless it is set.
#
# With PYTHON, an image with python3, CPython's recursive fib(30) is
# timed too.
#
# With OPENSSL=1 (of linux/arm64), OpenSSL's hashes and AES-GCM (openssl speed, which
# times itself by the clock) are measured in the alpine image, one
# machine per JIT, once: with the instructions of every feature the
# guest's CPU reports (SHA1, SHA2, SHA512, AES, PMULL), and with NEON
# alone (OPENSSL_armcap=1).
# The machine installs openssl from Alpine's repository first: it needs
# the network.
#
# With DOTNET, the .NET SDK's steps (dotnet --version, new console,
# build, run) are timed in the guest, one machine per JIT, once.
set -euo pipefail

: "${GOLINUX:?the golinux binary}"
: "${ALPINE:?an alpine image file}"
read -r -a jits <<<"${JITS:-none basicblock}"
ROUNDS=${ROUNDS:-3}
PLATFORM=${PLATFORM:-linux/arm64}

names=(
  'boot (`true`)'
  'shell loop, 100,000 iterations'
  '`dd 32M \| sha256sum`'
  '`seq 1000000 \| gzip \| gunzip`'
)
programs=(
  'true'
  'i=0; while [ $i -lt 100000 ]; do i=$((i+1)); done'
  'dd if=/dev/zero bs=1M count=32 2>/dev/null | sha256sum >/dev/null'
  'seq 1000000 | gzip | gunzip | wc -l >/dev/null'
)

now() { date +%s.%N; }

header="| |"
rule="| --- |"
for j in "${jits[@]}"; do
  header+=" $j |"
  rule+=" ---: |"
done
echo "$header"
echo "$rule"
for p in "${!programs[@]}"; do
  best=()
  for _ in $(seq "$ROUNDS"); do
    for k in "${!jits[@]}"; do
      s=$(now)
      "$GOLINUX" run -platform "$PLATFORM" -jit "${jits[$k]}" -m 512 "$ALPINE" sh -c "${programs[$p]}" >/dev/null
      e=$(now)
      t=$(echo "$e - $s" | bc)
      if [ -z "${best[$k]:-}" ] || [ "$(echo "$t < ${best[$k]}" | bc)" = 1 ]; then
        best[$k]=$t
      fi
    done
  done
  row="| ${names[$p]} |"
  for k in "${!jits[@]}"; do row+=" $(printf '%.2f' "${best[$k]}") |"; done
  echo "$row"
done

if [ -n "${PYTHON:-}" ]; then
  # fib(30) in CPython, timed by Python itself: 5 runs in one machine,
  # the first left out (its code is not translated yet); the cell is the
  # fastest of the others in ROUNDS machines.
  fib='import time
def fib(n):
    return n if n < 2 else fib(n - 1) + fib(n - 2)
t = time.perf_counter()
r = fib(30)
t = time.perf_counter() - t
assert r == 832040, r
print("%.3f" % t)'
  best=()
  for _ in $(seq "$ROUNDS"); do
    for k in "${!jits[@]}"; do
      t=$("$GOLINUX" run -platform "$PLATFORM" -jit "${jits[$k]}" -m 1024 -e "FIB=$fib" "$PYTHON" \
        sh -c 'for i in 1 2 3 4 5; do python3 -c "$FIB" || exit; done' | sed 1d | sort -n | head -1)
      if [ -z "${best[$k]:-}" ] || [ "$(echo "$t < ${best[$k]}" | bc)" = 1 ]; then
        best[$k]=$t
      fi
    done
  done
  echo
  echo "Seconds of Python's \`fib(30)\` as Python times it, the fastest of runs 2-5 of $ROUNDS machines:"
  echo
  echo "$header"
  echo "$rule"
  row="| \`fib(30)\` in CPython |"
  for k in "${!jits[@]}"; do row+=" ${best[$k]} |"; done
  echo "$row"
fi

if [ -n "${OPENSSL:-}" ]; then
  # Each line: the speed in MB/s of 16 KiB blocks by the clock
  # (-elapsed; by default openssl divides by the guest's CPU time), of
  # each algorithm with the CPU's features and then with NEON alone
  # (OPENSSL_armcap=1; 0 would turn NEON off too, and an empty one is
  # read as 0: it is set only for the second). openssl's progress and
  # errors go to the standard error, the job's log.
  speed='apk add -q openssl >/dev/null || exit
for cap in "" 1; do
  for a in sha256 sha1 sha512 aes-128-gcm; do
    env ${cap:+OPENSSL_armcap=$cap} openssl speed -elapsed -seconds 2 -bytes 16384 -evp $a |
      awk -v a=$a "\$1 == toupper(a) || \$1 == a { v = \$2 } END { if (v == \"\") exit 1; printf \"%.0f\\n\", v / 1000 }" || exit
  done
done'
  onames=('sha256' 'sha1' 'sha512' 'AES-128-GCM')
  col=()
  for k in "${!jits[@]}"; do
    col[$k]=$("$GOLINUX" run -platform "$PLATFORM" --allow dl-cdn.alpinelinux.org -jit "${jits[$k]}" -m 1024 "$ALPINE" sh -c "$speed" | tr '\n' ' ')
  done
  echo
  echo "MB/s of OpenSSL's \`openssl speed -elapsed -evp\` of 16 KiB blocks, with the CPU's SHA, AES and PMULL instructions and with NEON alone (\`OPENSSL_armcap=1\`):"
  echo
  echo "$header"
  echo "$rule"
  for i in 0 1; do
    for o in "${!onames[@]}"; do
      if [ "$i" = 0 ]; then row="| ${onames[$o]} |"; else row="| ${onames[$o]}, NEON alone |"; fi
      for k in "${!jits[@]}"; do
        read -r -a v <<<"${col[$k]}"
        row+=" ${v[$((i * ${#onames[@]} + o))]} |"
      done
      echo "$row"
    done
  done
fi

if [ -n "${DOTNET:-}" ]; then
  steps='cd "$(mktemp -d)" && export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 &&
t() { s=$(date +%s.%N); "$@" >/dev/null 2>&1 || { echo FAIL; return; }; e=$(date +%s.%N); awk "BEGIN { printf \"%.1f\\n\", $e - $s }"; } &&
t dotnet --version && t dotnet new console -o app && cd app && t dotnet build && t dotnet run'
  dnames=('`dotnet --version`' '`dotnet new console`' '`dotnet build`' '`dotnet run`')
  col=()
  for k in "${!jits[@]}"; do
    col[$k]=$("$GOLINUX" run -platform "$PLATFORM" -jit "${jits[$k]}" -m 2048 "$DOTNET" sh -c "$steps" | tr '\n' ' ')
  done
  echo
  echo "$header"
  echo "$rule"
  for i in "${!dnames[@]}"; do
    row="| ${dnames[$i]} |"
    for k in "${!jits[@]}"; do
      read -r -a v <<<"${col[$k]}"
      row+=" ${v[$i]:-FAIL} |"
    done
    echo "$row"
  done
fi
