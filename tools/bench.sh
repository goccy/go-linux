#!/usr/bin/env bash
# bench.sh times programs in machines of golinux, with each JIT, and
# prints a Markdown table of seconds: each cell is the fastest of ROUNDS
# runs of the whole golinux command (boot, the program, the machine's
# end), the JITs taking turns. The images are pulled first (golinux
# pull): a run reads their layers from the cache, and asks the registry
# for the manifest only, which every row's time includes.
#
#   GOLINUX=path/to/golinux ALPINE=public.ecr.aws/docker/library/alpine:3.22 \
#     [DOTNET=mcr.microsoft.com/dotnet/sdk:11.0] JITS="none basicblock" \
#     ROUNDS=3 tools/bench.sh
#
# With DOTNET, the .NET SDK's steps (dotnet --version, new console,
# build, run) are timed in the guest, one machine per JIT, once.
set -euo pipefail

: "${GOLINUX:?the golinux binary}"
: "${ALPINE:?an alpine image}"
read -r -a jits <<<"${JITS:-none basicblock}"
ROUNDS=${ROUNDS:-3}
"$GOLINUX" pull "$ALPINE" ${DOTNET:+"$DOTNET"} >/dev/null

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
      "$GOLINUX" run -jit "${jits[$k]}" -m 512 "$ALPINE" sh -c "${programs[$p]}" >/dev/null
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

if [ -n "${DOTNET:-}" ]; then
  steps='cd "$(mktemp -d)" && export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 &&
t() { s=$(date +%s.%N); "$@" >/dev/null 2>&1 || { echo FAIL; return; }; e=$(date +%s.%N); awk "BEGIN { printf \"%.1f\\n\", $e - $s }"; } &&
t dotnet --version && t dotnet new console -o app && cd app && t dotnet build && t dotnet run'
  dnames=('`dotnet --version`' '`dotnet new console`' '`dotnet build`' '`dotnet run`')
  col=()
  for k in "${!jits[@]}"; do
    col[$k]=$("$GOLINUX" run -jit "${jits[$k]}" -m 2048 "$DOTNET" sh -c "$steps" | tr '\n' ' ')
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
