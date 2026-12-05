#!/usr/bin/env bash
# `make lsm-generate` for a Mac without Docker: generates the internal/lsm eBPF
# objects and bindings in the pinned toolchain (Ubuntu noble clang 18, #227)
# inside an Apple `container` Linux VM. Writes into internal/lsm (gitignored).
#
# Only go.mod, go.sum and internal/lsm are shared with the VM, from a staging
# directory under $HOME: macOS privacy controls refuse Apple's VM helper a
# directory share on an external volume ("A directory sharing device
# configuration is invalid ... Operation not permitted").
set -euo pipefail

ROOT="$(git -C "$(dirname "$0")/.." rev-parse --show-toplevel)"
GO_VERSION="${GO_VERSION:-$(sed -n 's/^ARG GO_VERSION=//p' "$ROOT/Dockerfile.leash")}"
BPF2GO_VERSION=v0.19.0

command -v container >/dev/null || { printf 'lsm-generate: Apple container CLI not found\n' >&2; exit 1; }

# Shared with the VM from a directory under $HOME: macOS privacy controls
# refuse Apple's VM helper a share on an external volume, and TMPDIR may be one.
STAGE_ROOT="${LEASH_VM_STAGE:-$HOME/Library/Caches/leash/apple-container}"
mkdir -p "$STAGE_ROOT"
STAGE="$(mktemp -d "$STAGE_ROOT/leash-lsm-generate.XXXXXX")"
trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/internal"
cp "$ROOT/go.mod" "$ROOT/go.sum" "$STAGE/"
cp -R "$ROOT/internal/lsm" "$STAGE/internal/"

# shellcheck disable=SC2016 # expanded in the guest
container run --rm --cpus 4 --memory 4g \
  -e GO_VERSION="$GO_VERSION" -e BPF2GO_VERSION="$BPF2GO_VERSION" \
  -v "$STAGE:/workspace" -w /workspace \
  docker.io/library/ubuntu:noble bash -c '
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends ca-certificates curl git make \
  pkg-config clang-18 llvm-18 libbpf-dev libelf-dev build-essential >/dev/null
tarball="go${GO_VERSION}.linux-arm64.tar.gz"
curl -fsSLO "https://dl.google.com/go/${tarball}"
printf "%s  %s\n" "$(curl -fsSL "https://dl.google.com/go/${tarball}.sha256")" "$tarball" | sha256sum -c -
tar -C /usr/local -xzf "$tarball" && rm -f "$tarball"
export PATH=/usr/local/go/bin:/root/go/bin:$PATH GOWORK=off GOFLAGS=-buildvcs=false
go install "github.com/cilium/ebpf/cmd/bpf2go@${BPF2GO_VERSION}"
GOOS=linux GOARCH=arm64 go generate ./internal/lsm
ls -l internal/lsm/*_bpfel.o
'

# Copy back only what bpf2go generated.
cp "$STAGE"/internal/lsm/*_bpfel.* "$STAGE"/internal/lsm/*_bpfeb.* "$ROOT/internal/lsm/"
