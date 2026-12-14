#!/usr/bin/env bash
# Build an arm64 Linux kernel for Apple `container` with the eBPF LSM enabled
# (#260). The build itself runs in a Linux container under Apple `container`
# (no Docker needed); only the finished Image and its .config land in OUT.
#
# Usage: build-kernel.sh [out-dir]     (default: .cache/apple-container)
# Environment:
#   KERNEL_VERSION, APPLE_CONFIG_REF, BUILD_IMAGE   override kernel.env
#   BUILD_CPUS / BUILD_MEMORY  VM resources for the build
set -euo pipefail

ROOT="$(git -C "$(dirname "$0")/.." rev-parse --show-toplevel)"
HERE="$ROOT/scripts/apple-container"
OUT="${1:-$ROOT/.cache/apple-container}"
source "$HERE/kernel.env"
BUILD_CPUS="${BUILD_CPUS:-6}"
BUILD_MEMORY="${BUILD_MEMORY:-8g}"

log() { printf 'build-kernel: %s\n' "$*" >&2; }

command -v container >/dev/null || { log "Apple container CLI not found (https://github.com/apple/container)"; exit 1; }
[ "$(uname -m)" = arm64 ] || { log "Apple container needs Apple Silicon"; exit 1; }

mkdir -p "$OUT"
# Shared with the VM from a directory under $HOME: macOS privacy controls
# refuse Apple's VM helper a share on an external volume, and TMPDIR may be one.
STAGE_ROOT="${LEASH_VM_STAGE:-$HOME/Library/Caches/leash/apple-container}"
mkdir -p "$STAGE_ROOT"
SPEC="$(mktemp -d "$STAGE_ROOT/leash-kernel-spec.XXXXXX")"
trap 'rm -rf "$SPEC"' EXIT

log "fetching Apple's kernel config at ${APPLE_CONFIG_REF}"
kernel_spec "$SPEC"
# The VM writes into the staging dir, never OUT directly: an OUT on an external volume
# cannot be shared with the VM (macOS privacy controls).
mkdir -p "$SPEC/out"

container run --rm \
  --cpus "$BUILD_CPUS" --memory "$BUILD_MEMORY" \
  -e KERNEL_VERSION="$KERNEL_VERSION" \
  -v "$SPEC:/spec" \
  -v "$SPEC/out:/out" \
  "$BUILD_IMAGE" bash /spec/build-kernel-guest.sh

cp "$SPEC/out/"* "$OUT/"
log "kernel: $OUT/vmlinux-${KERNEL_VERSION}-leash"
# Where `leash --runtime apple` looks for it (under $HOME: the VM runtime can
# read it there).
mkdir -p "$STAGE_ROOT/kernels"
cp "$OUT/vmlinux-${KERNEL_VERSION}-leash" "$STAGE_ROOT/kernels/"
log "installed for --runtime apple: $STAGE_ROOT/kernels/vmlinux-${KERNEL_VERSION}-leash"
