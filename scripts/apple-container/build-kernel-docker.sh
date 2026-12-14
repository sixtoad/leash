#!/usr/bin/env bash
# Build the --runtime apple VM kernel on a Linux arm64 host with Docker (the
# release workflow's runner). Same inputs and output as build-kernel.sh, which
# does this on a Mac under Apple container.
#
# Usage: build-kernel-docker.sh <out-dir>
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/kernel.env"
OUT="${1:?usage: build-kernel-docker.sh <out-dir>}"

[ "$(uname -m)" = aarch64 ] || { echo "build-kernel-docker: needs an arm64 Linux host" >&2; exit 1; }
mkdir -p "$OUT"
SPEC="$(mktemp -d)"
trap 'rm -rf "$SPEC"' EXIT
kernel_spec "$SPEC"

docker run --rm -e KERNEL_VERSION="$KERNEL_VERSION" \
  -v "$SPEC:/spec:ro" -v "$(cd "$OUT" && pwd):/out" \
  "$BUILD_IMAGE" bash /spec/build-kernel-guest.sh
ls -l "$OUT"
