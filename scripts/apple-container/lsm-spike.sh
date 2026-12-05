#!/usr/bin/env bash
# Spike for #260: do Leash's eBPF LSM programs load, attach and deny inside an
# Apple `container` micro-VM? Boots the kernel from build-kernel.sh and runs
# the same kernel-load gate as scripts/verify-lsm-kernel-load.sh
# (TestKernelLoadAllModulesWithExecRule): opens, mutations, hard links, exec
# and connect, with a host directory bind-mounted as /leash-bind (#204).
#
# Usage: lsm-spike.sh [kernel-image]
# Environment:
#   KERNEL_ARGS  --kernel-arg values, space separated. The runtime always
#                boots with lsm=lockdown,capability,landlock,yama,apparmor,
#                which overrides CONFIG_LSM, so the default appends the same
#                list plus bpf (the last lsm= wins). Set to "" to omit it.
#   SPIKE_IMAGE  guest image (default: docker.io/library/debian:trixie-slim)
#   CAPS         --cap-add value (default: ALL; container has no --privileged)
# Exits 0 only on "--- PASS: TestKernelLoadAllModulesWithExecRule"; an
# LSM-INERT skip is a failure here.
set -euo pipefail

ROOT="$(git -C "$(dirname "$0")/.." rev-parse --show-toplevel)"
HERE="$ROOT/scripts/apple-container"
KERNEL="${1:-$(ls -t "$ROOT"/.cache/apple-container/vmlinux-*-leash 2>/dev/null | head -1)}"
SPIKE_IMAGE="${SPIKE_IMAGE:-docker.io/library/debian:trixie-slim}"
CAPS="${CAPS:-ALL}"
KERNEL_ARGS="${KERNEL_ARGS-lsm=lockdown,capability,landlock,yama,apparmor,bpf}"

log() { printf 'lsm-spike: %s\n' "$*" >&2; }

command -v container >/dev/null || { log "Apple container CLI not found"; exit 1; }
[ -n "$KERNEL" ] && [ -f "$KERNEL" ] || { log "no kernel image; run build-kernel.sh first"; exit 1; }

# Shared with the VM from a directory under $HOME: macOS privacy controls
# refuse Apple's VM helper a share on an external volume, and TMPDIR may be one.
STAGE_ROOT="${LEASH_VM_STAGE:-$HOME/Library/Caches/leash/apple-container}"
mkdir -p "$STAGE_ROOT"
WORK="$(mktemp -d "$STAGE_ROOT/leash-lsm-spike.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/spike" "$WORK/bind"
chmod 0777 "$WORK/bind"

log "building the internal/lsm test binary (linux/arm64)"
"$ROOT/scripts/verify-lsm-kernel-load.sh" --build-only "$WORK/spike/lsm.test"
cp "$HERE/lsm-spike-guest.sh" "$WORK/spike/"
# Boot a staged copy: the VM helper may not read the repo's volume.
cp "$KERNEL" "$WORK/vmlinux"

KARGS=()
for arg in ${KERNEL_ARGS:-}; do KARGS+=(--kernel-arg "$arg"); done

log "container $(container --version 2>/dev/null | head -1); kernel $KERNEL"
start=$(date +%s)
set +e
container run --rm \
  --kernel "$WORK/vmlinux" "${KARGS[@]}" \
  --cap-add "$CAPS" \
  -e LEASH_LSM_KERNEL_LOAD_VALIDATION=1 -e LEASH_KERNEL_LOAD_ROOTFS=block \
  -v "$WORK/spike:/spike" \
  -v "$WORK/bind:/leash-bind" \
  "$SPIKE_IMAGE" sh /spike/lsm-spike-guest.sh 2>&1 | tee "$WORK/output"
set -e
log "run took $(( $(date +%s) - start ))s"

if grep -q -- '^--- PASS: TestKernelLoadAllModulesWithExecRule' "$WORK/output"; then
  log "PASS: eBPF LSM enforcement works inside Apple container"
  exit 0
fi
if grep -q -- 'LSM-INERT' "$WORK/output"; then
  log "FAIL: programs attached but bpf is not an active LSM (try KERNEL_ARGS with an lsm=...,bpf list)"
else
  log "FAIL: see output above"
fi
exit 1
