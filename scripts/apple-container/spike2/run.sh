#!/usr/bin/env bash
# shellcheck disable=SC2016 # the container exec scripts expand in the guest
# Spike 2 (#262): leashd and the workload in ONE Apple container.
#
# Boots an Apple container (kernel from ../build-kernel.sh) whose PID 1 is
# systemd, so the unchanged `leash --runtime native` launcher runs inside it:
# systemd box cgroup + network namespace with egress, leashd --host (eBPF LSM +
# MITM proxy), and the workload hardened and dropped to an unprivileged user.
# Then:
#   1. probe.sh runs as the leashed workload (files, exec, isolation from
#      leashd, proxy, egress, the Mac gateway);
#   2. a process started with `container exec` is checked against the box;
#   3. leashd is SIGKILLed under a running workload: the workload must stop.
#
# Usage: run.sh [kernel-image]       Exit 0 only when every gated check passes.
set -euo pipefail

ROOT="$(git -C "$(dirname "$0")/../.." rev-parse --show-toplevel)"
HERE="$ROOT/scripts/apple-container/spike2"
KERNEL="${1:-$(ls -t "$ROOT"/.cache/apple-container/vmlinux-*-leash 2>/dev/null | head -1)}"
NAME="${SPIKE_CONTAINER:-leash-spike2}"
IMAGE="${SPIKE_IMAGE:-localhost/leash-spike2:latest}"
LSM_ARG="lsm=lockdown,capability,landlock,yama,apparmor,bpf"

log() { printf 'spike2: %s\n' "$*" >&2; }
command -v container >/dev/null || { log "Apple container CLI not found"; exit 1; }
[ -n "$KERNEL" ] && [ -f "$KERNEL" ] || { log "no kernel image; run scripts/apple-container/build-kernel.sh"; exit 1; }

# Shared with the VM from $HOME: macOS privacy controls refuse a share on an
# external volume (see docs/APPLE-CONTAINER.md).
STAGE_ROOT="${LEASH_VM_STAGE:-$HOME/Library/Caches/leash/apple-container}"
mkdir -p "$STAGE_ROOT"
WORK="$(mktemp -d "$STAGE_ROOT/leash-spike2.XXXXXX")"
# shellcheck disable=SC2329 # invoked by the trap
cleanup() { container rm -f "$NAME" >/dev/null 2>&1 || true; rm -rf "$WORK"; }
trap cleanup EXIT

log "building leash for linux/arm64"
( cd "$ROOT"
  [ -f internal/entrypoint/bundled_linux_arm64_gen.go ] || go generate ./internal/entrypoint/...
  CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -buildvcs=false -o "$WORK/leash" ./cmd/leash )
cp "$HERE/policy.cedar" "$HERE/probe.sh" "$WORK/"
cp "$KERNEL" "$WORK/vmlinux"
chmod 0755 "$WORK/probe.sh"

log "building $IMAGE"
# A context of its own: a large context (the kernel, leash) stalls the build.
mkdir -p "$WORK/image"
cp "$HERE/Containerfile" "$WORK/image/"
container build --progress plain -t "$IMAGE" -f "$WORK/image/Containerfile" "$WORK/image" >"$WORK/build.log" 2>&1 ||
  { tail -20 "$WORK/build.log" >&2; exit 1; }

log "booting $NAME (systemd as PID 1, kernel $(basename "$KERNEL"))"
container rm -f "$NAME" >/dev/null 2>&1 || true
container run -d --name "$NAME" \
  --kernel "$WORK/vmlinux" --kernel-arg "$LSM_ARG" \
  --cap-add ALL --tmpfs /run --tmpfs /tmp \
  -v "$WORK:/spike" "$IMAGE" >/dev/null
for _ in $(seq 1 30); do
  state=$(container exec "$NAME" systemctl is-system-running 2>/dev/null || true)
  case "$state" in running|degraded) break ;; esac
  sleep 1
done
log "systemd: ${state:-unknown}"

# What a `--runtime apple` launcher must do before leash can run (#262):
# /proc/sys is read-only in an Apple container, and the native egress needs
# net.ipv4.ip_forward. CAP_SYS_ADMIN in the VM allows the remount.
container exec "$NAME" sh -c '
  mount -o remount,rw /proc/sys
  ip route | awk "/default/ {print \$3}" > /spike/gateway
  echo secret > /etc/leash-spike-secret && chmod 0644 /etc/leash-spike-secret
  mkdir -p /home/agent/work && chown agent:agent /home/agent/work'

LEASH=(/spike/leash --runtime native --user agent --policy /spike/policy.cedar -I)
failed=0

log "1/3 probe as the leashed workload"
container exec "$NAME" sh -c "cd /home/agent/work && ${LEASH[*]} sh /spike/probe.sh" 2>&1 |
  grep -E '^(CHECK|NOTE|probe:|leash: native)' | tee "$WORK/probe.out" || true
grep -q '^probe: .* 0 failed' "$WORK/probe.out" || failed=1

log "2/3 container exec while a workload runs"
container exec -d "$NAME" sh -c "cd /home/agent/work && ${LEASH[*]} sleep 300 >/tmp/spike-bg.log 2>&1" >/dev/null
for _ in $(seq 1 30); do
  container exec "$NAME" pgrep -x sleep >/dev/null 2>&1 && break
  sleep 1
done
container exec "$NAME" sh -c '
  printf "container-exec: cgroup=%s caps=%s\n" "$(cat /proc/self/cgroup)" "$(awk "/^CapEff/ {print \$2}" /proc/self/status)"
  if su agent -s /bin/sh -c "cat /etc/leash-spike-secret" >/dev/null 2>&1; then
    echo "NOTE container-exec-unenforced: a container exec process lands outside the box and reads the forbidden file"
  else
    echo "NOTE container-exec-enforced"
  fi'

log "3/3 SIGKILL leashd under the running workload"
container exec "$NAME" sh -c '
  pid=$(pgrep -f -- "--daemon --host" | head -1)
  [ -n "$pid" ] || { echo "CHECK fail-closed want=leashd-running got=none => FAIL"; exit 1; }
  kill -9 "$pid"
  for _ in 1 2 3 4 5 6 7 8 9 10; do pgrep -x sleep >/dev/null || break; sleep 1; done
  if pgrep -x sleep >/dev/null; then
    echo "CHECK fail-closed want=workload-stopped got=still-running => FAIL"; exit 1
  fi
  left=$(systemctl list-units --no-legend --plain "leash-native-*" | wc -l)
  echo "CHECK fail-closed want=workload-stopped got=stopped,units-left=$left,netns=$(ip netns list | wc -l) => PASS"' || failed=1

if [ "$failed" -eq 0 ]; then log "PASS"; else log "FAIL"; fi
exit "$failed"
