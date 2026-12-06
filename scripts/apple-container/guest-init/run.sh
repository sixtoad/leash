#!/usr/bin/env bash
# shellcheck disable=SC2016 # the container scripts expand in the guest
# Validates `leash --guest-init` (#262 next step): leash as PID 1 of an Apple
# container with no systemd, building the native box directly in cgroupfs.
#   1. probe: spike 2's probe.sh as the leashed workload, leash as PID 1;
#   2. fail-closed: SIGKILL leashd under a running workload; the workload must
#      be killed and the container must stop;
#   3. holder: SIGKILL leash itself (run under `container exec`, PID 1 is just `tail`),
#      so only the cgroupfs holder can clean up: the box cgroup, the
#      netns and the state record must be gone.
#
# Usage: run.sh [kernel-image]       Exit 0 only when every gated check passes.
set -euo pipefail

ROOT="$(git -C "$(dirname "$0")/../.." rev-parse --show-toplevel)"
HERE="$ROOT/scripts/apple-container/guest-init"
SPIKE2="$ROOT/scripts/apple-container/spike2"
KERNEL="${1:-$(find "$ROOT/.cache/apple-container" -name 'vmlinux-*-leash' 2>/dev/null | sort | tail -1)}"
NAME="${GUEST_CONTAINER:-leash-guest-init}"
IMAGE="${GUEST_IMAGE:-localhost/leash-guest-init:latest}"

log() { printf 'guest-init: %s\n' "$*" >&2; }
command -v container >/dev/null || { log "Apple container CLI not found"; exit 1; }
[ -n "$KERNEL" ] && [ -f "$KERNEL" ] || { log "no kernel image; run scripts/apple-container/build-kernel.sh"; exit 1; }

# Shared with the VM from $HOME: macOS privacy controls refuse a share on an
# external volume (see docs/APPLE-CONTAINER.md).
STAGE_ROOT="${LEASH_VM_STAGE:-$HOME/Library/Caches/leash/apple-container}"
mkdir -p "$STAGE_ROOT"
WORK="$(mktemp -d "$STAGE_ROOT/leash-guest.XXXXXX")"
# shellcheck disable=SC2329 # invoked by the trap
cleanup() { container rm -f "$NAME" >/dev/null 2>&1 || true; rm -rf "$WORK"; }
trap cleanup EXIT

log "building leash for linux/arm64"
( cd "$ROOT"
  [ -f internal/entrypoint/bundled_linux_arm64_gen.go ] || go generate ./internal/entrypoint/...
  CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -buildvcs=false -o "$WORK/leash" ./cmd/leash )
cp "$SPIKE2/policy.cedar" "$SPIKE2/probe.sh" "$WORK/"
cp "$KERNEL" "$WORK/vmlinux"
chmod 0755 "$WORK/probe.sh"

log "building $IMAGE"
mkdir -p "$WORK/image"
cp "$HERE/Containerfile" "$WORK/image/"
container build --progress plain -t "$IMAGE" -f "$WORK/image/Containerfile" "$WORK/image" >"$WORK/build.log" 2>&1 ||
  { tail -20 "$WORK/build.log" >&2; exit 1; }

# run NAME CMD...: an Apple container with the leash kernel, no systemd.
boot() {
  local name=$1; shift
  container rm -f "$name" >/dev/null 2>&1 || true
  container run "${RUN_MODE[@]}" --name "$name" \
    --kernel "$WORK/vmlinux" --kernel-arg "lsm=lockdown,capability,landlock,yama,apparmor,bpf" \
    --cap-add ALL --tmpfs /run --tmpfs /tmp \
    -v "$WORK:/spike" "$IMAGE" "$@"
}
LEASH='/spike/leash --guest-init -- --runtime native --user agent --policy /spike/policy.cedar -I'
GATEWAY='ip route | awk "/default/ {print \$3}" > /spike/gateway'
failed=0

log "1/3 probe, leash as PID 1"
RUN_MODE=(--rm)
boot "$NAME" sh -c "$GATEWAY; exec $LEASH sh /spike/probe.sh" 2>&1 |
  grep -E '^(CHECK|NOTE|probe:|leash: native|leash --guest-init)' | tee "$WORK/probe.out" || true
grep -q '^probe: .* 0 failed' "$WORK/probe.out" || failed=1

log "2/3 SIGKILL leashd under a running workload"
RUN_MODE=(-d)
boot "$NAME" sh -c "exec $LEASH sleep 300" >/dev/null
for _ in $(seq 1 60); do
  container exec "$NAME" pgrep -x sleep >/dev/null 2>&1 && break
  sleep 1
done
container exec "$NAME" sh -c 'kill -9 "$(pgrep -f -- "--daemon --host" | head -1)"' || true
stopped=no
for _ in $(seq 1 20); do
  if ! container exec "$NAME" true >/dev/null 2>&1; then stopped=yes; break; fi
  sleep 1
done
if [ "$stopped" = yes ] && container logs "$NAME" 2>&1 | grep -q 'fail-closed'; then
  echo "CHECK fail-closed-leashd want=workload-killed,container-stopped got=stopped => PASS"
else
  echo "CHECK fail-closed-leashd want=workload-killed,container-stopped got=stopped=$stopped => FAIL"; failed=1
fi
container rm -f "$NAME" >/dev/null 2>&1 || true

log "3/3 SIGKILL leash itself: only the cgroupfs holder can clean up"
boot "$NAME" tail -f /dev/null >/dev/null # PID 1: not systemd, not leash
container exec "$NAME" /spike/leash --guest-init -- --version >/dev/null # prepares the guest
container exec -d "$NAME" sh -c "cd /home/agent/work && exec /spike/leash --runtime native --user agent --policy /spike/policy.cedar -I sleep 300 >/tmp/leash.log 2>&1"
for _ in $(seq 1 60); do
  container exec "$NAME" pgrep -x sleep >/dev/null 2>&1 && break
  sleep 1
done
container exec "$NAME" sh -c '
  before="cgroups=$(ls -d /sys/fs/cgroup/leash-native-* 2>/dev/null | wc -l),netns=$(ip netns list | wc -l)"
  owner=$(pgrep -f -- "^/spike/leash --runtime native" | head -1)
  [ -n "$owner" ] || { echo "CHECK holder-reaps want=leash-running got=none => FAIL"; exit 1; }
  kill -9 "$owner"
  for _ in $(seq 1 20); do
    pgrep -x sleep >/dev/null || [ -n "$(ls -d /sys/fs/cgroup/leash-native-* 2>/dev/null)" ] || break
    sleep 1
  done
  got="before:$before;after:sleep=$(pgrep -x sleep | wc -l),cgroups=$(ls -d /sys/fs/cgroup/leash-native-* 2>/dev/null | wc -l),netns=$(ip netns list | wc -l),records=$(ls /run/leash/native 2>/dev/null | wc -l)"
  case "$got" in
    *after:sleep=0,cgroups=0,netns=0,records=0) echo "CHECK holder-reaps want=all-gone got=$got => PASS" ;;
    *) echo "CHECK holder-reaps want=all-gone got=$got => FAIL"; exit 1 ;;
  esac' || failed=1

if [ "$failed" -eq 0 ]; then log "PASS"; else log "FAIL"; fi
exit "$failed"
