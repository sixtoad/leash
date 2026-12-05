#!/usr/bin/env bash
# Runs inside a Linux build container started by build-kernel.sh. Downloads the
# kernel source from kernel.org, checks it against kernel.org's sha256sums,
# applies Apple's containerization config plus kernel-bpf-lsm.config, and
# writes the arm64 Image and the final .config to /out.
#
# Inputs (environment): KERNEL_VERSION; /spec holds config-arm64 (Apple's) and
# kernel-bpf-lsm.config; /out is the host output directory.
set -euo pipefail

: "${KERNEL_VERSION:?KERNEL_VERSION is required}"
JOBS="${JOBS:-$(nproc)}"
SRC_URL="https://cdn.kernel.org/pub/linux/kernel/v${KERNEL_VERSION%%.*}.x"
TARBALL="linux-${KERNEL_VERSION}.tar.xz"

log() { printf 'build-kernel-guest: %s\n' "$*" >&2; }

export DEBIAN_FRONTEND=noninteractive
log "installing build dependencies"
apt-get update -qq
apt-get install -y -qq --no-install-recommends \
  build-essential flex bison bc libelf-dev libssl-dev dwarves python3 \
  cpio kmod xz-utils curl ca-certificates rsync >/dev/null

mkdir -p /kbuild
cd /kbuild
log "downloading ${SRC_URL}/${TARBALL}"
curl -fsSLO "${SRC_URL}/${TARBALL}"
curl -fsSL "${SRC_URL}/sha256sums.asc" -o sha256sums.asc
expected="$(awk -v f="$TARBALL" '$2 == f { print $1 }' sha256sums.asc)"
[ -n "$expected" ] || { log "no checksum for $TARBALL in sha256sums.asc"; exit 1; }
printf '%s  %s\n' "$expected" "$TARBALL" | sha256sum -c - >&2

tar -xf "$TARBALL" --strip-components=1
rm -f "$TARBALL"
cp /spec/config-arm64 .config

# Apply the fragment with the kernel's own scripts/config.
while IFS= read -r line; do
  case "$line" in ''|'#'*) continue ;; esac
  name="${line%%=*}"
  value="${line#*=}"
  case "$value" in
    y) ./scripts/config --enable "$name" ;;
    n) ./scripts/config --disable "$name" ;;
    \"*\") ./scripts/config --set-str "$name" "$(printf '%s' "$value" | sed 's/^"//; s/"$//')" ;;
    *) ./scripts/config --set-val "$name" "$value" ;;
  esac
done < /spec/kernel-bpf-lsm.config

make ARCH=arm64 olddefconfig >/dev/null

# olddefconfig silently drops options whose dependencies are not met; refuse a
# kernel that lost any of them.
missing=0
while IFS= read -r line; do
  case "$line" in ''|'#'*) continue ;; esac
  name="${line%%=*}"
  value="${line#*=}"
  if [ "$value" = n ]; then
    if grep -q "^${name}=" .config; then log "still set: $name"; missing=1; fi
  elif ! grep -qx "${name}=${value}" .config; then
    log "not applied: ${line} (have: $(grep "^${name}=\|^# ${name} is not set" .config || echo absent))"
    missing=1
  fi
done < /spec/kernel-bpf-lsm.config
[ "$missing" -eq 0 ] || exit 1

log "building linux ${KERNEL_VERSION} with ${JOBS} jobs"
make ARCH=arm64 -j"$JOBS" LOCALVERSION=-leash Image >/dev/null
cp arch/arm64/boot/Image "/out/vmlinux-${KERNEL_VERSION}-leash"
cp .config "/out/config-${KERNEL_VERSION}-leash"
log "wrote /out/vmlinux-${KERNEL_VERSION}-leash"
