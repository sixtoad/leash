#!/usr/bin/env bash
# Publish one coherent native Leash release: manager image first, immutable CLI
# default second, parity/E2E gate third, GitHub Release last.
set -euo pipefail

DRY_RUN=0
RESUME_EXISTING_MANAGER=0
FROM_PUSHED_TAG=0
RELEASE_SOURCE_OVERRIDE=""
# Optional remote host for the gates that need an active BPF LSM; see
# scripts/release-gate-remote.sh. Unset, every gate runs on this host.
RELEASE_GATE_SSH="${LEASH_RELEASE_GATE_SSH:-}"
# The --runtime apple VM kernel (vmlinux-*-leash, from
# scripts/apple-container/build-kernel-docker.sh or build-kernel.sh), shipped in
# the darwin/arm64 archive. A real release requires it; a dry run without it
# leaves it out and says so.
APPLE_KERNEL_DIR="${LEASH_RELEASE_APPLE_KERNEL_DIR:-}"
while [[ "${1:-}" == --* ]]; do
  case "$1" in
    --dry-run) DRY_RUN=1 ;;
    --resume-existing-manager) RESUME_EXISTING_MANAGER=1 ;;
    --from-pushed-tag) FROM_PUSHED_TAG=1 ;;
    --release-source-root)
      [ "$#" -ge 2 ] || { printf '%s\n' "release: --release-source-root requires a path" >&2; exit 1; }
      RELEASE_SOURCE_OVERRIDE="$2"
      shift
      ;;
    *) printf '%s\n' "release: unknown option $1" >&2; exit 1 ;;
  esac
  shift
done

TAG="${1:?usage: scripts/release.sh [--dry-run] [--from-pushed-tag] [--resume-existing-manager --release-source-root <path>] <native-vX.Y.Z>}"
if [ "$#" -ne 1 ]; then
  printf '%s\n' "release: usage: scripts/release.sh [--dry-run] [--from-pushed-tag] [--resume-existing-manager --release-source-root <path>] <native-vX.Y.Z>" >&2
  exit 1
fi
if [[ ! "$TAG" =~ ^native-v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  printf '%s\n' "release: tag must match native-vX.Y.Z, got $TAG" >&2
  exit 1
fi

REPO="${LEASH_REPO:-sixtoad/leash}"
MANAGER_REPO="ghcr.io/sixtoad/leash-manager"
MANAGER_OWNER="${MANAGER_REPO#ghcr.io/}"
MANAGER_OWNER="${MANAGER_OWNER%%/*}"
MANAGER_PACKAGE="${MANAGER_REPO##*/}"
TOOL_ROOT="$(git -C "$(dirname "$0")/.." rev-parse --show-toplevel)"
source "$TOOL_ROOT/scripts/native-release-remote.sh"
source "$TOOL_ROOT/scripts/release-gate-remote.sh"
if [ -n "$RELEASE_GATE_SSH" ]; then
  release_gate_configure "$RELEASE_GATE_SSH" || exit 1
fi
MANAGER_VERSION="$(native_manager_version "$TAG")" || exit 1
RELEASE_ROOT="$(native_release_source_root "$TOOL_ROOT" "$RELEASE_SOURCE_OVERRIDE" "$RESUME_EXISTING_MANAGER")" || exit 1
cd "$RELEASE_ROOT"

if ((DRY_RUN && RESUME_EXISTING_MANAGER)); then
  printf '%s\n' "release: --resume-existing-manager cannot be combined with --dry-run" >&2
  exit 1
fi
if ((DRY_RUN && FROM_PUSHED_TAG)); then
  printf '%s\n' "release: --from-pushed-tag cannot be combined with --dry-run" >&2
  exit 1
fi

if [ -n "$(git -C "$TOOL_ROOT" status --porcelain --untracked-files=all)" ]; then
  printf '%s\n' "release: recovery tooling checkout must be clean" >&2
  exit 1
fi

COMMIT="$(git -C "$RELEASE_ROOT" rev-parse HEAD)"
if ((FROM_PUSHED_TAG)); then
  # The Git tag was pushed first (CI release); every later "names absent"
  # check instead requires it to resolve to exactly this commit.
  # shellcheck disable=SC2034 # read by native_require_release_names_absent (native-release-remote.sh)
  NATIVE_PUSHED_TAG_COMMIT="$COMMIT"
fi
DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
MANAGER_TAG="$MANAGER_REPO:$TAG"
TEMP="$(mktemp -d /tmp/leash-native-release.XXXXXX)"
LOCAL_LOAD_MANAGER=""
cleanup() {
  release_gate_cleanup
  if [ -n "$LOCAL_LOAD_MANAGER" ] && command -v docker >/dev/null 2>&1; then
    docker image rm -f "$LOCAL_LOAD_MANAGER" >/dev/null 2>&1 || true
  fi
  rm -rf "$TEMP"
}
trap cleanup EXIT

for command in docker git go python3 sha256sum tar; do
  command -v "$command" >/dev/null 2>&1 || { printf '%s\n' "release: required command not found: $command" >&2; exit 1; }
done
if (( !DRY_RUN )); then
  command -v gh >/dev/null 2>&1 || { printf '%s\n' "release: required command not found: gh" >&2; exit 1; }
  REMOTE_MODE="$(native_remote_mode "$TEMP" "$REPO" "$MANAGER_OWNER" \
    "$MANAGER_PACKAGE" "$TAG" "$RESUME_EXISTING_MANAGER")" || exit 1
else
  REMOTE_MODE=dry-run
fi

if [ ! -s internal/ui/dist/index.html ] || grep -q '>stub<\|<title>stub' internal/ui/dist/index.html 2>/dev/null; then
  printf '%s\n' "release: internal/ui/dist is the stub — run 'make build-ui' first (needs pnpm)." >&2
  exit 1
fi

if [ "$REMOTE_MODE" != resume ]; then
  printf '%s\n' "release: generating embedded leash-entry binaries..." >&2
  GOFLAGS="${GOFLAGS:-} -buildvcs=false" go generate ./internal/entrypoint/...
fi
for file in internal/entrypoint/bundled_linux_amd64_gen.go internal/entrypoint/bundled_linux_arm64_gen.go; do
  [ -s "$file" ] || { printf '%s\n' "release: $file missing after generation" >&2; exit 1; }
done

if [ "$REMOTE_MODE" != resume ]; then
  printf '%s\n' "release: generating eBPF LSM bytecode..." >&2
  if ! make lsm-generate >&2; then
    printf '%s\n' "release: host generation unavailable; using Docker toolchain..." >&2
    make lsm-generate-docker >&2
  fi
fi
for file in \
  internal/lsm/lsmopen_bpfeb.go internal/lsm/lsmopen_bpfeb.o \
  internal/lsm/lsmopen_bpfel.go internal/lsm/lsmopen_bpfel.o \
  internal/lsm/lsmexec_bpfeb.go internal/lsm/lsmexec_bpfeb.o \
  internal/lsm/lsmexec_bpfel.go internal/lsm/lsmexec_bpfel.o \
  internal/lsm/lsmconnect_bpfeb.go internal/lsm/lsmconnect_bpfeb.o \
  internal/lsm/lsmconnect_bpfel.go internal/lsm/lsmconnect_bpfel.o; do
  [ -s "$file" ] || { printf '%s\n' "release: $file missing after generation" >&2; exit 1; }
done

# The manager image regenerates its BPF objects inside its own Docker toolchain,
# so the manager-based gates below never exercise the objects that `go build`
# embeds into the published CLI archives (native host mode loads those). Ask
# the host kernel to verify and attach these exact objects with open, exec and
# connect rules before anything is published, and pin them for the archives.
LSM_OBJECTS=(internal/lsm/lsmopen_bpfel.o internal/lsm/lsmopen_bpfeb.o
  internal/lsm/lsmexec_bpfel.o internal/lsm/lsmexec_bpfeb.o
  internal/lsm/lsmconnect_bpfel.o internal/lsm/lsmconnect_bpfeb.o)
LSM_OBJECT_SUMS="$(sha256sum "${LSM_OBJECTS[@]}")"

case "$(uname -m)" in
  x86_64) HOST_ARCH=amd64 ;;
  aarch64|arm64) HOST_ARCH=arm64 ;;
  *) printf '%s\n' "release: unsupported E2E host architecture $(uname -m)" >&2; exit 1 ;;
esac

if [ -n "$RELEASE_GATE_SSH" ]; then
  release_gate_init "$RELEASE_ROOT" "$COMMIT" "$HOST_ARCH"
fi

# With a remote gate host the dry run also exercises this gate, so the remote
# path is rehearsed end to end before a real release depends on it.
if [ "$REMOTE_MODE" != resume ] && { (( !DRY_RUN )) || [ -n "$RELEASE_GATE_SSH" ]; }; then
  printf '%s\n' "release: verifying real host-kernel load of the CLI-embedded LSM objects..." >&2
  if [ -n "$RELEASE_GATE_SSH" ]; then
    release_gate_kernel_load "$RELEASE_ROOT/scripts/verify-lsm-kernel-load.sh" "$TEMP" "${LSM_OBJECTS[@]}"
  else
    timeout 10m env -u LEASH_KERNEL_LOAD_ALLOW_INERT "$RELEASE_ROOT/scripts/verify-lsm-kernel-load.sh"
  fi
fi

MANAGER_BUILD_ARGS=(
  --file Dockerfile.leash --target final-prebuilt
  --build-arg BASE_BUILD_IMAGE=build-base
  --build-arg BASE_RUNTIME_IMAGE=runtime-base
  --build-arg UI_SOURCE=ui-prebuilt
  --build-arg COMMIT="$COMMIT"
  --build-arg BUILD_DATE="$DATE"
  --build-arg VERSION="$MANAGER_VERSION"
  --build-arg CHANNEL=release
  --build-arg GIT_REMOTE_URL="$(git config --get remote.origin.url 2>/dev/null || echo unknown)"
)

# Validate the exact multi-platform graph, child architectures, labels, and
# digests before a fresh immutable registry name exists. A recovery instead
# validates the already-published index and never invokes a manager build/push.
PREFLIGHT_OCI="$TEMP/manager-preflight.oci.tar"
HAS_BUILDX=0
if docker buildx version >/dev/null 2>&1; then
  HAS_BUILDX=1
  if [ "$REMOTE_MODE" != resume ]; then
    printf '%s\n' "release: verifying local multi-arch manager before publication..." >&2
    timeout 10m docker buildx build \
      --platform linux/amd64,linux/arm64 \
      --output "type=oci,dest=$PREFLIGHT_OCI" \
      "${MANAGER_BUILD_ARGS[@]}" .
    python3 "$TOOL_ROOT/scripts/verify-manager-manifest.py" oci "$PREFLIGHT_OCI" \
      --revision "$COMMIT" --version "$TAG" --channel release
  fi
elif (( !DRY_RUN )); then
  printf '%s\n' "release: Docker Buildx is required for multi-arch publication" >&2
  exit 1
else
  printf '%s\n' "release: Docker Buildx unavailable; Podman dry-run will verify the host fixture only" >&2
fi

# A multi-arch OCI build proves graph and label parity but does not ask the host
# kernel to verify the embedded BPF programs. Exercise the exact fresh source as
# a host-arch manager before an immutable registry name can exist. Recovery has
# an already-published manager and converges on the ordinary post-publish gate.
if (( !DRY_RUN )) && [ "$REMOTE_MODE" = fresh ]; then
  RELEASE_INSTANCE="${TEMP##*.}"
  LOCAL_LOAD_CANDIDATE="localhost/leash-manager-release-load:${TAG}-${RELEASE_INSTANCE}"
  if docker image inspect "$LOCAL_LOAD_CANDIDATE" >/dev/null 2>&1; then
    printf '%s\n' "release: refusing to replace pre-existing local preflight image $LOCAL_LOAD_CANDIDATE" >&2
    exit 1
  fi
  # Cleanup owns the tag only after absence has been proven.
  LOCAL_LOAD_MANAGER="$LOCAL_LOAD_CANDIDATE"
  LOCAL_LOAD_CLI="$TEMP/leash-load-preflight"
  printf '%s\n' "release: verifying real host-kernel LSM load before publication..." >&2
  timeout 3m docker buildx build \
    --platform "linux/$HOST_ARCH" --load --tag "$LOCAL_LOAD_MANAGER" \
    "${MANAGER_BUILD_ARGS[@]}" .
  CGO_ENABLED=0 GOOS=linux GOARCH="$HOST_ARCH" timeout 3m go build \
    -buildvcs=false -trimpath \
    -ldflags "-X main.version=$TAG -X main.commit=$COMMIT -X main.buildDate=$DATE -X main.managerImage=$LOCAL_LOAD_MANAGER -X main.managerRevision=$COMMIT -X main.managerContract=1" \
    -o "$LOCAL_LOAD_CLI" ./cmd/leash
  if [ -n "$RELEASE_GATE_SSH" ]; then
    release_gate_native_release "$LOCAL_LOAD_CLI" "$LOCAL_LOAD_MANAGER" "$COMMIT" "$LOCAL_LOAD_MANAGER" 6m
  else
    timeout 4m "$RELEASE_ROOT/scripts/verify-native-release.sh" \
      "$LOCAL_LOAD_CLI" "$LOCAL_LOAD_MANAGER" "$COMMIT"
  fi
fi

publish_fresh_manager() {
  native_require_release_names_absent "$TEMP" "$REPO" "$TAG"
  native_require_manager_absent "$TEMP" "$MANAGER_OWNER" "$MANAGER_PACKAGE" "$TAG"
  printf '%s\n' "release: publishing versioned manager $MANAGER_TAG without a floating tag..." >&2
  METADATA="$TEMP/manager-metadata.json"
  (
    unset LEASH_SOURCE_IMAGE ECR_LEASH_IMAGE EXTRA_LEASH_IMAGES
    LEASH_IMAGE="$MANAGER_REPO" RELEASE_CHANNEL=release \
      ./build/publish-docker.sh --only-leash --no-latest --metadata-file "$METADATA" "$MANAGER_VERSION"
  )
  MANAGER_DIGEST="$(METADATA="$METADATA" python3 - <<'PY'
import json
import os

with open(os.environ["METADATA"], encoding="utf-8") as handle:
    metadata = json.load(handle)
print(metadata.get("containerimage.digest", ""), end="")
PY
)"
  [ -n "$MANAGER_DIGEST" ] || { printf '%s\n' "release: manager publication did not return a digest" >&2; return 1; }
}

resume_existing_manager() {
  printf '%s\n' "release: safely resuming from existing manager $MANAGER_TAG without build or push..." >&2
  TAG_MANIFEST="$TEMP/manager-tag.json"
  MANAGER_DIGEST="$(native_resolve_manager_digest "$MANAGER_TAG" "$TAG_MANIFEST")" || return 1
}

if ((DRY_RUN)); then
  LOCAL_MANAGER="localhost/leash-manager-release-test:$TAG"
  printf '%s\n' "release: building local manager fixture $LOCAL_MANAGER..." >&2
  BUILD_ARGS=("${MANAGER_BUILD_ARGS[@]}" --tag "$LOCAL_MANAGER" .)
  if ((HAS_BUILDX)); then
    docker buildx build --load "${BUILD_ARGS[@]}"
  else
    command -v podman >/dev/null 2>&1 || { printf '%s\n' "release: dry-run requires Docker Buildx or Podman" >&2; exit 1; }
    podman build --format docker "${BUILD_ARGS[@]}"
    podman save --format docker-archive --output "$TEMP/manager.tar" "$LOCAL_MANAGER"
    docker load --input "$TEMP/manager.tar" >/dev/null
  fi
  MANAGER_DIGEST="$(docker image inspect --format '{{.Id}}' "$LOCAL_MANAGER")"
  MANAGER_REF="$MANAGER_DIGEST"
else
  native_execute_manager_mode "$REMOTE_MODE" publish_fresh_manager resume_existing_manager
fi

if (( !DRY_RUN )); then
  MANAGER_REF="$MANAGER_REPO@$MANAGER_DIGEST"
  MANAGER_INDEX="$TEMP/manager-index.json"
  MANAGER_IMAGE_AMD64="$TEMP/manager-image-amd64.json"
  MANAGER_IMAGE_ARM64="$TEMP/manager-image-arm64.json"
  timeout 2m docker buildx imagetools inspect --raw "$MANAGER_REF" >"$MANAGER_INDEX"
  MANAGER_DIGEST_AMD64="$(python3 "$TOOL_ROOT/scripts/verify-manager-manifest.py" descriptor \
    "$MANAGER_INDEX" --os linux --arch amd64)"
  MANAGER_DIGEST_ARM64="$(python3 "$TOOL_ROOT/scripts/verify-manager-manifest.py" descriptor \
    "$MANAGER_INDEX" --os linux --arch arm64)"
  timeout 2m docker buildx imagetools inspect \
    --format '{{json .Image}}' "$MANAGER_REPO@$MANAGER_DIGEST_AMD64" >"$MANAGER_IMAGE_AMD64"
  timeout 2m docker buildx imagetools inspect \
    --format '{{json .Image}}' "$MANAGER_REPO@$MANAGER_DIGEST_ARM64" >"$MANAGER_IMAGE_ARM64"
  python3 "$TOOL_ROOT/scripts/verify-manager-manifest.py" registry "$MANAGER_INDEX" \
    --image-amd64 "$MANAGER_IMAGE_AMD64" --image-arm64 "$MANAGER_IMAGE_ARM64" \
    --revision "$COMMIT" --digest "$MANAGER_DIGEST" \
    --version "$MANAGER_VERSION" --channel release
  timeout 2m docker pull "$MANAGER_REF" >/dev/null
  native_require_release_names_absent "$TEMP" "$REPO" "$TAG"
  native_require_manager_public "$TEMP" "$MANAGER_OWNER" "$MANAGER_PACKAGE" "$TAG" "$RELEASE_ROOT"
  mkdir -p "$TEMP/anonymous-docker"
  if ! DOCKER_CONFIG="$TEMP/anonymous-docker" timeout 2m docker pull "$MANAGER_REF" >/dev/null; then
    printf '%s\n' "release: anonymous pull failed for public manager digest $MANAGER_REF" >&2
    exit 1
  fi
fi

LABELS="$(docker image inspect --format '{{json .Config.Labels}}' "$MANAGER_REF")"
LABELS="$LABELS" COMMIT="$COMMIT" python3 - <<'PY'
import json
import os

labels = json.loads(os.environ["LABELS"])
required = {
    "org.opencontainers.image.revision": os.environ["COMMIT"],
    "io.leash.manager.contract.version": "1",
    "io.leash.manager.contract.min-compatible": "1",
}
for key, expected in required.items():
    if labels.get(key) != expected:
        raise SystemExit(f"manager label {key}: {labels.get(key)!r} != {expected!r}")
PY

if [ "$(sha256sum "${LSM_OBJECTS[@]}")" != "$LSM_OBJECT_SUMS" ]; then
  printf '%s\n' "release: LSM objects changed after the host-kernel load gate; refusing to archive them" >&2
  exit 1
fi

APPLE_KERNEL=""
if [ -n "$APPLE_KERNEL_DIR" ]; then
  kernels=("$APPLE_KERNEL_DIR"/vmlinux-*-leash)
  if [ "${#kernels[@]}" -ne 1 ] || [ ! -s "${kernels[0]}" ]; then
    printf '%s\n' "release: $APPLE_KERNEL_DIR must hold exactly one vmlinux-*-leash" >&2
    exit 1
  fi
  APPLE_KERNEL="${kernels[0]}"
elif ((DRY_RUN)); then
  printf '%s\n' "release: LEASH_RELEASE_APPLE_KERNEL_DIR unset; the dry-run darwin/arm64 archive has no --runtime apple kernel" >&2
else
  printf '%s\n' "release: LEASH_RELEASE_APPLE_KERNEL_DIR is required (the --runtime apple VM kernel for the darwin/arm64 archive)" >&2
  exit 1
fi

DIST="$TEMP/dist"
mkdir -p "$DIST"
# linux/arm64 is built before darwin/arm64: its binary is the guest leash
# --runtime apple puts in the VM, shipped next to the macOS one.
for pair in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64; do
  os="${pair%/*}"
  arch="${pair#*/}"
  printf '%s\n' "release: building $os/$arch..." >&2
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -buildvcs=false -trimpath \
    -ldflags "-X main.version=$TAG -X main.commit=$COMMIT -X main.buildDate=$DATE -X main.managerImage=$MANAGER_REF -X main.managerRevision=$COMMIT -X main.managerContract=1" \
    -o "$DIST/leash" ./cmd/leash
  grep -aFq "$COMMIT" "$DIST/leash" || {
    printf '%s\n' "release: $os/$arch archive does not contain the stamped full revision" >&2
    exit 1
  }
  grep -aFq "$MANAGER_REF" "$DIST/leash" || {
    printf '%s\n' "release: $os/$arch archive does not contain the immutable manager default" >&2
    exit 1
  }
  files=(leash)
  if [ "$pair" = linux/arm64 ]; then
    cp "$DIST/leash" "$TEMP/leash-linux-arm64"
  elif [ "$pair" = darwin/arm64 ]; then
    cp "$TEMP/leash-linux-arm64" "$DIST/leash-linux-arm64"
    files+=(leash-linux-arm64)
    if [ -n "$APPLE_KERNEL" ]; then
      cp "$APPLE_KERNEL" "$DIST/"
      files+=("$(basename "$APPLE_KERNEL")")
    fi
  fi
  tar -C "$DIST" -czf "$DIST/leash_${os}_${arch}.tar.gz" "${files[@]}"
  (cd "$DIST" && rm -f "${files[@]}")
done
(cd "$DIST" && sha256sum ./*.tar.gz > checksums.txt)

tar -C "$TEMP" -xzf "$DIST/leash_linux_${HOST_ARCH}.tar.gz"
chmod +x "$TEMP/leash"
if [ -n "$RELEASE_GATE_SSH" ]; then
  # A dry run's manager exists only locally; a real one is pulled by digest.
  release_gate_native_release "$TEMP/leash" "$MANAGER_REF" "$COMMIT" "${LOCAL_MANAGER:-}" 15m
else
  "$RELEASE_ROOT/scripts/verify-native-release.sh" "$TEMP/leash" "$MANAGER_REF" "$COMMIT"
fi

if ((DRY_RUN)); then
  printf '%s\n' "release: dry-run verified manager $MANAGER_TAG ($MANAGER_REF) and all CLI archives; no release was published" >&2
  exit 0
fi

native_require_release_names_absent "$TEMP" "$REPO" "$TAG"
native_assert_manager_digest "$MANAGER_TAG" "$MANAGER_DIGEST" "$TEMP/manager-final-tag.json"
native_assert_release_source "$RELEASE_ROOT" "$COMMIT"
printf '%s\n' "release: publishing $TAG to $REPO only after manager, archive, and E2E verification..." >&2
gh release create "$TAG" --repo "$REPO" --target "$COMMIT" --title "$TAG" --notes "\
Leash native release from commit \`$COMMIT\`.

- Manager tag: \`$MANAGER_TAG\`
- Manager digest: \`$MANAGER_DIGEST\`
- CLI default: \`$MANAGER_REF\`
- Manager contract: \`1\`
- Linux binaries are fully enforcing; macOS binaries drive an installed Leash.app.
- The macOS Apple-silicon archive also carries \`leash-linux-arm64\` and the VM kernel for \`--runtime apple\` (Apple container; keep them next to \`leash\`, then check with \`leash doctor\`).

The release gate executed the archived Linux CLI with no manager override, the Walk #33 combined policy (migrated to strict Cedar), a named non-root target, and fail-closed LSM enforcement." \
  "$DIST"/*.tar.gz "$DIST/checksums.txt"

printf '%s\n' "release: done → https://github.com/$REPO/releases/tag/$TAG" >&2
