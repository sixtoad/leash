# Apple `container` as the macOS container engine

Apple's [`container`](https://github.com/apple/container) runs each container
in its own lightweight Linux VM on Virtualization.framework (Apple Silicon
only). Because the guest is a real Linux kernel, Leash's eBPF LSM enforcement
runs there unchanged. This is the container mode for isolated or untrusted
workloads on a Mac; host-native macOS work stays on the native path
(`docs/MACOS-PARITY.md`). Tracking: #10, spike #260.

## Spike result (2026-11-29): enforcement works

`scripts/apple-container/lsm-spike.sh` boots a custom kernel under
`container` 1.7.1 on macOS 27 (Apple Silicon) and runs the real-kernel gate,
`TestKernelLoadAllModulesWithExecRule`, with the generated LSM objects:

- all 18 programs (`lsm_open`, `lsm_exec`, `lsm_connect`) pass the verifier
  and attach;
- `bpf` is in the active LSM list, kernel BTF is present;
- **93 enforcement cases pass**: opens by mode, long paths, creates refused
  before the name exists, mkdir/unlink/rmdir/rename/link/symlink, the ext4
  rootfs, a host directory shared over virtiofs (a denied create leaves no
  file on the host), io_uring, live policy reload, TCP and UDP connects. The
  audit records carry the path and decision.

The exec module loads and attaches; this gate does not assert an exec denial
(its exec policy allows by default, as in the Docker gate).

### Reproduce

```bash
scripts/apple-container/lsm-generate.sh   # eBPF objects, clang 18, no Docker
scripts/apple-container/build-kernel.sh   # ~10 min on an 8-core M-series
scripts/apple-container/lsm-spike.sh      # ~10 s; exits 0 only on PASS
```

## The kernel

Apple's default kernel has no LSM framework (`CONFIG_SECURITY` off, no
securityfs) and no BTF. `build-kernel.sh` builds the same kernel.org release
`container` ships (6.18.56) from Apple's own `config-arm64`
(apple/containerization, pinned commit) plus `kernel-bpf-lsm.config`. The
build runs in a Linux VM under `container`, verifies the source tarball
against kernel.org's checksums, and fails if `olddefconfig` drops any added
option.

Options that matter, beyond the obvious `CONFIG_SECURITY`, `CONFIG_BPF_LSM`
and `CONFIG_DEBUG_INFO_BTF`:

- `CONFIG_FUNCTION_TRACER` + `CONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS` (arm64:
  via `CONFIG_DYNAMIC_FTRACE_WITH_CALL_OPS`). LSM programs attach through BPF
  trampolines on the hook's entry. Without them every program verifies and
  the attach fails with `create raw tracepoint: not supported`.
- `CONFIG_FTRACE_SYSCALLS`, `CONFIG_BPF_EVENTS`: the exec argv tracepoint.

## Runtime facts that shape the integration

- **`lsm=` on the command line.** The runtime always boots with
  `lsm=lockdown,capability,landlock,yama,apparmor`, which overrides
  `CONFIG_LSM`. `--kernel-arg lsm=…,bpf` replaces it (it is not appended
  twice); Leash must pass it on every run.
- **Privilege.** No `--privileged`; `--cap-add ALL` gives the full capability
  set (CAP_BPF, CAP_PERFMON, CAP_SYS_ADMIN, CAP_NET_ADMIN).
- **cgroups.** The container is the VM: its process sits at the root of the
  VM's own cgroup2 tree (`0::/`), mounted read-write, and child cgroups can be
  created. Leash can scope enforcement to a child cgroup for the workload, as
  the gate does. The Docker path's `--cgroupns=host` and host `/sys/fs/cgroup`
  mount have no equivalent and are not needed.
- **No shared namespaces.** Each container is a separate VM, so the Docker
  launch's `--network container:<target>` / `--pid container:<target>`
  sidecar model cannot work. The daemon and the workload have to run in the
  same VM.
- **Root filesystem** is ext4 on a block device, not overlayfs. The gate's
  rootfs cases run on it with `LEASH_KERNEL_LOAD_ROOTFS=block`; the overlay
  copy-up path is not exercised there.
- **securityfs and tracefs** are not mounted in the guest; mount them
  (`mount -t securityfs …`, `mount -t tracefs …`) before attaching.
- **Shared folders are virtiofs.** macOS privacy controls refuse Apple's VM
  helper a share from an external volume ("A directory sharing device
  configuration is invalid … Operation not permitted"); directories under
  `$HOME` and `/private/tmp` work. A project on an external disk needs the
  user to grant the helper access (or a copy-in). Expect slower writes than
  Docker on shares and unreliable file-change notifications.
- **Boot** is about 1–2 s once the images are local (17 s on first use).

## Spike 2 result (2026-12-05): leashd and the workload in one container

`scripts/apple-container/spike2/run.sh` (#262) boots one Apple container on
the #260 kernel whose PID 1 is systemd, and runs the **unchanged** Linux
native runtime inside it (`leash --runtime native --user agent`): a systemd
box cgroup, a network namespace with veth + NAT egress, leashd `--host`
(eBPF LSM + MITM proxy) entered into that namespace, and the workload
hardened by `leash --harden-exec`. Inside the container `leash doctor`
reports the native runtime READY. All gated checks pass:

| Area | Result |
|---|---|
| Hardening | workload runs as `agent`; CapEff and CapBnd empty, no_new_privs, seccomp filter; own cgroup and PID namespace; leashd not visible |
| Files and exec | permitted read/write, forbidden world-readable file denied, write outside the workspace denied and leaves no file, a forbidden binary refused (**exec denial**, not asserted in #260) |
| Isolation from leashd | `bpf()` refused (EPERM); cgroup escape and cgroup creation refused; `unshare -U` and `mount` refused; leashd's state dir and CA key unreadable; leashd's Control UI and proxy ports refused (EACCES) |
| Layer 2 | DNS through the netns resolvers; HTTPS to the permitted host through the Leash MITM CA; denied host refused; direct-IP egress denied |
| The Mac | the container network's gateway (`192.168.65.1`, the Mac) is governed by the connect policy (EACCES on 22/53/80) |
| Fail closed | SIGKILL to leashd under a running workload: within seconds the workload is gone, the box unit and the netns are removed |

### Findings

- **`/proc/sys` is mounted read-only** (the OCI default), and there is no
  `--sysctl` option. The native egress needs `net.ipv4.ip_forward`; without
  it leash falls back to LSM-only. With `CAP_SYS_ADMIN` in the VM,
  `mount -o remount,rw /proc/sys` works; the Apple launcher must do it.
- **`container exec` is outside the box.** A process started by
  `container exec` lands in the container's init cgroup as root with every
  capability: unenforced (it reads the forbidden file). That is the host
  side, like `docker exec` into Docker's leash container, not a workload
  escape. Consequence: leash must attach interactive shells through its own
  launcher into the box, never through `container exec`.
- **systemd as the container's PID 1 works**: the container process is PID 1
  of its own PID namespace (Apple's `vminitd` is outside), so systemd boots
  with `--tmpfs /run --tmpfs /tmp`. The native launcher then needs no change.
  The integration does not have to keep systemd (see Next steps).
- **leashd's log** (`/tmp/leash-native-leashd-*.log`) is world-readable and
  outlives the run. It holds run metadata, not secrets. Native mode on any
  Linux host does the same; not Apple-specific.

### Reproduce

```bash
scripts/apple-container/build-kernel.sh     # once (#260)
scripts/apple-container/spike2/run.sh       # ~2 min; exits 0 only on PASS
```

## Leash as PID 1, no systemd (2026-12-06)

Step 1 of the integration: the native runtime no longer needs systemd.

- **cgroupfs box backend** (`internal/runner/native_box.go`). Where systemd
  is not the running init (no `/run/systemd/system`) and leash is root with
  a writable cgroup2, the box is `/sys/fs/cgroup/<box>`, created by leash.
  A detached `leash --native-holder <pid> <start> <box>` takes systemd's
  part: when the owning leash dies it kills the box (`cgroup.kill`) and reaps
  the netns, egress, files and record. `LEASH_NATIVE_BOX=systemd|cgroupfs`
  forces a backend. Hosts running systemd are unchanged.
- **`leash --guest-init -- <leash args>`** is the container's PID 1. It
  remounts `/proc/sys` read-write, mounts cgroup2, securityfs, tracefs and
  bpffs where missing, runs leash as its child (own process group,
  foreground on a tty), forwards SIGTERM/SIGHUP/SIGINT/SIGQUIT, reaps
  orphans, and exits with leash's status, which stops the container.

`scripts/apple-container/guest-init/run.sh` validates it in a
`debian:trixie-slim` image without systemd:

| Check | Result |
|---|---|
| spike 2 probe, leash as PID 1 | 31/31 pass, workload in `0::/leash-native-work-<n>` |
| SIGKILL leashd under a workload | workload killed (fail-closed), container stopped |
| SIGKILL leash itself (PID 1 is `tail`) | holder killed the workload; box cgroup, netns and record gone |

The image still needs the host tools the native runtime calls: `ip`,
`iptables`, `sysctl`, `nsenter`/`unshare`/`mount`. An arbitrary agent image
may lack them; step 2 has to provide them (a static toolbox mounted next to
the leash binary, or Go replacements).

## `--runtime apple` (2026-12-06)

Step 2: on the Mac, `leash --runtime apple` is a front end
(`internal/runner/runtime_apple.go`). Enforcement is the Linux native runtime,
inside the VM:

```
container run --rm -i [-t] --kernel <vmlinux> --kernel-arg lsm=…,bpf --cap-add ALL \
  --tmpfs /run --tmpfs /tmp --mount <run dir>:/leash-run:ro -v <project>:<project> -w <project> \
  <derived image> /opt/leash/bin/leash --guest-init -- \
  --runtime native --user leash-agent --policy /leash-run/policy.cedar -- <command>
```

- **Derived image**, built once per agent image digest, leash binary and
  toolbox, and cached as `localhost/leash-apple-run:<hash>`: `FROM <agent
  image>` plus `/opt/leash` (the Linux leash binary and the toolbox) plus a
  `leash-agent` user at uid 1000. If the image already has a uid-1000 user,
  that user's home is reused (e.g. `node`). Only POSIX `sh`, `grep`, `mkdir`
  and `chown` are assumed in the image.
- **Toolbox** (`internal/runner/appleassets/toolbox.Containerfile`): `ip`,
  `iptables` (nft), `sysctl`, `nsenter`, `unshare`, `mount` from Alpine,
  relinked with patchelf to a private musl loader and libraries in
  `/opt/leash/lib`, so they run in any distro. `--guest-init` puts
  `/opt/leash/bin` first on PATH.
- **Inputs**: the kernel from `$LEASH_APPLE_KERNEL`, else one shipped with
  leash (see "Shipping" below), else the newest
  `~/Library/Caches/leash/apple-container/kernels/vmlinux-*-leash`
  (`build-kernel.sh` installs it there); the guest binary from
  `$LEASH_APPLE_GUEST_LEASH`, else `leash-linux-arm64` shipped with leash.
- **Exit status and TTY**: the command's exit code is leash's. On a terminal
  the session is `-i -t` and the workload gets the tty.
- **Project share**: the project is shared at the same path. macOS refuses
  VM shares from external volumes; leash recognises the failure and explains
  the fix (move the project under `$HOME`, or give `container-runtime-linux`
  Full Disk Access; the Full Disk Access route is untested).

Verified on this Mac with `debian:trixie-slim`, `alpine:3.22` and
`node:22-slim`:
- the workload ran as uid 1000 with no capabilities, in
  `0::/leash-native-<box>`;
- forbidden read, write outside the project, forbidden exec and direct IP
  were denied;
- HTTP to the permitted host worked, and the project write landed on the
  Mac;
- exit codes 7 (non-tty) and 3 (tty) propagated.

A warm run takes about 12 s.

Open:
- ~~**Control UI**~~: done in step 4 (below).
- ~~**Distribution**~~: done in step 3 (below).
- **No end-to-end test in CI**: GitHub's macOS runners can't run Apple
  containers, so the e2e stays a local script.

## Shipping and `leash doctor` (2026-12-06)

Step 3.

**Release.** `.github/workflows/apple-kernel.yml` builds the VM kernel on a
native arm64 runner (`scripts/apple-container/build-kernel-docker.sh`: the same
`kernel.env`, Apple config and `kernel-bpf-lsm.config` as `build-kernel.sh`),
checks the options leash needs survived `olddefconfig`, and caches the result
on the recipe. The native release calls it, and `scripts/release.sh` packs
`leash-linux-arm64` and `vmlinux-<version>-leash` into
`leash_darwin_arm64.tar.gz` beside `leash`. A real release refuses to publish
without the kernel. `scripts/leash-install.sh` installs the two files into
`<prefix>/share/leash` (default `~/.local/share/leash`).

**Lookup.** leash finds them next to its own binary or in
`<prefix>/share/leash`, after resolving symlinks. A shipped kernel is copied
into `~/Library/Caches/leash/apple-container/kernels/` first, because the VM
runtime can always read there. The copy is redone only when the content
differs.

**`leash doctor`** has an `apple` section (JSON key `apple`, additive). It is
`checked: false` off macOS on Apple silicon. It is unavailable when any of
these fails:
- the `container` CLI is present, at version 1.7.0 or later;
- `container system status` succeeds;
- the kernel is found;
- the guest leash is found.

When all of those pass, doctor boots a probe VM the way a run does: the same
kernel, `lsm=` argument, capabilities and `--guest-init`, with the guest
leash shared read-only into `alpine:3.22`. It runs `leash doctor --json` in
the VM. The section takes that report's native status, `lsm_bpf` and
`lsm_bpf_attachable`, so "ready" means the eBPF LSM programs actually attached
under that kernel. This costs about 3 s. `--quick` skips the VM and reports
degraded (unverified), the same treatment as the attach probe on Linux.

Verified on this Mac:
- ready, quick, and a missing kernel or guest leash;
- a release-shaped archive installed with the installer's own steps;
- `doctor` ready from that install, and a `--runtime apple` run from it
  (workload in `0::/leash-native-…` as `leash-agent`, exit 7 propagated).

The kernel CI job has not run yet; its first run is on this PR.

## Control UI (2026-12-14)

Step 4. In the VM, leashd serves the Control UI inside the box netns, at the
netns veth address. `container run -p` delivers to the container's own
interface (`eth0`) in the VM's root netns, so the Mac cannot reach the box
directly. Now:

- **Mac** (`internal/runner/runtime_apple_ui.go`): the run gets
  `-p 127.0.0.1:<port>:<port>`, the guest leash gets `--listen :<port>`, and
  `LEASH_APPLE_UI_URL` carries the Mac-side URL into the guest. With no host in
  `--listen`, the UI binds the Mac's loopback only, because it can change policy;
  `--listen <host>:<port>` publishes on that host instead. `--listen ""`
  disables it. `--open` waits until the UI answers, then opens the browser.
- **Guest**: once leashd is ready, leash relays the port. A TCP forwarder in
  the VM's root netns, bound to the non-veth IPv4 addresses only, forwards to
  leashd in the box. The guest prints the Mac URL.

The relay opens nothing to the workload: its connects to the VM's own
addresses go through the eBPF connect policy like any other.

Verified on this Mac (`alpine:3.22`, kernel from `build-kernel.sh`):
- the UI page and `/api/policies` returned 200 from `http://127.0.0.1:18080/`;
- port 18080 listened on the Mac's `127.0.0.1` only; its LAN address got nothing;
- from inside the box, port 18080 got no connection on the box gateway, the VM's
  `192.168.64.x` addresses, or the netns loopback;
- `--open` (2026-12-15) opened the default browser (Firefox) at
  `http://127.0.0.1:18080/`, which loaded the UI through the relay.

## Option parity (2026-12-15)

Step 5. `--runtime apple` used to pass only the image, policy, project, command,
`-e`, `--user` and the UI settings, and dropped every other run option without
a word. Now each option either maps to `container run` (the VM is the
container) or is refused with the reason
(`internal/runner/runtime_apple_parity.go`).

| Option | Under `--runtime apple` |
|---|---|
| `-v`/`--volume` | passed to `container run -v`. virtiofs writes as your Mac user whatever the guest uid, so the unprivileged workload can write. Single files work. |
| Agent config (`claude`, `codex`, `opencode` …) and `.leash.toml` `[volumes]` | resolved on the Mac exactly as for Docker, with the same prompt and keychain credentials. Targets under `/root` are shared at `/leash-home/<path>`, and `--guest-init` bind-mounts them into the agent user's home (`/home/leash-agent`, or the image's uid-1000 home), so policy paths match. The guest leash does not resolve them again (`LEASH_APPLE_GUEST`). |
| `-p`/`--publish`, `-P`/`--publish-all` | TCP only. An unset host port takes the container port, or the next one free on the Mac. `-P` reads the arm64 image's exposed ports. The guest relays each port from the VM's interfaces to the workload in the box, as for the UI (`LEASH_APPLE_PUBLISH`). Loopback by default, like Docker. A port equal to the UI's is refused. |
| `--network` | passed to `container run --network` (Apple networks: `container network list`). |
| `--container-name` | the VM's container name. |
| `--cpus`, `--memory`, `--shm-size` | `container run --cpus/--memory/--shm-size`. They bound the whole VM, leashd included. Apple takes whole CPUs and MiB, so both round up, and Apple gives the VM one CPU more than asked (`--cpus 2` shows 3). With no `--memory` the VM gets Apple's default, 1 GiB. |
| `--pids-limit` | `--ulimit nproc=N:N`: the workload is the only unprivileged user in the VM, and root, which runs leash, is exempt. A `pids.max` on the box cgroup is not an option: once the pids controller is enabled, moving the workload into the box fails with EOPNOTSUPP in this VM. |
| `--allow-namespaces` | forwarded to the native runtime in the guest. |
| `--idmap-volume`, `--inject-service`, `--allow-display`, `--allow-dbus`, `--share-ipc`, `-p …/udp` | refused, with the reason. |
| `--pin-network-host` | refused, as before (Linux Docker only). |
| `--leash-image`, `--selinux`, `--login-shell` | not applicable; ignored as on the native runtime. |

**HTTPS.** leashd's MITM proxy runs in the VM and verifies upstream TLS against
the system CA store. Slim images such as `node:22-slim` ship none, so every
allowed HTTPS request timed out, on main too. The toolbox now carries
Alpine's CA bundle at `/opt/leash/etc/ca-certificates.crt`, and `--guest-init`
sets `SSL_CERT_FILE` to it for leash unless the image sets one. The workload's
trust is still the MITM CA, set by the native runtime. As on the native
runtime, the policy must allow the box's resolvers (`1.1.1.1`, `8.8.8.8`) for
DNS.

Verified on this Mac:
- `alpine:3.22` with a fake `claude` config (`CLAUDE_CONFIG_DIR`):
  - `~/.claude` and `~/.claude.json` appeared in `/home/leash-agent`, and a
    write from the box landed in the Mac folder;
  - a `.leash.toml` `"…/data" = "/data:ro"` was readable and not writable;
  - an extra `-v` was writable;
  - `--memory 2g` gave 2088 MiB, and `--pids-limit 64` gave `ulimit -u` 64.
- `-p 3000` and `-p 127.0.0.1:3005:3001` reached servers in the box from the
  Mac, repeatedly; the Mac's LAN address got nothing.
- `node:22-slim`: HTTPS and HTTP to the allowed host returned 200, and a
  denied host got `EACCES`. Before the CA bundle, the allowed HTTPS request
  timed out, on main too.
- `--network default` ran; an unknown network failed with Apple's error.
- refused options print every reason at once.

- Claude Code 2.1.348 (`node:22-slim` plus `npm install -g
  @anthropic-ai/claude-code`), `leash … -- claude -p …` with a fake
  `CLAUDE_CONFIG_DIR`:
  - the config mounted into `/home/node`, and Claude read the credentials;
  - its calls to Anthropic went through the MITM proxy and got Anthropic's
    real 401/400 answers for the fake tokens, so TLS to the API works in the VM;
  - its writes (debug logs, `.claude.json`) landed in the Mac folder. Claude's
    atomic rename onto the single-file `.claude.json` mount fails with `EBUSY`,
    and Claude falls back to an in-place write. Docker mounts it the same way.
  - Agent config is mounted only when the command is the agent (`-- claude`),
    as with Docker, not when it is `sh -c '… claude …'`.

Not verified: `-P` against an image that exposes ports (unit-tested only), and an
interactive Claude Code session with a real login.

## Next steps

1. ~~**In-container launcher.**~~ Done (above).
2. ~~**`--runtime apple` on the Mac**~~ Done (above). Was: drives the
   `container` CLI: the kernel and `--kernel-arg lsm=…,bpf`, `--cap-add ALL`,
   tmpfs mounts, the project share, the policy, and `leash --guest-init` as
   the entrypoint; provides the host tools the image lacks; attaches the
   interactive tty through leash into the box, never `container exec`. A Go
   e2e test replaces the shell harnesses.
3. ~~Ship the kernel and `leash doctor` checks~~ Done (above).
4. ~~Control UI from the Mac~~ Done (above).
5. ~~Option parity with the container runtimes~~ Done (above).
