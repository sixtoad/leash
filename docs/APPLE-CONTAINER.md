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

## Next steps

1. Single-VM launch mode: the leash entrypoint supervises the VM, mounts
   securityfs/tracefs, creates the workload's child cgroup and network
   namespace, attaches the LSM and runs the proxy, then starts the workload.
2. `--runtime apple`: run/inspect/exec, mounts, environment, the kernel and
   `--kernel-arg lsm=…,bpf`, `--cap-add ALL`.
3. Ship the kernel (release artifact, `container system kernel set` or
   `--kernel`), and `leash doctor` checks: CLI version, kernel, active `bpf`.
