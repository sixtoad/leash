#!/bin/sh
# Runs inside the Apple `container` micro-VM started by lsm-spike.sh (#260).
# Records what the VM offers Leash (kernel, LSM list, capabilities, cgroups,
# mount types), then runs the internal/lsm kernel-load gate test against the
# VM's own kernel.
set -u

say() { printf 'lsm-spike-guest: %s\n' "$*"; }

# The Docker gate bind-mounts these from the host; in a VM we mount the
# guest kernel's own (each is a no-op if already mounted).
mountpoint -q /sys/kernel/security 2>/dev/null || mount -t securityfs securityfs /sys/kernel/security 2>/dev/null
mountpoint -q /sys/kernel/tracing 2>/dev/null || mount -t tracefs tracefs /sys/kernel/tracing 2>/dev/null

say "kernel: $(uname -r)"
say "active LSMs: $(cat /sys/kernel/security/lsm 2>/dev/null || echo unreadable)"
say "btf: $( [ -r /sys/kernel/btf/vmlinux ] && echo present || echo missing)"
say "cmdline: $(cat /proc/cmdline)"
say "capabilities: $(grep -E '^Cap(Prm|Eff|Bnd)' /proc/self/status | tr '\t\n' '  ')"
say "cgroup: $(cat /proc/self/cgroup) (fs: $(stat -f -c %T /sys/fs/cgroup 2>/dev/null), child cgroup: $(mkdir /sys/fs/cgroup/leash-probe 2>/dev/null && rmdir /sys/fs/cgroup/leash-probe && echo creatable || echo refused))"
say "mounts:"
grep -E ' (/|/leash-bind|/spike|/sys/fs/cgroup|/sys/kernel/security|/sys/kernel/tracing) ' /proc/mounts | sed 's/^/    /'

cd /tmp || exit 1
/spike/lsm.test -test.v -test.count=1 -test.run '^TestKernelLoadAllModulesWithExecRule$'
status=$?
say "test exit status: $status"
exit "$status"
