package runner

import (
	"fmt"
	"os/exec"
)

// When --runtime native is selected (the default on Linux), enforcement runs
// leashd as a host process against a box cgroup (built by systemd, or directly
// in cgroupfs where systemd is not the init — see native_box.go) + a named
// network namespace. That requires Linux, a box backend, and root — root creates the netns and
// attaches the eBPF LSM. This preflight is the runtime-selection analog of the
// eBPF-LSM preflight (lsm_preflight.go) and the macOS ES/NE preflight: detect the
// prerequisite and surface it with advice.
//
// Spirit: leash fails fatally only when NO enforcement boundary can survive.
// Every non-viable native state here is a no-boundary case — without root there
// is neither an LSM (Layer 1) nor a netns for the proxy (Layer 2) — so they are
// fatal with actionable guidance. Native never silently falls back to docker;
// docker/podman are opt-in via --runtime.

type nativeViability int

const (
	nativeViable    nativeViability = iota // Linux + box backend + root — native can enforce
	nativeNotLinux                         // the container-free Linux backend does not apply
	nativeNoSystemd                        // no box backend: no running systemd, and no root-writable cgroup2
	nativeNeedsRoot                        // no root: can't create the netns or attach the LSM
)

// classifyNativeRuntime is pure so the viability policy is unit-testable without
// a real host.
// hasBox: a box backend is available (see chooseCgroupfsBox).
func classifyNativeRuntime(goosName string, hasBox bool, euid int) nativeViability {
	if goosName != "linux" {
		return nativeNotLinux
	}
	if !hasBox {
		return nativeNoSystemd
	}
	if euid != 0 {
		return nativeNeedsRoot
	}
	return nativeViable
}

func nativeRuntimeAdvice(v nativeViability) string {
	switch v {
	case nativeNotLinux:
		return `the native (container-free) runtime requires Linux.
Use --runtime docker (or --runtime podman); on macOS, native enforcement is the separate --darwin mode.`
	case nativeNoSystemd:
		return `the native runtime needs a cgroup box: systemd as the running init (systemd-run/systemctl), or root with a writable cgroup v2 hierarchy at /sys/fs/cgroup.
Run as root on a cgroup v2 host, or use --runtime docker (or --runtime podman).`
	case nativeNeedsRoot:
		return `native enforcement requires root: it creates the workload's network namespace and attaches the eBPF LSM.
Re-run with sudo, or use --runtime docker (or --runtime podman) for a rootless container-based run.`
	default:
		return ""
	}
}

// decideNativeRuntime returns nil when native can enforce, else a fatal error
// (no boundary survives). Pure, mirroring decideBPFLSM.
func decideNativeRuntime(v nativeViability) error {
	if v == nativeViable {
		return nil
	}
	return fmt.Errorf("native runtime is unavailable, so leash will not start (native never falls back to docker — pass --runtime docker to opt in).\n%s", nativeRuntimeAdvice(v))
}

// NativeRuntimeAdvice reports why the native runtime cannot enforce on a host
// described by (goosName, hasBox, euid), or "" when it can. It is the
// exported seam for `leash doctor` (internal/doctor) and stays pure, so the
// self-check states the same prerequisites — and the same remedies — that a
// real `--runtime native` start enforces via decideNativeRuntime.
func NativeRuntimeAdvice(goosName string, hasBox bool, euid int) string {
	return nativeRuntimeAdvice(classifyNativeRuntime(goosName, hasBox, euid))
}

func hostHasSystemd() bool {
	if _, err := exec.LookPath("systemd-run"); err != nil {
		return false
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		return false
	}
	return true
}
