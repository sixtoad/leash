package runner

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// The native box is the workload's cgroup-v2 cgroup (the eBPF LSM attach
// point). Two backends build it:
//
//   - systemd (the default where systemd is the running init): a transient,
//     delegated holder service. systemd kills whatever is left in the box when
//     the holder exits and runs the reaper as ExecStopPost.
//   - cgroupfs (no running systemd, root, writable cgroup2 — e.g. leash as the
//     init of an Apple container micro-VM, #10/#262): leash creates
//     /sys/fs/cgroup/<box> itself, and a detached `--native-holder … <box>`
//     plays systemd's part: when the owning leash dies it kills the box
//     (cgroup.kill) and reaps it.
//
// LEASH_NATIVE_BOX=systemd|cgroupfs forces a backend (tests, diagnosis).

const nativeBoxEnv = "LEASH_NATIVE_BOX"

// nativeCgroupRoot is the cgroup2 mount the cgroupfs backend creates boxes in.
var nativeCgroupRoot = "/sys/fs/cgroup"

// chooseCgroupfsBox is the pure backend choice: an explicit override wins,
// otherwise systemd whenever it is usable, else cgroupfs when root can write
// the cgroup2 hierarchy. The second result is false when neither backend can
// build a box.
func chooseCgroupfsBox(override string, systemdUsable bool, euid int, cgroupfsOK bool) (cgroupfs, ok bool) {
	switch strings.TrimSpace(strings.ToLower(override)) {
	case "systemd":
		return false, systemdUsable
	case "cgroupfs", "cgroup":
		return true, euid == 0 && cgroupfsOK
	}
	if systemdUsable {
		return false, true
	}
	return true, euid == 0 && cgroupfsOK
}

var (
	cgroupfsBoxOnce sync.Once
	cgroupfsBoxSel  bool
	nativeBoxOK     bool
)

// nativeBoxSelection probes the host once per process.
func nativeBoxSelection() (cgroupfs, ok bool) {
	cgroupfsBoxOnce.Do(func() {
		cgroupfsBoxSel, nativeBoxOK = chooseCgroupfsBox(os.Getenv(nativeBoxEnv), hostSystemdUsable(), os.Geteuid(), hostCgroupfsWritable())
	})
	return cgroupfsBoxSel, nativeBoxOK
}

// hostSystemdUsable: the systemd tools are installed AND systemd is the running
// init (sd_booted: /run/systemd/system exists). An image that merely ships
// systemctl, run without systemd as PID 1, cannot start a transient unit.
func hostSystemdUsable() bool {
	if !hostHasSystemd() {
		return false
	}
	fi, err := os.Stat("/run/systemd/system")
	return err == nil && fi.IsDir()
}

// hostCgroupfsWritable: a cgroup2 hierarchy is mounted at nativeCgroupRoot and
// this process may create cgroups in it.
func hostCgroupfsWritable() bool {
	if _, err := os.Stat(filepath.Join(nativeCgroupRoot, "cgroup.controllers")); err != nil {
		return false
	}
	return syscall.Access(nativeCgroupRoot, 0x2 /* W_OK */) == nil
}

// HostHasNativeBox reports whether a native box can be built here (systemd, or
// root with a writable cgroup2), for `leash doctor`.
func HostHasNativeBox() bool {
	_, ok := nativeBoxSelection()
	return ok
}

// cgroupfsBoxPath is the box cgroup the cgroupfs backend creates for name.
func cgroupfsBoxPath(name string) string { return filepath.Join(nativeCgroupRoot, name) }

// isCgroupfsBoxPath accepts only a direct child of nativeCgroupRoot named like
// a native box, so a reaper fed a corrupt record never touches another cgroup.
func isCgroupfsBoxPath(p string) bool {
	return filepath.Dir(p) == filepath.Clean(nativeCgroupRoot) &&
		strings.HasPrefix(filepath.Base(p), "leash-native-") && filepath.Clean(p) == p
}

// createCgroupfsBox makes the box cgroup, first clearing a stale one of the
// same name (a dead run whose PID we reused; a live run cannot share it).
func createCgroupfsBox(path string) error {
	if !isCgroupfsBoxPath(path) {
		return errors.New("refusing unexpected box cgroup path " + path)
	}
	if _, err := os.Stat(path); err == nil {
		if err := removeCgroupfsBox(path, 2*time.Second); err != nil {
			return err
		}
	}
	return os.Mkdir(path, 0o755)
}

// removeCgroupfsBox kills every process in the box and removes the cgroup,
// waiting up to wait for the kernel to report it empty (rmdir fails EBUSY
// until then). A box that is already gone is success.
func removeCgroupfsBox(path string, wait time.Duration) error {
	if !isCgroupfsBoxPath(path) {
		return errors.New("refusing unexpected box cgroup path " + path)
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	_ = killCgroup(path)
	deadline := time.Now().Add(wait)
	for {
		err := os.Remove(path)
		if err == nil || errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if time.Now().After(deadline) {
			return err
		}
		_ = killCgroup(path) // a process forked between the kill and now
		time.Sleep(50 * time.Millisecond)
	}
}
