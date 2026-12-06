//go:build linux

package runner

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

// GuestInitMain implements the internal `leash --guest-init [--] <leash args…>`:
// leash as the init (PID 1) of a single-container VM such as an Apple container
// micro-VM (#10, #262), where there is no systemd and nothing prepares the
// kernel interfaces the native runtime needs. It
//
//  1. prepares the guest: /proc/sys writable (net.ipv4.ip_forward for the
//     workload's egress), securityfs/tracefs/bpffs and cgroup2 mounted;
//  2. runs `leash <leash args…>` (normally `--runtime native …`) as its child,
//     in its own process group and, on a terminal, as the foreground job, so
//     Ctrl-C reaches leash exactly once;
//  3. forwards the stop signals the VM runtime sends to PID 1 (SIGTERM, SIGHUP,
//     SIGINT, SIGQUIT), reaps orphans, and exits with the child's status — the
//     container stops, and every process in the VM with it, when leash ends.
//
// The native runtime then builds its box directly in cgroupfs (native_box.go).
func GuestInitMain(args []string) int {
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: leash --guest-init [--] <leash arguments…>")
		return 2
	}
	self, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "leash --guest-init: locate leash binary: %v\n", err)
		return 1
	}
	for _, w := range prepareGuest() {
		fmt.Fprintf(os.Stderr, "leash --guest-init: %s\n", w)
	}

	// Signals: install before the child exists so none is lost. SIGCHLD drives
	// reaping; terminal job-control signals must not stop PID 1 once the child
	// owns the terminal.
	sigs := make(chan os.Signal, 16)
	signal.Notify(sigs, unix.SIGCHLD, unix.SIGTERM, unix.SIGHUP, unix.SIGINT, unix.SIGQUIT)
	signal.Ignore(unix.SIGTTOU, unix.SIGTTIN, unix.SIGTSTP)

	attr := &syscall.SysProcAttr{Setpgid: true}
	if term.IsTerminal(0) {
		attr.Foreground = true
		attr.Ctty = 0
	}
	proc, err := os.StartProcess(self, append([]string{self}, args...), &os.ProcAttr{
		Files: []*os.File{os.Stdin, os.Stdout, os.Stderr},
		Env:   guestEnv(os.Environ()),
		Sys:   attr,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "leash --guest-init: start leash: %v\n", err)
		return 1
	}
	child := proc.Pid

	for sig := range sigs {
		if sig != unix.SIGCHLD {
			_ = unix.Kill(child, sig.(syscall.Signal))
			continue
		}
		if code, done := reapGuestChildren(child); done {
			return code
		}
	}
	return 1
}

// reapGuestChildren reaps every exited child (PID 1 inherits all orphans) and
// reports the leash child's exit code once it has exited.
func reapGuestChildren(child int) (code int, done bool) {
	for {
		var ws unix.WaitStatus
		pid, err := unix.Wait4(-1, &ws, unix.WNOHANG, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil || pid <= 0 {
			return 0, false
		}
		if pid != child {
			continue
		}
		switch {
		case ws.Exited():
			return ws.ExitStatus(), true
		case ws.Signaled():
			return 128 + int(ws.Signal()), true
		}
	}
}

// guestMount is one filesystem the native runtime needs in the guest.
type guestMount struct {
	target, fstype string
	magic          int64
}

var guestMounts = []guestMount{
	{"/sys/fs/cgroup", "cgroup2", unix.CGROUP2_SUPER_MAGIC},
	{"/sys/kernel/security", "securityfs", unix.SECURITYFS_MAGIC},
	{"/sys/kernel/tracing", "tracefs", unix.TRACEFS_MAGIC},
	{"/sys/fs/bpf", "bpf", unix.BPF_FS_MAGIC},
}

// prepareGuest makes the guest's kernel interfaces usable by the native
// runtime. Best-effort: each failure is returned as a warning, and the native
// runtime's own preflight then refuses (or degrades) with the precise reason.
func prepareGuest() []string {
	var warns []string
	// An Apple container mounts /proc/sys read-only and has no option to
	// change it; the native egress must set net.ipv4.ip_forward.
	if err := remountWritable("/proc/sys"); err != nil {
		warns = append(warns, fmt.Sprintf("/proc/sys stays read-only (%v): the workload's network namespace gets no egress", err))
	}
	for _, m := range guestMounts {
		var st unix.Statfs_t
		if unix.Statfs(m.target, &st) == nil && int64(st.Type) == m.magic {
			if m.fstype == "cgroup2" {
				if err := remountWritable(m.target); err != nil {
					warns = append(warns, fmt.Sprintf("%s stays read-only: %v", m.target, err))
				}
			}
			continue
		}
		if err := unix.Mount(m.fstype, m.target, m.fstype, unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, ""); err != nil {
			warns = append(warns, fmt.Sprintf("mount %s on %s: %v", m.fstype, m.target, err))
		}
	}
	return warns
}

// remountWritable clears the read-only flag on the mount at path: first as a
// bind remount (the per-mount flag a container runtime sets), then as a plain
// remount.
func remountWritable(path string) error {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return err
	}
	if st.Flags&unix.ST_RDONLY == 0 {
		return nil
	}
	flags := uintptr(st.Flags) &^ unix.ST_RDONLY & (unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC)
	err := unix.Mount("", path, "", unix.MS_REMOUNT|unix.MS_BIND|flags, "")
	if err == nil {
		if unix.Statfs(path, &st) == nil && st.Flags&unix.ST_RDONLY == 0 {
			return nil
		}
	}
	if err2 := unix.Mount("", path, "", unix.MS_REMOUNT|flags, ""); err2 != nil {
		if err != nil {
			return err
		}
		return err2
	}
	return nil
}

// guestToolsDir holds the host tools --runtime apple adds to an agent image
// (appleassets/toolbox.Containerfile); the native runtime finds them on PATH.
const guestToolsDir = "/opt/leash/bin"

// guestEnv puts guestToolsDir first on PATH when the image has it.
func guestEnv(env []string) []string {
	if fi, err := os.Stat(guestToolsDir); err != nil || !fi.IsDir() {
		return env
	}
	out := make([]string, 0, len(env)+1)
	found := false
	for _, kv := range env {
		if strings.HasPrefix(kv, "PATH=") {
			kv = "PATH=" + guestToolsDir + ":" + strings.TrimPrefix(kv, "PATH=")
			found = true
		}
		out = append(out, kv)
	}
	if !found {
		out = append(out, "PATH="+guestToolsDir+":/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
	}
	return out
}
