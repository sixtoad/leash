package main

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestReapOrphansCollectsAdoptedZombies reproduces #256 without a container:
// the test process becomes a child subreaper (as PID 1 is for its namespace),
// a shell backgrounds a grandchild and exits so the grandchild is adopted, the
// grandchild is killed, and reapOrphans must remove the zombie from /proc.
func TestReapOrphansCollectsAdoptedZombies(t *testing.T) {
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		t.Fatalf("PR_SET_CHILD_SUBREAPER: %v", err)
	}
	t.Cleanup(func() { _ = unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 0, 0, 0, 0) })

	for round := 0; round < 3; round++ {
		// Own process group, like the workload groups leash cancels.
		cmd := exec.Command("sh", "-c", "sleep 300 >/dev/null 2>&1 & echo $!")
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		out, err := cmd.Output() // waits for the shell: the direct child is not left to reapOrphans
		if err != nil {
			t.Fatalf("round %d: start fixture: %v", round, err)
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(out)))
		if err != nil {
			t.Fatalf("round %d: fixture pid %q: %v", round, out, err)
		}
		if ppid := statusField(t, pid, "PPid:"); ppid != strconv.Itoa(os.Getpid()) {
			t.Fatalf("round %d: orphan %d has PPid %s, want the subreaper %d", round, pid, ppid, os.Getpid())
		}

		if err := unix.Kill(-cmd.Process.Pid, unix.SIGKILL); err != nil {
			t.Fatalf("round %d: kill fixture group: %v", round, err)
		}
		waitFor(t, func() bool { return statusField(t, pid, "State:") == "Z" || !procExists(pid) })

		if n := reapOrphans(); n != 1 {
			t.Fatalf("round %d: reapOrphans reaped %d, want 1", round, n)
		}
		if procExists(pid) {
			t.Fatalf("round %d: %d still in /proc after reaping (state %s)", round, pid, statusField(t, pid, "State:"))
		}
	}
	if n := reapOrphans(); n != 0 {
		t.Fatalf("reapOrphans with nothing exited reaped %d", n)
	}
}

func procExists(pid int) bool {
	_, err := os.Stat("/proc/" + strconv.Itoa(pid))
	return err == nil
}

// statusField returns the first word of a /proc/<pid>/status field, or "" if
// the process is gone.
func statusField(t *testing.T, pid int, key string) string {
	t.Helper()
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if rest, ok := strings.CutPrefix(line, key); ok {
			if f := strings.Fields(rest); len(f) > 0 {
				return f[0]
			}
		}
	}
	return ""
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
