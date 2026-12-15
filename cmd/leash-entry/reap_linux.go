package main

import (
	"errors"
	"os"
	"os/signal"
	"time"

	"golang.org/x/sys/unix"
)

// reapSweepInterval bounds how long a zombie can linger if a SIGCHLD is
// missed; SIGCHLD normally triggers a sweep at once.
const reapSweepInterval = time.Minute

// idleWait is the target container's PID 1 once bootstrap is done (#256).
// The workload runs through `docker exec`, so its processes are children of
// the runtime, not of leash-entry — but every orphaned descendant (a process
// whose parent exited, e.g. after its group was killed) is reparented to PID 1
// of the container's PID namespace. Nothing else waits for those, so they
// would stay zombies for the life of the container. leash-entry has no child
// of its own here (bootstrap's commands are all waited for before idling), so
// waiting for any child cannot steal a status another waiter needs.
//
// Only SIGCHLD is subscribed: termination signals keep the Go runtime's
// default handling, so `docker stop` behaves as before.
func idleWait() {
	sigs := make(chan os.Signal, 16)
	signal.Notify(sigs, unix.SIGCHLD)
	tick := time.NewTicker(reapSweepInterval)
	defer tick.Stop()
	reapOrphans() // anything adopted during bootstrap
	for {
		select {
		case <-sigs:
		case <-tick.C:
		}
		reapOrphans()
	}
}

// reapOrphans collects every exited child without blocking and returns how
// many it reaped.
func reapOrphans() int {
	n := 0
	for {
		var ws unix.WaitStatus
		pid, err := unix.Wait4(-1, &ws, unix.WNOHANG, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil || pid <= 0 {
			return n // ECHILD (no children) or none exited yet
		}
		n++
	}
}
