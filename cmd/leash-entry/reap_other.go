//go:build !linux

package main

import "time"

// idleWait only reaps on Linux, where leash-entry runs as a container's PID 1.
func idleWait() {
	for {
		time.Sleep(24 * time.Hour)
	}
}
