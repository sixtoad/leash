//go:build !linux

package runner

import (
	"fmt"
	"os"
)

// GuestInitMain is Linux-only: it is the init of a Linux guest VM.
func GuestInitMain(args []string) int {
	fmt.Fprintln(os.Stderr, "leash --guest-init is only supported on Linux")
	return 2
}
