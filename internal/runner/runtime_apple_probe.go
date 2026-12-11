package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

// AppleProbe is what `leash doctor` observes about --runtime apple. It holds
// facts only; internal/doctor grades them.
type AppleProbe struct {
	// Applicable is false off macOS on Apple silicon; nothing else is probed.
	Applicable bool `json:"-"`

	CLI        string // path of the `container` CLI, "" when absent
	CLIVersion string // e.g. "1.7.1", "" when unreadable
	// ServiceError is why `container system status` failed, "" when the
	// container services are running.
	ServiceError string

	Kernel          string // the VM kernel a run would boot
	KernelError     string
	GuestLeash      string // the linux/arm64 leash a run would put in the VM
	GuestLeashError string

	// VMReport is the JSON `leash doctor` printed inside a probe VM booted
	// like a real run (same kernel, kernel arguments, capabilities and guest
	// init). Empty when the VM was not booted: VMSkipped or VMError says why.
	VMReport  []byte
	VMSkipped string
	VMError   string
}

// AppleMinCLIVersion is the oldest `container` release --runtime apple is
// known to work with (its run flags and image-inspect output).
const AppleMinCLIVersion = "1.7.0"

// appleProbeImage boots the probe VM: any image works (the guest leash is
// static); this one is small and is also the toolbox's build base.
const appleProbeImage = "docker.io/library/alpine:3.22"

var appleCLIVersionRe = regexp.MustCompile(`(?i)version\s+v?(\d+\.\d+\.\d+)`)

// ProbeAppleRuntime checks --runtime apple's prerequisites on this Mac. With
// boot, it also boots a probe VM and runs `leash doctor --json` in it, which
// is the only way to know the eBPF LSM really attaches under that kernel.
func ProbeAppleRuntime(ctx context.Context, boot bool) AppleProbe {
	var p AppleProbe
	if runtime.GOOS != "darwin" || runtime.GOARCH != "arm64" {
		return p
	}
	p.Applicable = true
	bin, err := exec.LookPath("container")
	if err != nil {
		return p
	}
	p.CLI = bin
	if out, err := exec.CommandContext(ctx, bin, "--version").Output(); err == nil {
		if m := appleCLIVersionRe.FindSubmatch(out); m != nil {
			p.CLIVersion = string(m[1])
		}
	}
	if out, err := exec.CommandContext(ctx, bin, "system", "status").CombinedOutput(); err != nil {
		p.ServiceError = appleFirstLine(string(out), err)
	}

	stage, err := appleStageRoot()
	if err != nil {
		p.KernelError = err.Error()
		p.GuestLeashError = err.Error()
		return p
	}
	if p.Kernel, err = resolveAppleKernel(stage, os.Getenv(appleKernelEnv)); err != nil {
		p.KernelError = err.Error()
	}
	if p.GuestLeash, err = resolveAppleGuestLeash(os.Getenv(appleGuestLeashEnv)); err != nil {
		p.GuestLeashError = err.Error()
	}

	switch {
	case !boot:
		p.VMSkipped = "--quick was passed, so doctor did not boot a VM to check the eBPF LSM inside it"
	case p.ServiceError != "" || p.KernelError != "" || p.GuestLeashError != "":
		p.VMSkipped = "a prerequisite above is missing, so doctor did not boot a VM"
	default:
		p.VMReport, err = bootAppleProbeVM(ctx, bin, stage, p.Kernel, p.GuestLeash)
		if err != nil {
			p.VMError = err.Error()
			p.VMReport = nil
		}
	}
	return p
}

// bootAppleProbeVM runs the guest leash's doctor as the VM's init and returns
// its JSON report. The binary is shared from the stage (a directory the VM
// runtime may read).
func bootAppleProbeVM(ctx context.Context, bin, stage, kernel, guest string) ([]byte, error) {
	dir := filepath.Join(stage, "probe")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	if same, _ := sameFile(guest, filepath.Join(dir, "leash")); !same {
		if err := copyFile(guest, filepath.Join(dir, "leash"), 0o755); err != nil {
			return nil, fmt.Errorf("stage guest leash: %w", err)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute) // includes a first image pull
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "run", "--rm",
		"--kernel", kernel, "--kernel-arg", appleLSMArg,
		"--cap-add", "ALL",
		"--tmpfs", "/run", "--tmpfs", "/tmp",
		"--mount", "type=bind,source="+dir+",target=/opt/leash-probe,readonly",
		appleProbeImage,
		"/opt/leash-probe/leash", "--guest-init", "--", "doctor", "--json")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	// doctor exits 0, 1 or 3 with a full report; anything else, or no JSON,
	// means the VM or the guest failed.
	out := stdout.Bytes()
	if i := bytes.IndexByte(out, '{'); i >= 0 {
		out = out[i:]
	} else {
		out = nil
	}
	var exitErr *exec.ExitError
	reported := err == nil || (errors.As(err, &exitErr) && (exitErr.ExitCode() == 1 || exitErr.ExitCode() == 3))
	if !reported || len(out) == 0 {
		msg := strings.TrimSpace(lastLines(stderr.String(), 5))
		if hint := appleShareHint(stderr.String(), dir); hint != "" {
			msg += "\n" + hint
		}
		if err == nil {
			err = errors.New("no report")
		}
		return nil, fmt.Errorf("probe VM: %v: %s", err, msg)
	}
	return out, nil
}

// appleFirstLine is the first non-empty line of out, else err's text.
func appleFirstLine(out string, err error) string {
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			return l
		}
	}
	return err.Error()
}
