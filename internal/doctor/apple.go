package doctor

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/strongdm/leash/internal/lsm"
	"github.com/strongdm/leash/internal/runner"
)

// --runtime apple (#10) runs the Linux native runtime inside an Apple
// `container` micro-VM. Its readiness is the Mac-side prerequisites (the
// container CLI and services, the VM kernel, the guest leash) plus the one
// fact only the VM can answer: whether the eBPF LSM really attaches under that
// kernel. doctor learns the latter by booting a probe VM exactly like a run
// does and reading the guest leash's own doctor report, so the verdict comes
// from the same classifiers as on any Linux host.

// AppleReport grades --runtime apple. Checked is false off macOS on Apple
// silicon, the same convention as DarwinReport.
type AppleReport struct {
	Checked bool   `json:"checked"`
	Status  Status `json:"status"`

	CLIVersion string `json:"cli_version"`
	Kernel     string `json:"kernel"`
	GuestLeash string `json:"guest_leash"`

	// The guest's native section: the eBPF LSM as seen inside the VM.
	// Unknown when no VM was booted.
	LSMBPF           runner.LSMState `json:"lsm_bpf"`
	LSMBPFAttachable lsm.AttachState `json:"lsm_bpf_attachable"`

	Issues []string `json:"issues"`
}

// Ready mirrors NativeReport.Ready.
func (a AppleReport) Ready() bool { return a.Status == StatusReady }

// probeApple is a seam: the real probe boots a VM.
var probeApple = func(opts ProbeOptions) runner.AppleProbe {
	return runner.ProbeAppleRuntime(context.Background(), !opts.Quick)
}

func evaluateApple(h Host) AppleReport {
	p := h.Apple
	r := AppleReport{Checked: p.Applicable, Kernel: p.Kernel, GuestLeash: p.GuestLeash, CLIVersion: p.CLIVersion}
	if !p.Applicable {
		r.Issues = []string{"--runtime apple needs macOS on Apple silicon (Apple's container runtime); this host is not."}
		return r
	}
	var blocking []string
	switch {
	case p.CLI == "":
		blocking = append(blocking, "Apple's container CLI is not installed: get it from https://github.com/apple/container/releases, then run `container system start`.")
	case p.CLIVersion == "":
		blocking = append(blocking, "could not read the container CLI's version (`container --version`).")
	case versionLess(p.CLIVersion, runner.AppleMinCLIVersion):
		blocking = append(blocking, fmt.Sprintf("container CLI %s is older than %s, the oldest --runtime apple supports: upgrade it from https://github.com/apple/container/releases.", p.CLIVersion, runner.AppleMinCLIVersion))
	}
	if p.CLI != "" && p.ServiceError != "" {
		blocking = append(blocking, fmt.Sprintf("the container services are not running (%s): run `container system start`.", p.ServiceError))
	}
	if p.KernelError != "" {
		blocking = append(blocking, p.KernelError)
	}
	if p.GuestLeashError != "" {
		blocking = append(blocking, p.GuestLeashError)
	}
	if len(blocking) > 0 {
		r.Status = StatusUnavailable
		r.Issues = blocking
		return r
	}

	r.Status = StatusDegraded
	switch {
	case p.VMError != "":
		r.Issues = []string{"could not check the eBPF LSM inside the VM: " + p.VMError}
		return r
	case len(p.VMReport) == 0:
		reason := strings.TrimSpace(p.VMSkipped)
		if reason == "" {
			reason = "no VM was booted"
		}
		r.Issues = []string{"eBPF LSM enforcement (Layer 1) inside the VM is unverified: " + reason + "."}
		return r
	}
	var guest Report
	if err := guest.UnmarshalJSON(p.VMReport); err != nil {
		r.Issues = []string{"could not read the probe VM's doctor report: " + err.Error()}
		return r
	}
	r.Status = guest.Native.Status
	r.LSMBPF = guest.Native.LSMBPF
	r.LSMBPFAttachable = guest.Native.LSMBPFAttachable
	for _, issue := range guest.Native.Issues {
		r.Issues = append(r.Issues, "in the VM: "+issue)
	}
	return r
}

// versionLess compares dotted numeric versions; an unparseable part counts as 0.
func versionLess(a, b string) bool {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			return x < y
		}
	}
	return false
}

// writeAppleSection renders --runtime apple in Text(). Like the macOS section,
// the facts are printed only where they were probed.
func writeAppleSection(b *strings.Builder, a AppleReport) {
	fmt.Fprintf(b, "\napple runtime:     %s\n", statusWord(a.Status))
	if a.Checked {
		const label = "  %-16s %s\n"
		fmt.Fprintf(b, label, "container CLI:", orNone(a.CLIVersion))
		fmt.Fprintf(b, label, "VM kernel:", orNone(a.Kernel))
		fmt.Fprintf(b, label, "guest leash:", orNone(a.GuestLeash))
		fmt.Fprintf(b, label, "bpf LSM (VM):", a.LSMBPF)
		fmt.Fprintf(b, label, "attachable (VM):", a.LSMBPFAttachable)
	}
	writeIssues(b, a.Issues)
}

func orNone(s string) string {
	if strings.TrimSpace(s) == "" {
		return "(none)"
	}
	return s
}
