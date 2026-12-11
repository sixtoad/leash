package doctor

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/strongdm/leash/internal/lsm"
	"github.com/strongdm/leash/internal/runner"
)

// The real probe boots a VM; unit tests never do.
func init() {
	probeApple = func(ProbeOptions) runner.AppleProbe { return runner.AppleProbe{} }
}

func readyAppleProbe(t *testing.T, guestNative Status) runner.AppleProbe {
	t.Helper()
	guest := Report{Native: NativeReport{Status: guestNative, LSMBPF: runner.LSMActive, LSMBPFAttachable: lsm.AttachAttachable}}
	if guestNative != StatusReady {
		guest.Native.LSMBPF = runner.LSMInactive
		guest.Native.Issues = []string{"bpf is not active"}
	}
	doc, err := json.Marshal(guest)
	if err != nil {
		t.Fatal(err)
	}
	return runner.AppleProbe{
		Applicable: true,
		CLI:        "/usr/local/bin/container",
		CLIVersion: "1.7.1",
		Kernel:     "/k/vmlinux-6.18.56-leash",
		GuestLeash: "/bin/leash-linux-arm64",
		VMReport:   doc,
	}
}

func TestEvaluateApple(t *testing.T) {
	cases := []struct {
		name    string
		probe   func(*testing.T) runner.AppleProbe
		status  Status
		checked bool
		issue   string
	}{
		{"not a mac", func(*testing.T) runner.AppleProbe { return runner.AppleProbe{} }, StatusUnavailable, false, "Apple silicon"},
		{"no cli", func(*testing.T) runner.AppleProbe { return runner.AppleProbe{Applicable: true} }, StatusUnavailable, true, "not installed"},
		{"old cli", func(t *testing.T) runner.AppleProbe {
			p := readyAppleProbe(t, StatusReady)
			p.CLIVersion = "0.9.0"
			return p
		}, StatusUnavailable, true, "older than"},
		{"services down", func(t *testing.T) runner.AppleProbe {
			p := readyAppleProbe(t, StatusReady)
			p.ServiceError = "apiserver is not running"
			return p
		}, StatusUnavailable, true, "container system start"},
		{"no kernel", func(t *testing.T) runner.AppleProbe {
			p := readyAppleProbe(t, StatusReady)
			p.Kernel, p.KernelError = "", "needs a VM kernel"
			return p
		}, StatusUnavailable, true, "needs a VM kernel"},
		{"no guest leash", func(t *testing.T) runner.AppleProbe {
			p := readyAppleProbe(t, StatusReady)
			p.GuestLeash, p.GuestLeashError = "", "needs the linux/arm64 leash"
			return p
		}, StatusUnavailable, true, "linux/arm64"},
		{"quick", func(t *testing.T) runner.AppleProbe {
			p := readyAppleProbe(t, StatusReady)
			p.VMReport, p.VMSkipped = nil, "--quick was passed"
			return p
		}, StatusDegraded, true, "--quick"},
		{"vm failed", func(t *testing.T) runner.AppleProbe {
			p := readyAppleProbe(t, StatusReady)
			p.VMReport, p.VMError = nil, "probe VM: exit status 125"
			return p
		}, StatusDegraded, true, "exit status 125"},
		{"garbage report", func(t *testing.T) runner.AppleProbe {
			p := readyAppleProbe(t, StatusReady)
			p.VMReport = []byte("{not json")
			return p
		}, StatusDegraded, true, "could not read"},
		{"guest degraded", func(t *testing.T) runner.AppleProbe { return readyAppleProbe(t, StatusDegraded) }, StatusDegraded, true, "in the VM: bpf is not active"},
		{"ready", func(t *testing.T) runner.AppleProbe { return readyAppleProbe(t, StatusReady) }, StatusReady, true, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := evaluateApple(Host{GOOS: "darwin", Apple: c.probe(t)})
			if r.Status != c.status || r.Checked != c.checked {
				t.Fatalf("status=%v checked=%v, want %v %v (issues %q)", r.Status, r.Checked, c.status, c.checked, r.Issues)
			}
			joined := strings.Join(r.Issues, "\n")
			if c.issue == "" && joined != "" {
				t.Fatalf("unexpected issues %q", joined)
			}
			if !strings.Contains(joined, c.issue) {
				t.Fatalf("issues %q lack %q", joined, c.issue)
			}
		})
	}
}

func TestAppleReadyCarriesVerdictAndRoundTrips(t *testing.T) {
	rep := Evaluate(Host{GOOS: "darwin", DefaultRuntime: "native", Apple: readyAppleProbe(t, StatusReady)})
	if rep.Verdict() != StatusReady || rep.ExitCode() != 0 {
		t.Fatalf("verdict %v exit %d, want ready 0", rep.Verdict(), rep.ExitCode())
	}
	if rep.Apple.LSMBPF != runner.LSMActive || rep.Apple.LSMBPFAttachable != lsm.AttachAttachable {
		t.Fatalf("guest LSM facts not carried: %+v", rep.Apple)
	}
	doc, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(doc), `"apple":{"checked":true,"status":"ready","ready":true`) {
		t.Fatalf("apple section missing from %s", doc)
	}
	var back Report
	if err := json.Unmarshal(doc, &back); err != nil {
		t.Fatal(err)
	}
	if back.Apple.Status != StatusReady || back.Apple.Kernel != rep.Apple.Kernel {
		t.Fatalf("round trip lost the apple section: %+v", back.Apple)
	}
	if s, known := rep.statusOf("apple"); !known || s != StatusReady {
		t.Fatalf("statusOf(apple) = %v %v", s, known)
	}
	if !strings.Contains(rep.Text(), "apple runtime:     READY") {
		t.Fatalf("text lacks the apple section:\n%s", rep.Text())
	}
}

func TestVersionLess(t *testing.T) {
	for _, c := range []struct {
		a, b string
		less bool
	}{{"1.6.9", "1.7.0", true}, {"1.7.0", "1.7.0", false}, {"1.10.0", "1.7.0", false}, {"0.5", "1.7.0", true}} {
		if got := versionLess(c.a, c.b); got != c.less {
			t.Errorf("versionLess(%s,%s) = %v", c.a, c.b, got)
		}
	}
}
