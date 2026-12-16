package runner

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/strongdm/leash/internal/configstore"
)

func TestAppleUnsupportedNamesEveryRefusedOption(t *testing.T) {
	if err := appleUnsupported(options{publishes: []publishSpec{{ContainerPort: "80", Proto: "tcp"}}}); err != nil {
		t.Fatalf("TCP publish refused: %v", err)
	}
	err := appleUnsupported(options{
		idmapVolumes:   []idmapVolume{{raw: "/a:/b"}},
		injectServices: []injectService{{plugin: "p"}},
		allowDisplay:   true, allowDBus: true, shareIPC: true,
		publishes: []publishSpec{{ContainerPort: "53", Proto: "udp"}},
	})
	if err == nil {
		t.Fatal("unsupported options accepted")
	}
	for _, want := range []string{"--idmap-volume", "--inject-service", "--allow-display", "--allow-dbus", "--share-ipc", "-p 53/udp"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not name %s", err, want)
		}
	}
}

func TestAppleResourceArgs(t *testing.T) {
	got := strings.Join(appleResourceArgs(resourceLimits{nanoCPUs: 1_500_000_000, memoryBytes: 2<<30 + 1, shmBytes: 64 << 20, pids: 100}), " ")
	if want := "--cpus 2 --memory 2049M --shm-size 64M --ulimit nproc=100:100"; got != want {
		t.Fatalf("got %q, want %q (CPUs and MiB round up)", got, want)
	}
	if a := appleResourceArgs(resourceLimits{}); len(a) != 0 {
		t.Fatalf("no limits gave %v", a)
	}
}

func TestApplePublishes(t *testing.T) {
	busy := map[string]bool{"3000": true, "3001": true}
	free := func(_, p string) bool { return !busy[p] }
	specs := []publishSpec{
		{HostIP: "127.0.0.1", ContainerPort: "3000", Proto: "tcp", AutoHostPort: true},
		{HostIP: "0.0.0.0", HostPort: "8443", ContainerPort: "443", Proto: "tcp"},
		{HostIP: "::1", HostPort: "9000", ContainerPort: "3000", Proto: "tcp"},
	}
	args, ports, err := applePublishes(specs, "18080", free)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(args, " "), "-p 127.0.0.1:3002:3000 -p 0.0.0.0:8443:443 -p [::1]:9000:3000"; got != want {
		t.Errorf("args %q, want %q", got, want)
	}
	if got := strings.Join(ports, ","); got != "3000,443" {
		t.Errorf("relay ports %q, want 3000,443 (deduplicated)", got)
	}
	if _, _, err := applePublishes([]publishSpec{{HostIP: "127.0.0.1", HostPort: "1", ContainerPort: "18080"}}, "18080", free); err == nil {
		t.Error("publishing the Control UI's container port was accepted")
	}
	if _, _, err := applePublishes([]publishSpec{{HostIP: "127.0.0.1", HostPort: "1", ContainerPort: "18080"}}, "", free); err != nil {
		t.Errorf("UI off, port 18080 refused: %v", err)
	}
}

func TestParseAppleExposedPorts(t *testing.T) {
	inspect := `[{"variants":[
	  {"config":{"architecture":"amd64","os":"linux","config":{"ExposedPorts":{"1111/tcp":{}}}}},
	  {"config":{"architecture":"arm64","os":"linux","config":{"ExposedPorts":{"8080/tcp":{},"53/udp":{},"3000":{}}}}}]}]`
	specs, err := parseAppleExposedPorts([]byte(inspect))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, s := range specs {
		if !s.AutoHostPort || s.HostIP != "127.0.0.1" || s.Proto != "tcp" {
			t.Errorf("spec %+v is not an auto TCP loopback publish", s)
		}
		got = append(got, s.ContainerPort)
	}
	if strings.Join(got, ",") != "3000,8080" {
		t.Errorf("exposed ports %v, want [3000 8080] (arm64 only, no UDP)", got)
	}
}

func TestAppleAgentMounts(t *testing.T) {
	mounts := []configstore.Mount{
		{Host: "/Users/me/.claude", Container: "/root/.claude", Mode: "rw"},
		{Host: "/Users/me/.claude.json", Container: "/root/.claude.json", Mode: "rw"},
		{Host: "/Users/me/data", Container: "/data", Mode: "ro"},
		{Host: "/Users/me/.codex", Container: "/root/.codex", Mode: "rw"},
	}
	args, rels := appleAgentMounts(mounts, []string{"/Users/me/mine:/root/.codex"})
	if got, want := strings.Join(args, " "), "-v /Users/me/.claude:/leash-home/.claude -v /Users/me/.claude.json:/leash-home/.claude.json -v /Users/me/data:/data:ro"; got != want {
		t.Errorf("args %q, want %q", got, want)
	}
	if got := strings.Join(rels, ","); got != ".claude,.claude.json" {
		t.Errorf("home rels %q (a user -v on the same target wins)", got)
	}
}

func TestValidAppleHomeRel(t *testing.T) {
	for _, ok := range []string{".claude", ".config/opencode", ".local/share/opencode/auth.json"} {
		if err := validAppleHomeRel(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "/etc", "..", "../x", "a/../../b", "a//b"} {
		if validAppleHomeRel(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestApplePrepareParityRunArgs(t *testing.T) {
	s := &appleSession{
		kernel: "/k", workDir: "/w", name: "leash-apple-1", user: appleGuestUser, command: []string{"sh"},
		uiPublish: "127.0.0.1:18080:18080", uiURL: "http://127.0.0.1:18080/", uiPort: "18080",
		network:   "agents",
		resources: resourceLimits{nanoCPUs: 2e9, memoryBytes: 4 << 30, pids: 256},
		opts: options{
			containerName:   "my-box",
			volumes:         []string{"/Users/me/cache:/cache:ro"},
			publishes:       []publishSpec{{HostIP: "127.0.0.1", HostPort: "3000", ContainerPort: "3000", Proto: "tcp"}},
			allowNamespaces: true,
		},
	}
	if err := s.prepareParity(context.Background(), config{callerDir: t.TempDir()}, io.Discard); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(s.runArgs("img", "/r"), " ")
	for _, want := range []string{
		"run --rm --name my-box ",
		"-v /Users/me/cache:/cache:ro",
		"-p 127.0.0.1:3000:3000",
		"--network agents",
		"--cpus 2 --memory 4096M --ulimit nproc=256:256",
		"-e " + applePublishEnv + "=3000",
		"--policy /leash-run/policy.cedar --allow-namespaces --listen :18080",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("run args missing %q:\n%s", want, got)
		}
	}
}
