package runner

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/strongdm/leash/internal/leashd/listen"
)

func TestAppleUIPublish(t *testing.T) {
	for _, tc := range []struct {
		raw, spec, url string
	}{
		{":18080", "127.0.0.1:18080:18080", "http://127.0.0.1:18080/"},
		{"19000", "127.0.0.1:19000:19000", "http://127.0.0.1:19000/"},
		{"0.0.0.0:18080", "0.0.0.0:18080:18080", "http://localhost:18080/"},
		{"192.168.1.5:18081", "192.168.1.5:18081:18081", "http://192.168.1.5:18081/"},
		{"[::1]:18080", "[::1]:18080:18080", "http://[::1]:18080/"},
		{"", "", ""},
	} {
		cfg, err := listen.Parse(tc.raw)
		if err != nil {
			t.Fatalf("parse %q: %v", tc.raw, err)
		}
		spec, url := appleUIPublish(cfg)
		if spec != tc.spec || url != tc.url {
			t.Errorf("%q: got (%q, %q), want (%q, %q)", tc.raw, spec, url, tc.spec, tc.url)
		}
	}
}

func TestAppleRunArgsPublishUI(t *testing.T) {
	cfg, _ := listen.Parse(":18080")
	spec, url := appleUIPublish(cfg)
	s := &appleSession{kernel: "/k", workDir: "/w", name: "n", user: appleGuestUser,
		uiPublish: spec, uiURL: url, uiPort: cfg.Port, command: []string{"sh"}}
	got := strings.Join(s.runArgs("img", "/r"), " ")
	for _, want := range []string{
		"-p 127.0.0.1:18080:18080 -e " + appleUIForwardEnv + "=http://127.0.0.1:18080/",
		"--policy /leash-run/policy.cedar --listen :18080 -I -- sh",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("run args missing %q:\n%s", want, got)
		}
	}
}

func TestRelayCopiesBothWays(t *testing.T) {
	up, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	go func() {
		c, err := up.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		b, _ := io.ReadAll(c) // until the client half-closes
		_, _ = c.Write([]byte("echo:" + string(b)))
	}()
	front, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go relayAccept(ctx, front, up.Addr().String())

	c, err := net.Dial("tcp4", front.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write([]byte("hi"))
	_ = c.(*net.TCPConn).CloseWrite()
	got, _ := io.ReadAll(c)
	if string(got) != "echo:hi" {
		t.Fatalf("relay returned %q", got)
	}
}
