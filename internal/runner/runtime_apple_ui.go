package runner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/strongdm/leash/internal/leashd/listen"
)

// The Control UI under --runtime apple (docs/APPLE-CONTAINER.md).
//
// In the VM, leashd serves the UI inside the box netns (Layer 2), at the netns
// veth address. The Mac reaches the VM through `container run -p`, which
// delivers to the container's own interface (eth0) in the VM's root netns, not
// to the box. So the guest leash relays that port: a TCP forwarder in the root
// netns, bound to the VM's non-veth addresses only, to leashd in the box.
//
// The forwarder opens no new path for the workload: the workload's connects to
// the VM's own addresses go through the eBPF connect policy like any other.

// appleUIForwardEnv carries the Mac-side Control UI URL to the guest leash; its
// presence turns the relay on, and the guest prints that URL instead of the
// netns address the Mac cannot reach.
const appleUIForwardEnv = "LEASH_APPLE_UI_URL"

// appleUIPublish is the `container run -p` spec and the Mac-side URL for cfg.
// An unset host binds loopback: the UI can change policy, so it is not put on
// the Mac's other interfaces unless --listen names one.
func appleUIPublish(cfg listen.Config) (spec, url string) {
	if cfg.Disable {
		return "", ""
	}
	host := cfg.Host
	if host == "" {
		host = "127.0.0.1"
	}
	pub := host
	if strings.Contains(pub, ":") {
		pub = "[" + pub + "]"
	}
	// 127.0.0.1, not localhost: the publish is IPv4-only and a browser may try ::1.
	shown := cfg
	shown.Host = host
	return fmt.Sprintf("%s:%s:%s", pub, cfg.Port, cfg.Port), shown.DisplayURL()
}

// startAppleUIRelay is called in the guest once leashd is ready. It returns the
// URL to print; "" means not an Apple guest (print the launcher's URL).
func (r *runner) startAppleUIRelay(ctx context.Context) (string, error) {
	url := strings.TrimSpace(os.Getenv(appleUIForwardEnv))
	if url == "" || !r.usingNativeRuntime() || r.cfg.listenCfg.Disable {
		return "", nil
	}
	n := nativeLauncher{r: r}
	if !n.layer2Active() {
		// leashd is in the root netns and already listens on every address.
		return url, nil
	}
	target := net.JoinHostPort(n.egress().nsIP, r.cfg.listenCfg.Port)
	addrs, err := appleRelayAddrs()
	if err != nil {
		return "", err
	}
	if len(addrs) == 0 {
		return "", errors.New("apple: no interface address to relay the Control UI on")
	}
	for _, a := range addrs {
		ln, err := net.Listen("tcp4", net.JoinHostPort(a, r.cfg.listenCfg.Port))
		if err != nil {
			return "", fmt.Errorf("apple: relay the Control UI on %s: %w", a, err)
		}
		go relayAccept(ctx, ln, target)
	}
	return url, nil
}

// startApplePortRelays is called in the guest once the box exists: it relays
// each port the Mac published (applePublishEnv) from the VM's own interfaces to
// the workload in the box, like the Control UI relay. A connection made before
// the workload listens is refused, as it would be in a container.
func (r *runner) startApplePortRelays(ctx context.Context) error {
	raw := strings.TrimSpace(os.Getenv(applePublishEnv))
	if raw == "" || !r.usingNativeRuntime() {
		return nil
	}
	n := nativeLauncher{r: r}
	if !n.layer2Active() {
		return nil // the workload shares the VM's netns and is reachable as is
	}
	addrs, err := appleRelayAddrs()
	if err != nil {
		return err
	}
	if len(addrs) == 0 {
		return errors.New("apple: no interface address to relay published ports on")
	}
	for _, port := range strings.Split(raw, ",") {
		port = strings.TrimSpace(port)
		if validatePort(port) != nil {
			return fmt.Errorf("apple: invalid published port %q", port)
		}
		target := net.JoinHostPort(n.egress().nsIP, port)
		for _, a := range addrs {
			ln, err := net.Listen("tcp4", net.JoinHostPort(a, port))
			if err != nil {
				return fmt.Errorf("apple: relay published port %s on %s: %w", port, a, err)
			}
			go relayAccept(ctx, ln, target)
		}
	}
	return nil
}

// appleRelayAddrs lists the root netns's IPv4 addresses that the Mac can
// reach: every up, non-loopback interface except the box's veth ends ("lh…").
func appleRelayAddrs() ([]string, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 || strings.HasPrefix(ifc.Name, "lh") {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil {
				out = append(out, ipn.IP.String())
			}
		}
	}
	return out, nil
}

func relayAccept(ctx context.Context, ln net.Listener, target string) {
	go func() { <-ctx.Done(); ln.Close() }()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go relayConn(c, target)
	}
}

func relayConn(c net.Conn, target string) {
	defer c.Close()
	u, err := net.DialTimeout("tcp", target, 5*time.Second)
	if err != nil {
		return
	}
	defer u.Close()
	done := make(chan struct{}, 2)
	pipe := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if tc, ok := dst.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}
	go pipe(u, c)
	go pipe(c, u)
	<-done
	<-done
}

// openWhenReady opens url in the Mac's browser once it answers (the VM takes
// a few seconds to boot and leashd to start), or gives up with the run.
func openWhenReady(ctx context.Context, url string, logf func(string, ...any)) {
	client := &http.Client{Timeout: 2 * time.Second}
	deadline := time.Now().Add(3 * time.Minute)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return
		}
		if resp, err := client.Get(url); err == nil {
			resp.Body.Close()
			if err := listen.OpenURL(url); err != nil {
				logf("leash: open the Control UI: %v\n", err)
			}
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}
