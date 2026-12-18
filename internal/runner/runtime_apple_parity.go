package runner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/strongdm/leash/internal/configstore"
)

// --runtime apple takes the container runtimes' run options (docs/APPLE-CONTAINER.md,
// "Option parity"). The VM is the container, so mounts, ports, the network and
// resource limits map to `container run`; the native runtime inside the VM then
// governs the workload as usual. What cannot apply to a VM-per-run is refused,
// never silently dropped.

const (
	// applePublishEnv lists the container ports the guest relays into the box,
	// comma-separated: `container run -p` delivers to the VM's own interface,
	// and the workload listens in the box netns (see runtime_apple_ui.go).
	applePublishEnv = "LEASH_APPLE_PUBLISH"
	// appleHomeMountsEnv lists, one per line, the paths under the agent's home
	// that --guest-init bind-mounts from appleHomeStage (agent config such as
	// ~/.claude, which the container runtimes mount under /root).
	appleHomeMountsEnv = "LEASH_APPLE_HOME_MOUNTS"
	// appleHomeUserEnv names the user whose home appleHomeMountsEnv is under.
	appleHomeUserEnv = "LEASH_APPLE_HOME_USER"
	// appleGuestEnv marks the guest leash of a --runtime apple run: the Mac has
	// already resolved the agent-config mounts, so the guest must not again.
	appleGuestEnv = "LEASH_APPLE_GUEST"
	// appleHomeStage is where the Mac shares agent config before --guest-init
	// binds it into the agent's home.
	appleHomeStage = "/leash-home"
	// containerRootHome is the home the container runtimes mount agent config in.
	containerRootHome = "/root"
)

// appleUnsupported refuses the options that cannot apply to a VM-per-run.
func appleUnsupported(opts options) error {
	var bad []string
	if len(opts.idmapVolumes) > 0 {
		bad = append(bad, "--idmap-volume (shares already write as your Mac user; use -v)")
	}
	if len(opts.injectServices) > 0 {
		bad = append(bad, "--inject-service (the plugin and its socket would be on the Mac, outside the VM)")
	}
	if opts.allowDisplay {
		bad = append(bad, "--allow-display (there is no X11 display to share from the Mac)")
	}
	if opts.allowDBus {
		bad = append(bad, "--allow-dbus (there is no D-Bus session to share from the Mac)")
	}
	if opts.shareIPC {
		bad = append(bad, "--share-ipc (each run is its own VM)")
	}
	for _, ps := range opts.publishes {
		if ps.Proto == "udp" {
			bad = append(bad, fmt.Sprintf("-p %s/udp (only TCP ports are relayed into the box)", ps.ContainerPort))
		}
	}
	if len(bad) == 0 {
		return nil
	}
	return fmt.Errorf("--runtime apple does not support: %s", strings.Join(bad, "; "))
}

// appleResourceArgs maps resource limits to `container run`. The VM is the
// container, so CPUs and memory bound the whole VM (leashd included); Apple
// takes whole CPUs and MiB, so both round up. --pids-limit becomes the
// workload user's process limit (RLIMIT_NPROC): the workload is the only
// unprivileged user in the VM, and root, which runs leash, is exempt.
func appleResourceArgs(l resourceLimits) []string {
	var a []string
	if l.nanoCPUs > 0 {
		a = append(a, "--cpus", strconv.FormatInt((l.nanoCPUs+1e9-1)/1e9, 10))
	}
	if l.memoryBytes > 0 {
		a = append(a, "--memory", fmt.Sprintf("%dM", ceilMiB(l.memoryBytes)))
	}
	if l.shmBytes > 0 {
		a = append(a, "--shm-size", fmt.Sprintf("%dM", ceilMiB(l.shmBytes)))
	}
	if l.pids > 0 {
		a = append(a, "--ulimit", fmt.Sprintf("nproc=%d:%d", l.pids, l.pids))
	}
	return a
}

func ceilMiB(b int64) int64 { return (b + 1<<20 - 1) >> 20 }

// applePublishes turns the publish specs into `container run -p` arguments and
// the container ports the guest must relay. An unset host port takes the
// container port, or the next one free on the Mac. uiPort ("" when the UI is
// off) is reserved: the guest relays it to leashd.
func applePublishes(specs []publishSpec, uiPort string, free func(hostIP, port string) bool) (args, ports []string, err error) {
	seen := map[string]bool{}
	for _, ps := range specs {
		if uiPort != "" && ps.ContainerPort == uiPort {
			return nil, nil, fmt.Errorf("-p %s: container port %s is the Control UI's under --runtime apple; pick another, or move the UI with --listen", ps.ContainerPort, uiPort)
		}
		host := ps.HostPort
		if ps.AutoHostPort || host == "" {
			host, err = nextFreePort(ps.HostIP, ps.ContainerPort, free)
			if err != nil {
				return nil, nil, err
			}
		}
		ip := ps.HostIP
		if strings.Contains(ip, ":") {
			ip = "[" + ip + "]"
		}
		args = append(args, "-p", fmt.Sprintf("%s:%s:%s", ip, host, ps.ContainerPort))
		if !seen[ps.ContainerPort] {
			seen[ps.ContainerPort] = true
			ports = append(ports, ps.ContainerPort)
		}
	}
	return args, ports, nil
}

func nextFreePort(hostIP, start string, free func(hostIP, port string) bool) (string, error) {
	p := start
	for i := 0; i < 1000; i++ {
		if free(hostIP, p) {
			return p, nil
		}
		next, err := incrementPort(p)
		if err != nil {
			return "", err
		}
		p = next
	}
	return "", fmt.Errorf("no free host port for container port %s", start)
}

// macPortFree reports whether the Mac can bind hostIP:port now.
func macPortFree(hostIP, port string) bool {
	ln, err := net.Listen("tcp", net.JoinHostPort(hostIP, port))
	if err != nil {
		return false
	}
	_ = ln.Close()
	return true
}

// appleExposedPorts is --publish-all: the TCP ports the image exposes, as auto
// publishes on loopback (what the container runtimes do).
func (s *appleSession) appleExposedPorts(ctx context.Context) ([]publishSpec, error) {
	out, err := exec.CommandContext(ctx, s.bin, "image", "inspect", s.image).Output()
	if err != nil {
		return nil, fmt.Errorf("--publish-all: inspect %s: %w", s.image, err)
	}
	return parseAppleExposedPorts(out)
}

func parseAppleExposedPorts(inspect []byte) ([]publishSpec, error) {
	var imgs []struct {
		Variants []struct {
			Config struct {
				Architecture string `json:"architecture"`
				OS           string `json:"os"`
				Config       struct {
					ExposedPorts map[string]any `json:"ExposedPorts"`
				} `json:"config"`
			} `json:"config"`
		} `json:"variants"`
	}
	if err := json.Unmarshal(inspect, &imgs); err != nil {
		return nil, fmt.Errorf("--publish-all: parse image inspect: %w", err)
	}
	var keys []string
	for _, img := range imgs {
		for _, v := range img.Variants {
			if v.Config.OS == "linux" && v.Config.Architecture == "arm64" {
				for k := range v.Config.Config.ExposedPorts {
					keys = append(keys, k)
				}
			}
		}
	}
	sort.Strings(keys)
	var specs []publishSpec
	for _, k := range keys {
		port, proto, _ := strings.Cut(k, "/")
		if strings.EqualFold(proto, "udp") {
			continue // only TCP is relayed; skipped like an unpublishable port
		}
		if validatePort(port) != nil {
			continue
		}
		specs = append(specs, publishSpec{HostIP: "127.0.0.1", ContainerPort: port, Proto: "tcp", AutoHostPort: true})
	}
	return specs, nil
}

// appleAgentMounts maps the agent-config and .leash.toml mounts the container
// runtimes add (configstore) to `container run -v` arguments. Targets under
// /root go to the agent's home instead: they are shared under appleHomeStage
// and --guest-init binds them in place (homeRels). User -v targets win, as
// with the container runtimes.
func appleAgentMounts(mounts []configstore.Mount, userVolumes []string) (args, homeRels []string) {
	taken := map[string]bool{}
	for _, v := range userVolumes {
		if t := volumeContainerPath(v); t != "" {
			taken[filepath.Clean(t)] = true
		}
	}
	for _, m := range mounts {
		target := path.Clean(m.Container)
		if taken[target] {
			continue
		}
		taken[target] = true
		dest := target
		if rel, ok := strings.CutPrefix(target, containerRootHome+"/"); ok && rel != "" {
			dest = path.Join(appleHomeStage, rel)
			homeRels = append(homeRels, rel)
		}
		spec := filepath.Clean(m.Host) + ":" + dest
		if m.Mode == "ro" {
			spec += ":ro"
		}
		args = append(args, "-v", spec)
	}
	return args, homeRels
}

// validAppleHomeRel guards the guest's bind targets: relative, clean, no "..".
func validAppleHomeRel(rel string) error {
	if rel == "" || path.IsAbs(rel) || path.Clean(rel) != rel || rel == ".." || strings.HasPrefix(rel, "../") {
		return errors.New("invalid home mount path " + strconv.Quote(rel))
	}
	return nil
}

// prepareParity resolves the run options that need the Mac (free ports, the
// image's exposed ports, agent-config mounts) into runArgsX, guestEnvX and
// guestFlags.
func (s *appleSession) prepareParity(ctx context.Context, cfg config, stderr io.Writer) error {
	o := s.opts
	if name := strings.TrimSpace(o.containerName); name != "" {
		s.name = name
	}

	// Mounts: the user's -v as given, then agent config and .leash.toml mounts.
	for _, v := range o.volumes {
		s.runArgsX = append(s.runArgsX, "-v", v)
	}
	mr := &runner{opts: o, cfg: cfg, verbose: o.verbose, logger: log.New(stderr, "", 0)}
	if err := mr.initMountState(ctx, cfg.callerDir); err != nil {
		return err
	}
	if mr.mountState != nil {
		s.tempFiles = append(s.tempFiles, mr.mountState.tempFiles...)
		args, rels := appleAgentMounts(mr.mountState.mounts, o.volumes)
		s.runArgsX = append(s.runArgsX, args...)
		if len(rels) > 0 {
			s.guestEnvX = append(s.guestEnvX,
				appleHomeMountsEnv+"="+strings.Join(rels, "\n"),
				appleHomeUserEnv+"="+s.user)
		}
	}

	// Ports.
	specs := append([]publishSpec(nil), o.publishes...)
	if o.publishAll {
		exposed, err := s.appleExposedPorts(ctx)
		if err != nil {
			return err
		}
		specs = append(specs, exposed...)
	}
	uiPort := ""
	if s.uiPublish != "" {
		uiPort = s.uiPort
	}
	pargs, ports, err := applePublishes(specs, uiPort, macPortFree)
	if err != nil {
		return err
	}
	s.runArgsX = append(s.runArgsX, pargs...)
	if len(ports) > 0 {
		s.guestEnvX = append(s.guestEnvX, applePublishEnv+"="+strings.Join(ports, ","))
	}

	if s.network != "" {
		s.runArgsX = append(s.runArgsX, "--network", s.network)
	}
	s.runArgsX = append(s.runArgsX, appleResourceArgs(s.resources)...)
	if o.allowNamespaces {
		s.guestFlags = append(s.guestFlags, "--allow-namespaces")
	}
	return nil
}

func (s *appleSession) removeTempFiles() {
	for _, f := range s.tempFiles {
		_ = os.Remove(f)
	}
}
