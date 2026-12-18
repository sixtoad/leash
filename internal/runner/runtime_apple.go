package runner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"golang.org/x/term"

	"github.com/strongdm/leash/internal/runner/appleassets"
)

// --runtime apple runs the agent in an Apple `container` micro-VM on macOS
// (#10). The Mac side is only a front end: it prepares an image and runs
//
//	container run … <derived image> /opt/leash/bin/leash --guest-init -- \
//	    --runtime native --user … --policy … -- <command>
//
// so every enforcement decision is the Linux native runtime's, inside the VM:
// the eBPF LSM (the VM boots a kernel with CONFIG_BPF_LSM), the netns egress
// and MITM proxy, the hardened workload. See docs/APPLE-CONTAINER.md.
//
// The derived image is `FROM <agent image>` plus /opt/leash: the Linux leash
// binary and a toolbox of the host tools the native runtime calls, relinked to
// run in any distro (appleassets/toolbox.Containerfile), plus an unprivileged
// `leash-agent` user (uid 1000) for the workload. It is built once per agent
// image digest, leash binary and toolbox, and cached.

const (
	appleRuntimeName = "apple"
	// appleGuestUser is the unprivileged user the derived image provides;
	// --user overrides it.
	appleGuestUser = "leash-agent"
	// appleLSMArg replaces the Apple runtime's default LSM list (which lacks
	// bpf) on the kernel command line.
	appleLSMArg = "lsm=lockdown,capability,landlock,yama,apparmor,bpf"

	appleKernelEnv     = "LEASH_APPLE_KERNEL"      // the VM kernel (vmlinux with CONFIG_BPF_LSM)
	appleGuestLeashEnv = "LEASH_APPLE_GUEST_LEASH" // the linux/arm64 leash binary for the guest
	appleStageEnv      = "LEASH_VM_STAGE"          // staging root (must be shareable with the VM)

	// appleGuestLeashName is the guest binary's name next to leash.
	appleGuestLeashName = "leash-linux-arm64"
)

// appleSession is everything one --runtime apple run needs, resolved on the Mac.
type appleSession struct {
	bin        string // the `container` CLI
	stage      string // staging root, under $HOME (macOS privacy controls refuse external volumes)
	kernel     string
	guestLeash string
	image      string // the agent image
	policyPath string
	workDir    string // the project, shared at the same path
	command    []string
	env        []string
	user       string
	tty        bool
	verbose    bool
	name       string
	uiPublish  string // `container run -p` spec for the Control UI; "" when disabled
	uiURL      string // the Control UI as the Mac reaches it
	uiPort     string
	openUI     bool

	// Option parity (runtime_apple_parity.go).
	opts       options
	resources  resourceLimits
	network    string
	runArgsX   []string // extra `container run` arguments: mounts, ports, network, resources
	guestEnvX  []string // extra environment for the guest (relay ports, home mounts)
	guestFlags []string // extra native-runtime flags for the guest leash
	tempFiles  []string // files the agent-config mounts staged on the Mac
}

// runApple is execute()'s --runtime apple path.
func runApple(opts options, cfg config, stdout, stderr io.Writer) error {
	s, err := newAppleSession(opts, cfg)
	if err != nil {
		return err
	}
	ctx := context.Background()
	toolbox, err := s.ensureToolbox(ctx, stderr)
	if err != nil {
		return err
	}
	image, err := s.ensureDerivedImage(ctx, toolbox, stderr)
	if err != nil {
		return err
	}
	runDir, err := os.MkdirTemp(filepath.Join(s.stage, "runs"), "run-")
	if err != nil {
		return fmt.Errorf("apple: stage run dir: %w", err)
	}
	defer os.RemoveAll(runDir)
	if err := copyFile(s.policyPath, filepath.Join(runDir, "policy.cedar"), 0o644); err != nil {
		return fmt.Errorf("apple: stage policy: %w", err)
	}

	if err := s.prepareParity(ctx, cfg, stderr); err != nil {
		return err
	}
	defer s.removeTempFiles()

	argv := s.runArgs(image, runDir)
	if s.verbose {
		fmt.Fprintf(stderr, "leash: %s %s\n", s.bin, shellJoin(argv))
	}
	cmd := exec.Command(s.bin, argv...)
	if s.openUI && s.uiURL != "" {
		openCtx, stopOpen := context.WithCancel(ctx)
		defer stopOpen()
		go openWhenReady(openCtx, s.uiURL, func(f string, a ...any) { fmt.Fprintf(stderr, f, a...) })
	}
	tail := &tailBuffer{max: 8 << 10}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, stdout, io.MultiWriter(stderr, tail)
	err = cmd.Run()
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		if hint := appleShareHint(tail.String(), s.workDir); hint != "" {
			fmt.Fprintln(stderr, hint)
		}
		return &ExitCodeError{code: exitErr.ExitCode()}
	}
	if err != nil {
		return fmt.Errorf("apple: %s run: %w", s.bin, err)
	}
	return nil
}

func newAppleSession(opts options, cfg config) (*appleSession, error) {
	if runtime.GOOS != "darwin" || runtime.GOARCH != "arm64" {
		return nil, errors.New("--runtime apple needs macOS on Apple silicon (the Apple container runtime)")
	}
	bin, err := exec.LookPath("container")
	if err != nil {
		return nil, errors.New("--runtime apple needs Apple's container CLI: install it from https://github.com/apple/container/releases, then run `container system start`")
	}
	stage, err := appleStageRoot()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(stage, "runs"), 0o700); err != nil {
		return nil, fmt.Errorf("apple: staging dir: %w", err)
	}
	kernel, err := resolveAppleKernel(stage, os.Getenv(appleKernelEnv))
	if err != nil {
		return nil, err
	}
	guest, err := resolveAppleGuestLeash(os.Getenv(appleGuestLeashEnv))
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.policyPath) == "" {
		return nil, errors.New("--runtime apple needs a policy file: pass --policy <file>")
	}
	if err := appleUnsupported(opts); err != nil {
		return nil, err
	}
	uiPublish, uiURL := appleUIPublish(cfg.listenCfg)
	user := strings.TrimSpace(opts.dropUser)
	if user == "" {
		user = appleGuestUser
	}
	return &appleSession{
		bin:        bin,
		stage:      stage,
		kernel:     kernel,
		guestLeash: guest,
		image:      cfg.targetImage,
		policyPath: cfg.policyPath,
		workDir:    cfg.callerDir,
		command:    opts.command,
		env:        opts.envVars,
		user:       user,
		tty:        !opts.noInteractive && term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd())),
		verbose:    opts.verbose,
		name:       fmt.Sprintf("leash-apple-%d", os.Getpid()),
		uiPublish:  uiPublish,
		uiURL:      uiURL,
		uiPort:     cfg.listenCfg.Port,
		openUI:     opts.openUI,
		opts:       opts,
		resources:  cfg.resources,
		network:    cfg.dockerNetwork,
	}, nil
}

// appleStageRoot is where kernels, build contexts and per-run files live. The
// VM can only share directories macOS lets the container runtime read, which
// excludes external volumes, so it defaults under ~/Library/Caches.
func appleStageRoot() (string, error) {
	if v := strings.TrimSpace(os.Getenv(appleStageEnv)); v != "" {
		return v, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("apple: home dir: %w", err)
	}
	return filepath.Join(home, "Library", "Caches", "leash", "apple-container"), nil
}

// resolveAppleKernel: $LEASH_APPLE_KERNEL; else a kernel shipped next to this
// leash (the darwin/arm64 release archive carries one), installed into
// <stage>/kernels; else the newest <stage>/kernels/vmlinux-*-leash, which
// scripts/apple-container/build-kernel.sh installs.
func resolveAppleKernel(stage, explicit string) (string, error) {
	if explicit = strings.TrimSpace(explicit); explicit != "" {
		if _, err := os.Stat(explicit); err != nil {
			return "", fmt.Errorf("%s=%s: %w", appleKernelEnv, explicit, err)
		}
		return explicit, nil
	}
	for _, dir := range appleAssetDirs() {
		if bundled := newestAppleKernel(dir); bundled != "" {
			return installAppleKernel(bundled, filepath.Join(stage, "kernels"))
		}
	}
	if k := newestAppleKernel(filepath.Join(stage, "kernels")); k != "" {
		return k, nil
	}
	return "", fmt.Errorf("--runtime apple needs a VM kernel with the eBPF LSM, and none was found next to leash, in <prefix>/share/leash, or in %s.\n"+
		"Release archives for macOS on Apple silicon ship one next to leash; or build one with scripts/apple-container/build-kernel.sh (it installs it there); or set %s", filepath.Join(stage, "kernels"), appleKernelEnv)
}

// newestAppleKernel is the last vmlinux-*-leash in dir by name, or "".
func newestAppleKernel(dir string) string {
	matches, _ := filepath.Glob(filepath.Join(dir, "vmlinux-*-leash"))
	if len(matches) == 0 {
		return ""
	}
	sort.Strings(matches)
	return matches[len(matches)-1]
}

// installAppleKernel copies a shipped kernel into dir (under the stage, which
// the VM runtime can always read, unlike an install on an external volume),
// unless an identical copy is already there.
func installAppleKernel(src, dir string) (string, error) {
	dst := filepath.Join(dir, filepath.Base(src))
	if same, _ := sameFile(src, dst); same {
		return dst, nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("apple: install kernel: %w", err)
	}
	tmp := dst + ".tmp"
	if err := copyFile(src, tmp, 0o644); err != nil {
		return "", fmt.Errorf("apple: install kernel: %w", err)
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("apple: install kernel: %w", err)
	}
	return dst, nil
}

// sameFile reports whether a and b have the same content.
func sameFile(a, b string) (bool, error) {
	ia, err := os.Stat(a)
	if err != nil {
		return false, err
	}
	ib, err := os.Stat(b)
	if err != nil || ia.Size() != ib.Size() {
		return false, err
	}
	ha, err := fileHash(a)
	if err != nil {
		return false, err
	}
	hb, err := fileHash(b)
	return err == nil && ha == hb, err
}

// appleAssetDirs is where a leash install keeps the guest leash and VM kernel:
// next to the running leash binary (an unpacked release archive), then
// <prefix>/share/leash (scripts/leash-install.sh). Symlinks are resolved, so a
// package manager's bin/leash link leads to its own tree.
func appleAssetDirs() []string {
	self, err := os.Executable()
	if err != nil {
		return nil
	}
	if real, err := filepath.EvalSymlinks(self); err == nil {
		self = real
	}
	dir := filepath.Dir(self)
	return []string{dir, filepath.Join(filepath.Dir(dir), "share", "leash")}
}

// resolveAppleGuestLeash: $LEASH_APPLE_GUEST_LEASH, else leash-linux-arm64 next
// to this leash binary (the darwin/arm64 release archive carries it).
func resolveAppleGuestLeash(explicit string) (string, error) {
	if explicit = strings.TrimSpace(explicit); explicit != "" {
		if _, err := os.Stat(explicit); err != nil {
			return "", fmt.Errorf("%s=%s: %w", appleGuestLeashEnv, explicit, err)
		}
		return explicit, nil
	}
	for _, dir := range appleAssetDirs() {
		cand := filepath.Join(dir, appleGuestLeashName)
		if _, err := os.Stat(cand); err == nil {
			return cand, nil
		}
	}
	return "", fmt.Errorf("--runtime apple needs the linux/arm64 leash binary for the VM: put %s next to this leash or in <prefix>/share/leash (release archives for macOS on Apple silicon ship it), or set %s.\n"+
		"Build it with: CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o %[1]s ./cmd/leash", appleGuestLeashName, appleGuestLeashEnv)
}

// ensureToolbox builds the toolbox image once per recipe.
func (s *appleSession) ensureToolbox(ctx context.Context, log io.Writer) (string, error) {
	tag := "localhost/leash-guest-toolbox:" + shortHash([]byte(appleassets.ToolboxContainerfile))
	if s.imageExists(ctx, tag) {
		return tag, nil
	}
	fmt.Fprintf(log, "leash: building the Apple container guest toolbox (%s, once)...\n", tag)
	if err := s.build(ctx, tag, map[string]string{"Containerfile": appleassets.ToolboxContainerfile}, nil); err != nil {
		return "", fmt.Errorf("apple: build toolbox: %w", err)
	}
	return tag, nil
}

// ensureDerivedImage builds `FROM <agent image>` + /opt/leash once per agent
// image digest, guest leash binary and toolbox.
func (s *appleSession) ensureDerivedImage(ctx context.Context, toolbox string, log io.Writer) (string, error) {
	digest, err := s.imageDigest(ctx, s.image)
	if err != nil {
		fmt.Fprintf(log, "leash: pulling %s...\n", s.image)
		if out, perr := exec.CommandContext(ctx, s.bin, "image", "pull", s.image).CombinedOutput(); perr != nil {
			return "", fmt.Errorf("apple: pull %s: %w (%s)", s.image, perr, strings.TrimSpace(string(out)))
		}
		if digest, err = s.imageDigest(ctx, s.image); err != nil {
			return "", fmt.Errorf("apple: inspect %s: %w", s.image, err)
		}
	}
	leashSum, err := fileHash(s.guestLeash)
	if err != nil {
		return "", fmt.Errorf("apple: read guest leash: %w", err)
	}
	recipe := appleDerivedContainerfile(toolbox, s.image)
	tag := "localhost/leash-apple-run:" + shortHash([]byte(recipe+"\n"+digest+"\n"+leashSum))
	if s.imageExists(ctx, tag) {
		return tag, nil
	}
	fmt.Fprintf(log, "leash: preparing %s for the Apple container runtime (once per image)...\n", s.image)
	if err := s.build(ctx, tag, map[string]string{"Containerfile": recipe}, map[string]string{"leash": s.guestLeash}); err != nil {
		return "", fmt.Errorf("apple: build image for %s: %w", s.image, err)
	}
	return tag, nil
}

// appleDerivedContainerfile adds /opt/leash and the workload user to the agent
// image. Only POSIX sh, grep, mkdir and chown are assumed in the image. The
// user reuses uid 1000's home when the image already has one (e.g. node), so
// the agent's dotfiles are where it expects them.
func appleDerivedContainerfile(toolbox, image string) string {
	return fmt.Sprintf(`FROM %s AS toolbox
FROM %s
USER root
COPY --from=toolbox /opt/leash /opt/leash
COPY leash /opt/leash/bin/leash
RUN set -e; home=/home/%[3]s; \
    while IFS=: read -r n _ uid _ _ h _; do [ "$uid" = 1000 ] && home=$h; done < /etc/passwd; \
    grep -q '^%[3]s:' /etc/passwd || echo "%[3]s:x:1000:1000:leash agent:$home:/bin/sh" >> /etc/passwd; \
    grep -q '^%[3]s:' /etc/group || echo '%[3]s:x:1000:' >> /etc/group; \
    mkdir -p "$home" && chown 1000:1000 "$home"
`, toolbox, image, appleGuestUser)
}

// runArgs is the `container run` argv for the session.
func (s *appleSession) runArgs(image, runDir string) []string {
	args := []string{"run", "--rm", "--name", s.name}
	if s.tty {
		args = append(args, "-i", "-t")
	} else {
		args = append(args, "-i")
	}
	args = append(args,
		"--kernel", s.kernel, "--kernel-arg", appleLSMArg,
		// Everything the native runtime does as root in the VM (bpf, netns,
		// netfilter, mounts) needs the full set; the workload drops all of it.
		"--cap-add", "ALL",
		"--tmpfs", "/run", "--tmpfs", "/tmp",
		"--mount", "type=bind,source="+runDir+",target=/leash-run,readonly",
		"-v", s.workDir+":"+s.workDir,
		"-w", s.workDir,
	)
	if s.uiPublish != "" {
		args = append(args, "-p", s.uiPublish, "-e", appleUIForwardEnv+"="+s.uiURL)
	}
	args = append(args, s.runArgsX...)
	args = append(args, "-e", appleGuestEnv+"=1")
	for _, kv := range s.guestEnvX {
		args = append(args, "-e", kv)
	}
	for _, kv := range s.env {
		args = append(args, "-e", kv)
	}
	args = append(args, image, "/opt/leash/bin/leash", "--guest-init", "--",
		"--runtime", nativeRuntimeName, "--user", s.user, "--policy", "/leash-run/policy.cedar")
	args = append(args, s.guestFlags...)
	if s.uiPublish != "" {
		args = append(args, "--listen", ":"+s.uiPort)
	} else {
		args = append(args, "--listen", "")
	}
	if !s.tty {
		args = append(args, "-I")
	}
	if s.verbose {
		args = append(args, "-v")
	}
	args = append(args, "--")
	return append(args, s.command...)
}

func (s *appleSession) imageExists(ctx context.Context, ref string) bool {
	return exec.CommandContext(ctx, s.bin, "image", "inspect", ref).Run() == nil
}

// imageDigest is the local image's index digest (`container image inspect` id).
func (s *appleSession) imageDigest(ctx context.Context, ref string) (string, error) {
	out, err := exec.CommandContext(ctx, s.bin, "image", "inspect", ref).Output()
	if err != nil {
		return "", err
	}
	var imgs []struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(out, &imgs); err != nil || len(imgs) == 0 || imgs[0].ID == "" {
		return "", fmt.Errorf("unexpected image inspect output for %s", ref)
	}
	return imgs[0].ID, nil
}

// build runs `container build` in a fresh context under the stage (a context
// of its own: large contexts stall the build, and the VM must be able to read
// it). files are written into it, copies are copied in from the host.
func (s *appleSession) build(ctx context.Context, tag string, files, copies map[string]string) error {
	dir, err := os.MkdirTemp(filepath.Join(s.stage, "runs"), "build-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			return err
		}
	}
	for name, src := range copies {
		if err := copyFile(src, filepath.Join(dir, name), 0o755); err != nil {
			return err
		}
	}
	cmd := exec.CommandContext(ctx, s.bin, "build", "--progress", "plain", "-t", tag, "-f", filepath.Join(dir, "Containerfile"), dir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w:\n%s", err, lastLines(string(out), 20))
	}
	return nil
}

// appleShareDeniedMarker is how the Virtualization framework reports a
// directory share macOS privacy controls refused (e.g. an external volume).
const appleShareDeniedMarker = "directory sharing device configuration is invalid"

// appleShareHint explains a refused project share, or returns "".
func appleShareHint(stderr, workDir string) string {
	if !strings.Contains(stderr, appleShareDeniedMarker) {
		return ""
	}
	return fmt.Sprintf("leash: macOS refused to share %s with the VM (privacy controls; projects on external volumes are refused by default).\n"+
		"Move the project under your home folder, or allow the container runtime to read it: System Settings > Privacy & Security > Full Disk Access, "+
		"add /usr/local/libexec/container/plugins/container-runtime-linux/bin/container-runtime-linux, then run `container system stop && container system start`.", workDir)
}

// tailBuffer keeps the last max bytes written to it.
type tailBuffer struct {
	max int
	buf []byte
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.buf = append(t.buf, p...)
	if len(t.buf) > t.max {
		t.buf = t.buf[len(t.buf)-t.max:]
	}
	return len(p), nil
}

func (t *tailBuffer) String() string { return string(t.buf) }

func shortHash(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])[:16]
}

func fileHash(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
