package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/strongdm/leash/internal/assets"
	"github.com/strongdm/leash/internal/authz"
	"github.com/strongdm/leash/internal/configstore"
	"github.com/strongdm/leash/internal/enforcement"
	"github.com/strongdm/leash/internal/enforcerd"
	"github.com/strongdm/leash/internal/entrypoint"
	"github.com/strongdm/leash/internal/idmap"
	"github.com/strongdm/leash/internal/leashd/listen"
	"github.com/strongdm/leash/internal/networkpin"
	"github.com/strongdm/leash/internal/openflag"
	"github.com/strongdm/leash/internal/telemetry/statsig"
)

const (
	defaultTargetImage = "public.ecr.aws/s5i7k8t3/strongdm/coder:latest"

	defaultProxyPort = "18000"

	cgroupHintName = "cgroup-path"

	defaultBootstrapTimeout = 2 * time.Minute
)

const (
	leashPublicMount  = "/leash"
	leashPrivateMount = "/leash-private"
)

const (
	envAnthropicAPIKey = "ANTHROPIC_API_KEY"
	envOpenAIAPIKey    = "OPENAI_API_KEY"
	envDashscopeAPIKey = "DASHSCOPE_API_KEY"
	envGeminiAPIKey    = "GEMINI_API_KEY"
)

const (
	devDockerLeashFile = ".dev-docker-leash"
	devDockerCoderFile = ".dev-docker-coder"

	imageSourceDefault = "default"
	imageSourceConfig  = "config"
	imageSourceEnv     = "env"
	imageSourceFlag    = "flag"
	imageSourceDevFile = "dev-file"
)

var baseEnvVarsByCommand = map[string][]string{
	"claude": {envAnthropicAPIKey},
	"codex":  {envOpenAIAPIKey},
	"qwen":   {envDashscopeAPIKey},
	"gemini": {envGeminiAPIKey},
}

var autoEnvForCommand = func() map[string][]string {
	out := make(map[string][]string, len(baseEnvVarsByCommand)+1)
	aggregateSet := make(map[string]struct{})
	var aggregate []string

	for cmd, vars := range baseEnvVarsByCommand {
		copied := make([]string, len(vars))
		copy(copied, vars)
		out[cmd] = copied
		for _, v := range vars {
			if _, seen := aggregateSet[v]; seen {
				continue
			}
			aggregateSet[v] = struct{}{}
			aggregate = append(aggregate, v)
		}
	}
	out["opencode"] = aggregate
	return out
}()

type options struct {
	noInteractive   bool
	machineOutput   bool
	policyOverride  string
	verbose         bool
	volumes         []string
	idmapVolumes    []idmapVolume
	envVars         []string
	command         []string
	subcommand      string
	targetImage     string
	leashImage      string
	containerName   string
	network         string
	pinNetworkHosts []string
	runtime         string
	selinuxMode     string // --selinux: auto|relabel|disable (see selinux_workspace.go)
	listen          string
	listenSet       bool
	openUI          bool
	publishes       []publishSpec
	publishAll      bool

	// Native session-isolation opt-outs (default: hardened). See launcher_native.go.
	allowDisplay    bool            // keep DISPLAY/XAUTHORITY + the X11 socket (GUI apps)
	allowDBus       bool            // keep DBUS_SESSION_BUS_ADDRESS + the keyring/D-Bus runtime dir
	shareIPC        bool            // share the host IPC namespace (e.g. X MIT-SHM)
	loginShell      bool            // --login-shell: (container) run the governed command via `<shell> -lc` (sources /etc/profile)
	allowNamespaces bool            // skip the seccomp mount/unshare block (reopens the userns bind-mount bypass)
	injectServices  []injectService // --inject-service: helper plugins to spawn and bind into the box
	dropUser        string          // --user <name>: explicit native drop-user (overrides $SUDO_USER; "root" opts in to running as root)

	// Target-container resource limits (container runtimes only), raw from the
	// flags; validated with env/config layers in loadConfig (#116).
	cpus      string // --cpus
	memory    string // --memory
	pidsLimit string // --pids-limit
	shmSize   string // --shm-size (#171)
}

type idmapVolume struct {
	raw, host, target, mode string
	hostUID, hostGID        uint32
}

// injectService describes one --inject-service
// plugin=<bin>,env=<VAR>,socket=<path>[,config=<opaque>] mapping. leash spawns the
// plugin as the invoking user, binds/exposes its socket to the box, and sets the
// workload's <env> to point at that socket. The mechanism is protocol-agnostic:
// leash knows only these fields plus an opaque config payload it never interprets —
// never the plugin's wire protocol.
type injectService struct {
	plugin string // helper binary name (resolved next to leash, then on PATH)
	env    string // env var set in the workload, mapped to the plugin socket
	socket string // host socket path the plugin listens on / is exposed to the box
	config string // opaque config payload handed to the plugin; leash never interprets it
	// id and authz configure the plugin's authz socket (#142): authz lists the
	// Cedar namespaces the plugin may ask about (empty = no socket); id is its
	// principal, Plugin::"<id>" (default: the plugin's base name).
	id    string
	authz []string
}

type config struct {
	callerDir           string
	hostOS              string
	workDir             string
	workDirIsTemp       bool
	shareDir            string
	shareDirFromEnv     bool
	privateDir          string
	privateDirCreated   bool
	logDir              string
	cfgDir              string
	workspaceDir        string
	targetImage         string
	leashImage          string
	targetContainer     string
	leashContainer      string
	targetContainerBase string
	leashContainerBase  string
	proxyPort           string
	extraArgs           string
	cgroupPathOverride  string
	policyPath          string
	policyOverride      bool
	bootstrapTimeout    time.Duration
	targetImageSource   string
	leashImageSource    string
	targetImageDevFile  string
	leashImageDevFile   string
	listenCfg           listen.Config
	listenExplicit      bool
	dockerNetwork       string
	selinuxMode         string
	runtime             string
	dropUser            string
	// loginShell runs the container governed command through a login shell
	// (`-lc`). Off by default: a login shell sources /etc/profile, which on
	// Debian/Ubuntu images resets the image's ENV PATH (#120). Container-only:
	// the native runtime always uses a login shell (nativeWorkloadShellFlag).
	loginShell bool
	// resources are the validated target-container limits (#116).
	resources resourceLimits
}

type runner struct {
	opts                 options
	cfg                  config
	lifecycleTelemetry   *lifecycleTelemetry
	lifecycleInitialized bool

	runtime Runtime

	// targetContainerUser is the target image's exact Docker Config.User. The
	// target entry process is temporarily started as root so leash-entry can
	// complete the cgroup/CA bootstrap, while every governed workload exec uses
	// this captured identity. An empty image user is normalized to uid 0 when its
	// exec argv is built.
	targetContainerUser string
	idmapSpecs          []idmap.Spec

	// A session label and attempted names constrain cleanup to our own creates.
	containerSession  string
	containerLaunches map[string]bool // true while the daemon may still create it
	// containerWatch is the write end of the watcher's lifeline (#201): the
	// watcher removes this run's containers once it reads EOF, i.e. once leash
	// is gone, unless disarmContainerWatch ran first.
	containerWatch         *os.File
	containerWatchStarted  bool
	cleanupReconcileWindow time.Duration
	cleanupPollInterval    time.Duration

	verbose         bool
	shareDirCreated bool
	keepContainers  bool
	selinuxRelabel  bool
	selinuxChecked  bool

	// cgroupPath is the box's cgroup, captured from the launcher's Provision so
	// the native exec path can place the workload into it. Empty for container
	// backends (they exec via the container runtime).
	cgroupPath string

	// nativeEgressFailed records that native's Layer-2 netns egress setup failed
	// during Provision, so StartEnforcement/exec fall back to LSM-only (host
	// netns) rather than a netns with no route out. Native only.
	nativeEgressFailed bool
	// layer1PreflightDown is the client preflight's reason the bpf LSM is not
	// active on this host ("" when active or not determinable). It can only
	// narrow the level leashd reports, never raise it.
	layer1PreflightDown string

	// enforcerSocket is the leash enforcer daemon's socket (host path) when a
	// rootless run is enforced through it; "" otherwise.
	enforcerSocket string
	// enforcerViaBroker: rootless Docker. leashd gets its daemon connection
	// from this client through enforcerBroker (a socket in enforcerBrokerDir).
	enforcerViaBroker bool
	enforcerBroker    *enforcerd.Broker
	enforcerBrokerDir string
	// workloadFinished is set once the workload exited, so the daemon
	// enforcement watch does not report the normal teardown as a loss.
	workloadFinished workloadFinishedFlag
	// enforcementLost is set (with leashd's reason) when the enforcement watch
	// killed the workload because leashd / the leash sidecar exited mid-run.
	enforcementLost enforcementLost

	// leashd is the native leashd host-mode process (StartEnforcement), started
	// in its own process group with a parent-death signal and a reaper. WaitReady
	// checks leashd.exited() to fail fast — instead of waiting out the full
	// readiness timeout — when leashd died before enforcement went live (e.g. an
	// LSM attach abort under --require-lsm), and every teardown path stops it via
	// stopLeashd (#143). Nil until enforcement starts / on non-native backends.
	leashd   *injectedProc
	leashdMu sync.Mutex // guards leashd

	// injectedPlugins are the --inject-service helper subprocesses (native), run as
	// the invoking user. injectedEnv are the "VAR=value" pairs that point the
	// workload at each plugin's socket. injectedCleanup are host paths (sockets) to
	// remove on teardown. All empty when --inject-service is unused.
	injectedPlugins []*injectedProc
	injectMu        sync.Mutex // guards injectedPlugins
	injectedEnv     []string
	injectedCleanup []string

	// injectedDockerArgs are the `-v`/`-e` docker run flags that bind each injected
	// plugin's socket dir into the workload container and point the workload env var
	// at it. Built once by spawnInjectServicesContainer (before the launch retry
	// loop) and appended to the target container's run args. Empty for native /
	// when --inject-service is unused.
	injectedDockerArgs []string

	// authz socket state (#142), built once by prepareAuthz.
	authzPrepared bool
	authzErr      error
	authzDir      string
	authzGrants   []authz.PluginGrant

	logger        *log.Logger
	diagnostics   io.Writer
	mountState    *mountState
	sessionID     string
	workspaceHash string
}

// ExitCodeError propagates the exact exit status produced by the leashed command
// running inside the target container. Returning a plain error would flatten every
// failure to exit code 1; this wrapper keeps the original status while still fitting
// into our error handling.
type ExitCodeError struct {
	code int
}

func (e *ExitCodeError) Error() string {
	return fmt.Sprintf("command exited with code %d", e.code)
}

func (e *ExitCodeError) ExitCode() int {
	return e.code
}

// Main orchestrates the leash runtime workflow using the provided argv slice. When args is
// empty, os.Args is used to mirror standard command invocation.
func Main(args []string) error {
	if len(args) == 0 {
		args = os.Args
	}
	name := commandName(args)
	return execute(name, args[1:])
}

func execute(cmdName string, args []string) error {
	opts, err := parseArgs(args)
	if err != nil {
		if errors.Is(err, errShowUsage) {
			out := io.Writer(os.Stdout)
			if opts.machineOutput || machineOutputRequested(args) {
				out = os.Stderr
			}
			fmt.Fprintln(out, usage(cmdName))
			return nil
		}
		return err
	}

	applyOpenEnv(&opts)

	if len(opts.command) == 0 {
		return fmt.Errorf("a command is required; provide one after '--'")
	}

	workspacePath, err := workspaceDir()
	if err != nil {
		return fmt.Errorf("determine workspace directory: %w", err)
	}
	workspaceHash := statsig.HashWorkspacePath(workspacePath)
	sessionID := statsig.NewSessionID()

	cliFlags := map[string]bool{
		"policy_flag_provided": opts.policyOverride != "",
		"listen_flag_provided": opts.listenSet,
		"no_interactive_flag":  opts.noInteractive,
		"open_ui_flag":         opts.openUI,
	}

	statsig.Start(context.Background(), statsig.StartPayload{
		Mode:              "runner",
		CLIFlags:          cliFlags,
		SubcommandPresent: len(opts.command) > 0,
		SessionID:         sessionID,
		WorkspaceID:       workspaceHash,
	})
	defer statsig.Stop(context.Background())

	callerDir, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("determine working directory: %w", err)
	}

	cfg, configEnv, err := loadConfig(callerDir, opts)
	if err != nil {
		return err
	}

	opts.envVars = resolveEnvVars(opts.envVars, configEnv, opts.subcommand)

	// --runtime apple is a front end: enforcement runs in the VM (runtime_apple.go).
	if cfg.runtime == appleRuntimeName {
		return runApple(opts, cfg, os.Stdout, os.Stderr)
	}

	rt, err := newRuntime(cfg.runtime)
	if err != nil {
		return err
	}

	r := &runner{
		opts:          opts,
		cfg:           cfg,
		runtime:       rt,
		verbose:       opts.verbose,
		logger:        log.New(os.Stderr, "", 0),
		sessionID:     sessionID,
		workspaceHash: workspaceHash,
	}

	r.initLifecycleTelemetry()
	defer func() {
		if r.lifecycleTelemetry != nil {
			r.lifecycleTelemetry.finishAudit()
		}
	}()

	// Each backend declares the host binaries it drives (container: the runtime
	// CLI; native: systemd-run/systemctl).
	for _, bin := range r.launcher().RequiredCommands() {
		if err := ensureCommand(bin); err != nil {
			return err
		}
	}

	if err := r.initMountState(context.Background(), callerDir); err != nil {
		return err
	}

	// Backstop: no --inject-service helper may outlive the run, whatever path
	// returns from here (keepContainers, early errors, ...). Idempotent with the
	// launchers' Remove.
	defer r.teardownInjectedPlugins()
	// Same backstop for native leashd (#143). It used to rely on
	// exec.CommandContext killing it when the run context was cancelled, but
	// that kill runs on a goroutine that races os.Exit, so leashd (and its
	// attached eBPF LSM) could outlive leash. stopLeashd is synchronous.
	defer r.stopLeashd()

	defer func() {
		if !r.cfg.workDirIsTemp || r.cfg.workDir == "" || r.keepContainers {
			return
		}
		if err := os.RemoveAll(r.cfg.workDir); err != nil {
			r.debugf("failed to remove work dir %s: %v", r.cfg.workDir, err)
		}
	}()

	defer func() {
		if r.mountState == nil {
			return
		}
		for _, tmpPath := range r.mountState.tempFiles {
			if err := os.Remove(tmpPath); err != nil {
				r.debugf("failed to remove temp file %s: %v", tmpPath, err)
			}
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, terminationSignals()...)
	defer signal.Stop(sigCh)

	var interrupted int32
	go func() {
		for range sigCh {
			if atomic.CompareAndSwapInt32(&interrupted, 0, 1) {
				cancel()
				continue
			}
			// Forced exit skips every deferred teardown: kill the injected
			// helpers and native leashd first so they are not orphaned
			// (#128, #143).
			r.killInjectedPluginsNow()
			r.killLeashdNow()
			r.forcedExitCleanup()
			os.Exit(1)
		}
	}()

	if err := r.startContainers(ctx); err != nil {
		if errors.Is(err, context.Canceled) && atomic.LoadInt32(&interrupted) == 1 {
			return &ExitCodeError{code: 1}
		}
		return err
	}
	return nil
}

// forcedExitCleanup is the bounded, best-effort teardown on a forced exit:
// os.Exit skips every deferred cleanup, so the native box (netns, egress,
// holder unit, temp work dir) — or, for container backends, both containers
// and the temp work dir — is removed here, within forcedExitBudget (#158).
func (r *runner) forcedExitCleanup() {
	_ = r.boundedForcedExitCleanup()
}

// boundedForcedExitCleanup runs the forced-exit teardown for at most
// forcedExitBudget. On overrun it returns with the teardown still running; its
// context is canceled by then, so it winds down promptly, and the returned
// channel is closed once it has returned. The forced exit does not wait for
// that (os.Exit follows), but tests do, so no teardown outlives its test.
func (r *runner) boundedForcedExitCleanup() <-chan struct{} {
	done := make(chan struct{})
	if r.keepContainers {
		close(done)
		return done
	}
	ctx, cancel := context.WithTimeout(context.Background(), forcedExitBudget)
	defer cancel()
	go func() {
		defer close(done)
		if r.usingNativeRuntime() {
			nativeLauncher{r: r}.forceRemove(ctx)
			return
		}
		r.forceRemoveContainers(ctx)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
	return done
}

// forceRemoveContainers is the container backend's forced-exit teardown: a
// second interrupt can land while the orderly teardown has removed the leash
// sidecar but not yet the target, which would leave the workload's container
// running with nothing enforcing it. Remove both, then the temp work dir.
func (r *runner) forceRemoveContainers(ctx context.Context) {
	names := []string{}
	for _, n := range []string{r.cfg.targetContainer, r.cfg.leashContainer} {
		if strings.TrimSpace(n) != "" {
			names = append(names, n)
		}
	}
	if len(names) > 0 {
		_ = r.rt().Run(ctx, append([]string{"rm", "-f"}, names...)...)
	}
	if ctx.Err() == nil && r.cfg.workDirIsTemp && safeReapPath(r.cfg.workDir) {
		_ = os.RemoveAll(r.cfg.workDir)
	}
}

// forcedExitBudget bounds forcedExitCleanup so a forced exit stays prompt.
var forcedExitBudget = 5 * time.Second

func terminationSignals() []os.Signal {
	return []os.Signal{os.Interrupt, syscall.SIGTERM}
}

var errShowUsage = errors.New("show usage")

func usage(cmdName string) string {
	return fmt.Sprintf(`Usage: %s [flags] [command [args...]]

Start the coder agent and leash manager containers, then optionally run a
command inside the target container. If no command is provided, the target image's default
entrypoint is left running.

Subcommands:
  version [--json]                Print build metadata. --json adds the contract range provisioners check before driving leash.
  daemon install|status|uninstall The leash enforcer daemon: eBPF LSM enforcement for rootless podman and Docker (sudo for install/uninstall; see docs/ROOTLESS.md).
  doctor [--json]                 Report whether this machine can enforce, per runtime. Exits 0 only when a runtime enforces both layers; 3 when a runtime is usable but a layer is off (leash run then refuses); 1 when none runs.

Flags:
  -I, --no-interactive            Skip the interactive TTY; run the command non-interactively.
  --machine-output                Reserve stdout for the command's exact output; send Leash diagnostics to stderr and run non-interactively.
  --policy <path>                 Policy file to mount into the leash runtime.
  -l, --listen <addr>             Control UI bind address (e.g. :18080, 127.0.0.1:18080; setting this to blank disables the UI).
  -o, --open                      Open Control UI in default browser once ready.
  -v, --volume <src:dst[:ro]>     Bind mount to pass through to the target container (repeatable).
  --idmap-volume <src:dst[:ro]>   Linux Docker only: map the bind owner's UID/GID to the image user during privileged bootstrap (repeatable).
  -e, --env <key[=value]>         Set environment variables inside the leash containers (repeatable).
  -p, --publish <[ip:]host:container[/proto]>   Publish a container port to the host (repeatable). Examples: -p 3000, -p 8000:3000, -p 127.0.0.1:3000:3000, -p :3000, -p 3000/udp
  -P, --publish-all               Publish all EXPOSEd ports (host same as container when free, auto-bump on conflicts).
  --allow-display                 (native) Let the workload reach the X11 display (keep DISPLAY; don't mask the X socket). For GUI apps.
  --allow-dbus                    (native) Let the workload reach the session D-Bus/keyring (keep DBUS_SESSION_BUS_ADDRESS; don't mask /run/user).
  --share-ipc                     (native) Share the host IPC namespace (e.g. X MIT-SHM). Default: isolated.
  --require-lsm                   Accepted for compatibility; no effect. leash always refuses to start when the eBPF LSM (Layer 1) is unavailable.
  --user <name>                   (native) Drop the workload to this user, overriding $SUDO_USER. Use when invoking leash as root without sudo (e.g. a scheduler) so the agent never runs as root by accident. Pass --user root to run as root deliberately.
  --allow-namespaces              (native) Let the workload create user/mount namespaces (unshare/mount) — for nested containers or sandbox tools. Reopens the userns bind-mount path-LSM bypass, so default is hardened (off).
  --inject-service <spec>         (native) Spawn a helper plugin as the invoking user, expose its socket to the box, and set an env var pointing at it. spec is comma-separated: plugin=<binary>,env=<VAR>,socket=<path>[,config=<opaque>][,authz=<Ns>[+<Ns>...][,id=<id>]]. config is optional and opaque (leash never interprets it). authz gives the plugin a private Cedar authorization socket (LEASH_AUTHZ_SOCKET) for actions in those namespaces (Action = Leash's own); id names its principal Plugin::"<id>". Fail-closed if the plugin can't start. Repeatable.
  --image <name[:tag]>            Override the target container image (defaults to %s).
  --leash-image <name[:tag]>      Override the leash manager image (defaults to %s).
  --container-name <name>         Force the exact agent container name (no sanitization, no collision suffix; leash container becomes <name>-leash).
  --pin-network-host <name>       Freeze an exact hostname to target IPv4 answers before enforcement (repeatable; Linux Docker only).
  --network <name>                Attach the agent container to a docker network (e.g. a compose network). The leash container follows it automatically.
  --runtime <docker|podman|apple> Container runtime CLI to drive (defaults to docker); apple: an Apple container micro-VM on macOS.
  --selinux <auto|relabel|disable>  (container, SELinux hosts) How the agent container reaches the project and agent config mounts. auto (default) refuses when they are not labelled for containers; relabel adds :z to them (persistent container_file_t label); disable runs the agent container with label=disable (leash enforcement unchanged, no SELinux confinement). Also LEASH_SELINUX.
  --login-shell                   (container) Run the command via a login shell (<shell> -lc), sourcing /etc/profile. Default is a non-login shell (-c), which preserves the image's ENV PATH. Native always uses a login shell.
  --cpus <n>                      (container) CPU limit for the target container, e.g. 1.5. Also LEASH_CPUS or [leash.resources] cpus.
  --memory <n[b|k|m|g]>           (container) Hard memory limit for the target container (swap pinned to the same value), e.g. 2g. Also LEASH_MEMORY or [leash.resources] memory.
  --pids-limit <n>                (container) Max processes in the target container. Also LEASH_PIDS_LIMIT or [leash.resources] pids_limit.
  --shm-size <n[b|k|m|g]>         (container) Size of the target container's /dev/shm (engine default 64m), e.g. 1g for headless Chromium. Counts against --memory when used. Also LEASH_SHM_SIZE or [leash.resources] shm_size.
  -V, --verbose                   Enable verbose logging (also set when -v is provided without a mount spec).

Environment variables:
  LEASH_TARGET_IMAGE           Default target image (overridden by --image).
  LEASH_IMAGE                  Default leash manager image (overridden by --leash-image).
  LEASH_WORK_DIR               Working directory root for leash tooling.
  LEASH_LOG_DIR                Log directory (defaults to $LEASH_WORK_DIR/log).
  LEASH_CFG_DIR                Config directory (defaults to $LEASH_WORK_DIR/cfg).
  LEASH_WORKSPACE_DIR          Workspace directory (defaults to $LEASH_WORK_DIR/workspace).
  LEASH_SHARE_DIR              Override for the shared state directory (may be reused across runs; leash's CA is regenerated per run unless its key persists alongside).
  LEASH_POLICY_FILE            Policy file to mount into the runtime.
  LEASH_WORKSPACE              Overrides project workspace detection.
  LEASH_BOOTSTRAP_TIMEOUT      Controls bootstrap timeout duration (also how long native mode waits for the LSM to attach; default 2m).
  LEASH_LISTEN                 Overrides Control UI bind address.
  LEASH_NETWORK                Docker network for the agent container (overridden by --network).
  LEASH_RUNTIME                Container runtime CLI: docker (default) or podman (overridden by --runtime).
  LEASH_SELINUX                SELinux mode for the agent container's project/config mounts: auto, relabel or disable (same as --selinux).
  LEASH_EXTRA_ARGS             Additional arguments passed into leash-entry.
  LEASH_CGROUP_PATH            Override cgroup path for the leash container.
  LEASH_REQUIRE_LSM            Accepted for compatibility; no effect (fail-closed is the only posture; a falsy value does NOT opt out).
  LEASH_LOGIN_SHELL            Truthy to run the container command via a login shell (same as --login-shell).
  LEASH_CPUS                   Target container CPU limit (same as --cpus).
  LEASH_MEMORY                 Target container memory limit (same as --memory).
  LEASH_PIDS_LIMIT             Target container pids limit (same as --pids-limit).
  LEASH_SHM_SIZE               Target container /dev/shm size (same as --shm-size).
  LEASH_HOME                   Base directory for persisted leash state.

	Persisted mount decisions live at $XDG_CONFIG_HOME/leash/config.toml (or ~/.config/leash/config.toml). Set LEASH_HOME to override this base directory.
	Global and per-project sections in that file control whether ~/.codex, ~/.claude, and other tool directories
are mounted automatically.`, cmdName, defaultTargetImage, defaultLeashImage)
}

func commandName(args []string) string {
	if len(args) == 0 {
		return "leash"
	}
	name := strings.TrimSpace(args[0])
	if name == "" {
		return "leash"
	}
	return filepath.Base(name)
}

// protectedSocketRoots are host locations an injected plugin socket must never
// live in: pointing a plugin there could clobber or impersonate a critical host
// socket (the system/user D-Bus buses, the container runtime, systemd). leash
// stays protocol-agnostic — it just refuses obviously dangerous socket paths.
var protectedSocketRoots = []string{
	"/run/dbus", "/var/run/dbus",
	"/run/systemd", "/var/run/systemd",
	"/run/docker.sock", "/var/run/docker.sock",
	"/run/containerd", "/var/run/containerd",
	"/run/user", // the invoking user's real session bus lives here
	"/proc", "/sys", "/dev",
}

// socketUnderProtectedRoot reports the protected root that a cleaned socket path
// lands under, or "" if none. Shared so both parse-time validation and native
// use-time (post symlink-resolution) re-check apply the identical rule.
func socketUnderProtectedRoot(clean string) string {
	for _, root := range protectedSocketRoots {
		if clean == root || strings.HasPrefix(clean, root+"/") {
			return root
		}
	}
	return ""
}

// validateInjectSocket sanitizes a plugin socket path: it must be absolute,
// traversal-free, and outside every protected host location.
func validateInjectSocket(p string) error {
	if strings.TrimSpace(p) == "" {
		return errors.New("socket path is empty")
	}
	if !filepath.IsAbs(p) {
		return fmt.Errorf("socket path %q must be absolute", p)
	}
	// Reject only genuine traversal (a ".." path SEGMENT); a filename that merely
	// contains ".." such as /tmp/a..b/bus is legitimate.
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return fmt.Errorf("socket path %q must not contain a '..' path segment", p)
		}
	}
	clean := filepath.Clean(p)
	if root := socketUnderProtectedRoot(clean); root != "" {
		return fmt.Errorf("socket path %q is inside protected host location %q", p, root)
	}
	return nil
}

// parseInjectService parses a --inject-service spec of the form
// plugin=<binary>,env=<VAR>,socket=<path> into an injectService, validating each
// field (including the socket path).
func parseInjectService(spec string) (injectService, error) {
	var svc injectService
	seen := make(map[string]bool, 3)
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			return svc, fmt.Errorf("invalid --inject-service segment %q; want key=value", part)
		}
		switch k {
		case "plugin", "env", "socket", "config", "id", "authz":
			if seen[k] {
				return svc, fmt.Errorf("--inject-service key %q specified more than once", k)
			}
			seen[k] = true
		}
		switch k {
		case "plugin":
			svc.plugin = v
		case "env":
			svc.env = v
		case "socket":
			svc.socket = v
		case "config":
			svc.config = v
		case "id":
			if err := authz.ValidatePluginID(v); err != nil {
				return svc, fmt.Errorf("--inject-service id: %w", err)
			}
			svc.id = v
		case "authz":
			ns, err := parseAuthzNamespaces(v)
			if err != nil {
				return svc, err
			}
			svc.authz = ns
		default:
			return svc, fmt.Errorf("unknown --inject-service key %q (want plugin, env, socket, config, id, authz)", k)
		}
	}
	if svc.plugin == "" {
		return svc, errors.New("--inject-service requires plugin=<binary>")
	}
	// The plugin may be a bare binary name (resolved next to the leash binary,
	// then on PATH) or an absolute path (walk passes the abs path of the plugin it
	// ships). Reject relative paths with separators (ambiguous / traversal).
	if strings.ContainsRune(svc.plugin, filepath.Separator) && !filepath.IsAbs(svc.plugin) {
		return svc, fmt.Errorf("--inject-service plugin %q must be a bare binary name or an absolute path", svc.plugin)
	}
	if svc.env == "" {
		return svc, errors.New("--inject-service requires env=<VAR>")
	}
	if strings.ContainsAny(svc.env, "= ") {
		return svc, fmt.Errorf("--inject-service env %q is not a valid variable name", svc.env)
	}
	if svc.socket == "" {
		return svc, errors.New("--inject-service requires socket=<path>")
	}
	if err := validateInjectSocket(svc.socket); err != nil {
		return svc, fmt.Errorf("--inject-service socket: %w", err)
	}
	if svc.id != "" && len(svc.authz) == 0 {
		return svc, errors.New("--inject-service id= only applies with authz=<Namespace>")
	}
	if len(svc.authz) > 0 {
		if err := authz.ValidatePluginID(svc.authzID()); err != nil {
			return svc, fmt.Errorf("--inject-service: %w; set id=", err)
		}
	}
	return svc, nil
}

func parseArgs(args []string) (options, error) {
	opts := options{}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch arg {
		case "--pin-network-host":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("missing argument for %s", arg)
			}
			opts.pinNetworkHosts = append(opts.pinNetworkHosts, args[i+1])
			i++
		case "-I", "--no-interactive":
			opts.noInteractive = true
		case "--machine-output":
			opts.machineOutput = true
		case "-e", "--env":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("missing argument for %s", arg)
			}
			value := args[i+1]
			if err := appendEnvSpec(&opts, value); err != nil {
				return opts, err
			}
			i++
		case "-policy", "--policy":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("missing argument for %s", arg)
			}
			opts.policyOverride = args[i+1]
			i++
		case "-p", "--publish", "--port-forward":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("missing argument for %s", arg)
			}
			spec := strings.TrimSpace(args[i+1])
			ps, err := parsePublishSpec(spec)
			if err != nil {
				return opts, fmt.Errorf("invalid publish spec %q: %w", spec, err)
			}
			opts.publishes = append(opts.publishes, ps)
			i++
		case "-P", "--publish-all":
			opts.publishAll = true
		case "--allow-display":
			opts.allowDisplay = true
		case "--allow-dbus":
			opts.allowDBus = true
		case "--share-ipc":
			opts.shareIPC = true
		case "--require-lsm":
			// Accepted for compatibility; no effect (always fail-closed).
		case "--login-shell":
			opts.loginShell = true
		case "--allow-namespaces":
			opts.allowNamespaces = true
		case "--inject-service":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("missing argument for %s", arg)
			}
			svc, err := parseInjectService(args[i+1])
			if err != nil {
				return opts, err
			}
			opts.injectServices = append(opts.injectServices, svc)
			i++
		case "-v":
			if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") && strings.Contains(args[i+1], ":") {
				opts.volumes = append(opts.volumes, args[i+1])
				i++
				break
			}
			opts.verbose = true
		case "--volume":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("missing argument for %s", arg)
			}
			value := args[i+1]
			if !strings.Contains(value, ":") {
				return opts, fmt.Errorf("invalid volume mount %q; expected src:dst[:ro]", value)
			}
			opts.volumes = append(opts.volumes, value)
			i++
		case "--idmap-volume":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("missing argument for %s", arg)
			}
			volume, err := parseIDMapVolume(args[i+1])
			if err != nil {
				return opts, err
			}
			opts.idmapVolumes = append(opts.idmapVolumes, volume)
			i++
		case "-V", "--verbose":
			opts.verbose = true
		case "--image":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("missing argument for %s", arg)
			}
			opts.targetImage = strings.TrimSpace(args[i+1])
			i++
		case "--leash-image":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("missing argument for %s", arg)
			}
			opts.leashImage = strings.TrimSpace(args[i+1])
			i++
		case "--container-name":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("missing argument for %s", arg)
			}
			opts.containerName = strings.TrimSpace(args[i+1])
			if opts.containerName == "" {
				return opts, fmt.Errorf("container name cannot be empty")
			}
			i++
		case "--cpus", "--memory", "--pids-limit", "--shm-size":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("missing argument for %s", arg)
			}
			setResourceFlag(&opts, arg, args[i+1])
			i++
		case "--network":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("missing argument for %s", arg)
			}
			opts.network = strings.TrimSpace(args[i+1])
			i++
		case "--selinux":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("missing argument for %s", arg)
			}
			opts.selinuxMode = strings.TrimSpace(args[i+1])
			i++
		case "--runtime":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("missing argument for %s", arg)
			}
			opts.runtime = strings.TrimSpace(args[i+1])
			i++
		case "--user":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("missing argument for %s", arg)
			}
			opts.dropUser = strings.TrimSpace(args[i+1])
			i++
		case "-l", "--listen":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("missing argument for %s", arg)
			}
			opts.listen = args[i+1]
			opts.listenSet = true
			i++
		case "-o", "--open":
			opts.openUI = true
		case "-h", "--help", "help":
			return opts, errShowUsage
		case "--":
			opts.command = append(opts.command, args[i+1:]...)
			if opts.subcommand == "" && len(opts.command) > 0 {
				opts.subcommand = opts.command[0]
			}
			return finalizeOptions(opts)
		default:
			switch {
			case strings.HasPrefix(arg, "--listen="):
				opts.listen = strings.TrimPrefix(arg, "--listen=")
				opts.listenSet = true
			case strings.HasPrefix(arg, "--publish="):
				spec := strings.TrimPrefix(arg, "--publish=")
				ps, err := parsePublishSpec(spec)
				if err != nil {
					return opts, fmt.Errorf("invalid publish spec %q: %w", spec, err)
				}
				opts.publishes = append(opts.publishes, ps)
			case strings.HasPrefix(arg, "--port-forward="):
				spec := strings.TrimPrefix(arg, "--port-forward=")
				ps, err := parsePublishSpec(spec)
				if err != nil {
					return opts, fmt.Errorf("invalid publish spec %q: %w", spec, err)
				}
				opts.publishes = append(opts.publishes, ps)
			case strings.HasPrefix(arg, "-p="):
				spec := strings.TrimPrefix(arg, "-p=")
				ps, err := parsePublishSpec(spec)
				if err != nil {
					return opts, fmt.Errorf("invalid publish spec %q: %w", spec, err)
				}
				opts.publishes = append(opts.publishes, ps)
			case strings.HasPrefix(arg, "-l="):
				opts.listen = strings.TrimPrefix(arg, "-l=")
				opts.listenSet = true
			case strings.HasPrefix(arg, "--container-name="):
				opts.containerName = strings.TrimSpace(strings.TrimPrefix(arg, "--container-name="))
				if opts.containerName == "" {
					return opts, fmt.Errorf("container name cannot be empty")
				}
			case strings.HasPrefix(arg, "--pin-network-host="):
				opts.pinNetworkHosts = append(opts.pinNetworkHosts, strings.TrimPrefix(arg, "--pin-network-host="))
			case strings.HasPrefix(arg, "--network="):
				opts.network = strings.TrimSpace(strings.TrimPrefix(arg, "--network="))
			case strings.HasPrefix(arg, "--inject-service="):
				svc, err := parseInjectService(strings.TrimPrefix(arg, "--inject-service="))
				if err != nil {
					return opts, err
				}
				opts.injectServices = append(opts.injectServices, svc)
			case strings.HasPrefix(arg, "--runtime="):
				opts.runtime = strings.TrimSpace(strings.TrimPrefix(arg, "--runtime="))
			case strings.HasPrefix(arg, "--user="):
				opts.dropUser = strings.TrimSpace(strings.TrimPrefix(arg, "--user="))
			case strings.HasPrefix(arg, "--open="):
				return opts, fmt.Errorf("--open does not take a value")
			case strings.HasPrefix(arg, "-o="):
				return opts, fmt.Errorf("-o does not take a value")
			case strings.HasPrefix(arg, "--require-lsm="):
				return opts, fmt.Errorf("--require-lsm does not take a value")
			case strings.HasPrefix(arg, "--machine-output="):
				return opts, fmt.Errorf("--machine-output does not take a value")
			case strings.HasPrefix(arg, "-v="):
				volume := strings.TrimPrefix(arg, "-v=")
				if volume == "" {
					return opts, fmt.Errorf("missing argument for -v")
				}
				if strings.Contains(volume, ":") {
					opts.volumes = append(opts.volumes, volume)
				} else {
					return opts, fmt.Errorf("invalid volume mount %q; expected src:dst[:ro]", volume)
				}
			case strings.HasPrefix(arg, "--volume="):
				volume := strings.TrimPrefix(arg, "--volume=")
				if volume == "" {
					return opts, fmt.Errorf("missing argument for --volume")
				}
				if !strings.Contains(volume, ":") {
					return opts, fmt.Errorf("invalid volume mount %q; expected src:dst[:ro]", volume)
				}
				opts.volumes = append(opts.volumes, volume)
			case strings.HasPrefix(arg, "--idmap-volume="):
				volume, err := parseIDMapVolume(strings.TrimPrefix(arg, "--idmap-volume="))
				if err != nil {
					return opts, err
				}
				opts.idmapVolumes = append(opts.idmapVolumes, volume)
			case strings.HasPrefix(arg, "--cpus="), strings.HasPrefix(arg, "--memory="), strings.HasPrefix(arg, "--pids-limit="), strings.HasPrefix(arg, "--shm-size="):
				name, value, _ := strings.Cut(arg, "=")
				if strings.TrimSpace(value) == "" {
					return opts, fmt.Errorf("missing argument for %s", name)
				}
				setResourceFlag(&opts, name, value)
			case strings.HasPrefix(arg, "-e="):
				value := strings.TrimPrefix(arg, "-e=")
				if err := appendEnvSpec(&opts, value); err != nil {
					return opts, err
				}
			case strings.HasPrefix(arg, "--env="):
				value := strings.TrimPrefix(arg, "--env=")
				if err := appendEnvSpec(&opts, value); err != nil {
					return opts, err
				}
			case strings.HasPrefix(arg, "-V="):
				if strings.TrimPrefix(arg, "-V=") != "" {
					return opts, fmt.Errorf("-V does not take a value")
				}
				opts.verbose = true
			default:
				if strings.HasPrefix(arg, "-") {
					return opts, fmt.Errorf("unknown flag: %s", arg)
				}
				opts.command = append(opts.command, args[i:]...)
				if opts.subcommand == "" && len(opts.command) > 0 {
					opts.subcommand = opts.command[0]
				}
				return finalizeOptions(opts)
			}
		}
	}
	return finalizeOptions(opts)
}

func finalizeOptions(opts options) (options, error) {
	if len(opts.pinNetworkHosts) > 0 {
		names, err := networkpin.Names(opts.pinNetworkHosts)
		if err != nil {
			return opts, fmt.Errorf("--pin-network-host: %w", err)
		}
		opts.pinNetworkHosts = names
	}
	if opts.machineOutput {
		opts.noInteractive = true
	}
	return opts, nil
}

// machineOutputRequested recognizes the runner flag before the workload
// boundary even when an earlier --help stopped normal option parsing. Once the
// workload begins, an identically named argument belongs to the workload.
func machineOutputRequested(args []string) bool {
	for _, arg := range args {
		switch {
		case arg == "--":
			return false
		case arg == "--machine-output":
			return true
		case !strings.HasPrefix(arg, "-"):
			return false
		}
	}
	return false
}

func applyOpenEnv(opts *options) {
	if opts == nil || opts.openUI {
		return
	}
	if openflag.Enabled() {
		opts.openUI = true
	}
}

func appendEnvSpec(opts *options, spec string) error {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return fmt.Errorf("environment variable specification cannot be empty")
	}
	if strings.HasPrefix(spec, "-") {
		return fmt.Errorf("environment variable specification %q must not start with '-'; did you forget the value?", spec)
	}
	if strings.HasPrefix(spec, "=") {
		return fmt.Errorf("environment variable name is required in %q", spec)
	}

	opts.envVars = append(opts.envVars, spec)
	return nil
}

func envSpecKey(spec string) string {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return ""
	}
	if idx := strings.Index(spec, "="); idx >= 0 {
		return strings.TrimSpace(spec[:idx])
	}
	return spec
}

func resolveEnvVars(cliSpecs []string, configEnv map[string]configstore.EnvVarValue, subcommand string) []string {
	cliLayer := cliEnvLayer(cliSpecs)
	autoLayer := autoEnvLayer(subcommand, cliLayer)
	globalLayer, projectLayer := configEnvLayers(configEnv)

	layers := make([]configstore.EnvLayer, 0, 4)
	if len(autoLayer.Specs) > 0 {
		layers = append(layers, autoLayer)
	}
	if len(globalLayer.Specs) > 0 {
		layers = append(layers, globalLayer)
	}
	if len(projectLayer.Specs) > 0 {
		layers = append(layers, projectLayer)
	}
	if len(cliLayer.Specs) > 0 {
		layers = append(layers, cliLayer)
	}

	return configstore.MergeEnvLayers(layers...)
}

func autoEnvLayer(subcommand string, cliLayer configstore.EnvLayer) configstore.EnvLayer {
	keys, ok := autoEnvForCommand[subcommand]
	// Keep going even when the command maps to an empty slice so that claude's
	// extra IS_SANDBOX handling below still runs.
	if !ok {
		return configstore.EnvLayer{}
	}

	skip := make(map[string]struct{}, len(cliLayer.Specs))
	for key := range cliLayer.Specs {
		skip[key] = struct{}{}
	}

	specs := make(map[string]string, len(keys)+1)
	order := make([]string, 0, len(keys)+1)

	for _, key := range keys {
		if _, dup := skip[key]; dup {
			continue
		}
		if value, present := os.LookupEnv(key); present {
			specs[key] = fmt.Sprintf("%s=%s", key, value)
			order = append(order, key)
		}
	}

	// Only claude cares about the sandbox flag; keep the handling local so it may
	// later be removed without modifying the generalized auto-env plumbing.
	if subcommand == "claude" {
		const sandboxKey = "IS_SANDBOX"
		if _, dup := skip[sandboxKey]; !dup {
			if value, present := os.LookupEnv(sandboxKey); present {
				specs[sandboxKey] = fmt.Sprintf("%s=%s", sandboxKey, value)
				order = append(order, sandboxKey)
			}
		}
	}

	if len(specs) == 0 {
		return configstore.EnvLayer{}
	}

	return configstore.EnvLayer{
		Specs: specs,
		Order: order,
	}
}

func configEnvLayers(configEnv map[string]configstore.EnvVarValue) (configstore.EnvLayer, configstore.EnvLayer) {
	if len(configEnv) == 0 {
		return configstore.EnvLayer{}, configstore.EnvLayer{}
	}

	globalSpecs := make(map[string]string)
	projectSpecs := make(map[string]string)

	for rawKey, entry := range configEnv {
		key := strings.TrimSpace(rawKey)
		if key == "" {
			continue
		}
		spec := fmt.Sprintf("%s=%s", key, entry.Value)
		if entry.Scope == configstore.ScopeProject {
			projectSpecs[key] = spec
		} else {
			globalSpecs[key] = spec
		}
	}

	globalOrder := sortedKeys(globalSpecs)
	projectOrder := sortedKeys(projectSpecs)

	globalLayer := configstore.EnvLayer{Specs: globalSpecs, Order: globalOrder}
	projectLayer := configstore.EnvLayer{Specs: projectSpecs, Order: projectOrder}
	return globalLayer, projectLayer
}

func cliEnvLayer(cliSpecs []string) configstore.EnvLayer {
	if len(cliSpecs) == 0 {
		return configstore.EnvLayer{}
	}

	specs := make(map[string]string, len(cliSpecs))
	order := make([]string, 0, len(cliSpecs))
	seen := make(map[string]struct{})

	for _, spec := range cliSpecs {
		key := envSpecKey(spec)
		if key == "" {
			continue
		}
		specs[key] = spec
		if _, already := seen[key]; !already {
			order = append(order, key)
			seen[key] = struct{}{}
		}
	}

	return configstore.EnvLayer{
		Specs: specs,
		Order: order,
	}
}

func sortedKeys(m map[string]string) []string {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func workspaceDir() (string, error) {
	if override := strings.TrimSpace(os.Getenv("LEASH_WORKSPACE")); override != "" {
		return resolveWorkspaceCandidate(override)
	}

	cwd, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("determine working directory: %w", err)
	}
	return resolveWorkspaceCandidate(cwd)
}

func resolveWorkspaceCandidate(candidate string) (string, error) {
	if candidate == "" {
		return "", errors.New("empty workspace candidate")
	}
	abs, err := filepath.Abs(candidate)
	if err != nil {
		return "", fmt.Errorf("resolve path %q: %w", candidate, err)
	}
	info, err := os.Stat(abs)
	if err != nil {
		return "", fmt.Errorf("stat %s: %w", abs, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("path %s is not a directory", abs)
	}
	return abs, nil
}

func createTempWorkDir(callerDir string) (string, error) {
	prefix := tempWorkDirPrefix(callerDir)
	return os.MkdirTemp(defaultWorkDirBase(), prefix)
}

// workDirBaseFor returns the parent directory for per-run work dirs given the
// host OS and the user's home directory. An empty string means "use the system
// temp dir" (os.MkdirTemp's default).
//
// On macOS the Docker runtime (Docker Desktop, colima, OrbStack, Rancher) runs
// containers inside a Linux VM, and bind mounts are satisfied by sharing host
// paths into that VM. The system temp dir — os.TempDir() resolves to
// /var/folders/... on macOS — is NOT shared by default, so a /leash bind mount
// sourced there shows up empty inside the container and
// `exec /leash/leash-entry-linux-<arch>` fails (issue #63). The user's home
// directory IS shared by default on all of those runtimes, so anchor the work
// dir under ~/.leash/run instead. Other platforms keep the system temp dir:
// native Linux Docker shares the host filesystem directly, so /var/folders has
// no analogue and /tmp works.
func workDirBaseFor(goos, home string) string {
	if goos == "darwin" && home != "" {
		return filepath.Join(home, ".leash", "run")
	}
	return ""
}

// defaultWorkDirBase resolves workDirBaseFor for the current host and ensures
// the directory exists. On any failure it falls back to the system temp dir so
// the relocation can never make leash worse off than before.
func defaultWorkDirBase() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	base := workDirBaseFor(runtime.GOOS, home)
	if base == "" {
		return ""
	}
	if err := os.MkdirAll(base, 0o755); err != nil {
		return ""
	}
	return base
}

func tempWorkDirPrefix(callerDir string) string {
	base := filepath.Base(filepath.Clean(callerDir))
	if base == string(os.PathSeparator) || base == "." {
		base = "workspace"
	}

	var b strings.Builder
	b.Grow(len(base))
	for _, r := range base {
		switch {
		case r >= 'a' && r <= 'z':
			b.WriteRune(r)
		case r >= 'A' && r <= 'Z':
			b.WriteRune(r)
		case r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '-' || r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}

	component := strings.Trim(b.String(), "-")
	if component == "" {
		component = "workspace"
	}
	return fmt.Sprintf("leash.%s.", component)
}

func workspaceNameFrom(dir string) string {
	clean := strings.TrimSpace(dir)
	if clean == "" {
		return ""
	}
	base := filepath.Base(filepath.Clean(clean))
	if base == "" || base == "." || base == string(os.PathSeparator) {
		return filepath.Clean(clean)
	}
	return base
}

func defaultContainerBaseNames(callerDir string) (string, string) {
	project := sanitizeProjectName(workspaceNameFrom(callerDir))
	if project == "" {
		project = "agent"
	}
	return project, fmt.Sprintf("%s-leash", project)
}

func sanitizeProjectName(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	if raw == "" {
		return ""
	}

	var (
		builder    strings.Builder
		lastHyphen bool
	)

	for _, r := range raw {
		switch {
		case r >= 'a' && r <= 'z':
			builder.WriteRune(r)
			lastHyphen = false
		case r >= '0' && r <= '9':
			builder.WriteRune(r)
			lastHyphen = false
		case r == '-' || r == '_' || r == ' ' || r == '.':
			if builder.Len() == 0 || lastHyphen {
				continue
			}
			builder.WriteRune('-')
			lastHyphen = true
		default:
			if builder.Len() == 0 || lastHyphen {
				continue
			}
			builder.WriteRune('-')
			lastHyphen = true
		}
	}

	result := strings.Trim(builder.String(), "-")
	if len(result) > 63 {
		result = result[:63]
		result = strings.Trim(result, "-")
	}
	return result
}

func loadConfig(callerDir string, opts options) (config, map[string]configstore.EnvVarValue, error) {
	workDirEnv := strings.TrimSpace(os.Getenv("LEASH_WORK_DIR"))
	var (
		workDir       string
		workDirIsTemp bool
	)
	if workDirEnv != "" {
		workDir = workDirEnv
	} else {
		tempDir, err := createTempWorkDir(callerDir)
		if err != nil {
			return config{}, nil, fmt.Errorf("create work dir: %w", err)
		}
		workDir = tempDir
		workDirIsTemp = true
	}
	cleanupTemp := workDirIsTemp
	defer func() {
		if cleanupTemp && workDir != "" {
			_ = os.RemoveAll(workDir)
		}
	}()

	defaultTarget, defaultLeash := defaultContainerBaseNames(callerDir)
	targetBase := envOrDefault("TARGET_CONTAINER", defaultTarget)
	leashBase := envOrDefault("LEASH_CONTAINER", defaultLeash)

	cfg := config{
		callerDir:           callerDir,
		hostOS:              runtime.GOOS,
		workDir:             workDir,
		workDirIsTemp:       workDirIsTemp,
		targetImage:         defaultTargetImage,
		leashImage:          defaultLeashImage,
		targetImageSource:   imageSourceDefault,
		leashImageSource:    imageSourceDefault,
		targetContainer:     targetBase,
		leashContainer:      leashBase,
		targetContainerBase: targetBase,
		leashContainerBase:  leashBase,
		proxyPort:           envOrDefault("LEASH_PROXY_PORT", defaultProxyPort),
		extraArgs:           os.Getenv("LEASH_EXTRA_ARGS"),
		cgroupPathOverride:  strings.TrimSpace(os.Getenv("LEASH_CGROUP_PATH")),
	}

	// --container-name forces an exact target container name (no sanitization,
	// no collision suffix) so orchestrators can address the agent container
	// deterministically. Flag wins over TARGET_CONTAINER/LEASH_CONTAINER. The
	// leash container is named "<name>-leash", mirroring the default convention,
	// so the whole pair stays deterministic. assignContainerNames skips its
	// suffix munging when this is set.
	if name := strings.TrimSpace(opts.containerName); name != "" {
		cfg.targetContainer = name
		cfg.targetContainerBase = name
		cfg.leashContainer = name + "-leash"
		cfg.leashContainerBase = name + "-leash"
	}

	cfg.logDir = envOrDefault("LEASH_LOG_DIR", filepath.Join(workDir, "log"))
	cfg.cfgDir = envOrDefault("LEASH_CFG_DIR", filepath.Join(workDir, "cfg"))
	cfg.workspaceDir = envOrDefault("LEASH_WORKSPACE_DIR", filepath.Join(workDir, "workspace"))

	if share := strings.TrimSpace(os.Getenv("LEASH_SHARE_DIR")); share != "" {
		cfg.shareDir = share
		cfg.shareDirFromEnv = true
	}

	cfg.privateDir = filepath.Join(workDir, "private")

	envPolicy := strings.TrimSpace(os.Getenv("LEASH_POLICY_FILE"))
	// Do not default to docs/example.cedar anymore. If LEASH_POLICY_FILE is
	// unset, we allow the runtime to generate a permissive policy from Cedar.
	if envPolicy != "" {
		resolvedPolicy, err := resolvePolicyPath(callerDir, envPolicy)
		if err != nil {
			return config{}, nil, err
		}
		cfg.policyPath = resolvedPolicy
		cfg.policyOverride = true
	} else {
		cfg.policyPath = ""
		cfg.policyOverride = false
	}

	cfgData, err := configstore.LoadWithOverlay(callerDir)
	if err != nil {
		return config{}, nil, fmt.Errorf("load leash config: %w", err)
	}

	resolvedEnv, err := cfgData.ResolveEnvVars(callerDir)
	if err != nil {
		return config{}, nil, fmt.Errorf("resolve config env vars: %w", err)
	}
	if resolvedEnv == nil {
		resolvedEnv = make(map[string]configstore.EnvVarValue)
	}

	targetFromConfig := ""
	if image, _, imgErr := cfgData.GetTargetImage(callerDir); imgErr == nil && strings.TrimSpace(image) != "" {
		targetFromConfig = strings.TrimSpace(image)
	}

	if targetFromConfig != "" {
		cfg.targetImage = targetFromConfig
		cfg.targetImageSource = imageSourceConfig
		cfg.targetImageDevFile = ""
	}

	envTarget := strings.TrimSpace(os.Getenv("LEASH_TARGET_IMAGE"))
	if envTarget == "" {
		envTarget = strings.TrimSpace(os.Getenv("TARGET_IMAGE"))
	}
	if envTarget != "" {
		cfg.targetImage = envTarget
		cfg.targetImageSource = imageSourceEnv
		cfg.targetImageDevFile = ""
	}

	if trimmed := strings.TrimSpace(opts.targetImage); trimmed != "" {
		cfg.targetImage = trimmed
		cfg.targetImageSource = imageSourceFlag
		cfg.targetImageDevFile = ""
	}

	leashImage, leashSource, leashDevFile, err := resolveManagerImage(callerDir, opts.leashImage)
	if err != nil {
		return config{}, nil, err
	}
	cfg.leashImage, cfg.leashImageSource, cfg.leashImageDevFile = leashImage, leashSource, leashDevFile

	if cfg.targetImageSource == imageSourceDefault {
		targetID, targetPath, err := readDevImageID(callerDir, devDockerCoderFile)
		if err != nil {
			return config{}, nil, err
		}
		if targetID != "" {
			cfg.targetImage = targetID
			cfg.targetImageSource = imageSourceDevFile
			cfg.targetImageDevFile = targetPath
		}
	}

	if opts.policyOverride != "" {
		customPolicy, err := resolvePolicyPath(callerDir, opts.policyOverride)
		if err != nil {
			return config{}, nil, err
		}
		cfg.policyPath = customPolicy
		cfg.policyOverride = true
	}

	timeout := defaultBootstrapTimeout
	if raw := strings.TrimSpace(os.Getenv("LEASH_BOOTSTRAP_TIMEOUT")); raw != "" {
		parsed, err := parseTimeout(raw)
		if err != nil {
			return config{}, nil, fmt.Errorf("parse LEASH_BOOTSTRAP_TIMEOUT: %w", err)
		}
		if parsed <= 0 {
			return config{}, nil, fmt.Errorf("LEASH_BOOTSTRAP_TIMEOUT must be positive")
		}
		timeout = parsed
	}
	cfg.bootstrapTimeout = timeout

	listenCfg := listen.Default()
	listenExplicit := false
	if opts.listenSet {
		parsed, err := listen.Parse(opts.listen)
		if err != nil {
			return config{}, nil, fmt.Errorf("parse listen flag: %w", err)
		}
		listenCfg = parsed
		listenExplicit = true
	} else if raw, ok := os.LookupEnv("LEASH_LISTEN"); ok {
		parsed, err := listen.Parse(raw)
		if err != nil {
			return config{}, nil, fmt.Errorf("parse LEASH_LISTEN: %w", err)
		}
		listenCfg = parsed
		listenExplicit = true
	}
	cfg.listenCfg = listenCfg
	cfg.listenExplicit = listenExplicit

	// Docker network for the target (agent) container. The leash container joins
	// the target's network namespace via `--network container:<target>`, so it
	// follows the target onto whatever network this selects and traffic
	// interception is unaffected. Flag takes precedence over LEASH_NETWORK.
	cfg.dockerNetwork = strings.TrimSpace(os.Getenv("LEASH_NETWORK"))
	if trimmed := strings.TrimSpace(opts.network); trimmed != "" {
		cfg.dockerNetwork = trimmed
	}

	// Container runtime (docker by default). Flag wins over LEASH_RUNTIME; the
	// value is validated when the Runtime is constructed in execute().
	cfg.runtime = strings.TrimSpace(os.Getenv("LEASH_RUNTIME"))
	if trimmed := strings.TrimSpace(opts.runtime); trimmed != "" {
		cfg.runtime = trimmed
	}
	// DOWNSTREAM: default to the platform-native backend (see
	// runtime_default_native.go); the native preflight surfaces viability and
	// never silently falls back to docker. Docker/podman are opt-in via --runtime.
	if cfg.runtime == "" {
		cfg.runtime = defaultRuntimeName()
	}
	if len(opts.pinNetworkHosts) > 0 && (runtime.GOOS != "linux" || cfg.runtime != "docker") {
		return cfg, nil, errors.New("--pin-network-host requires Linux Docker; other runtimes are unsupported")
	}

	// SELinux handling of the agent container's user-owned mounts (#175).
	// Flag wins over LEASH_SELINUX; validated here so a typo fails early.
	selinuxRaw := strings.TrimSpace(os.Getenv("LEASH_SELINUX"))
	if trimmed := strings.TrimSpace(opts.selinuxMode); trimmed != "" {
		selinuxRaw = trimmed
	}
	selinuxMode, err := parseSELinuxMode(selinuxRaw)
	if err != nil {
		return config{}, nil, err
	}
	cfg.selinuxMode = selinuxMode

	if err := validatePostureOverrides(opts.envVars); err != nil {
		return cfg, nil, err
	}

	// Container governed-command shell mode: non-login by default so the image's
	// ENV PATH survives; --login-shell / LEASH_LOGIN_SHELL opt back in. Native
	// ignores this and always uses a login shell.
	cfg.loginShell = opts.loginShell || envTruthy("LEASH_LOGIN_SHELL")

	// Explicit native drop-user. Falls back to $SUDO_USER at spawn time (see
	// workloadUser); a native root run with neither is refused in Preflight so the
	// workload never runs as root by accident.
	cfg.dropUser = strings.TrimSpace(opts.dropUser)

	// Target-container resource limits: flag > env > config ([leash.resources],
	// .leash.toml over the global file). Validated here so garbage fails before
	// anything is provisioned. The native runtime has no target container, so
	// limits are refused there rather than silently ignored.
	resources, err := resolveResourceLimits(opts, cfgData.Resources)
	if err != nil {
		return config{}, nil, err
	}
	if resources.any() && cfg.runtime == nativeRuntimeName {
		return config{}, nil, errors.New("resource limits (--cpus/--memory/--pids-limit/--shm-size, LEASH_CPUS/LEASH_MEMORY/LEASH_PIDS_LIMIT/LEASH_SHM_SIZE, [leash.resources]) apply to the target container only and are not supported by the native runtime; use --runtime docker or podman, or remove the limits")
	}
	cfg.resources = resources

	cleanupTemp = false
	return cfg, resolvedEnv, nil
}

// resolveManagerImage selects the manager image exactly as a container run
// does: --leash-image, then LEASH_IMAGE, then the dev image-id file in the
// caller's directory, then the embedded default. `leash manager inspect` uses
// the same function so it reports the image a run would start.
func resolveManagerImage(callerDir, flagImage string) (image, source, devFile string, err error) {
	if trimmed := strings.TrimSpace(flagImage); trimmed != "" {
		return trimmed, imageSourceFlag, "", nil
	}
	if envLeash := strings.TrimSpace(os.Getenv("LEASH_IMAGE")); envLeash != "" {
		return envLeash, imageSourceEnv, "", nil
	}
	leashID, leashPath, err := readDevImageID(callerDir, devDockerLeashFile)
	if err != nil {
		return "", "", "", err
	}
	if leashID != "" {
		return leashID, imageSourceDevFile, leashPath, nil
	}
	return defaultLeashImage, imageSourceDefault, "", nil
}

func readDevImageID(baseDir, filename string) (string, string, error) {
	path := filepath.Join(baseDir, filename)
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", path, nil
		}
		return "", path, fmt.Errorf("read dev image id file %s: %w", path, err)
	}
	id := strings.TrimSpace(string(data))
	if id == "" {
		return "", path, fmt.Errorf("dev image id file %s is empty", path)
	}
	return id, path, nil
}

func envOrDefault(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}

func envTruthy(key string) bool {
	v := strings.TrimSpace(os.Getenv(key))
	return v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "yes")
}

func resolvePolicyPath(base, candidate string) (string, error) {
	path := strings.TrimSpace(candidate)
	if path == "" {
		return "", errors.New("policy path must not be empty")
	}
	switch {
	case path == "~":
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		path = home
	case strings.HasPrefix(path, "~/"):
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		path = filepath.Join(home, path[2:])
	case !filepath.IsAbs(path):
		path = filepath.Join(base, path)
	}
	return filepath.Clean(path), nil
}

func parseTimeout(raw string) (time.Duration, error) {
	if raw == "" {
		return 0, errors.New("timeout string must not be empty")
	}
	if d, err := time.ParseDuration(raw); err == nil {
		return d, nil
	}
	seconds, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q", raw)
	}
	return time.Duration(seconds) * time.Second, nil
}

func ensureCommand(name string) error {
	if _, err := exec.LookPath(name); err != nil {
		return fmt.Errorf("required command %q not found in PATH", name)
	}
	return nil
}

func (r *runner) debugf(format string, args ...interface{}) {
	if r.verbose {
		r.logger.Printf(format, args...)
	}
}

// diagnosticWriter owns every runner lifecycle message. Human runs retain the
// historical stdout destination; machine mode reserves stdout exclusively for
// the governed workload and moves diagnostics to stderr.
func (r *runner) diagnosticWriter() io.Writer {
	if r.diagnostics != nil {
		return r.diagnostics
	}
	if r.opts.machineOutput {
		return os.Stderr
	}
	return os.Stdout
}

func (r *runner) diagnosticf(format string, args ...interface{}) {
	fmt.Fprintf(r.diagnosticWriter(), format, args...)
}

func (r *runner) diagnosticln(args ...interface{}) {
	fmt.Fprintln(r.diagnosticWriter(), args...)
}

func (r *runner) logDevImageSelections() {
	r.logDevImage("target", r.cfg.targetImageSource, r.cfg.targetImageDevFile, r.cfg.targetImage)
	r.logDevImage("leash", r.cfg.leashImageSource, r.cfg.leashImageDevFile, r.cfg.leashImage)
}

func (r *runner) logDevImage(kind, source, sourcePath, image string) {
	if source != imageSourceDevFile {
		return
	}
	displayPath := sourcePath
	if rel, err := filepath.Rel(r.cfg.callerDir, sourcePath); err == nil && rel != "" {
		displayPath = rel
	}
	if displayPath == "" {
		displayPath = "<dev override>"
	}
	r.logger.Printf("using %s image override from %s: %s", kind, displayPath, image)
}

// runDocker executes `docker …` commands, suppressing stdout unless the user
// requested verbose mode. This keeps automated `docker run -d …` invocations
// from dumping container IDs into normal CLI output while still surfacing raw
// output when `--verbose` is set.
func (r *runner) runDocker(ctx context.Context, args ...string) error {
	if r.verbose {
		return r.rt().Run(ctx, args...)
	}
	_, err := r.rt().Output(ctx, args...)
	return err
}

// rt returns the configured container runtime, defaulting to docker so runners
// constructed directly (e.g. in tests) work without explicit wiring.
func (r *runner) rt() Runtime {
	rt := r.runtime
	if r.runtime == nil {
		rt = cliRuntime{bin: defaultRuntime}
	}
	stdout := r.diagnosticWriter()
	stderr := io.Writer(os.Stderr)
	if r.opts.machineOutput {
		stderr = stdout
	}
	return withRuntimeWriters(rt, stdout, stderr)
}

func (r *runner) startContainers(ctx context.Context) error {
	r.initLifecycleTelemetry()
	// A policy that cannot load must stop the run before anything is
	// provisioned, under every runtime and posture (issue #162). The staged
	// copy is checked again after syncPolicyFile.
	if err := r.validateSourcePolicy(); err != nil {
		return err
	}
	if err := r.launcher().Preflight(); err != nil {
		return err
	}
	if err := r.preflightHostKernel(); err != nil {
		return err
	}
	if err := r.preflightRootless(ctx); err != nil {
		return err
	}
	if !r.usingNativeRuntime() {
		// Containers of runs whose leash was killed (#201).
		reapStaleContainersOnStart(r, ctx)
	}

	r.logDevImageSelections()

	if err := r.assignContainerNames(ctx); err != nil {
		return err
	}

	if err := r.launcher().EnsureNotRunning(ctx); err != nil {
		return err
	}

	if err := r.allocateListenPort(ctx); err != nil {
		return err
	}

	if err := r.expandPublishAll(ctx); err != nil {
		return err
	}
	if err := r.allocatePublishPorts(ctx); err != nil {
		return err
	}

	if err := r.launcher().PullImages(ctx); err != nil {
		return err
	}

	if err := os.MkdirAll(r.cfg.workDir, 0o755); err != nil {
		return fmt.Errorf("create work dir: %w", err)
	}
	if err := r.ensureShareDir(); err != nil {
		return err
	}
	if err := r.ensurePrivateDir(); err != nil {
		return err
	}
	bootstrapMarker := filepath.Join(r.cfg.shareDir, entrypoint.BootstrapReadyFileName)
	if err := os.Remove(bootstrapMarker); err == nil {
		r.debugf("removed stale bootstrap marker at %s", bootstrapMarker)
	}
	if err := clearStaleEnforcementMarker(r.cfg.shareDir); err != nil {
		return err
	}
	// The CA certificate (share dir) and key (private dir) must share one
	// lifetime: a reused LEASH_SHARE_DIR would otherwise hand leashd the
	// previous run's certificate without its key (#165).
	if removed, err := reconcileCAState(r.cfg.shareDir, r.cfg.privateDir); err != nil {
		return err
	} else if len(removed) > 0 {
		r.debugf("removed stale CA state (leashd generates a fresh pair): %s", strings.Join(removed, ", "))
	}
	if err := os.MkdirAll(r.cfg.logDir, 0o755); err != nil {
		return fmt.Errorf("create log dir: %w", err)
	}
	if err := os.MkdirAll(r.cfg.cfgDir, 0o755); err != nil {
		return fmt.Errorf("create cfg dir: %w", err)
	}
	if err := os.MkdirAll(r.cfg.workspaceDir, 0o755); err != nil {
		return fmt.Errorf("create workspace dir: %w", err)
	}

	if err := r.syncPolicyFile(); err != nil {
		return err
	}
	if err := r.validateStagedPolicy(); err != nil {
		return err
	}

	if err := entrypoint.InflateBinaries(r.cfg.shareDir); err != nil {
		return fmt.Errorf("prepare leash-entry binaries: %w", err)
	}

	stopSignal, err := r.launcher().StopSignal(ctx)
	if err != nil {
		return err
	}

	cgroupPath, err := r.launcher().Provision(ctx, stopSignal)
	if err != nil {
		return r.finishLifecycle(ctx, 0, err)
	}
	r.cgroupPath = cgroupPath

	if err := r.launcher().StartEnforcement(ctx, cgroupPath); err != nil {
		return r.finishLifecycle(ctx, 0, err)
	}

	if err := r.launcher().WaitReady(ctx); err != nil {
		return r.finishLifecycle(ctx, 0, err)
	}

	if err := r.launcher().InstallPromptAssets(ctx); err != nil {
		r.diagnosticf("Warning: failed to install leash prompt: %v\n", err)
		if r.logger != nil && !r.opts.machineOutput {
			r.logger.Printf("Warning: failed to install leash prompt: %v", err)
		}
	}

	if err := r.startApplePortRelays(ctx); err != nil {
		return r.finishLifecycle(ctx, 0, err)
	}

	if r.cfg.listenCfg.Disable {
		r.diagnosticln()
	} else {
		url := r.launcher().ControlUIURL(r.cfg.listenCfg)
		appleURL, err := r.startAppleUIRelay(ctx)
		if err != nil {
			return r.finishLifecycle(ctx, 0, err)
		}
		if appleURL != "" {
			url = appleURL // the Mac opens it (--runtime apple)
		}
		r.diagnosticf("\nLeash UI (Control UI): %s\n", url)
		if r.opts.openUI && appleURL == "" {
			if err := listen.OpenURL(url); err != nil {
				r.logger.Printf("Failed to open Control UI in browser: %v", err)
			}
		}
	}
	if r.usingNativeRuntime() {
		// No containers: leashd logs to a file, and the workload is this
		// process's child (Ctrl-C stops it).
		r.diagnosticf("Leash logs: %s\n\n", nativeLauncher{r: r}.leashdLogPath())
	} else {
		engine := r.rt().Name()
		r.diagnosticf("Target logs: %s logs -f %s\n", engine, r.cfg.targetContainer)
		r.diagnosticf("Leash logs: %s logs -f %s\n", engine, r.cfg.leashContainer)
		r.diagnosticf("Stop everything with: %s rm -f %s %s\n\n", engine, r.cfg.targetContainer, r.cfg.leashContainer)
	}

	runCmd := shellQuote(r.opts.command)

	shellBin, err := r.launcher().DetectShell(ctx)
	if err != nil {
		return r.finishLifecycle(ctx, 0, err)
	}

	if r.opts.noInteractive {
		reason := "--no-interactive"
		if r.opts.machineOutput {
			reason = "--machine-output"
		}
		r.diagnosticf("Running non-interactive command (%s): %s\n", reason, runCmd)
		exitCode, err := r.execNonInteractive(ctx, shellBin, runCmd)
		return r.finishLifecycle(ctx, exitCode, err)
	}

	if !isTerminal(os.Stdin) || !isTerminal(os.Stdout) {
		exitCode, err := r.execNonInteractive(ctx, shellBin, runCmd)
		return r.finishLifecycle(ctx, exitCode, err)
	}

	if err := r.launcher().Precheck(ctx, shellBin, runCmd); err != nil {
		return r.finishInteractivePrecheckFailure(ctx, err)
	}

	exitCode, err := r.execInteractive(ctx, shellBin, runCmd)
	return r.finishInteractiveSession(ctx, exitCode, err)
}

func (r *runner) finishInteractiveSession(ctx context.Context, exitCode int, err error) error {
	if err != nil && ctx.Err() == nil {
		r.keepContainers = true
		return r.finishLifecycle(ctx, exitCode, err)
	}

	r.diagnosticf("Interactive session exited (code=%d). Stopping containers...\n", exitCode)
	return r.finishLifecycle(ctx, exitCode, err)
}

func (r *runner) assignContainerNames(ctx context.Context) error {
	baseTarget := r.cfg.targetContainerBase
	if strings.TrimSpace(baseTarget) == "" {
		baseTarget = r.cfg.targetContainer
	}
	baseLeash := r.cfg.leashContainerBase
	if strings.TrimSpace(baseLeash) == "" {
		baseLeash = r.cfg.leashContainer
	}
	return r.launcher().AssignNames(ctx, baseTarget, baseLeash)
}

func (r *runner) assignContainerNamesContainer(ctx context.Context, baseTarget, baseLeash string) error {
	ctx, cancel := context.WithTimeout(ctx, defaultBootstrapTimeout)
	defer cancel()
	// An explicit --container-name must be honored verbatim: no suffix munging.
	// Renaming silently would defeat the point (orchestrators address the agent
	// by this exact name), so fail clearly if the name is already taken.
	if strings.TrimSpace(r.opts.containerName) != "" {
		targetExists, err := r.containerExists(ctx, baseTarget)
		if err != nil {
			return err
		}
		leashExists, err := r.containerExists(ctx, baseLeash)
		if err != nil {
			return err
		}
		if targetExists || leashExists {
			return fmt.Errorf("container name %q (or %q) already in use; remove the existing container or choose a different --container-name", baseTarget, baseLeash)
		}
		r.cfg.targetContainer = baseTarget
		r.cfg.leashContainer = baseLeash
		return nil
	}

	const maxAttempts = 1000
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		targetCandidate := containerNameWithSuffix(baseTarget, attempt)
		leashCandidate := containerNameWithSuffix(baseLeash, attempt)

		targetExists, err := r.containerExists(ctx, targetCandidate)
		if err != nil {
			return err
		}
		leashExists, err := r.containerExists(ctx, leashCandidate)
		if err != nil {
			return err
		}

		if targetExists || leashExists {
			continue
		}

		if attempt > 0 && r.logger != nil {
			r.logger.Printf("Container names %s/%s already in use; selected %s/%s instead.", baseTarget, baseLeash, targetCandidate, leashCandidate)
		}

		r.cfg.targetContainer = targetCandidate
		r.cfg.leashContainer = leashCandidate
		return nil
	}

	return fmt.Errorf("unable to determine unique container names based on %q and %q", baseTarget, baseLeash)
}

func containerNameWithSuffix(base string, attempt int) string {
	if attempt == 0 || strings.TrimSpace(base) == "" {
		return base
	}
	const leashSuffix = "-leash"
	if strings.HasSuffix(base, leashSuffix) {
		prefix := strings.TrimSuffix(base, leashSuffix)
		return fmt.Sprintf("%s%d%s", prefix, attempt, leashSuffix)
	}
	return fmt.Sprintf("%s%d", base, attempt)
}

func (r *runner) allocateListenPort(ctx context.Context) error {
	if r.cfg.listenCfg.Disable {
		return nil
	}

	if r.cfg.listenExplicit {
		if err := r.ensurePortFree(ctx, r.cfg.listenCfg.Port); err != nil {
			var inUse *portInUseError
			if errors.As(err, &inUse) {
				return fmt.Errorf("listen port %s is already in use; specify a different value with --listen", inUse.port)
			}
			return err
		}
		return nil
	}

	port := r.cfg.listenCfg.Port
	for attempts := 0; attempts < 1000; attempts++ {
		if err := r.ensurePortFree(ctx, port); err != nil {
			var inUse *portInUseError
			if errors.As(err, &inUse) {
				next, err := incrementPort(port)
				if err != nil {
					return err
				}
				r.debugf("Port %s is unavailable; retrying with %s.", port, next)
				port = next
				continue
			}
			return err
		}

		r.cfg.listenCfg.Port = port
		return nil
	}

	return fmt.Errorf("failed to locate an available listen port starting at %s", r.cfg.listenCfg.Port)
}

func incrementPort(raw string) (string, error) {
	value, err := strconv.Atoi(raw)
	if err != nil {
		return "", fmt.Errorf("increment listen port %q: %w", raw, err)
	}
	value++
	if value > 65535 {
		return "", fmt.Errorf("no available ports after %s", raw)
	}
	return strconv.Itoa(value), nil
}

type portInUseError struct {
	port string
}

func (e *portInUseError) Error() string {
	return fmt.Sprintf("port %s is already in use", e.port)
}

func (r *runner) handleListenPortRetry(ctx context.Context, originalErr error) (bool, error) {
	const maxLaunchRetries = 100

	if r.cfg.listenCfg.Disable || r.cfg.listenExplicit {
		return false, nil
	}
	if !isPortConflictError(originalErr) {
		return false, nil
	}
	if err := r.bumpListenPort(ctx, maxLaunchRetries); err != nil {
		return false, err
	}
	if r.logger != nil {
		r.logger.Printf("Retrying with listen port %s after conflict.", r.cfg.listenCfg.Port)
	}
	return true, nil
}

func (r *runner) bumpListenPort(ctx context.Context, maxAttempts int) error {
	// Probe using Docker's view to avoid holding the port, then retry container launch with the first free slot observed.
	current := r.cfg.listenCfg.Port
	for attempts := 0; attempts < maxAttempts; attempts++ {
		next, err := incrementPort(current)
		if err != nil {
			return err
		}
		if err := r.ensurePortFree(ctx, next); err != nil {
			var inUse *portInUseError
			if errors.As(err, &inUse) {
				current = next
				continue
			}
			return err
		}
		r.cfg.listenCfg.Port = next
		return nil
	}
	return fmt.Errorf("failed to locate an available port after conflict starting at %s", current)
}

func isPortConflictError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "port is already allocated"):
		return true
	case strings.Contains(msg, "bind: address already in use"):
		return true
	case strings.Contains(msg, "address already in use"):
		return true
	case strings.Contains(msg, "port is already in use"):
		return true
	default:
		return false
	}
}

// Additional helper methods will be defined below.

func (r *runner) ensureNotRunningContainer(ctx context.Context) error {
	for _, name := range []string{r.cfg.targetContainer, r.cfg.leashContainer} {
		exists, err := r.containerExists(ctx, name)
		if err != nil {
			return err
		}
		if exists {
			return fmt.Errorf("container name %q already in use; choose a different name", name)
		}
	}
	return nil
}

func (r *runner) ensureShareDir() error {
	if r.cfg.shareDirFromEnv {
		path := strings.TrimSpace(r.cfg.shareDir)
		if path == "" {
			return errors.New("share dir path must not be empty")
		}
		clean := filepath.Clean(path)
		if err := os.MkdirAll(clean, 0o755); err != nil {
			return fmt.Errorf("create share dir: %w", err)
		}
		info, err := os.Stat(clean)
		if err != nil {
			return fmt.Errorf("stat share dir: %w", err)
		}
		if !info.IsDir() {
			return fmt.Errorf("share dir path %s exists but is not a directory", clean)
		}
		if err := os.Chmod(clean, 0o755); err != nil {
			return fmt.Errorf("set share dir permissions: %w", err)
		}
		r.cfg.shareDir = clean
		r.shareDirCreated = false
		return nil
	}
	dir, err := os.MkdirTemp(r.cfg.workDir, "leash-")
	if err != nil {
		return fmt.Errorf("create share dir: %w", err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		return fmt.Errorf("set share dir permissions: %w", err)
	}
	r.cfg.shareDir = dir
	r.shareDirCreated = true
	return nil
}

func (r *runner) ensurePrivateDir() error {
	path := strings.TrimSpace(r.cfg.privateDir)
	if path == "" {
		return errors.New("private dir path must not be empty")
	}
	clean := filepath.Clean(path)
	info, err := os.Stat(clean)
	switch {
	case err == nil:
		if !info.IsDir() {
			return fmt.Errorf("private dir path %s exists but is not a directory", clean)
		}
		perm := info.Mode().Perm()
		if perm != 0o700 {
			if err := os.Chmod(clean, 0o700); err != nil {
				return fmt.Errorf("set private dir permissions: %w", err)
			}
			r.logPrivateDirEvent("runner.private-dir.permissions.adjust", map[string]string{
				"path":     clean,
				"previous": fmt.Sprintf("%04o", perm),
				"new":      "0700",
				"source":   "existing",
			})
		}
		r.cfg.privateDir = clean
		r.cfg.privateDirCreated = false
		r.logPrivateDirEvent("runner.private-dir.ready", map[string]string{
			"path":   clean,
			"mode":   "0700",
			"source": "existing",
		})
		return nil
	case os.IsNotExist(err):
		if err := os.MkdirAll(clean, 0o700); err != nil {
			return fmt.Errorf("create private dir: %w", err)
		}
		if err := os.Chmod(clean, 0o700); err != nil {
			return fmt.Errorf("set private dir permissions: %w", err)
		}
		r.cfg.privateDir = clean
		r.cfg.privateDirCreated = true
		r.logPrivateDirEvent("runner.private-dir.ready", map[string]string{
			"path":   clean,
			"mode":   "0700",
			"source": "created",
		})
		return nil
	default:
		return fmt.Errorf("check private dir: %w", err)
	}
}

func (r *runner) syncPolicyFile() error {
	// When no policy path is configured, skip copying; the runtime will
	// bootstrap a permissive Cedar policy.
	if strings.TrimSpace(r.cfg.policyPath) == "" {
		return nil
	}
	source := r.cfg.policyPath
	dest := filepath.Join(r.cfg.cfgDir, "leash.cedar")

	data, err := os.ReadFile(source)
	if err != nil {
		if r.cfg.policyOverride {
			return fmt.Errorf("Cedar policy file not found: %w", err)
		}
		r.logger.Printf("Warning: missing Cedar policy file at %s\n", source)
		return nil
	}

	if existing, err := os.ReadFile(dest); err == nil {
		if bytes.Equal(data, existing) {
			return nil
		}
	}

	if err := os.WriteFile(dest, data, 0o644); err != nil {
		return fmt.Errorf("copy Cedar policy: %w", err)
	}
	r.diagnosticf("Updated Cedar policy from %s\n", source)
	return nil
}

func (r *runner) imageDefaultCommand(ctx context.Context) ([]string, error) {
	entryJSON, err := r.rt().Output(ctx, "inspect", "--format", "{{json .Config.Entrypoint}}", r.cfg.targetImage)
	if err != nil {
		return nil, err
	}
	cmdJSON, err := r.rt().Output(ctx, "inspect", "--format", "{{json .Config.Cmd}}", r.cfg.targetImage)
	if err != nil {
		return nil, err
	}

	entryJSON = strings.TrimSpace(entryJSON)
	cmdJSON = strings.TrimSpace(cmdJSON)

	var entry, cmd []string
	if entryJSON != "" && entryJSON != "null" {
		if err := json.Unmarshal([]byte(entryJSON), &entry); err != nil {
			return nil, fmt.Errorf("parse entrypoint: %w", err)
		}
	}
	if cmdJSON != "" && cmdJSON != "null" {
		if err := json.Unmarshal([]byte(cmdJSON), &cmd); err != nil {
			return nil, fmt.Errorf("parse command: %w", err)
		}
	}

	return append(entry, cmd...), nil
}

func (r *runner) captureTargetContainerUser(ctx context.Context) error {
	out, err := r.rt().Output(ctx, "image", "inspect", "--format", "{{json .Config.User}}", r.cfg.targetImage)
	if err != nil {
		return fmt.Errorf("query target image user: %w", err)
	}

	var user *string
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &user); err != nil {
		return fmt.Errorf("parse target image user: %w", err)
	}
	if user == nil {
		return errors.New("parse target image user: expected JSON string, got null")
	}
	if err := validateContainerUser(*user); err != nil {
		return fmt.Errorf("invalid target image user %q: %w", *user, err)
	}
	r.targetContainerUser = *user
	return nil
}

// validateContainerUser accepts Docker's user, uid, user:group, and uid:gid
// forms as opaque runtime-owned syntax. The value is always passed as one argv
// element (never through a shell), so Docker or Podman remains the authority on
// whether a name resolves. NUL is the sole value Go cannot represent in an exec
// argv; reject it during capture so restoration fails closed with a clear error.
func validateContainerUser(user string) error {
	if strings.IndexByte(user, 0) >= 0 {
		return errors.New("NUL is not allowed")
	}
	return nil
}

func (r *runner) targetWorkloadUser() string {
	if r.targetContainerUser == "" {
		return "0"
	}
	return r.targetContainerUser
}

// sidecarUsernsArgs makes the podman leash container share the target's user
// namespace when the target has one of its own (#121); see
// launchLeashContainer. Podman reports the mode in HostConfig.UsernsMode: ""
// (or "host") when the container runs in the engine's own user namespace —
// rootful, or rootless podman's default — where the sidecar already is and
// cannot setns into it again (EINVAL); "private" for keep-id, auto, nomap and
// explicit mappings, which the sidecar must join.
func (r *runner) sidecarUsernsArgs(ctx context.Context) []string {
	if r.rt().Name() != "podman" {
		return nil
	}
	out, err := r.rt().Output(ctx, "inspect", "--format", "{{.HostConfig.UsernsMode}}", r.cfg.targetContainer)
	if err != nil {
		r.debugf("inspect target user namespace mode: %v; leaving the sidecar in the engine's user namespace", err)
		return nil
	}
	if !targetHasOwnUserns(out) {
		return nil
	}
	r.debugf("target %s runs in its own user namespace (%s, e.g. containers.conf userns=keep-id); the leash container joins it", r.cfg.targetContainer, strings.TrimSpace(out))
	return []string{"--userns", "container:" + r.cfg.targetContainer}
}

// targetHasOwnUserns interprets podman's HostConfig.UsernsMode.
func targetHasOwnUserns(mode string) bool {
	switch strings.TrimSpace(mode) {
	case "", "host", "<no value>":
		return false
	default:
		return true
	}
}

func (r *runner) targetWorkloadIsRoot() bool {
	user := r.targetWorkloadUser()
	if idx := strings.IndexByte(user, ':'); idx >= 0 {
		user = user[:idx]
	}
	return user == "0" || user == "root"
}

func (r *runner) validateIDMapVolumes() error {
	if len(r.opts.idmapVolumes) == 0 {
		return nil
	}
	if runtime.GOOS != "linux" {
		return errors.New("--idmap-volume requires a Linux host")
	}
	if r.rt().Name() != "docker" {
		return fmt.Errorf("--idmap-volume requires Docker; runtime %q is unsupported", r.rt().Name())
	}
	seen := make(map[string]string)
	for i := range r.opts.idmapVolumes {
		v := &r.opts.idmapVolumes[i]
		info, err := os.Lstat(v.host)
		if err != nil {
			return fmt.Errorf("inspect idmap volume source %q: %w", v.host, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("idmap volume source %q must not be a symlink", v.host)
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("read owner of idmap volume source %q", v.host)
		}
		if stat.Uid == 0 || stat.Gid == 0 {
			return fmt.Errorf("idmap volume source %q must have a non-root owner", v.host)
		}
		v.hostUID, v.hostGID = stat.Uid, stat.Gid
		for target, raw := range seen {
			if target == v.target || strings.HasPrefix(target, v.target+"/") || strings.HasPrefix(v.target, target+"/") {
				return fmt.Errorf("idmap volume target %q conflicts with %q", v.raw, raw)
			}
		}
		seen[v.target] = v.raw
	}
	for _, volume := range r.opts.volumes {
		if target := volumeContainerPath(volume); target != "" {
			if raw, ok := seen[filepath.Clean(target)]; ok {
				return fmt.Errorf("idmap volume %q conflicts with ordinary volume %q", raw, volume)
			}
		}
	}
	return nil
}

type resolvedTargetIdentity struct {
	UID  uint32 `json:"uid"`
	GID  uint32 `json:"gid"`
	Home string `json:"home"`
}

func (r *runner) prepareIDMapVolumes(ctx context.Context) error {
	if len(r.opts.idmapVolumes) == 0 {
		return nil
	}
	if r.targetWorkloadIsRoot() {
		return fmt.Errorf("--idmap-volume requires a configured non-root image user, got %q", r.targetWorkloadUser())
	}
	arch, err := r.detectImageArch(ctx)
	if err != nil {
		return err
	}
	helper := filepath.Join(leashPublicMount, fmt.Sprintf("leash-entry-linux-%s", arch))
	out, err := r.rt().Output(ctx, "exec", "--user", "0", r.cfg.targetContainer, helper, "--resolve-identity", r.targetWorkloadUser())
	if err != nil {
		return fmt.Errorf("resolve target image user %q: %w", r.targetWorkloadUser(), err)
	}
	var identity resolvedTargetIdentity
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &identity); err != nil {
		return fmt.Errorf("parse target image identity: %w", err)
	}
	if identity.UID == 0 || identity.GID == 0 || !filepath.IsAbs(identity.Home) {
		return fmt.Errorf("target image user %q resolved to unsafe identity uid=%d gid=%d home=%q", r.targetWorkloadUser(), identity.UID, identity.GID, identity.Home)
	}
	r.idmapSpecs = make([]idmap.Spec, 0, len(r.opts.idmapVolumes))
	for _, v := range r.opts.idmapVolumes {
		r.idmapSpecs = append(r.idmapSpecs, idmap.Spec{Target: v.target, HostUID: v.hostUID, HostGID: v.hostGID, ContainerUID: identity.UID, ContainerGID: identity.GID})
	}
	return nil
}

func (r *runner) getImageStopSignalContainer(ctx context.Context) (string, error) {
	out, err := r.rt().Output(ctx, "inspect", "--format", "{{.Config.StopSignal}}", r.cfg.targetImage)
	if err != nil {
		return "", fmt.Errorf("query stop signal: %w", err)
	}
	sig := strings.TrimSpace(out)
	if sig == "" || sig == "<no value>" {
		sig = "SIGTERM"
	}
	return sig, nil
}

func (r *runner) ensurePortFree(ctx context.Context, port string) error {
	if !r.launcher().PublishesPorts() {
		// This check only inspects container-published ports; native has none.
		return nil
	}
	out, err := r.rt().Output(ctx, "ps", "--format", "{{.Names}} {{.Ports}}")
	if err != nil {
		return fmt.Errorf("list docker ports: %w", err)
	}
	needle := fmt.Sprintf(":%s->", port)
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, needle) {
			return &portInUseError{port: port}
		}
	}
	return nil
}

// --- Port publishing helpers ---

type publishSpec struct {
	HostIP        string
	HostPort      string
	ContainerPort string
	Proto         string // "tcp" (default) or "udp"
	AutoHostPort  bool   // if true, choose HostPort based on availability
}

func parsePublishSpec(raw string) (publishSpec, error) {
	ps := publishSpec{Proto: "tcp"}
	s := strings.TrimSpace(raw)
	if s == "" {
		return ps, fmt.Errorf("empty publish spec")
	}
	// Protocol suffix
	if idx := strings.LastIndexByte(s, '/'); idx != -1 {
		proto := strings.ToLower(strings.TrimSpace(s[idx+1:]))
		s = strings.TrimSpace(s[:idx])
		if proto == "tcp" || proto == "udp" {
			ps.Proto = proto
		} else {
			return ps, fmt.Errorf("unknown protocol %q", proto)
		}
	}
	// Split by ':'
	parts := strings.Split(s, ":")
	switch len(parts) {
	case 1:
		// "3000" → container 3000, auto host port
		ps.ContainerPort = strings.TrimSpace(parts[0])
		if ps.ContainerPort == "" {
			return ps, fmt.Errorf("container port required")
		}
		ps.AutoHostPort = true
	case 2:
		// "HOST:CONTAINER" or ":CONTAINER"
		ps.HostPort = strings.TrimSpace(parts[0])
		ps.ContainerPort = strings.TrimSpace(parts[1])
		if ps.ContainerPort == "" {
			return ps, fmt.Errorf("container port required")
		}
		if ps.HostPort == "" {
			ps.AutoHostPort = true
		}
	case 3:
		ps.HostIP = strings.TrimSpace(parts[0])
		ps.HostPort = strings.TrimSpace(parts[1])
		ps.ContainerPort = strings.TrimSpace(parts[2])
		if ps.ContainerPort == "" {
			return ps, fmt.Errorf("container port required")
		}
		if ps.HostPort == "" {
			ps.AutoHostPort = true
		}
	default:
		return ps, fmt.Errorf("invalid publish format")
	}
	if err := validatePort(ps.ContainerPort); err != nil {
		return ps, err
	}
	if ps.HostPort != "" {
		if err := validatePort(ps.HostPort); err != nil {
			return ps, err
		}
	}
	if ps.HostIP == "" {
		ps.HostIP = "127.0.0.1"
	}
	return ps, nil
}

func validatePort(port string) error {
	value, err := strconv.Atoi(port)
	if err != nil {
		return fmt.Errorf("invalid port %q", port)
	}
	if value <= 0 || value > 65535 {
		return fmt.Errorf("invalid port %q", port)
	}
	return nil
}

func (ps publishSpec) toDockerArg() string {
	proto := ps.Proto
	if proto == "" {
		proto = "tcp"
	}
	return fmt.Sprintf("%s:%s:%s/%s", ps.HostIP, ps.HostPort, ps.ContainerPort, proto)
}

func (r *runner) allocatePublishPorts(ctx context.Context) error {
	for i := range r.opts.publishes {
		ps := &r.opts.publishes[i]
		// If host port is unspecified or auto, try container port first, then bump
		if ps.AutoHostPort || strings.TrimSpace(ps.HostPort) == "" {
			candidate := ps.ContainerPort
			var busyPorts []string
			for attempts := 0; attempts < 1000; attempts++ {
				if err := r.ensurePortFree(ctx, candidate); err != nil {
					var inUse *portInUseError
					if errors.As(err, &inUse) {
						busyPorts = append(busyPorts, candidate)
						next, err := incrementPort(candidate)
						if err != nil {
							return err
						}
						candidate = next
						continue
					}
					return err
				}
				ps.HostPort = candidate
				ps.AutoHostPort = false
				break
			}
			if ps.HostPort == "" {
				return fmt.Errorf("failed to locate an available port for container:%s", ps.ContainerPort)
			}
			if len(busyPorts) > 0 && ps.HostPort != "" && r.logger != nil {
				r.logger.Printf("%d ports were in-use; using %s for container:%s.", len(busyPorts), ps.HostPort, ps.ContainerPort)
			}
		} else {
			if err := r.ensurePortFree(ctx, ps.HostPort); err != nil {
				var inUse *portInUseError
				if errors.As(err, &inUse) {
					return fmt.Errorf("host port %s is already in use; choose a different host port or omit it to auto-pick", inUse.port)
				}
				return err
			}
		}
	}
	return nil
}

func (r *runner) expandPublishAll(ctx context.Context) error {
	if !r.opts.publishAll {
		return nil
	}
	if !r.launcher().PublishesPorts() {
		return fmt.Errorf("--publish-all is not supported without a container runtime (no container image ports)")
	}
	out, err := r.rt().Output(ctx, "inspect", "--format", "{{json .Config.ExposedPorts}}", r.cfg.targetImage)
	if err != nil {
		return fmt.Errorf("inspect exposed ports: %w", err)
	}
	raw := strings.TrimSpace(out)
	if raw == "" || raw == "null" || raw == "{}" {
		return nil
	}
	var exposed map[string]any
	if err := json.Unmarshal([]byte(raw), &exposed); err != nil {
		return fmt.Errorf("parse exposed ports: %w", err)
	}
	for key := range exposed {
		// key is like "3000/tcp" or "53/udp"
		proto := "tcp"
		port := key
		if idx := strings.LastIndexByte(key, '/'); idx != -1 {
			port = key[:idx]
			p := strings.ToLower(strings.TrimSpace(key[idx+1:]))
			if p == "udp" {
				proto = "udp"
			}
		}
		ps := publishSpec{
			HostIP:        "127.0.0.1",
			HostPort:      "",
			ContainerPort: strings.TrimSpace(port),
			Proto:         proto,
			AutoHostPort:  true,
		}
		r.opts.publishes = append(r.opts.publishes, ps)
	}
	return nil
}

func (r *runner) launchTargetContainer(ctx context.Context, stopSignal string) error {
	arch, err := r.detectImageArch(ctx)
	if err != nil {
		return err
	}
	entryName := fmt.Sprintf("leash-entry-linux-%s", arch)

	selinuxMode, err := r.selinuxTargetMode(ctx, r.userOwnedTargetMounts())
	if err != nil {
		return err
	}
	userMount := func(host, container, mode string) string {
		if selinuxMode == selinuxModeRelabel {
			mode = withSELinuxRelabelMode(mode)
		}
		if mode == "" {
			return fmt.Sprintf("%s:%s", host, container)
		}
		return fmt.Sprintf("%s:%s:%s", host, container, mode)
	}

	args := []string{
		"run", "--pull=missing", "-d",
		"--name", r.cfg.targetContainer,
		"--user", "0",
		"--entrypoint", filepath.Join(leashPublicMount, entryName),
		"--cgroupns", "host",
	}
	if selinuxMode == selinuxModeDisable {
		args = append(args, "--security-opt", "label=disable")
	}
	// Join the user-requested docker network (issue #69). The leash container
	// attaches to this container's netns, so it follows onto the same network.
	if net := r.cfg.dockerNetwork; net != "" {
		args = append(args, "--network", net)
	}
	if !r.cfg.listenCfg.Disable {
		if publish := r.cfg.listenCfg.DockerPublish(); publish != "" {
			args = append(args, "-p", publish)
		}
	}
	// Append requested port publishes
	for _, ps := range r.opts.publishes {
		args = append(args, "-p", ps.toDockerArg())
	}
	targetMounts := []string{leashPublicMount, r.cfg.callerDir}
	targetEnv := []string{
		fmt.Sprintf("LEASH_DIR=%s", leashPublicMount),
		fmt.Sprintf("LEASH_ENTRY_READY_FILE=%s/%s", leashPublicMount, entrypoint.ReadyFileName),
		fmt.Sprintf("LEASH_ENTRY_STOP_SIGNAL=%s", stopSignal),
		"LEASH_ENTRY_KILL_SIGNAL=SIGKILL",
		"NODE_OPTIONS=--use-openssl-ca",
	}
	args = append(args,
		"-v", r.internalBindMountSpec(r.cfg.shareDir, leashPublicMount, ""),
		"-v", userMount(r.cfg.callerDir, r.cfg.callerDir, ""),
		"-w", r.cfg.callerDir,
		"-e", fmt.Sprintf("LEASH_DIR=%s", leashPublicMount),
		"-e", fmt.Sprintf("LEASH_ENTRY_READY_FILE=%s/%s", leashPublicMount, entrypoint.ReadyFileName),
		"-e", fmt.Sprintf("LEASH_ENTRY_STOP_SIGNAL=%s", stopSignal),
		"-e", "LEASH_ENTRY_KILL_SIGNAL=SIGKILL",
		"-e", "NODE_OPTIONS=--use-openssl-ca",
	)
	for _, volume := range r.opts.idmapVolumes {
		// The caller directory is already bound above; do not add a duplicate
		// mount when it is the requested idmapped workspace.
		if volume.host == filepath.Clean(r.cfg.callerDir) && volume.target == filepath.Clean(r.cfg.callerDir) {
			targetMounts = append(targetMounts, volume.target)
			continue
		}
		spec := volume.host + ":" + volume.target
		if volume.mode != "" {
			spec += ":" + volume.mode
		}
		args = append(args, "-v", spec)
		targetMounts = append(targetMounts, volume.target)
	}
	for _, env := range r.opts.envVars {
		args = append(args, "-e", env)
		targetEnv = append(targetEnv, env)
	}
	if hash := strings.TrimSpace(r.workspaceHash); hash != "" {
		value := fmt.Sprintf("LEASH_WORKSPACE_HASH=%s", hash)
		args = append(args, "-e", value)
		targetEnv = append(targetEnv, value)
	}
	if session := strings.TrimSpace(r.sessionID); session != "" {
		value := fmt.Sprintf("LEASH_SESSION_ID=%s", session)
		args = append(args, "-e", value)
		targetEnv = append(targetEnv, value)
	}
	existingContainers := make(map[string]struct{})
	existingPairs := make(map[string]struct{})
	for _, volume := range r.opts.volumes {
		if host, container, ok := volumeHostContainer(volume); ok {
			key := volumePairKey(host, container)
			existingPairs[key] = struct{}{}
			existingContainers[container] = struct{}{}
			targetMounts = append(targetMounts, container)
			continue
		}
		if dest := volumeContainerPath(volume); dest != "" {
			existingContainers[dest] = struct{}{}
			targetMounts = append(targetMounts, dest)
		}
	}
	if r.mountState != nil {
		for _, mount := range r.mountState.mounts {
			host := filepath.Clean(mount.Host)
			container := filepath.Clean(mount.Container)
			key := volumePairKey(host, container)
			label := strings.TrimSpace(mount.Name)
			if label == "" {
				label = strings.TrimSpace(r.mountState.command)
			}

			if _, exists := existingPairs[key]; exists {
				r.logger.Printf("Mount %s -> %s already configured; skipping duplicate.", host, container)
				continue
			}
			if _, exists := existingContainers[container]; exists {
				r.logger.Printf("Mount %s -> %s already configured; skipping duplicate.", host, container)
				continue
			}

			info, err := os.Stat(host)
			if err != nil {
				if os.IsNotExist(err) {
					if label != "" {
						r.logger.Printf("Warning: mount %s requested but %s does not exist; skipping.", label, host)
					} else {
						r.logger.Printf("Warning: mount requested for %s but %s does not exist; skipping.", container, host)
					}
				} else {
					r.logger.Printf("Warning: failed to access %s: %v; skipping auto-mount.", host, err)
				}
				continue
			}
			switch mount.Kind {
			case configstore.MountKindDirectory:
				if !info.IsDir() {
					r.logger.Printf("Warning: expected %s to be a directory; skipping auto-mount.", host)
					continue
				}
			case configstore.MountKindFile:
				if info.IsDir() {
					r.logger.Printf("Warning: expected %s to be a file; skipping auto-mount.", host)
					continue
				}
			case configstore.MountKindUnknown:
				// No additional validation; defer to docker `-v` handling.
			}

			args = append(args, "-v", userMount(host, container, mount.Mode))
			existingPairs[key] = struct{}{}
			existingContainers[container] = struct{}{}
			targetMounts = append(targetMounts, container)
			if label != "" {
				r.logger.Printf("Auto-mounted %s (%s) -> %s (scope=%s)", host, label, container, mount.Scope)
			} else {
				r.logger.Printf("Auto-mounted %s -> %s (scope=%s)", host, container, mount.Scope)
			}
		}
	}
	for _, volume := range r.opts.volumes {
		args = append(args, "-v", volume)
		if dest := volumeContainerPath(volume); dest != "" {
			targetMounts = append(targetMounts, dest)
		}
	}
	// Bind each --inject-service plugin's socket dir into the container at the
	// identical path (so the in-container socket path == the host path the plugin
	// bound) and set the workload env var pointing at it. The plugins were already
	// spawned once by spawnInjectServicesContainer before the launch retry loop.
	args = append(args, r.injectedDockerArgs...)
	// Validated CPU/memory/pids limits for the governed workload (#116).
	args = append(args, r.cfg.resources.dockerArgs()...)
	for _, svc := range r.opts.injectServices {
		targetMounts = append(targetMounts, filepath.Dir(svc.socket))
		targetEnv = append(targetEnv, svc.env+"=unix:path="+svc.socket)
	}
	args = append(args, r.cfg.targetImage)
	r.logContainerConfig("target", targetMounts, targetEnv)
	if err := r.launchContainer(ctx, r.cfg.targetContainer, args...); err != nil {
		return err
	}
	// Print final port mappings
	for _, ps := range r.opts.publishes {
		if ps.Proto == "udp" {
			r.diagnosticf("Forwarded %s:%s -> container:%s (udp)\n", ps.HostIP, ps.HostPort, ps.ContainerPort)
		} else {
			host := ps.HostIP
			if host == "" {
				host = "127.0.0.1"
			}
			r.diagnosticf("Forwarded http://%s:%s -> container:%s (tcp)\n", host, ps.HostPort, ps.ContainerPort)
		}
	}
	return nil
}

func (r *runner) detectImageArch(ctx context.Context) (string, error) {
	out, err := r.rt().Output(ctx, "inspect", "--format", "{{.Architecture}}", r.cfg.targetImage)
	if err != nil {
		return "", fmt.Errorf("detect architecture: %w", err)
	}
	return normalizeArch(out)
}

func selinuxEnabled() bool {
	const enforcePath = "/sys/fs/selinux/enforce"
	data, err := os.ReadFile(enforcePath)
	if err != nil {
		return false
	}
	// Only canonical enforcing/permissive values indicate a usable SELinux mount.
	// Treat unknown content as disabled to avoid forcing relabel options on
	// hosts where detection is ambiguous.
	mode := strings.TrimSpace(string(data))
	return mode == "0" || mode == "1"
}

func withSELinuxRelabelMode(mode string) string {
	mode = strings.TrimSpace(mode)
	if mode == "" {
		return "z"
	}
	for _, option := range strings.Split(mode, ",") {
		trimmed := strings.TrimSpace(option)
		if strings.EqualFold(trimmed, "z") {
			return mode
		}
	}
	return mode + ",z"
}

func (r *runner) shouldRelabelInternalMounts() bool {
	if r.selinuxChecked {
		return r.selinuxRelabel
	}
	r.selinuxChecked = true
	if r.cfg.hostOS != "linux" {
		return false
	}
	if !selinuxEnabled() {
		return false
	}
	r.selinuxRelabel = true
	r.debugf("SELinux detected; applying :z to leash-managed bind mounts")
	return true
}

func (r *runner) shouldRelabelMountPath(host string) bool {
	if !r.shouldRelabelInternalMounts() {
		return false
	}
	workDir := filepath.Clean(strings.TrimSpace(r.cfg.workDir))
	if workDir == "" || workDir == "." {
		return false
	}
	host = filepath.Clean(strings.TrimSpace(host))
	return host == workDir || strings.HasPrefix(host, workDir+string(os.PathSeparator))
}

// userOwnedTargetMounts lists the caller-owned host paths the target container
// binds and leash itself chooses: the project directory and the existing
// auto-mounted agent config. Explicit -v volumes keep the caller's own flags.
func (r *runner) userOwnedTargetMounts() []string {
	paths := []string{r.cfg.callerDir}
	if r.mountState != nil {
		for _, mount := range r.mountState.mounts {
			host := filepath.Clean(mount.Host)
			if _, err := os.Stat(host); err == nil {
				paths = append(paths, host)
			}
		}
	}
	return paths
}

func (r *runner) internalBindMountSpec(host, container, mode string) string {
	mountMode := strings.TrimSpace(mode)
	if r.shouldRelabelMountPath(host) {
		mountMode = withSELinuxRelabelMode(mountMode)
	}
	if mountMode == "" {
		return fmt.Sprintf("%s:%s", host, container)
	}
	return fmt.Sprintf("%s:%s:%s", host, container, mountMode)
}

func normalizeArch(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "amd64", "x86_64":
		return "amd64", nil
	case "arm64", "aarch64":
		return "arm64", nil
	default:
		return "", fmt.Errorf("unsupported architecture %q for leash-entry", strings.TrimSpace(raw))
	}
}

func volumePairKey(host, container string) string {
	return host + "->" + container
}

func (r *runner) resolveCgroupPath() (string, error) {
	if override := strings.TrimSpace(r.cfg.cgroupPathOverride); override != "" {
		return override, nil
	}

	hint := filepath.Join(r.cfg.shareDir, cgroupHintName)
	if err := r.waitForFile(hint, 50, 200*time.Millisecond); err != nil {
		return "", fmt.Errorf("failed to locate cgroup path hint: %w", err)
	}
	// Handle rare race where the file is created before content is written.
	for i := 0; i < 50; i++ {
		data, err := os.ReadFile(hint)
		if err != nil {
			// If it disappeared briefly, retry.
			if os.IsNotExist(err) {
				time.Sleep(100 * time.Millisecond)
				continue
			}
			return "", fmt.Errorf("read cgroup hint: %w", err)
		}
		path := strings.TrimSpace(string(data))
		if path != "" {
			return path, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return "", errors.New("cgroup path hint file empty")
}

func (r *runner) launchLeashContainer(ctx context.Context, cgroupPath string) error {
	args := []string{
		"run", "--pull=missing", "-d",
		"--name", r.cfg.leashContainer,
		"--privileged",
		"--cap-add", "NET_ADMIN",
		"--cgroupns=host", // Use host cgroup namespace for iptables cgroup matching
		"--network", fmt.Sprintf("container:%s", r.cfg.targetContainer),
	}
	// Podman: join the target's user namespace too (#121). The leash
	// container manages the target's network namespace (netfilter rules), which
	// needs CAP_NET_ADMIN in the user namespace that owns it. With an ambient
	// `userns = "keep-id"` (containers.conf, a common rootless setting) the
	// target gets its own user namespace and a sidecar left in the default one
	// cannot even mount sysfs in the shared netns ("crun: mount sysfs to sys:
	// Operation not permitted"). Joining the target's namespace needs no change
	// to the target, so keep-id stays the user's choice. Docker has no
	// per-container user namespaces to join.
	args = append(args, r.sidecarUsernsArgs(ctx)...)
	args = append(args,
		"-v", "/sys/fs/cgroup:/sys/fs/cgroup:ro",
		"-v", r.internalBindMountSpec(r.cfg.logDir, "/log", ""),
		"-v", r.internalBindMountSpec(r.cfg.cfgDir, "/cfg", ""),
		"-v", r.internalBindMountSpec(r.cfg.shareDir, leashPublicMount, ""),
		"-v", r.internalBindMountSpec(r.cfg.privateDir, leashPrivateMount, ""),
		"-e", fmt.Sprintf("LEASH_PROXY_PORT=%s", r.cfg.proxyPort),
		"-e", fmt.Sprintf("LEASH_LISTEN=%s", r.cfg.listenCfg.Address()),
		"-e", "LEASH_LOG=/log/events.log",
		"-e", "LEASH_POLICY=/cfg/leash.cedar",
		"-e", fmt.Sprintf("LEASH_CGROUP_PATH=%s", cgroupPath),
		"-e", fmt.Sprintf("LEASH_BOOTSTRAP_TIMEOUT=%s", r.cfg.bootstrapTimeout.String()),
		"-e", fmt.Sprintf("LEASH_DIR=%s", leashPublicMount),
		"-e", fmt.Sprintf("LEASH_PRIVATE_DIR=%s", leashPrivateMount),
	)
	leashMounts := []string{"/sys/fs/cgroup", "/log", "/cfg", leashPublicMount, leashPrivateMount}
	// The authz socket dir goes to the leashd container only, never the workload.
	if err := r.prepareAuthz(); err != nil {
		return err
	}
	authzArgs, err := r.authzDockerArgs()
	if err != nil {
		return err
	}
	if len(authzArgs) > 0 {
		args = append(args, authzArgs...)
		leashMounts = append(leashMounts, r.authzDir)
	}
	leashEnv := []string{
		fmt.Sprintf("LEASH_PROXY_PORT=%s", r.cfg.proxyPort),
		fmt.Sprintf("LEASH_LISTEN=%s", r.cfg.listenCfg.Address()),
		"LEASH_LOG=/log/events.log",
		"LEASH_POLICY=/cfg/leash.cedar",
		fmt.Sprintf("LEASH_CGROUP_PATH=%s", cgroupPath),
		fmt.Sprintf("LEASH_BOOTSTRAP_TIMEOUT=%s", r.cfg.bootstrapTimeout.String()),
		fmt.Sprintf("LEASH_DIR=%s", leashPublicMount),
		fmt.Sprintf("LEASH_PRIVATE_DIR=%s", leashPrivateMount),
	}
	if len(authzArgs) > 0 {
		leashEnv = append(leashEnv, authz.EnvPlugins+"=<set>")
	}
	if len(r.idmapSpecs) > 0 {
		payload, err := idmap.Encode(r.idmapSpecs)
		if err != nil {
			return fmt.Errorf("encode idmapped mount bootstrap: %w", err)
		}
		args = append(args,
			"--pid", fmt.Sprintf("container:%s", r.cfg.targetContainer),
			"-e", fmt.Sprintf("%s=%s", idmap.Env, payload),
		)
		leashEnv = append(leashEnv, idmap.Env+"=<redacted>")
	}

	// LEASH_REQUIRE_LSM=1 keeps an older leashd image (whose default was to
	// continue with only the proxy) fail-closed. It is a no-op for a current
	// leashd, which always fails closed.
	{
		value := enforcement.EnvRequireLSM + "=1"
		args = append(args, "-e", value)
		leashEnv = append(leashEnv, value)
	}

	// The audit posture (issue #241) is leashd's: forward it from the
	// caller's environment. Native leashd inherits the environment directly.
	for _, name := range []string{"LEASH_AUDIT_RINGBUF_KB", "LEASH_AUDIT_LOSSLESS"} {
		if v, ok := os.LookupEnv(name); ok {
			value := name + "=" + v
			args = append(args, "-e", value)
			leashEnv = append(leashEnv, value)
		}
	}

	// n.b. Used to show `<title>Leash | {workspace} > {command}</title>` in the frontend.
	if workspace := strings.TrimSpace(workspaceNameFrom(r.cfg.callerDir)); workspace != "" {
		value := fmt.Sprintf("LEASH_PROJECT=%s", workspace)
		args = append(args, "-e", value)
		leashEnv = append(leashEnv, value)
	}
	if len(r.opts.command) > 0 {
		value := fmt.Sprintf("LEASH_COMMAND=%s", strings.Join(r.opts.command, " "))
		args = append(args, "-e", value)
		leashEnv = append(leashEnv, value)
	}

	if r.cfg.extraArgs != "" {
		value := fmt.Sprintf("LEASH_EXTRA_ARGS=%s", r.cfg.extraArgs)
		args = append(args, "-e", value)
		leashEnv = append(leashEnv, value)
	}
	if hash := strings.TrimSpace(r.workspaceHash); hash != "" {
		value := fmt.Sprintf("LEASH_WORKSPACE_HASH=%s", hash)
		args = append(args, "-e", value)
		leashEnv = append(leashEnv, value)
	}
	if session := strings.TrimSpace(r.sessionID); session != "" {
		value := fmt.Sprintf("LEASH_SESSION_ID=%s", session)
		args = append(args, "-e", value)
		leashEnv = append(leashEnv, value)
	}
	for _, env := range r.opts.envVars {
		args = append(args, "-e", env)
		leashEnv = append(leashEnv, env)
	}

	// Rootless podman and Docker: Layer 1 through the enforcer daemon.
	daemonArgs, err := r.enforcerDaemonArgs(cgroupPath)
	if err != nil {
		return err
	}
	if len(daemonArgs) > 0 {
		args = append(args, daemonArgs...)
		leashMounts = append(leashMounts, enforcerSocketDirInContainer)
		if r.enforcerViaBroker {
			leashEnv = append(leashEnv, enforcerd.EnvBroker+"=<set>")
		} else {
			leashEnv = append(leashEnv, enforcerd.EnvSocket+"=<set>")
		}
	}

	args = append(args, r.cfg.leashImage, "--cgroup", cgroupPath)
	r.logContainerConfig("leash", leashMounts, leashEnv)
	return r.launchContainer(ctx, r.cfg.leashContainer, args...)
}

func (r *runner) logContainerConfig(role string, mounts, env []string) {
	if r == nil || !r.verbose {
		return
	}
	mounts = uniqueStrings(mounts)
	env = sanitizeEnvKeys(env)
	line := fmt.Sprintf("event=runner.container-config role=%s mounts=%s env=%s", role, formatList(mounts), formatList(env))
	if r != nil && r.logger != nil {
		r.logger.Print(line)
		return
	}
	log.Print(line)
}

func (r *runner) logPrivateDirEvent(event string, fields map[string]string) {
	if r == nil || !r.verbose {
		return
	}
	if fields == nil {
		fields = map[string]string{}
	}
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString("event=")
	b.WriteString(event)
	for _, k := range keys {
		b.WriteByte(' ')
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(strconv.Quote(fields[k]))
	}
	line := b.String()
	if r.logger != nil {
		r.logger.Print(line)
		return
	}
	log.Print(line)
}

func uniqueStrings(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func sanitizeEnvKeys(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if idx := strings.IndexRune(v, '='); idx != -1 {
			v = strings.TrimSpace(v[:idx])
		}
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func formatList(items []string) string {
	if len(items) == 0 {
		return "[]"
	}
	encoded := make([]string, len(items))
	for i, item := range items {
		encoded[i] = strconv.Quote(item)
	}
	return "[" + strings.Join(encoded, ", ") + "]"
}

func (r *runner) waitForFile(path string, attempts int, delay time.Duration) error {
	for i := 0; i < attempts; i++ {
		if _, err := os.Stat(path); err == nil {
			return nil
		}
		time.Sleep(delay)
	}
	return fmt.Errorf("file %s not found after waiting", path)
}

func (r *runner) waitForEnforcementReady(ctx context.Context) error {
	marker := filepath.Join(r.cfg.shareDir, entrypoint.EnforcementReadyFileName)
	deadline := time.Now().Add(r.cfg.bootstrapTimeout)
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	for {
		if _, err := os.Stat(marker); err == nil {
			if r.verbose {
				if info := describeBootstrapMarker(marker); info != "" {
					r.diagnosticf("Enforcement ready (%s)\n", info)
				} else {
					r.diagnosticln("Enforcement ready.")
				}
			}
			if err := r.reportEnforcement(marker); err != nil {
				return err
			}
			r.watchContainerEnforcement(ctx)
			return nil
		}

		if time.Now().After(deadline) {
			targetState := r.containerSummary(ctx, r.cfg.targetContainer)
			leashState := r.containerSummary(ctx, r.cfg.leashContainer)
			return fmt.Errorf("enforcement readiness timed out after %s (target=%s, leash=%s)", r.cfg.bootstrapTimeout, targetState, leashState)
		}

		// Check the leash sidecar first: when leashd refuses (fail-closed) it
		// exits, and the target often follows; reporting the target first would
		// hide the leashd reason.
		if state := r.containerSummary(ctx, r.cfg.leashContainer); isTerminalStatus(state) {
			return r.leashContainerExitError(ctx, state)
		}

		if state := r.containerSummary(ctx, r.cfg.targetContainer); isTerminalStatus(state) {
			if tbe := r.targetBootstrapFailure(ctx, "before enforcement was ready", nil); tbe != nil {
				return tbe
			}
			return fmt.Errorf("target container terminated before enforcement was ready (state=%s). Inspect docker logs %s", state, r.cfg.targetContainer)
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func (r *runner) containerSummary(ctx context.Context, name string) string {
	format := "{{.State.Status}} {{.State.ExitCode}}"
	out, err := r.rt().Output(ctx, "inspect", "-f", format, name)
	if err != nil {
		if isNoSuchObjectError(err) {
			return "missing"
		}
		return "error"
	}
	out = strings.TrimSpace(out)
	if out == "" {
		return "unknown"
	}
	fields := strings.Fields(out)
	status := fields[0]
	var exitCode string
	if len(fields) > 1 {
		exitCode = fields[1]
	}
	if exitCode != "" && status != "running" && status != "created" && status != "starting" {
		return fmt.Sprintf("%s (exit=%s)", status, exitCode)
	}
	return status
}

func (r *runner) containerLogs(ctx context.Context, name string) string {
	out, err := r.rt().Output(ctx, "logs", "--tail", strconv.Itoa(targetLogTailLines), name)
	if err != nil {
		return fmt.Sprintf("unavailable: %v", err)
	}
	// Bounded and credential-redacted, like the target excerpt (#81).
	out = sanitizeContainerLogs(out)
	if out == "" {
		return "(no output)"
	}
	return out
}

// leashContainerExitError reports a leash sidecar that stopped before the
// enforcement-ready marker appeared: its state/exit code, leashd's last FATAL
// reason (e.g. a fail-closed refusal) and a log excerpt bounded, sanitized and
// credential-redacted by the same helper as the target diagnostics (#136).
func (r *runner) leashContainerExitError(ctx context.Context, state string) error {
	diagCtx, cancel := context.WithTimeout(cleanupContext(ctx), targetDiagTimeout)
	defer cancel()
	name := r.cfg.leashContainer
	msg := fmt.Sprintf("leash container stopped before enforcement was ready (state=%s)", state)
	if statusCategory(state) == "missing" {
		return fmt.Errorf("%s; it was removed, so no logs are available", msg)
	}
	raw, err := r.rt().Output(diagCtx, "logs", "--tail", "200", name)
	if err != nil {
		return fmt.Errorf("%s; logs unavailable: %v", msg, err)
	}
	if fatal := lastFatalLine(raw); fatal != "" {
		msg += ": " + fatal
	}
	if tail := sanitizeContainerLogs(raw); tail != "" {
		return fmt.Errorf("%s.\nRecent logs (%s):\n%s", msg, name, indentLines(tail, "  "))
	}
	return fmt.Errorf("%s. Inspect logs of %s", msg, name)
}

// lastFatalLine returns the text after the last "FATAL:" marker in a log,
// control-stripped and credential-redacted like the target diagnostics.
func lastFatalLine(text string) string {
	lines := strings.Split(text, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := sanitizeControl(lines[i])
		if idx := strings.Index(line, "FATAL:"); idx >= 0 {
			return redactCredentials(strings.TrimSpace(line[idx+len("FATAL:"):]))
		}
	}
	return ""
}

func indentLines(text, prefix string) string {
	if text == "" {
		return ""
	}
	lines := strings.Split(text, "\n")
	for i := range lines {
		lines[i] = prefix + lines[i]
	}
	return strings.Join(lines, "\n")
}

func isTerminalStatus(summary string) bool {
	cat := statusCategory(summary)
	switch cat {
	case "exited", "dead", "removing", "missing":
		return true
	case "error":
		return true
	default:
		return false
	}
}

func statusCategory(summary string) string {
	if summary == "" {
		return ""
	}
	summary = strings.TrimSpace(summary)
	if summary == "" {
		return ""
	}
	for i := 0; i < len(summary); i++ {
		if summary[i] == ' ' || summary[i] == '(' {
			return summary[:i]
		}
	}
	return summary
}

// readEnforcementStatus decodes the effective enforcement level leashd writes
// into the enforcement-ready marker. ok is false for an older leashd whose
// marker is the bare "ready" line.
func readEnforcementStatus(path string) (enforcement.Status, bool) {
	var st enforcement.Status
	data, err := os.ReadFile(path)
	if err != nil {
		return st, false
	}
	if err := json.Unmarshal(bytes.TrimSpace(data), &st); err != nil || st.Enforcement == "" {
		return enforcement.Status{}, false
	}
	return st, true
}

// formatEnforcementLine is the stable, machine-parseable diagnostic line that
// states the effective enforcement level ("lsm" | "none").
func formatEnforcementLine(st enforcement.Status) string {
	return fmt.Sprintf("leash: enforcement=%s layer1=%s layer2=%s", st.Enforcement, st.Layer1, st.Layer2) + enforcementVia(st)
}

// reportEnforcement states the effective enforcement level once the workload
// is about to be released — always in --machine-output mode (on stderr) and
// whenever Layer 1 is not active; otherwise only with --verbose — and refuses
// the release when leashd's level is weaker than the client's posture allows.
func (r *runner) reportEnforcement(marker string) error {
	st, ok := readEnforcementStatus(marker)
	if ok && r.layer1PreflightDown != "" {
		st = st.Narrow("client preflight: " + r.layer1PreflightDown)
	}
	if ok && (st.Enforcement != enforcement.LevelLSM || r.opts.machineOutput || r.verbose) {
		r.diagnosticln(formatEnforcementLine(st))
	}
	return checkReleasedEnforcement(st, ok)
}

func describeBootstrapMarker(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return ""
	}
	var payload struct {
		PID       int    `json:"pid"`
		Hostname  string `json:"hostname"`
		Timestamp string `json:"timestamp"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		return ""
	}
	var parts []string
	if payload.Hostname != "" {
		parts = append(parts, "hostname="+payload.Hostname)
	}
	if payload.PID > 0 {
		parts = append(parts, fmt.Sprintf("pid=%d", payload.PID))
	}
	if payload.Timestamp != "" {
		parts = append(parts, "ts="+payload.Timestamp)
	}
	return strings.Join(parts, " ")
}

func (r *runner) execNonInteractive(ctx context.Context, shellBin, cmd string) (int, error) {
	execCmd := r.launcher().ExecCommand(ctx, shellBin, cmd, false)
	return runWorkloadCommand(execCmd)
}

// runWorkloadCommand deliberately binds the governed process directly to the
// host descriptors. In particular, machine mode must not insert a pipe, parser,
// buffer, or re-encoder between the workload and stdout.
func runWorkloadCommand(execCmd *exec.Cmd) (int, error) {
	attachWorkloadStdio(execCmd)
	if err := execCmd.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return exitErr.ExitCode(), nil
		}
		return 0, err
	}
	return 0, nil
}

func attachWorkloadStdio(execCmd *exec.Cmd) {
	execCmd.Stdin = os.Stdin
	execCmd.Stdout = os.Stdout
	execCmd.Stderr = os.Stderr
}

func (r *runner) finishInteractivePrecheckFailure(ctx context.Context, err error) error {
	return r.finishLifecycle(ctx, 0, err)
}

func (r *runner) execInteractive(ctx context.Context, shellBin, cmd string) (int, error) {
	tmp, err := os.CreateTemp("", "leash-runner-exec-*.log")
	if err != nil {
		return 0, fmt.Errorf("create temp file: %w", err)
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()

	execCmd := r.launcher().ExecCommand(ctx, shellBin, cmd, true)
	execCmd.Stdin = os.Stdin
	execCmd.Stdout = os.Stdout
	execCmd.Stderr = io.MultiWriter(os.Stderr, tmp)
	execCmd.WaitDelay = time.Second
	err = execCmd.Run()
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	if err == nil {
		return 0, nil
	}
	if exitErr, ok := err.(*exec.ExitError); ok {
		data, _ := os.ReadFile(tmp.Name())
		msg := strings.ToLower(string(data))
		if strings.Contains(msg, "setns") && strings.Contains(msg, "permission denied") {
			fmt.Fprintf(os.Stderr, "Interactive docker exec failed due to setns permission issue; containers remain running. Attach manually with: %s\n", r.manualAttachCommand(shellBin, cmd))
			return exitErr.ExitCode(), fmt.Errorf("docker exec failed: %w", err)
		}
		return exitErr.ExitCode(), nil
	}
	return 0, err
}

// workloadShellFlag is the shell flag the container governed command runs
// under: "-c" (non-login) by default so the target image's ENV PATH is not reset
// by /etc/profile; "-lc" when the run opted in to a login shell (#120). The
// native runtime does not use it (see nativeWorkloadShellFlag).
func (r *runner) workloadShellFlag() string {
	if r.cfg.loginShell {
		return "-lc"
	}
	return "-c"
}

// targetWorkloadExecArgs is the single construction point for every
// workload-facing container exec. Keeping the image identity as its own argv
// value prevents shell interpretation and keeps shell probing, prechecks, and
// real execution from drifting apart.
func (r *runner) targetWorkloadExecArgs(ioFlag string, command ...string) []string {
	return r.targetWorkloadExecArgsWithEnv(ioFlag, nil, command...)
}

// targetWorkloadProbeArgs preserves the target's environment except for the
// shell startup hooks that non-interactive bash/sh may source. Probes must not
// depend on policy allowing a user-controlled profile-like file.
func (r *runner) targetWorkloadProbeArgs(ioFlag string, command ...string) []string {
	return r.targetWorkloadExecArgsWithEnv(ioFlag, []string{"BASH_ENV=", "ENV="}, command...)
}

func (r *runner) targetWorkloadExecArgsWithEnv(ioFlag string, env []string, command ...string) []string {
	args := []string{"exec"}
	if ioFlag != "" {
		args = append(args, ioFlag)
	}
	for _, value := range env {
		args = append(args, "--env", value)
	}
	args = append(args,
		"--user", r.targetWorkloadUser(),
		"-w", r.cfg.callerDir,
		r.cfg.targetContainer,
	)
	return append(args, command...)
}

func (r *runner) manualAttachCommand(shellBin, cmd string) string {
	args := append([]string{r.rt().Name()}, r.targetWorkloadExecArgs("-it", shellBin, r.workloadShellFlag(), "exec "+cmd)...)
	return shellJoin(args)
}

// finalizeSession keeps two concerns separate:
//   - Cleanup failures are returned after a successful workload.
//   - The leashed command's exit code flows back to the caller unchanged, preserving
//     distinct status values.
func (r *runner) finalizeSession(stopErr error, exitCode int) error {
	if stopErr != nil {
		r.debugf("failed to stop containers cleanly: %v", stopErr)
	}
	if exitCode != 0 {
		// Do not wrap inside fmt.Errorf; Main() unwraps ExitCodeError so it can
		// call os.Exit with the original status.
		return &ExitCodeError{code: exitCode}
	}
	if stopErr != nil {
		return fmt.Errorf("stop containers: %w", stopErr)
	}
	return nil
}

func cleanupContext(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return context.WithoutCancel(ctx)
}

// finishLifecycle centralizes teardown so callers only pass the command result and any error;
// it stops containers unless keepContainers is set and preserves the command's exit semantics.
func (r *runner) finishLifecycle(ctx context.Context, exitCode int, runErr error) error {
	r.workloadFinished.Store(true)
	if lost := r.enforcementLost.get(); lost != nil {
		// The workload was killed because enforcement died: the run fails with
		// that reason whatever exit status the killed workload reported.
		runErr = lost
	}
	if r.keepContainers {
		// Kept containers outlive leash, but the injected helpers are leash's
		// children and would only be orphaned when it exits (#128). The same
		// holds for native leashd: as leash's child it must not keep its eBPF
		// LSM attached after leash exits (#143).
		r.teardownInjectedPlugins()
		r.stopLeashd()
		r.exportLifecycleAudit()
		// Kept on purpose: neither the watcher nor a later reaper removes them.
		if !r.usingNativeRuntime() {
			r.markContainersKept()
		}
		r.disarmContainerWatch()
		if runErr != nil {
			return runErr
		}
		if exitCode != 0 {
			return &ExitCodeError{code: exitCode}
		}
		return nil
	}

	stopCtx := cleanupContext(ctx)
	stopErr := r.stopContainers(stopCtx)
	if stopErr == nil {
		// Teardown is complete; a failed one leaves the watcher armed so it
		// retries the removal once leash exits.
		r.disarmContainerWatch()
	}
	if runErr != nil {
		if stopErr != nil {
			r.debugf("failed to stop containers after error: %v", stopErr)
		}
		return runErr
	}
	return r.finalizeSession(stopErr, exitCode)
}

func (r *runner) stopContainers(ctx context.Context) error {
	cleanupErr := r.launcher().Remove(ctx)
	r.exportLifecycleAudit()
	r.closeEnforcerBroker()

	if r.cfg.shareDir != "" && !r.cfg.shareDirFromEnv {
		if r.shareDirCreated || strings.HasPrefix(r.cfg.shareDir, r.cfg.workDir+string(os.PathSeparator)) {
			_ = os.RemoveAll(r.cfg.shareDir)
		}
	}
	if r.cfg.privateDir != "" {
		if r.cfg.privateDirCreated || strings.HasPrefix(r.cfg.privateDir, r.cfg.workDir+string(os.PathSeparator)) {
			_ = os.RemoveAll(r.cfg.privateDir)
		}
	}
	if r.cfg.shareDirFromEnv {
		// The key went with the private dir; do not leave its certificate in
		// the reused share dir (#165).
		removeOrphanedCACert(r.cfg.shareDir, r.cfg.privateDir)
	}
	if r.cfg.workDirIsTemp && r.cfg.workDir != "" {
		if err := os.RemoveAll(r.cfg.workDir); err != nil {
			r.debugf("failed to remove work dir %s: %v", r.cfg.workDir, err)
		}
	}
	return cleanupErr
}

func (r *runner) showStatus(ctx context.Context) error {
	out, err := r.rt().Output(ctx, "ps", "--format", "table {{.Names}}\t{{.Status}}\t{{.Ports}}")
	if err != nil {
		return err
	}
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	var printed bool
	for _, line := range lines {
		if strings.Contains(line, r.cfg.targetContainer) || strings.Contains(line, r.cfg.leashContainer) {
			r.diagnosticln(line)
			printed = true
		}
	}
	if !printed {
		r.diagnosticln("No leash-related containers are running.")
	}
	return nil
}

func (r *runner) containerRunning(ctx context.Context, name string) (bool, error) {
	out, err := r.rt().Output(ctx, "inspect", "-f", "{{.State.Running}}", name)
	if err != nil {
		if isNoSuchObjectError(err) {
			return false, nil
		}
		return false, err
	}
	return strings.TrimSpace(out) == "true", nil
}

func (r *runner) containerExists(ctx context.Context, name string) (bool, error) {
	if _, err := r.rt().Output(ctx, "inspect", "-f", "{{.Name}}", name); err != nil {
		if isNoSuchObjectError(err) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func (r *runner) discoverShareDir(ctx context.Context) string {
	for _, name := range []string{r.cfg.targetContainer, r.cfg.leashContainer} {
		format := fmt.Sprintf("{{range .Mounts}}{{if eq .Destination %q}}{{.Source}}{{end}}{{end}}", leashPublicMount)
		out, err := r.rt().Output(ctx, "inspect", "--format", format, name)
		if err == nil {
			candidate := strings.TrimSpace(out)
			if candidate != "" {
				return candidate
			}
		}
	}
	return ""
}

func (r *runner) installPromptAssetsContainer(ctx context.Context) error {
	script := strings.TrimSpace(assets.LeashPromptScript)
	if script == "" {
		return nil
	}

	if err := r.execShellInTarget(ctx, "mkdir -p /etc/profile.d /etc/zshrc.d"); err != nil {
		return fmt.Errorf("prepare profile directories: %w", err)
	}

	if err := r.execShellInTargetWithInput(ctx, "cat > /etc/profile.d/000-leash_prompt.sh && chmod 0644 /etc/profile.d/000-leash_prompt.sh", strings.NewReader(script+"\n")); err != nil {
		return fmt.Errorf("install prompt script: %w", err)
	}

	loader := ". /etc/profile.d/000-leash_prompt.sh\n"
	if err := r.execShellInTargetWithInput(ctx, "cat > /etc/zshrc.d/000-leash_prompt.zsh && chmod 0644 /etc/zshrc.d/000-leash_prompt.zsh", strings.NewReader(loader)); err != nil {
		return fmt.Errorf("install zsh loader: %w", err)
	}

	if err := r.execShellInTargetWithInput(ctx, "cat > /etc/ksh.kshrc && chmod 0644 /etc/ksh.kshrc", strings.NewReader(loader)); err != nil {
		return fmt.Errorf("install ksh loader: %w", err)
	}

	if err := r.execShellInTargetWithInput(ctx, "cat > /etc/profile.d/000-leash_env.sh && chmod 0644 /etc/profile.d/000-leash_env.sh", strings.NewReader("export ENV=/etc/ksh.kshrc\n")); err != nil {
		return fmt.Errorf("install ENV shim: %w", err)
	}

	bashHook := "\n# leash prompt\nif [ -f /etc/profile.d/000-leash_prompt.sh ]; then . /etc/profile.d/000-leash_prompt.sh; fi\n"
	if err := r.execShellInTargetWithInput(ctx, "if [ -f /etc/bash.bashrc ]; then if ! grep -F '/etc/profile.d/000-leash_prompt.sh' /etc/bash.bashrc >/dev/null 2>&1; then cat >> /etc/bash.bashrc; fi; fi", strings.NewReader(bashHook)); err != nil {
		return fmt.Errorf("install bash hook: %w", err)
	}

	zshHook := "\n# leash prompt\nif [ -f /etc/profile.d/000-leash_prompt.sh ]; then source /etc/profile.d/000-leash_prompt.sh; fi\n"
	zshShellCmd := `target="/etc/zsh/zshrc"
if [ ! -f "$target" ]; then
  if [ -f /etc/zshrc ]; then
    target="/etc/zshrc"
  else
    mkdir -p /etc/zsh
    touch "$target"
  fi
fi
if ! grep -F '/etc/profile.d/000-leash_prompt.sh' "$target" >/dev/null 2>&1; then
  cat >> "$target"
fi`
	if err := r.execShellInTargetWithInput(ctx, zshShellCmd, strings.NewReader(zshHook)); err != nil {
		return fmt.Errorf("install zsh hook: %w", err)
	}

	return nil
}

func (r *runner) execShellInTarget(ctx context.Context, command string) error {
	return r.execShellInTargetWithInput(ctx, command, nil)
}

func (r *runner) execShellInTargetWithInput(ctx context.Context, command string, input io.Reader) error {
	return r.rt().ExecWithInput(ctx, r.cfg.targetContainer, command, input)
}

var runCommand = runCommandImpl
var execWithInput = execWithInputImpl

func runCommandImpl(ctx context.Context, stdout, stderr io.Writer, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout = stdout
	var diagnostic cappedProbeOutput
	if stderr == nil {
		stderr = io.Discard
	}
	cmd.Stderr = io.MultiWriter(stderr, &diagnostic)
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(diagnostic.String()))
	}
	return nil
}

func execWithInputImpl(ctx context.Context, bin, container, shellCommand string, input io.Reader) error {
	args := []string{"exec"}
	if input != nil {
		args = append(args, "-i")
	}
	args = append(args, container, "sh", "-c", shellCommand)
	cmd := exec.CommandContext(ctx, bin, args...)
	if input != nil {
		cmd.Stdin = input
	}
	cmd.Stdout = io.Discard
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func isNoSuchObjectError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "no such object") || strings.Contains(msg, "no such container")
}

var commandOutput = commandOutputImpl

func commandOutputImpl(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = time.Second
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return "", fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, msg)
		}
		return "", fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return string(out), nil
}

func isTerminal(f *os.File) bool {
	if f == nil {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return (info.Mode() & os.ModeCharDevice) != 0
}

func shellQuote(parts []string) string {
	if len(parts) == 0 {
		return ""
	}
	quoted := make([]string, len(parts))
	for i, p := range parts {
		quoted[i] = quoteShellArg(p)
	}
	return strings.Join(quoted, " ")
}

func quoteShellArg(s string) string {
	if s == "" {
		return "''"
	}
	if isSafeShellWord(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}

func isSafeShellWord(s string) bool {
	for _, r := range s {
		if !isSafeShellRune(r) {
			return false
		}
	}
	return true
}

func isSafeShellRune(r rune) bool {
	if r >= 'a' && r <= 'z' {
		return true
	}
	if r >= 'A' && r <= 'Z' {
		return true
	}
	if r >= '0' && r <= '9' {
		return true
	}
	switch r {
	case '@', '%', '_', '+', '=', ':', ',', '.', '/', '-':
		return true
	}
	return false
}

// setResourceFlag records a raw --cpus/--memory/--pids-limit/--shm-size value; validation
// happens in loadConfig with the env/config layers.
func setResourceFlag(opts *options, name, value string) {
	switch name {
	case "--cpus":
		opts.cpus = value
	case "--memory":
		opts.memory = value
	case "--pids-limit":
		opts.pidsLimit = value
	case "--shm-size":
		opts.shmSize = value
	}
}
