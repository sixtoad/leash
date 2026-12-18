# [Leash](https://leash.strongdm.ai/)
[![CI](https://github.com/sixtoad/leash/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/sixtoad/leash/actions/workflows/ci.yml)

Leash wraps AI coding agents in containers and monitors their activity. You define policies in [Cedar](https://docs.cedarpolicy.com/); Leash enforces them instantly.

![Leash demo](https://leash.strongdm.ai/media/leash-clip.gif)

## Requirements

- Linux, macOS, or WSL.
- A container runtime for the agent:
  - **Linux:** Docker or Podman, rootful or rootless. Rootless needs the [enforcer daemon](docs/ROOTLESS.md).
  - **macOS:** Docker Desktop, [OrbStack](https://orbstack.dev/) or Podman. On Apple silicon you can use Apple's [`container`](https://github.com/apple/container) (1.7.0 or later) instead, with `--runtime apple` ([APPLE-CONTAINER.md](docs/APPLE-CONTAINER.md)). `native-v0.7.0` and earlier releases don't include it; until a newer release is out, build from source.

## Installation

This is the maintained fork of `strongdm/leash`, which is no longer developed.
The upstream npm package (`@strongdm/leash`) and Homebrew tap (`strongdm/tap`)
install the old upstream version, not this one.

### Install script (Linux and macOS)

```bash
curl -fsSL https://raw.githubusercontent.com/sixtoad/leash/main/scripts/leash-install.sh | bash
```

It downloads the latest release archive for your OS and CPU from
[releases](https://github.com/sixtoad/leash/releases) and installs `leash` into
`~/.local/bin`. Make sure that directory is on your `PATH`.
- `LEASH_DEST=/usr/local/bin` sets another install directory.
- `LEASH_TAG=native-v0.7.0` installs a specific release.

Then check your setup:

```bash
leash doctor
```

### Release archive

Download `leash_<os>_<arch>.tar.gz` from
[releases](https://github.com/sixtoad/leash/releases) and check it against
`checksums.txt`. Then put `leash` on your `PATH`.
- **Apple silicon:** the archive also holds `leash-linux-arm64` and a
  `vmlinux-*-leash` kernel, used by `--runtime apple`. Keep them next to `leash`,
  or in `<prefix>/share/leash` (`~/.local/share/leash` for `~/.local/bin/leash`).
  The install script puts them there.
- **Downloaded with a browser on macOS:** run `xattr -d com.apple.quarantine leash`
  after extracting.

### From source

You need Go and Git. The Control UI build uses `pnpm` if you have it, or Docker
if not.

```bash
git clone https://github.com/sixtoad/leash.git
cd leash
make build-ui build
```

This builds `bin/leash`. `go install` from this repository does not work: the
Go module path is still `github.com/strongdm/leash`.

`--runtime apple` also needs the Linux guest binary and the VM kernel. Build
the binary with `CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o
bin/leash-linux-arm64 ./cmd/leash`. Build the kernel with
`scripts/apple-container/build-kernel.sh` (see
[APPLE-CONTAINER.md](docs/APPLE-CONTAINER.md)).

### Native macOS mode

Native `--darwin` mode needs `Leash.app` and its two system extensions. A signed
`Leash.app` is not published for this fork yet. To build and run it yourself,
see [MACOS.md](docs/MACOS.md) and [MACOS-DEV.md](docs/MACOS-DEV.md).

### Run your first Leash command

```bash
# Launch codex with the Control UI and pop open the web browser automatically
leash --open claude

leash --open codex

# Inspect available options
leash --help
```

AI agents `claude`, `codex`, `gemini`, `qwen`, and `opencode` are shipped in the default `coder` image.

On first use Leash will prompt to mount the host's coder-agent config directory (for example `~/.claude`) into the container.

Choose whether to remember that decision globally, for the current project, or just this once; persistent choices are stored at `~/.config/leash/config.toml`.

## Key Concepts

- **Full monitoring** captures every filesystem access and network connection initiated by the agent so Cedar policies and audit trails operate on complete telemetry.

- **Agent container** runs your command with the current directory bind-mounted, so tools see the same file tree they would on the host.
- **Leash container** monitors system calls, applies Cedar policies, and exposes the Control UI at http://localhost:18080 (use `--open` to launch it automatically).
- **Mount prompts** remember whether to forward host agent credentials (see [CONFIG.md](docs/CONFIG.md)).
- **Environment forwarding** maps common API keys automatically: `ANTHROPIC_API_KEY` for `claude`, `OPENAI_API_KEY` for `codex`, `GEMINI_API_KEY` for `gemini`, and `DASHSCOPE_API_KEY` for `qwen`.

## MCP Integration

Leash includes a Model Context Protocol (MCP) observer that inspects, records, and enforces MCP tool calls made by the agent. Requests flowing through supported MCP transports are correlated with filesystem and network telemetry, enabling Cedar policies to govern tool use alongside core runtime activity.

## Using Leash

### Images and Dependencies

- Keep the default `public.ecr.aws/s5i7k8t3/strongdm/coder` image for a ready-to-run AI tooling environment.
- Extend [Dockerfile.coder](Dockerfile.coder) with project packages, then point Leash at the new image.
- Reuse an existing project image by adding `ca-certificates` and configuring Leash to launch it.

Configure alternative images through TOML, CLI flags, or environment variables:

```toml
[leash]
codex = true

[projects."/absolute/path/to/project"]
target_image = "ghcr.io/example/dev:latest"

[projects."/absolute/path/to/project".volumes]
"~/devtools" = "/workspace/devtools:rw"
```

| Configure               | Use                                     | Notes                                                 |
|-------------------------|-----------------------------------------|-------------------------------------------------------|
| Target image            | `target_image` in `config.toml`,        | Defaults to `public.ecr.aws/s5i7k8t3/strongdm/coder`. |
|                         | `LEASH_TARGET_IMAGE`, or `--image` flag |                                                       |
| Target container base   | `TARGET_CONTAINER`                      | Auto-sanitized from the current directory when unset. |
| Exact agent container   | `--container-name`                      | Force the exact agent container name (no sanitization, no collision suffix; leash container becomes `<name>-leash`). |
| Leash manager image     | `--leash-image`, `LEASH_IMAGE`          | Native releases default to their matching immutable `ghcr.io/sixtoad/leash-manager@sha256:...`; compatible labeled overrides remain supported. |
| Container runtime       | `--runtime`, `LEASH_RUNTIME`            | Which container CLI to drive: `docker` (default) or `podman`. |
| Cedar policy file       | `--policy`, `LEASH_POLICY_FILE`         | Mount a specific Cedar policy.                        |
| Control UI bind address | `--listen`, `LEASH_LISTEN`              | Blank value binds to default 127.0.0.1:18080          |
| Agent docker network    | `--network`, `LEASH_NETWORK`            | Attach the agent to an existing docker network (e.g. a compose network) so it can reach sibling services. |
| Extra bind mount        | `-v src:dst[:ro]`                       | Repeatable for multiple mounts.                       |
| Environment variables   | `-e KEY=value`                          | Forwarded into both containers.                       |

Run `./bin/leash --help` for a complete list of flags and environment variables.

See [CONFIG.md](docs/CONFIG.md) and [CUSTOM-DOCKER-IMAGES.md](docs/CUSTOM-DOCKER-IMAGES.md) for more information.

### Manual Volumes and Environment Variables

Choose your own project-specific mounts and set additional environment variables as needed:

```bash
leash -v ~/.myconfig:/root/.myconfig claude bash
leash -e MY_VAR=value codex bash
```

## Deep Dives

Dive deeper with [CEDAR.md](docs/design/CEDAR.md) for ready-to-adapt snippets.

Policy files are **strict Cedar** by default: any matching `forbid` denies, otherwise a matching `permit` allows, otherwise the request is denied (MCP calls included). A policy written for Leash's older legacy dialect (most specific rule wins, `File::` as a path prefix, MCP allowed unless forbidden) must be converted with `leash policy migrate <file> --write`, or marked `@leash_semantics("legacy")` to keep its old meaning. `leash policy lint <file>` warns when an unmarked file looks written for the legacy dialect.

- Telemetry details live in [TELEMETRY.md](docs/TELEMETRY.md).

## Troubleshooting & Next Steps

- **macOS:** Docker runtimes that run inside a VM (Docker Desktop, colima, OrbStack, Rancher) only share the host paths you grant them. Leash anchors its per-run work directory under `~/.leash/run` precisely because the home directory is shared by default — the system temp dir (`/var/folders`) is not, which otherwise leaves the `/leash` mount empty and fails with `stat /leash/leash-entry-linux-<arch>: no such file or directory`. If you point `LEASH_WORK_DIR`/`LEASH_SHARE_DIR` somewhere else, make sure that path is shared into the VM (e.g. `colima start --mount ~:w`).
- **Linux: eBPF LSM (Layer 1) unavailable** — leash's Layer 1 enforcement is an eBPF LSM program, which only attaches when `bpf` is one of the kernel's *active* LSMs (`cat /sys/kernel/security/lsm`). Many distros ship `CONFIG_BPF_LSM=y` but don't enable it at boot. This is **always fatal**: leash refuses to run the workload rather than run it with only the L7 proxy enforcing, and the error prints the fix — append `bpf` to the `lsm=` list in `GRUB_CMDLINE_LINUX` (`/etc/default/grub`), then `sudo update-grub && sudo reboot`. `--require-lsm` / `LEASH_REQUIRE_LSM=1` are still accepted as no-ops. If the kernel lacks `CONFIG_BPF_LSM` entirely, you need a kernel built with it (Linux ≥ 5.7, plus `CONFIG_DEBUG_INFO_BTF=y`).
- **Linux: rootless podman and rootless Docker** — a rootless container engine cannot load the eBPF LSM itself, so rootless runs get Layer 1 from the **leash enforcer daemon**, a socket-activated system service that holds only `CAP_BPF` and `CAP_PERFMON` and attaches the same programs, compiled from the same policy, to your container's cgroup (`enforcement=lsm`, same guarantees as a rootful run). Install it once with `sudo leash daemon install` (then log in again so you are in the `leash` group) and check it with `leash daemon status`. Without it a rootless run is refused before anything starts, with that command in the error. Rootless Docker uses the same daemon: the leash client opens the daemon connection and hands it to the leash container, since Docker cannot keep your `leash` group in a container. Setup, what is enforced and the security model: [ROOTLESS.md](docs/ROOTLESS.md). On SELinux hosts (Fedora, RHEL) see [SELINUX.md](docs/SELINUX.md) for the project-mount label choice (`--selinux`).
- Reset mount decisions or inspect config behavior with the tips in [CONFIG.md](docs/CONFIG.md#L1).
- Explore the development process in [DEVELOPMENT.md](docs/DEVELOPMENT.md) and [CONTRIBUTORS.md](CONTRIBUTORS.md).
