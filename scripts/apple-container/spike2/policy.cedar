// Spike 2 (#262) policy for the probe workload (probe.sh), run by the native
// launcher inside one Apple container. Default deny.

// Reads: what a shell, curl and python need, the probe, the workspace.
permit (principal, action in [Action::"FileOpen", Action::"FileOpenReadOnly"], resource)
when { resource in [
  Dir::"/usr/", Dir::"/lib/", Dir::"/bin/", Dir::"/sbin/", Dir::"/etc/",
  Dir::"/proc/", Dir::"/sys/", Dir::"/dev/", Dir::"/run/", Dir::"/tmp/",
  File::"/proc", File::"/sys",
  Dir::"/spike/", Dir::"/home/agent/work/"
] };

// Writes: the workspace and temp only.
permit (principal, action == Action::"FileOpenReadWrite", resource)
when { resource in [ Dir::"/home/agent/work/", Dir::"/tmp/", Dir::"/dev/" ] };

// A world-readable file the workload must still not read.
forbid (principal, action in [Action::"FileOpen", Action::"FileOpenReadOnly", Action::"FileOpenReadWrite"], resource)
when { resource in [ File::"/etc/leash-spike-secret" ] };

// Exec anything except strace.
permit (principal, action == Action::"ProcessExec", resource) when { resource in [ Dir::"/" ] };
forbid (principal, action == Action::"ProcessExec", resource) when { resource in [ File::"/usr/bin/strace" ] };

// Network: one site plus the netns DNS resolvers.
permit (principal, action == Action::"NetworkConnect", resource)
when { resource in [ Host::"example.com", Host::"1.1.1.1", Host::"8.8.8.8" ] };
