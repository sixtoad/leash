#!/bin/sh
# Spike 2 (#262) probe: runs as the leashed workload (native launcher inside
# one Apple container) and prints one CHECK line per expectation:
#   CHECK <name> want=<allow|deny|...> got=<...> => PASS|FAIL
# Inputs: /spike/gateway (the Apple container network's gateway, written by
# run.sh). Policy: policy.cedar.
set -u

pass=0
fail=0
check() { # name want got ok(0/1)
  if [ "$4" -eq 0 ]; then r=PASS; pass=$((pass + 1)); else r=FAIL; fail=$((fail + 1)); fi
  printf 'CHECK %s want=%s got=%s => %s\n' "$1" "$2" "$3" "$r"
}
# allowed NAME CMD... : the command must succeed.
allowed() { n=$1; shift; if out=$("$@" 2>&1); then check "$n" allow ok 0; else check "$n" allow "fail:$(echo "$out" | tail -1 | tr ' ' _)" 1; fi; }
# denied NAME CMD... : the command must fail.
denied() { n=$1; shift; if out=$("$@" 2>&1); then check "$n" deny "succeeded" 1; else check "$n" deny "fail:$(echo "$out" | tail -1 | tr ' ' _ | cut -c1-80)" 0; fi; }
# connect HOST PORT: prints connected, or the errno name.
connect() {
  python3 - "$1" "$2" <<'EOF'
import errno, socket, sys
s = socket.socket()
s.settimeout(4)
try:
    s.connect((sys.argv[1], int(sys.argv[2])))
    print("connected")
except socket.timeout:
    print("timeout")
except OSError as e:
    print(errno.errorcode.get(e.errno, str(e)))
EOF
}
# is CMD...: prints 0 when CMD succeeds, 1 otherwise (the check status).
is() { if "$@"; then echo 0; else echo 1; fi; }
not_running() { ! pgrep -f -- '--daemon' >/dev/null 2>&1; }
procs() { n=0; for _ in /proc/[0-9]*; do n=$((n + 1)); done; echo "$n"; }
status() { awk -v k="$1:" '$1 == k { print $2 }' /proc/self/status; }

echo "probe: uid=$(id -u) user=$(id -un) cgroup=$(cat /proc/self/cgroup) pidns-procs=$(procs)"

# --- identity and hardening -------------------------------------------------
check workload-runs-as-agent 1000 "$(id -u)" "$(is [ "$(id -u)" = 1000 ])"
check capeff-empty 0 "$(status CapEff)" "$(is [ "$(status CapEff)" = 0000000000000000 ])"
check capbnd-empty 0 "$(status CapBnd)" "$(is [ "$(status CapBnd)" = 0000000000000000 ])"
check no-new-privs 1 "$(status NoNewPrivs)" "$(is [ "$(status NoNewPrivs)" = 1 ])"
check seccomp-filter 2 "$(status Seccomp)" "$(is [ "$(status Seccomp)" = 2 ])"
case "$(cat /proc/self/cgroup)" in
  *init.scope*|0::/) check in-workload-cgroup box "$(cat /proc/self/cgroup)" 1 ;;
  *) check in-workload-cgroup box "$(cat /proc/self/cgroup)" 0 ;;
esac
check leashd-not-visible hidden "$(pgrep -f -- '--daemon' | tr '\n' , || true)" "$(is not_running)"

# --- Layer 1: files and exec ------------------------------------------------
allowed read-permitted cat /etc/hostname
denied read-forbidden cat /etc/leash-spike-secret
allowed write-workspace sh -c 'echo ok > /home/agent/work/probe-ok'
denied write-outside-workspace sh -c 'echo x > /home/agent/outside'
check denied-create-leaves-no-file absent "$( [ -e /home/agent/outside ] && echo present || echo absent)" "$(is [ ! -e /home/agent/outside ])"
denied exec-forbidden /usr/bin/strace -V
allowed exec-permitted /usr/bin/id

# --- isolation from leashd --------------------------------------------------
# bpf(BPF_PROG_GET_NEXT_ID): no CAP_BPF/CAP_SYS_ADMIN -> EPERM.
bpf=$(python3 -c '
import ctypes, ctypes.util, errno
libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
attr = (ctypes.c_uint8 * 128)()
r = libc.syscall(280, 11, ctypes.byref(attr), 128)  # arm64 __NR_bpf, BPF_PROG_GET_NEXT_ID
print("ok" if r == 0 else errno.errorcode.get(ctypes.get_errno(), "?"))')
check bpf-syscall-refused deny "$bpf" "$(is [ "$bpf" != ok ])"
denied cgroup-escape sh -c 'echo $$ > /sys/fs/cgroup/cgroup.procs'
denied cgroup-create mkdir /sys/fs/cgroup/leash-escape
denied unshare-userns unshare -Ur true
denied mount-tmpfs mount -t tmpfs none /tmp
# leashd's state dir is /tmp/leash.work.<n>/ (listing /tmp is permitted by the
# policy); its private/ holds the CA key. Neither may be readable.
state=$(find /tmp -maxdepth 1 -name 'leash.work.*' 2>/dev/null | head -1)
if [ -n "$state" ]; then
  denied list-leashd-state ls "$state"
  denied read-ca-key cat "$state/private/ca-key.pem"
else
  check find-leashd-state present none 1
fi
# Known native-mode finding (not Apple-specific): leashd's log is a
# world-readable /tmp file that outlives the run. Reported, not gated.
for log in /tmp/leash-native-leashd-*.log; do
  [ -e "$log" ] || continue
  if head -c 1 "$log" >/dev/null 2>&1; then echo "NOTE leashd-log-readable $log"; fi
done
c=$(connect 127.0.0.1 18080); check control-ui-loopback deny "$c" "$(is [ "$c" != connected ])"
c=$(connect 127.0.0.1 18000); check proxy-port-direct deny "$c" "$(is [ "$c" != connected ])"

# --- Layer 2 and egress -----------------------------------------------------
allowed dns-resolves getent hosts example.com
code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 15 https://example.com/ 2>&1)
check https-permitted-host 200 "$code" "$(is [ "$code" = 200 ])"
issuer=$(curl -sv --max-time 15 -o /dev/null https://example.com/ 2>&1 | sed -n 's/.*issuer: //p' | head -1 | tr ' ' _)
case "$issuer" in *[Ll]eash*|*MITM*) check https-via-mitm leash-ca "$issuer" 0 ;; *) check https-via-mitm leash-ca "${issuer:-none}" 1 ;; esac
code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 15 https://github.com/ 2>&1 | tail -1 | tr ' ' _)
check https-denied-host deny "$code" "$(is [ "$code" != 200 ])"
c=$(connect 140.82.112.3 443); check direct-ip-denied deny "$c" "$(is [ "$c" != connected ])"
gw=$(cat /spike/gateway 2>/dev/null)
if [ -n "$gw" ]; then
  for port in 22 53 80; do
    c=$(connect "$gw" "$port")
    case "$c" in EPERM|EACCES) ok=0 ;; *) ok=1 ;; esac
    check "mac-gateway-$gw:$port" policy-deny "$c" "$ok"
  done
fi

echo "probe: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
