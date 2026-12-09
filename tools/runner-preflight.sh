#!/usr/bin/env bash
# Host posture checks for a ranked TPoW GPU runner (docs/RUNNER-HARDENING.md).
#
#   tools/runner-preflight.sh [--strict] [--gpu-index N]
#
# Two classes of checks:
#   HARD    always enforced: the run is unsafe or meaningless without them.
#   POSTURE infrastructure isolation that protects the host's network (e.g. the
#           RISE network) if a submission ever escaped the sandbox. Reported as
#           WARN by default and enforced with --strict / TPOW_PREFLIGHT_STRICT=1.
#
# Operator inputs (environment, typically the runner's .env file):
#   TPOW_EGRESS_DENY_TARGETS  space-separated host:port pairs that MUST be
#                             unreachable from the runner (internal services,
#                             Slurm controller, storage, BMC/IPMI, LDAP, ...).
#                             Never printed: workflow logs are public.
#   TPOW_EGRESS_ALLOW_ONLY=1  the host must not reach arbitrary internet hosts
#                             (egress allow-list / proxy in place).
#   TPOW_RUNNER_EPHEMERAL=1   operator assertion that the runner is ephemeral
#                             (JIT / --ephemeral, fresh host or VM per job).
#
# Exit status: 0 when no check FAILs, 1 otherwise. Output contains no internal
# addresses or secrets and is safe for public logs.
set -uo pipefail
export LC_ALL=C

STRICT="${TPOW_PREFLIGHT_STRICT:-0}"
GPU_INDEX="${TPOW_GPU_INDEX:-0}"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --strict) STRICT=1; shift ;;
    --gpu-index) GPU_INDEX="$2"; shift 2 ;;
    *) echo "runner-preflight: unknown argument $1" >&2; exit 2 ;;
  esac
done
[[ "$STRICT" == "1" ]] || STRICT=0
[[ "$GPU_INDEX" =~ ^[0-9]+$ ]] || { echo "runner-preflight: invalid GPU index" >&2; exit 2; }

FAILS=0
WARNS=0
pass() { printf '  PASS     %s\n' "$1"; }
info() { printf '  INFO     %s\n' "$1"; }
hard_fail() { printf '  FAIL     %s\n' "$1"; FAILS=$((FAILS + 1)); }
posture() {
  # posture <ok:0|1> <message>
  if [[ "$1" == "0" ]]; then pass "$2"; return; fi
  if [[ "$STRICT" == "1" ]]; then
    printf '  FAIL     %s (strict)\n' "$2"; FAILS=$((FAILS + 1))
  else
    printf '  WARN     %s\n' "$2"; WARNS=$((WARNS + 1))
  fi
}

# tcp_open host port -> 0 if a TCP connection succeeds within 3 s.
tcp_open() {
  timeout 3 bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ "$1" "$2" >/dev/null 2>&1
}

echo "== TPoW runner preflight (strict=$STRICT) =="

echo "-- hard checks"
if [[ "$(id -u)" -eq 0 ]]; then
  hard_fail "runner runs as root (use a dedicated unprivileged runner user)"
else
  pass "runner user is unprivileged (uid $(id -u))"
fi

if ! command -v bwrap >/dev/null 2>&1; then
  hard_fail "bubblewrap (bwrap) is not installed"
elif bwrap --ro-bind / / --dev /dev --proc /proc --unshare-user --unshare-net --unshare-pid \
      --die-with-parent -- /bin/true >/dev/null 2>&1; then
  pass "bubblewrap with user, net and pid namespaces works"
else
  hard_fail "bubblewrap cannot create user/net/pid namespaces (Ubuntu 24.04: sysctl kernel.apparmor_restrict_unprivileged_userns=0, or setuid bwrap)"
fi

if pgrep -x nvidia-cuda-mps-control >/dev/null 2>&1 || pgrep -x nvidia-cuda-mps-server >/dev/null 2>&1; then
  hard_fail "CUDA MPS daemon is running (shared GPU contexts across users)"
else
  pass "no CUDA MPS daemon"
fi

if command -v nvidia-smi >/dev/null 2>&1; then
  mig="$(nvidia-smi --id="$GPU_INDEX" --query-gpu=mig.mode.current --format=csv,noheader 2>/dev/null | tr -d ' ')"
  case "$mig" in
    Enabled) hard_fail "MIG is enabled on GPU $GPU_INDEX" ;;
    *) pass "MIG not enabled on GPU $GPU_INDEX (${mig:-n/a})" ;;
  esac
  others="$(nvidia-smi --id="$GPU_INDEX" --query-compute-apps=pid --format=csv,noheader 2>/dev/null | grep -c . || true)"
  if [[ "${others:-0}" -gt 0 ]]; then
    hard_fail "GPU $GPU_INDEX already has $others compute process(es) (host not dedicated)"
  else
    pass "GPU $GPU_INDEX has no other compute processes"
  fi
else
  info "nvidia-smi not found (CPU-only host: GPU checks skipped)"
fi

echo "-- posture checks (protect the host network if the sandbox were ever escaped)"

# Privilege on the host.
if sudo -n true >/dev/null 2>&1; then
  posture 1 "runner user has passwordless sudo"
else
  posture 0 "runner user has no passwordless sudo"
fi
risky_groups=""
for g in $(id -nG 2>/dev/null); do
  case "$g" in
    sudo|wheel|admin|docker|lxd|libvirt|disk|adm|kvm|shadow) risky_groups="$risky_groups $g" ;;
  esac
done
if [[ -n "$risky_groups" ]]; then
  posture 1 "runner user is in privileged groups:$risky_groups"
else
  posture 0 "runner user is in no privileged groups"
fi

# Secrets visible to the job environment (the worker sandbox clears its env,
# but a sandbox escape would see the runner's).
secret_names="$(env | cut -d= -f1 | grep -E '(TOKEN|SECRET|PASSWORD|PASSWD|PRIVATE_KEY|API_KEY|ACCESS_KEY|CREDENTIAL)' \
  | grep -vE '^(ACTIONS_|GITHUB_|RUNNER_)' || true)"
if [[ -n "$secret_names" ]]; then
  posture 1 "job environment carries secret-looking variables: $(echo "$secret_names" | tr '\n' ' ')"
else
  posture 0 "no secret-looking variables in the job environment"
fi

# Shared or network filesystems: a cluster home/project mount on the runner is
# the most valuable target after an escape.
netfs="$(awk '$3 ~ /^(nfs|nfs4|cifs|smb3|smbfs|lustre|gpfs|beegfs|ceph|cephfs|fuse\.glusterfs|glusterfs|9p|fuse\.sshfs|afs|panfs|wekafs)$/ {print $3}' /proc/mounts | sort -u | tr '\n' ' ')"
if [[ -n "$netfs" ]]; then
  posture 1 "network/shared filesystems are mounted ($netfs) - unmount them on ranked runners"
else
  posture 0 "no network or shared filesystems mounted"
fi

# Egress isolation.
if tcp_open 169.254.169.254 80; then
  posture 1 "cloud/instance metadata endpoint 169.254.169.254 is reachable"
else
  posture 0 "instance metadata endpoint unreachable"
fi
if [[ -n "${TPOW_EGRESS_DENY_TARGETS:-}" ]]; then
  i=0
  for t in $TPOW_EGRESS_DENY_TARGETS; do
    i=$((i + 1))
    host="${t%:*}"; port="${t##*:}"
    if [[ -z "$host" || ! "$port" =~ ^[0-9]+$ ]]; then
      posture 1 "deny target #$i is malformed (expected host:port)"
    elif tcp_open "$host" "$port"; then
      posture 1 "internal deny target #$i is REACHABLE from the runner"
    else
      posture 0 "internal deny target #$i unreachable"
    fi
  done
else
  posture 1 "TPOW_EGRESS_DENY_TARGETS not configured (list internal services that must be unreachable)"
fi
if [[ "${TPOW_EGRESS_ALLOW_ONLY:-0}" == "1" ]]; then
  if tcp_open example.com 443 || tcp_open 1.1.1.1 443; then
    posture 1 "egress allow-list declared but arbitrary internet hosts are reachable"
  else
    posture 0 "arbitrary internet egress blocked (allow-list in place)"
  fi
else
  posture 1 "TPOW_EGRESS_ALLOW_ONLY not set (egress not restricted to GitHub + drand)"
fi

# Kernel attack-surface reduction (the sandbox still needs unprivileged userns).
check_sysctl() {
  # check_sysctl <key> <min> <message>
  local v
  v="$(sysctl -n "$1" 2>/dev/null || echo missing)"
  if [[ "$v" =~ ^[0-9]+$ && "$v" -ge "$2" ]]; then
    posture 0 "$1 = $v"
  else
    posture 1 "$1 = $v (want >= $2: $3)"
  fi
}
check_sysctl kernel.unprivileged_bpf_disabled 1 "no unprivileged eBPF"
check_sysctl kernel.kptr_restrict 1 "hide kernel pointers"
check_sysctl kernel.dmesg_restrict 1 "hide kernel log"
check_sysctl kernel.yama.ptrace_scope 1 "restrict ptrace"

# Runner lifecycle.
if [[ "${TPOW_RUNNER_EPHEMERAL:-0}" == "1" ]]; then
  posture 0 "operator asserts an ephemeral runner (TPOW_RUNNER_EPHEMERAL=1)"
else
  runner_cfg=""
  if [[ -n "${RUNNER_WORKSPACE:-}" ]]; then
    runner_cfg="$(dirname "$(dirname "$RUNNER_WORKSPACE")")/.runner"
  fi
  if [[ -n "$runner_cfg" && -r "$runner_cfg" ]] && grep -q '"ephemeral": *true' "$runner_cfg"; then
    posture 0 "runner is registered as ephemeral"
  else
    posture 1 "runner not known to be ephemeral (use JIT/--ephemeral runners on a fresh host or VM per job)"
  fi
fi

if command -v nvidia-smi >/dev/null 2>&1; then
  pm="$(nvidia-smi --id="$GPU_INDEX" --query-gpu=persistence_mode --format=csv,noheader 2>/dev/null | tr -d ' ')"
  ecc="$(nvidia-smi --id="$GPU_INDEX" --query-gpu=ecc.mode.current --format=csv,noheader 2>/dev/null | tr -d ' ')"
  [[ "$pm" == "Enabled" ]] && posture 0 "persistence mode enabled" || posture 1 "persistence mode is '$pm' (nvidia-smi -pm 1)"
  [[ "$ecc" == "Enabled" || "$ecc" == "[N/A]" ]] && posture 0 "ECC '$ecc'" || posture 1 "ECC is '$ecc'"
fi

echo "== preflight: $FAILS failed, $WARNS warnings =="
[[ "$FAILS" -eq 0 ]]
