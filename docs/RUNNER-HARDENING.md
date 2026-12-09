# Hardening the ranked GPU runners (operator runbook)

**Audience:** whoever operates the self-hosted GPU runners that score TPoW
submissions (Lucid, Yukon / Layr-Labs, and the hosting site, e.g. RISE in Luleå).
**Companion:** threat analysis in [`SECURITY-REVIEW.md`](SECURITY-REVIEW.md) §12 (Pass 3).

## 0. Why this document exists

Scoring a submission means **compiling and running code written by an anonymous
external contestant on a GPU host**. That is the purpose of the challenge, not a
side effect. The repository confines that code in several layers: the build and
the run both happen inside bubblewrap with no network, a read-only allow-listed
filesystem, seccomp, rlimits, an optional cgroup, a single GPU and time limits.
None of those layers is a virtual machine. A Linux kernel or NVIDIA driver
vulnerability could let a submission out of the sandbox and onto the host with
the runner user's privileges.

The infrastructure must therefore be built so that **a full sandbox escape on a
runner host is a contained incident**: no path into the hosting site's network,
no shared storage, no credentials worth stealing, no persistence beyond one job.
The repository cannot enforce that; the items marked **[MUST]** below are the
guardrails the host operator owns.

## 1. Go-live checklist

Accept external submissions only when every **[MUST]** is true.

| # | Guardrail | Owner | Verified by |
|---|---|---|---|
| G1 | **[MUST]** The runner group that holds the GPU runners admits **only** the workflow `<owner>/<repo>/.github/workflows/benchmark-gpu.yml@refs/heads/main` ("Selected workflows"), and only this repository | GitHub org admin | org settings screenshot |
| G2 | **[MUST]** Branch protection on `main` (no direct pushes, required review, CODEOWNERS on `.github/`, `src/`, `worker/`, `tools/`, `leaderboards/`, `setup.sh`, `benchmark.sh`) | repo admin | repo settings |
| G3 | **[MUST]** Runners are **ephemeral**: one job per runner (`--ephemeral` or JIT config), on a host or VM that is reimaged or destroyed after every job | infra | preflight "ephemeral" line, runner config |
| G4 | **[MUST]** Runner hosts sit in an **isolated network segment**: default-deny egress, allow-list only GitHub + drand (§4), no route to the site's internal ranges, BMC/IPMI, storage, schedulers or other tenants; no inbound access except from management | site network team | `tools/runner-preflight.sh --strict` with `TPOW_EGRESS_DENY_TARGETS` |
| G5 | **[MUST]** No shared filesystems (NFS/Lustre/GPFS/BeeGFS home or project mounts), no cluster credentials (Slurm `munge.key`, Kerberos keytabs, SSH keys, cloud credentials) on runner hosts | infra | preflight "shared filesystems" line, manual audit |
| G6 | **[MUST]** The runner runs as a **dedicated unprivileged user**: not root, no sudo, not in `docker`/`lxd`/`disk`/`adm` | infra | preflight hard check + posture |
| G7 | **[MUST]** Hosts are dedicated to ranked runs: no other tenants, users or Slurm jobs on the same node while a runner is registered | infra | preflight "no other compute processes" |
| G8 | **[SHOULD]** Worker cgroup confinement enabled (`TPOW_CGROUP_PARENT`, §5), then repository variable `TPOW_REQUIRE_CGROUP=1` | infra + repo admin | run.json `cgroup.enabled` |
| G9 | **[SHOULD]** Repository variable `TPOW_PREFLIGHT_STRICT=1` once G3-G7 pass, so any drift fails the job before untrusted code runs | repo admin | workflow log |
| G10 | **[SHOULD]** Kernel and NVIDIA driver patched and pinned; sysctls from §6; GPU per §7 | infra | preflight |
| G11 | **[SHOULD]** Monitoring and a kill switch (§8) | infra | drill |

Strongest option, if the site can provide it: **one throwaway VM per job with
the GPU passed through (VFIO)**, created from a golden image and destroyed after
the job. A sandbox escape then lands in a VM with no network route anywhere
except GitHub. Bare-metal ephemeral hosts are acceptable when G3-G7 hold.

## 2. GitHub-side controls (G1, G2)

**What the repository guarantees (Pass 3, H18):**

* Ranked workflows call the executor as
  `<owner>/<repo>/.github/workflows/benchmark-gpu.yml@main`, never via a local
  `./` path, which would resolve to the submission branch. A submission can only
  change `solvers/<track>/`, and a forged caller still gets the `main` executor.
* The executor checks out the harness at its own commit
  (`job.workflow_sha`), refuses to run if that commit is not on `main`, verifies
  the submission surface, compiles and runs the solver in sandboxes, and
  deletes the untrusted checkout before any build.
* `tools/check-repo.py` (CI) fails if a ranked workflow uses a local executor
  path or a different repository, or if any self-hosted job is reachable from a
  `push` / `pull_request` trigger.

**What only the GitHub org can enforce:**

* **G1 runner group restriction.** Without it, anyone who can dispatch a
  workflow (repository writers, the Yukon integration token, a compromised
  account) can run arbitrary unsandboxed steps on the GPU host. This is the
  single most important control. Settings → Actions → Runner groups → the GPU
  group → *Repository access: selected* (this repository) and *Workflow access:
  selected workflows* = `<owner>/<repo>/.github/workflows/benchmark-gpu.yml@refs/heads/main`.
  (Workflow restrictions on runner groups may need GitHub Enterprise Cloud; if they
  are unavailable, put the runners in a dedicated organisation that contains only
  this repository and restrict who can dispatch.)
* **When copying the repository** (e.g. to the Layr-Labs upstream), rewrite the
  `owner/repo` in every `.github/workflows/benchmark-<track>.yml`. CI fails
  until you do:
  `sed -i 's#Lucid-Computing/autoresearch-challenge-tpow#Layr-Labs/<new-repo>#' .github/workflows/benchmark-*.yml`.
* Keep **fork pull-request workflows** requiring approval, and never add
  `pull_request_target` (the linter forbids it).
* Store **no secrets** in this repository or its environments. Ranked jobs need
  none: `GITHUB_TOKEN` is `contents: read`.

## 3. Host placement and lifecycle (G3, G5, G6, G7)

* **Ephemeral runners.** Register each runner with a just-in-time config
  (`POST /orgs/{org}/actions/runners/generate-jitconfig`) or `--ephemeral`, run
  exactly one job, then reimage or destroy the host or VM. A long-lived runner
  turns a single escape into persistence: its registration credentials
  (`.runner`, `.credentials*`) would let an attacker receive future jobs and
  tamper with other contestants' scores.
* **Not on a shared HPC partition.** Do not run the runner on nodes that also
  serve the site's Slurm users. A compute node typically has the cluster's
  shared home and project filesystems mounted, the `munge` key (which lets any
  holder submit jobs as any user) and a route to the scheduler and storage
  networks. Carve out dedicated nodes, remove them from Slurm, and unmount all
  shared filesystems.
* **Unprivileged runner user** (`tpow-runner`): no sudo, no privileged groups,
  home directory not shared, no SSH agent or keys. Pre-install every dependency
  (§9), so `setup.sh` never needs `sudo` or network installs on ranked hosts.
* **One job per host at a time** (`maxConcurrentWorkflows: 1` per track, plus
  the GPU `flock` in `benchmark.sh`). Score fidelity also requires an idle box.

## 4. Network (G4)

The sandboxed worker has **no network at all** (`--unshare-net`), and neither
does the sandboxed compiler. The host itself needs only:

| Purpose | When | Destinations |
|---|---|---|
| GitHub Actions runner (jobs, logs, artifacts) | always | the hosts in GitHub's "Communication requirements for self-hosted runners" doc (`github.com`, `api.github.com`, `*.actions.githubusercontent.com`, `codeload.github.com`, `objects.githubusercontent.com`, `results-receiver.actions.githubusercontent.com`, artifact/cache blob storage, ...) |
| drand public beacon (optional: harness falls back safely) | each run | `api.drand.sh`, `api2.drand.sh`, `api3.drand.sh` |
| Setup (only if not pre-provisioned, §9) | image build | `static.rust-lang.org`, `sh.rustup.rs`, `index.crates.io`, `static.crates.io`, `github.com` (CUTLASS), distro mirrors |

Recommended shape:

* A dedicated VLAN/VRF for runner hosts. **Default-deny egress** through an
  SNI-filtering forward proxy that allows exactly the hosts above. GitHub uses
  CDN IP ranges that change, so name-based filtering is more robust than IP lists.
* Explicit deny for RFC 1918 / site ranges, link-local `169.254.0.0/16`
  (instance metadata), BMC/IPMI, storage, scheduler and identity networks.
* No inbound connections except management from a bastion. Disable or firewall
  the BMC from the runner's own interface.
* Host firewall as a second layer, e.g. nftables (adapt the proxy address):

```
table inet tpow_runner {
  chain output {
    type filter hook output priority 0; policy drop;
    oif "lo" accept
    ct state established,related accept
    ip daddr <proxy-ip> tcp dport 3128 accept      # all egress via the allow-list proxy
    udp dport 53 ip daddr <resolver-ip> accept     # or resolve via the proxy only
  }
}
```

Declare in the runner's `.env` what must stay unreachable, and turn on strict mode:

```
TPOW_EGRESS_DENY_TARGETS=<slurm-ctl>:6817 <nfs-server>:2049 <bmc>:443 <ldap>:636 <internal-git>:443
TPOW_EGRESS_ALLOW_ONLY=1
TPOW_RUNNER_EPHEMERAL=1
```

`tools/runner-preflight.sh` probes these from the runner before any submission
code runs and never prints the targets (logs are public).

## 5. Resource confinement (G8)

Each worker already gets a private 1 GiB tmpfs scratch, bounded `/tmp` and
`/dev/shm`, `RLIMIT_CORE=0`, `RLIMIT_NOFILE=4096`, `RLIMIT_FSIZE=2 GiB`, a
single-process seccomp policy, and per-trial plus whole-run timeouts
(`run_deadline_s`, 1800 s by default). The compiler runs under a 32 GiB
address-space cap. **Host RAM is the remaining shared resource**: pinned
(`cudaMallocHost`) or ordinary allocations could otherwise push the whole node
into the kernel OOM killer. Give the runner a delegated cgroup v2 subtree:

```ini
# /etc/systemd/system/tpow-runner.service (excerpt)
[Service]
User=tpow-runner
Delegate=yes
MemoryMax=96G          # whole runner + harness + worker
TasksMax=8192
ExecStartPre=+/usr/local/sbin/tpow-runner-cgroup-setup
ExecStart=/opt/actions-runner/run.sh --jitconfig ${JITCONFIG}
Environment=TPOW_CGROUP_PARENT=/sys/fs/cgroup/system.slice/tpow-runner.service/workers
```

```bash
# /usr/local/sbin/tpow-runner-cgroup-setup (runs as root before the runner starts)
set -euo pipefail
cg=/sys/fs/cgroup/system.slice/tpow-runner.service
mkdir -p "$cg/runner" "$cg/workers"
# cgroup v2 "no internal processes": move the service's processes into a leaf first.
for p in $(cat "$cg/cgroup.procs"); do echo "$p" > "$cg/runner/cgroup.procs" || true; done
echo "+memory +pids +cpu" > "$cg/cgroup.subtree_control"
echo "+memory +pids" > "$cg/workers/cgroup.subtree_control"
chown -R tpow-runner: "$cg/workers"
```

Validate this on the actual host (systemd versions differ), then set the
repository variable `TPOW_REQUIRE_CGROUP=1`. From then on a missing or
misconfigured cgroup fails the job instead of running unconfined. Per worker the
harness sets `memory.max` (`worker_memory_max_bytes`, default 32 GiB),
`memory.swap.max=0`, `memory.oom.group=1` and `pids.max` (`worker_pids_max`,
default 1024). It kills the cgroup atomically with `cgroup.kill` and
cross-checks the CPU budget against the kernel's `cpu.stat`.

If the service uses `NoNewPrivileges=yes`, bubblewrap must be the
non-setuid build relying on unprivileged user namespaces (Ubuntu 24.04:
`kernel.apparmor_restrict_unprivileged_userns=0`).

## 6. Kernel posture (G10)

Bubblewrap needs unprivileged user namespaces. Reduce the rest of the attack surface:

```
kernel.apparmor_restrict_unprivileged_userns = 0   # required by bwrap (Ubuntu 24.04)
kernel.unprivileged_bpf_disabled = 1
kernel.kptr_restrict = 1
kernel.dmesg_restrict = 1
kernel.yama.ptrace_scope = 1
fs.protected_symlinks = 1
fs.protected_hardlinks = 1
```

Track kernel and NVIDIA driver security bulletins; a driver or kernel local
privilege escalation is the realistic path out of the sandbox. Patch, reimage,
and re-run `tools/runner-preflight.sh --strict`.

## 7. GPU settings

* Persistence mode on (`nvidia-smi -pm 1`), MIG off, **no MPS daemon**, ECC on,
  default power limit (the harness rejects a changed limit).
* Restrict clock changes to root: `nvidia-smi -acp 1` (applications-clocks
  permission RESTRICTED).
* Expose only the GPUs the runner should use. The harness binds a single
  `/dev/nvidia<minor>` into the sandbox and checks for foreign GPU contexts.
* After an incident, or a job that ends with GPU Xid errors: drain, reset
  (`nvidia-smi -r`) or reimage before the next job.

## 8. Monitoring, kill switch, incident response (G11)

* **Kill switch:** disable the runner group, or the `benchmark-*.yml` workflows,
  in GitHub. Both stop new dispatches immediately. Keep the host-side shutdown
  procedure for runners documented.
* **Alert on:** outbound connection attempts denied by the proxy or firewall
  from runner hosts; processes owned by the runner user outside the job window;
  kernel `oops`/`BUG`/lockdep, NVIDIA Xid events; new SUID files or kernel modules;
  `auditd` events for the runner user touching `/proc/*/mem`, `ptrace`, `mount`,
  `bpf`.
* **If an escape is suspected:** disable the runner group, isolate the host
  (do not reuse it), preserve the job logs plus `run.json`/`provenance.json`
  artifacts, rotate the GitHub App / Yukon tokens and runner registrations,
  reimage, and report privately via `SECURITY.md`.

## 9. Pre-provisioned image (reproducibility, no network installs)

Bake into the host or VM image, so `setup.sh` only verifies:
Ubuntu 24.04, the pinned NVIDIA driver, CUDA 12.8.x (`nvcc` ≥ 12.4), gcc/g++,
git, curl, jq, `bubblewrap` (≥ 0.9), `util-linux` (`flock`), Rust 1.97.0 via
rustup for the runner user, `cargo fetch --locked` for this repository, and
CUTLASS v3.9.2 at the commit pinned in `tools/fetch-cutlass.sh`.

## 10. Responsibility split

| Layer | Repository (Lucid) | Yukon / GitHub org | Hosting site (e.g. RISE) |
|---|---|---|---|
| What a submission may change | `editablePaths`, workflow re-verification | builds submission commits, enforces `editablePaths` | - |
| Which code may run on runners | executor pinned to `main`, provenance checks, CI linter | **runner group workflow restriction**, branch protection, token hygiene | - |
| Build and run confinement | bwrap, seccomp, rlimits, tmpfs caps, timeouts, cgroup support, preflight | - | cgroup delegation, kernel and driver patching, sysctls |
| Blast radius of an escape | - | ephemeral runner registration | **dedicated hosts or VMs, network segmentation and egress allow-list, no shared storage or credentials, reimage per job, monitoring** |
