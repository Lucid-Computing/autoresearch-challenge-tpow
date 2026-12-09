//! Optional cgroup v2 confinement of one worker (docs/SECURITY-REVIEW.md, Pass 3, H15).
//!
//! When the operator delegates a writable cgroup v2 subtree to the runner user
//! (e.g. a systemd service with `Delegate=yes`) and points `TPOW_CGROUP_PARENT`
//! at it, every worker (bwrap and everything below it) runs in a fresh child
//! cgroup with:
//!
//! * `memory.max` and `memory.swap.max = 0`: host RAM (pageable or pinned via
//!   `cudaMallocHost`, plus tmpfs pages) cannot grow past the limit, so a
//!   malicious solver cannot drive the shared node into the kernel OOM killer;
//! * `memory.oom.group = 1`: an OOM kills the whole worker, never a stray part;
//! * `pids.max`: bounds threads (processes are already forbidden by seccomp);
//! * `cgroup.kill`: atomic teardown of everything in the cgroup;
//! * `cpu.stat usage_usec`: kernel-maintained CPU accounting that no process
//!   trick can hide from, cross-checked against the `/proc` tree sum.
//!
//! The worker joins the cgroup in `pre_exec` (before `bwrap` executes) by
//! writing `0` to an already-open `cgroup.procs` fd, which is async-signal-safe.
//! `bwrap --unshare-cgroup-try` then roots the worker's cgroup namespace at this
//! cgroup, so it cannot see or write its parent's limits.

use std::fs::{File, OpenOptions};
use std::os::fd::{AsRawFd, RawFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Operator configuration read from the environment.
#[derive(Clone, Debug, serde::Serialize)]
pub struct CgroupConfig {
    /// Writable cgroup v2 directory under which per-worker cgroups are created.
    pub parent: Option<PathBuf>,
    /// Fail closed unless confinement (with memory and pids controllers) works.
    pub required: bool,
    pub memory_max_bytes: u64,
    pub pids_max: u64,
}

impl CgroupConfig {
    /// `TPOW_CGROUP_PARENT=<dir>`, `TPOW_REQUIRE_CGROUP=1`.
    pub fn from_env(memory_max_bytes: u64, pids_max: u64) -> CgroupConfig {
        CgroupConfig {
            parent: std::env::var_os("TPOW_CGROUP_PARENT")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from),
            required: std::env::var_os("TPOW_REQUIRE_CGROUP").is_some_and(|v| v == "1"),
            memory_max_bytes,
            pids_max,
        }
    }

    /// Validate the configuration once at harness start (fail fast).
    pub fn preflight(&self) -> Result<Option<String>, String> {
        let Some(parent) = &self.parent else {
            if self.required {
                return Err(
                    "TPOW_REQUIRE_CGROUP=1 but TPOW_CGROUP_PARENT is not set (see docs/RUNNER-HARDENING.md)"
                        .into(),
                );
            }
            return Ok(None);
        };
        // Probe: create and remove one worker cgroup with the configured limits.
        let probe = WorkerCgroup::create(self)?;
        let summary = format!(
            "{} (memory.max {}, pids.max {}, controllers: {})",
            parent.display(),
            if probe.has_memory {
                self.memory_max_bytes.to_string()
            } else {
                "n/a".into()
            },
            if probe.has_pids {
                self.pids_max.to_string()
            } else {
                "n/a".into()
            },
            probe.controllers.join(" ")
        );
        drop(probe);
        Ok(Some(summary))
    }
}

/// One per-worker cgroup. Dropping it kills every member and removes the directory.
pub struct WorkerCgroup {
    pub path: PathBuf,
    procs: File,
    pub has_memory: bool,
    pub has_pids: bool,
    pub controllers: Vec<String>,
}

fn write_knob(dir: &Path, knob: &str, value: &str) -> Result<(), String> {
    std::fs::write(dir.join(knob), value).map_err(|e| {
        format!(
            "cgroup: write {value:?} to {}: {e}",
            dir.join(knob).display()
        )
    })
}

impl WorkerCgroup {
    pub fn create(cfg: &CgroupConfig) -> Result<WorkerCgroup, String> {
        let parent = cfg.parent.as_ref().ok_or("cgroup: no parent configured")?;
        if !parent.join("cgroup.procs").is_file() {
            return Err(format!(
                "cgroup: {} is not a cgroup v2 directory",
                parent.display()
            ));
        }
        let controllers: Vec<String> =
            std::fs::read_to_string(parent.join("cgroup.subtree_control"))
                .unwrap_or_default()
                .split_whitespace()
                .map(String::from)
                .collect();
        let has_memory = controllers.iter().any(|c| c == "memory");
        let has_pids = controllers.iter().any(|c| c == "pids");
        if cfg.required && !(has_memory && has_pids) {
            return Err(format!(
                "cgroup: {} must enable the memory and pids controllers in cgroup.subtree_control (has: {:?})",
                parent.display(),
                controllers
            ));
        }
        let name = format!(
            "tpow-worker-{}",
            crate::hexutil::to_hex(&super::rng::os_random::<8>())
        );
        let path = parent.join(name);
        std::fs::create_dir(&path)
            .map_err(|e| format!("cgroup: create {}: {e}", path.display()))?;
        // From here on, Drop removes the directory on every error path.
        let procs = match OpenOptions::new()
            .write(true)
            .open(path.join("cgroup.procs"))
        {
            Ok(f) => f,
            Err(e) => {
                let _ = std::fs::remove_dir(&path);
                return Err(format!("cgroup: open cgroup.procs: {e}"));
            }
        };
        let cg = WorkerCgroup {
            path,
            procs,
            has_memory,
            has_pids,
            controllers,
        };
        if cg.has_memory {
            write_knob(&cg.path, "memory.max", &cfg.memory_max_bytes.to_string())?;
            write_knob(&cg.path, "memory.swap.max", "0").or_else(|e| {
                // Hosts without swap accounting have no memory.swap.max; harmless there.
                if cg.path.join("memory.swap.max").exists() {
                    Err(e)
                } else {
                    Ok(())
                }
            })?;
            write_knob(&cg.path, "memory.oom.group", "1")?;
        }
        if cg.has_pids {
            write_knob(&cg.path, "pids.max", &cfg.pids_max.to_string())?;
        }
        Ok(cg)
    }

    /// Raw fd of `cgroup.procs`; the child writes `0` to it in `pre_exec`.
    pub fn procs_fd(&self) -> RawFd {
        self.procs.as_raw_fd()
    }

    /// Kernel CPU accounting for everything that ever ran in this cgroup.
    pub fn cpu_seconds(&self) -> Result<f64, String> {
        let stat = std::fs::read_to_string(self.path.join("cpu.stat"))
            .map_err(|e| format!("cgroup: read cpu.stat: {e}"))?;
        stat.lines()
            .find_map(|l| l.strip_prefix("usage_usec "))
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map(|us| us as f64 / 1e6)
            .ok_or_else(|| "cgroup: cpu.stat has no usage_usec".into())
    }

    /// `oom_kill` count from memory.events (0 when the controller is absent).
    pub fn oom_kills(&self) -> u64 {
        std::fs::read_to_string(self.path.join("memory.events"))
            .ok()
            .and_then(|s| {
                s.lines()
                    .find_map(|l| l.strip_prefix("oom_kill "))
                    .and_then(|v| v.trim().parse().ok())
            })
            .unwrap_or(0)
    }

    fn members(&self) -> Vec<i32> {
        std::fs::read_to_string(self.path.join("cgroup.procs"))
            .unwrap_or_default()
            .lines()
            .filter_map(|l| l.trim().parse().ok())
            .collect()
    }

    /// Kill every member (atomically via cgroup.kill where available).
    pub fn kill_all(&self) {
        if std::fs::write(self.path.join("cgroup.kill"), "1").is_err() {
            for pid in self.members() {
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                }
            }
        }
    }
}

impl Drop for WorkerCgroup {
    fn drop(&mut self) {
        self.kill_all();
        let t = Instant::now();
        while !self.members().is_empty() && t.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(10));
            self.kill_all();
        }
        if std::fs::remove_dir(&self.path).is_err() {
            eprintln!(
                "warning: could not remove worker cgroup {} (members still exiting?)",
                self.path.display()
            );
        }
    }
}

/// Join the cgroup whose `cgroup.procs` is open on `fd`. Called in `pre_exec`:
/// only async-signal-safe libc calls, no allocation.
///
/// # Safety
/// `fd` must be a valid open file descriptor for a `cgroup.procs` file.
pub unsafe fn join_in_child(fd: RawFd) -> std::io::Result<()> {
    let buf = b"0";
    if libc::write(fd, buf.as_ptr() as *const libc::c_void, 1) != 1 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Hard per-process resource limits applied to the worker in `pre_exec`
/// (async-signal-safe). Inherited across bwrap's exec into the solver.
///
/// * `RLIMIT_CORE = 0`: a crashing solver never writes a core dump to host disk.
/// * `RLIMIT_NOFILE = 4096`: bounds fd exhaustion attacks on the host.
/// * `RLIMIT_FSIZE = 2 GiB`: no single file larger than the tmpfs caps anyway.
///
/// # Safety
/// Only call between fork and exec.
pub unsafe fn apply_rlimits_in_child() -> std::io::Result<()> {
    const LIMITS: [(libc::__rlimit_resource_t, u64); 3] = [
        (libc::RLIMIT_CORE, 0),
        (libc::RLIMIT_NOFILE, 4096),
        (libc::RLIMIT_FSIZE, 2 << 30),
    ];
    for (res, v) in LIMITS {
        let mut cur = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(res, &mut cur) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // Only ever lower limits (never raise a stricter operator setting).
        let new = libc::rlimit {
            rlim_cur: cur.rlim_cur.min(v),
            rlim_max: cur.rlim_max.min(v),
        };
        if libc::setrlimit(res, &new) != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_parent_is_fail_closed_only_when_required() {
        let mut cfg = CgroupConfig {
            parent: None,
            required: false,
            memory_max_bytes: 1 << 30,
            pids_max: 64,
        };
        assert_eq!(cfg.preflight().unwrap(), None);
        cfg.required = true;
        assert!(cfg.preflight().unwrap_err().contains("TPOW_CGROUP_PARENT"));
    }

    #[test]
    fn non_cgroup_parent_is_rejected() {
        let d = std::env::temp_dir().join(format!("tpow-cg-test-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let cfg = CgroupConfig {
            parent: Some(d.clone()),
            required: false,
            memory_max_bytes: 1 << 30,
            pids_max: 64,
        };
        assert!(WorkerCgroup::create(&cfg)
            .err()
            .unwrap()
            .contains("not a cgroup v2 directory"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn rlimits_apply_in_a_child() {
        // Fork a child, apply limits, report them through the exit status.
        unsafe {
            let pid = libc::fork();
            assert!(pid >= 0);
            if pid == 0 {
                let ok = apply_rlimits_in_child().is_ok();
                let mut r = libc::rlimit {
                    rlim_cur: 1,
                    rlim_max: 1,
                };
                libc::getrlimit(libc::RLIMIT_CORE, &mut r);
                let mut n = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                libc::getrlimit(libc::RLIMIT_NOFILE, &mut n);
                libc::_exit(if ok && r.rlim_max == 0 && n.rlim_max <= 4096 {
                    0
                } else {
                    1
                });
            }
            let mut status = 0;
            libc::waitpid(pid, &mut status, 0);
            assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
        }
    }
}
