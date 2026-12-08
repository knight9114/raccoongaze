use std::{collections::BTreeMap, path::PathBuf};

use tokio::process::{Child, ChildStderr, ChildStdout};

use crate::{errors::SandboxError, proxy::ProxyHandle};

pub struct RunningSandbox {
    child: Child,
    #[cfg(target_os = "linux")]
    pgid: Option<i32>,
    _proxy: ProxyHandle,
    run_dir: PathBuf,
}

impl RunningSandbox {
    pub fn stdout(&mut self) -> Option<ChildStdout> {
        self.child.stdout.take()
    }

    pub fn stderr(&mut self) -> Option<ChildStderr> {
        self.child.stderr.take()
    }

    pub async fn wait(&mut self) -> Result<std::process::ExitStatus, SandboxError> {
        Ok(self.child.wait().await?)
    }

    /// Immediately terminates `pasta`, `bwrap`, and all sandboxed grandchildren.
    pub fn kill_process_group(&mut self) {
        #[cfg(target_os = "linux")]
        if let Some(pgid) = self.pgid {
            if let Some(pid) = rustix::process::Pid::from_raw(pgid) {
                let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
            }
        }
        let _ = self.child.start_kill();
    }
}

impl Drop for RunningSandbox {
    fn drop(&mut self) {
        self.kill_process_group();
        let _ = std::fs::remove_dir_all(&self.run_dir);
    }
}

/// Decouples `swarm-sandbox` from `swarm-harnesses`: `swarm-agent` maps
/// `PreparedHarnessRun` directly into this struct inside the closure.
#[derive(Debug, Clone, Default)]
pub struct HarnessPlan {
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub staged_home_files: BTreeMap<PathBuf, String>,
}

#[cfg(target_os = "linux")]
pub async fn spawn_sandbox<F>(
    run_id: &str,
    model: &ModelId,
    upstream: &ResolvedUpstream,
    secrets: &HostSecrets,
    sandbox: &ResolvedSandbox,
    project_dir: &Path,
    project_access: FsAccessMode,
    harness_bin: &Path,
    harness_args: &[String],
    build_harness_env: F,
) -> Result<RunningSandbox, SandboxError>
where
    F: FnOnce(&SandboxProxyBinding) -> BTreeMap<String, String>,
{
    use std::os::unix::fs::PermissionsExt;

    // 1. Start the ephemeral loopback TLS -> upstream mTLS proxy
    let (binding, proxy_handle) =
        start_sandbox_proxy(model, upstream, &sandbox.mcp_servers, secrets).await?;

    // 2. Prepare isolated per-run local EXT4 scratch directories (mode 0700)
    let run_dir = sandbox.scratch_dir.join(format!("run-{run_id}"));
    let tmp_dir = run_dir.join("tmp");
    let home_dir = run_dir.join("home");
    let ca_pem_file = run_dir.join("ca.pem");

    tokio::fs::create_dir_all(&tmp_dir).await?;
    tokio::fs::create_dir_all(&home_dir).await?;
    tokio::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o700)).await?;
    tokio::fs::write(&ca_pem_file, binding.ca_cert_pem.as_bytes()).await?;
    tokio::fs::set_permissions(&ca_pem_file, std::fs::Permissions::from_mode(0o400)).await?;

    write_staged_home_files(&home_dir, &plan.staged_home_files).await?;

    let scratch = RunScratchPaths {
        tmp_dir,
        home_dir,
        ca_pem_file,
    };

    let host_uid = rustix::process::getuid().as_raw();
    let host_gid = rustix::process::getgid().as_raw();
    let harness_env = build_harness_env(&binding);

    let built = build_sandbox_command(&SandboxLaunchSpec {
        sandbox,
        project_dir,
        project_access,
        proxy: &binding,
        scratch: &scratch,
        host_uid,
        host_gid,
        harness_bin,
        harness_args,
        harness_env: &harness_env,
    });

    // 3. Spawn with clean environment, isolated process group, and pre_exec setrlimit
    let rlimits = sandbox.rlimits;
    let mut cmd = Command::new(&built.program);
    cmd.args(&built.args)
        .env_clear()
        .envs(&built.env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);

    // SAFETY: rustix::process::setrlimit issues a raw syscall with zero heap allocations.
    unsafe {
        cmd.pre_exec(move || {
            use rustix::process::{Resource, Rlimit, setrlimit};

            let limits = [
                (Resource::As, rlimits.max_memory_bytes),
                (Resource::Cpu, rlimits.max_cpu_secs),
                (Resource::Nofile, rlimits.max_open_files),
                (Resource::Nproc, rlimits.max_processes),
            ];
            for (resource, val) in limits {
                let lim = Rlimit {
                    current: Some(val),
                    maximum: Some(val),
                };
                setrlimit(resource, lim)
                    .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))?;
            }
            Ok(())
        });
    }

    let child = cmd.spawn()?;
    let pgid = child.id().map(|id| id as i32);

    Ok(RunningSandbox {
        child,
        pgid,
        _proxy: proxy_handle,
        run_dir,
    })
}

#[cfg(target_os = "linux")]
async fn write_staged_home_files(
    home_dir: &Path,
    files: &BTreeMap<PathBuf, String>,
) -> Result<(), SandboxError> {
    use std::os::unix::fs::PermissionsExt;
    use std::path::Component;

    for (rel_path, content) in files {
        if rel_path.is_absolute()
            || rel_path
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::RootDir))
        {
            return Err(SandboxError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("unsafe staged file path: {}", rel_path.display()),
            )));
        }
        let dest = home_dir.join(rel_path);
        if let Some(parent) = dest.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        tokio::fs::write(&dest, content.as_bytes()).await?;
        tokio::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o600)).await?;
    }
    Ok(())
}
