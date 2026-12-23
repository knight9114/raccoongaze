use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use tokio::process::{Child, ChildStderr, ChildStdout};

use swarm_core::config::{
    effective::{ResolvedSandbox, ResolvedUpstream},
    host::HostSecrets,
    primitives::{FsAccessMode, ModelId},
};

use crate::{
    errors::SandboxError,
    proxy::{AuditHookHandler, ProxyHandle, SandboxProxyBinding},
};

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
        let status = self.child.wait().await?;
        #[cfg(target_os = "linux")]
        {
            self.pgid = None;
        }
        Ok(status)
    }

    /// Async graceful teardown: SIGTERM -> 200ms -> SIGKILL -> reap (never blocks Tokio workers).
    pub async fn terminate_gracefully(&mut self) {
        #[cfg(target_os = "linux")]
        if let Some(pgid) = self.pgid
            && let Some(pid) = rustix::process::Pid::from_raw(pgid)
        {
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::TERM);
            if tokio::time::timeout(std::time::Duration::from_millis(200), self.wait())
                .await
                .is_ok()
            {
                return;
            }
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
        }
        let _ = self.child.start_kill();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), self.wait()).await;
    }

    /// Immediate non-blocking kill safe for `Drop`.
    pub fn kill_process_group(&mut self) {
        #[cfg(target_os = "linux")]
        if let Some(pgid) = self.pgid
            && let Some(pid) = rustix::process::Pid::from_raw(pgid)
        {
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
        }
        let _ = self.child.start_kill();
    }
}

impl Drop for RunningSandbox {
    fn drop(&mut self) {
        self.kill_process_group();
        let _ = self.child.try_wait();
        let dir = std::mem::take(&mut self.run_dir);
        if !dir.as_os_str().is_empty() {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn_blocking(move || {
                    for attempt in 0..4 {
                        if std::fs::remove_dir_all(&dir).is_ok() || !dir.exists() {
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(25 * (attempt + 1)));
                    }
                });
            } else {
                let _ = std::fs::remove_dir_all(&dir);
            }
        }
    }
}

/// Decouples `swarm-sandbox` from `swarm-harnesses`: `swarm-agent` maps
/// `PreparedHarnessRun` directly into this struct inside the closure.
#[derive(Debug, Clone, Default)]
pub struct HarnessPlan {
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub staged_home_files: BTreeMap<PathBuf, String>,
    pub staged_ro_files: BTreeMap<PathBuf, String>,
    pub stdin_payload: Option<String>,
}

/// Inputs required to start the loopback proxy and launch a sandboxed harness process.
pub struct SpawnSandboxParams<'a> {
    pub run_id: &'a str,
    pub username: &'a str,
    pub model: &'a ModelId,
    pub upstream: &'a ResolvedUpstream,
    pub secrets: &'a HostSecrets,
    pub sandbox: &'a ResolvedSandbox,
    pub problem_dir: &'a Path,
    pub problem_access: FsAccessMode,
    pub preserved_home_rel: Option<&'a Path>,
    pub harness_bin: &'a Path,
    pub audit_handler: Option<AuditHookHandler>,
}

#[cfg(not(target_os = "linux"))]
pub async fn spawn_sandbox<F>(
    _params: SpawnSandboxParams<'_>,
    _build_plan: F,
) -> Result<RunningSandbox, SandboxError>
where
    F: FnOnce(&SandboxProxyBinding, &ResolvedSandbox) -> Result<HarnessPlan, SandboxError>,
{
    Err(SandboxError::UnsupportedPlatform)
}

#[cfg(target_os = "linux")]
pub async fn spawn_sandbox<F>(
    params: SpawnSandboxParams<'_>,
    build_plan: F,
) -> Result<RunningSandbox, SandboxError>
where
    F: FnOnce(&SandboxProxyBinding, &ResolvedSandbox) -> Result<HarnessPlan, SandboxError>,
{
    use std::os::unix::fs::PermissionsExt;
    use std::process::Stdio;

    use tokio::process::Command;

    use crate::{
        cmd::{RunScratchPaths, SandboxLaunchSpec, build_sandbox_command},
        proxy::start_sandbox_proxy,
    };

    if params.run_id.is_empty()
        || params
            .run_id
            .chars()
            .any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_')))
    {
        return Err(SandboxError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid run_id: {}", params.run_id),
        )));
    }

    // 0. Canonicalize and re-validate all host paths on disk
    let (canon_proj, canon_sandbox, canon_harness_bin) =
        canonicalize_and_validate_sandbox(&params).await?;

    // 1. Start the ephemeral loopback TLS -> upstream mTLS proxy
    let (binding, proxy_handle) = start_sandbox_proxy(
        params.model,
        params.upstream,
        &canon_sandbox.mcp_servers,
        params.secrets,
        params.audit_handler,
    )
    .await?;

    // 2. Build the harness plan before creating scratch dirs so adapter failures don't leak files
    let plan = build_plan(&binding, &canon_sandbox)?;

    // 3. Prepare isolated per-run local EXT4 scratch directories (mode 0700)
    let preserved_home = match params.preserved_home_rel {
        Some(rel) => {
            use std::path::Component;
            if rel.is_absolute()
                || rel.as_os_str().is_empty()
                || !rel.components().all(|c| matches!(c, Component::Normal(_)))
            {
                return Err(SandboxError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("invalid preserved_home_rel: {}", rel.display()),
                )));
            }
            Some(canon_sandbox.scratch_dir.join("sessions").join(rel))
        }
        None => None,
    };
    let run_dir = canon_sandbox
        .scratch_dir
        .join(format!("run-{}", params.run_id));
    let setup_and_spawn = async {
        tokio::fs::create_dir_all(&canon_sandbox.scratch_dir).await?;
        tokio::fs::DirBuilder::new()
            .mode(0o700)
            .create(&run_dir)
            .await?;
        tokio::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o700)).await?;

        let tmp_dir = run_dir.join("tmp");
        tokio::fs::create_dir(&tmp_dir).await?;
        let home_dir = match &preserved_home {
            Some(dir) => {
                tokio::fs::create_dir_all(dir).await?;
                tokio::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).await?;
                dir.clone()
            }
            None => {
                let dir = run_dir.join("home");
                tokio::fs::create_dir(&dir).await?;
                dir
            }
        };
        let ca_pem_file = run_dir.join("ca.pem");
        tokio::fs::write(&ca_pem_file, binding.ca_cert_pem.as_bytes()).await?;
        tokio::fs::set_permissions(&ca_pem_file, std::fs::Permissions::from_mode(0o400)).await?;

        write_staged_home_files(&home_dir, &plan.staged_home_files).await?;

        let staged_ro_mounts = write_staged_ro_files(&run_dir, &plan.staged_ro_files).await?;

        let scratch = RunScratchPaths {
            tmp_dir,
            home_dir,
            ca_pem_file,
            staged_ro_mounts,
        };

        let host_uid = rustix::process::getuid().as_raw();
        let host_gid = rustix::process::getgid().as_raw();

        let built = build_sandbox_command(&SandboxLaunchSpec {
            sandbox: &canon_sandbox,
            problem_dir: &canon_proj,
            problem_access: params.problem_access,
            proxy: &binding,
            scratch: &scratch,
            host_uid,
            host_gid,
            harness_bin: &canon_harness_bin,
            harness_args: &plan.args,
            harness_env: &plan.env,
        });

        // 4. Spawn with clean environment, isolated process group, and pre_exec setrlimit
        let rlimits = canon_sandbox.rlimits;
        let stdin_cfg = if plan.stdin_payload.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        };

        let mut cmd = Command::new(&built.program);
        cmd.args(&built.args)
            .env_clear()
            .envs(&built.env)
            .stdin(stdin_cfg)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0);

        let parent_pid = rustix::process::getpid();

        // SAFETY: rustix::process::{getrlimit, setrlimit} issue raw syscalls with zero heap allocations.
        unsafe {
            cmd.pre_exec(move || {
                use rustix::process::{
                    Resource, Rlimit, Signal, getppid, getrlimit, set_parent_process_death_signal,
                    setrlimit,
                };

                set_parent_process_death_signal(Some(Signal::KILL))
                    .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))?;
                if getppid() != Some(parent_pid) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "parent process exited before sandbox exec",
                    ));
                }

                let limits = [
                    (Resource::As, rlimits.max_memory_bytes),
                    (Resource::Cpu, rlimits.max_cpu_secs),
                    (Resource::Nofile, rlimits.max_open_files),
                    (Resource::Nproc, rlimits.max_processes),
                ];
                for (resource, requested) in limits {
                    let existing = getrlimit(resource);
                    let capped = match existing.maximum {
                        Some(hard) => requested.min(hard),
                        None => requested,
                    };
                    let lim = Rlimit {
                        current: Some(capped),
                        maximum: Some(capped),
                    };
                    setrlimit(resource, lim)
                        .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))?;
                }
                Ok(())
            });
        }

        let mut child = cmd.spawn()?;
        if let Some(payload) = plan.stdin_payload
            && let Some(mut stdin) = child.stdin.take()
        {
            tokio::spawn(async move {
                use tokio::io::AsyncWriteExt;
                if let Err(err) = stdin.write_all(payload.as_bytes()).await {
                    tracing::debug!(error = %err, "failed writing prompt to sandbox stdin");
                }
                let _ = stdin.shutdown().await;
            });
        }
        let pgid = child.id().map(|id| id as i32);

        Ok::<RunningSandbox, SandboxError>(RunningSandbox {
            child,
            pgid,
            _proxy: proxy_handle,
            run_dir: run_dir.clone(),
        })
    }
    .await;

    if setup_and_spawn.is_err() {
        let _ = tokio::fs::remove_dir_all(&run_dir).await;
    }

    setup_and_spawn
}

#[cfg(target_os = "linux")]
async fn write_staged_home_files(
    home_dir: &Path,
    files: &BTreeMap<PathBuf, String>,
) -> Result<(), SandboxError> {
    if files.is_empty() {
        return Ok(());
    }

    let home_dir = home_dir.to_path_buf();
    let files = files.clone();

    tokio::task::spawn_blocking(move || -> Result<(), SandboxError> {
        use rustix::fs::{CWD, Mode, OFlags, fchmod, mkdirat, openat};
        use rustix::io::Errno;
        use std::io::Write;
        use std::path::Component;

        let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let file_flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let file_mode = Mode::RUSR | Mode::WUSR;

        let map_open_err = |err: Errno, ctx: &Path| -> SandboxError {
            if matches!(err, Errno::LOOP | Errno::NOTDIR) {
                SandboxError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing to traverse symlink or non-directory at {}",
                        ctx.display()
                    ),
                ))
            } else {
                SandboxError::Io(std::io::Error::from_raw_os_error(err.raw_os_error()))
            }
        };

        let root_fd = openat(CWD, &home_dir, dir_flags, Mode::empty())
            .map_err(|e| map_open_err(e, &home_dir))?;

        for (rel_path, content) in &files {
            let mut segments = Vec::new();
            for comp in rel_path.components() {
                match comp {
                    Component::Normal(seg) => segments.push(seg),
                    _ => {
                        return Err(SandboxError::Io(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!("unsafe staged file path: {}", rel_path.display()),
                        )));
                    }
                }
            }
            let Some((file_name, parent_segs)) = segments.split_last() else {
                return Err(SandboxError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("empty staged file path: {}", rel_path.display()),
                )));
            };

            let mut owned_dir = None;
            for seg in parent_segs {
                let parent_ref = owned_dir.as_ref().unwrap_or(&root_fd);
                let next = match openat(parent_ref, *seg, dir_flags, Mode::empty()) {
                    Ok(fd) => fd,
                    Err(Errno::NOENT) => {
                        if let Err(err) = mkdirat(parent_ref, *seg, Mode::RWXU)
                            && err != Errno::EXIST
                        {
                            return Err(SandboxError::Io(std::io::Error::from_raw_os_error(
                                err.raw_os_error(),
                            )));
                        }
                        openat(parent_ref, *seg, dir_flags, Mode::empty())
                            .map_err(|e| map_open_err(e, rel_path))?
                    }
                    Err(err) => return Err(map_open_err(err, rel_path)),
                };
                owned_dir = Some(next);
            }

            let leaf_dir = owned_dir.as_ref().unwrap_or(&root_fd);
            let fd = openat(leaf_dir, *file_name, file_flags, file_mode)
                .map_err(|e| map_open_err(e, rel_path))?;
            fchmod(&fd, file_mode).map_err(|e| {
                SandboxError::Io(std::io::Error::from_raw_os_error(e.raw_os_error()))
            })?;

            let mut file = std::fs::File::from(fd);
            file.write_all(content.as_bytes())?;
        }
        Ok(())
    })
    .await
    .map_err(|e| SandboxError::Io(std::io::Error::other(e.to_string())))?
}

#[cfg(target_os = "linux")]
async fn write_staged_ro_files(
    run_dir: &Path,
    files: &BTreeMap<PathBuf, String>,
) -> Result<Vec<(PathBuf, PathBuf)>, SandboxError> {
    use std::os::unix::fs::PermissionsExt;
    use std::path::Component;

    if files.is_empty() {
        return Ok(Vec::new());
    }

    let ro_dir = run_dir.join("ro");
    tokio::fs::create_dir(&ro_dir).await?;

    let mut mounts = Vec::with_capacity(files.len());
    for (idx, (dst_path, content)) in files.iter().enumerate() {
        if !dst_path.is_absolute()
            || dst_path == Path::new("/")
            || dst_path
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        {
            return Err(SandboxError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("unsafe staged_ro_files path: {}", dst_path.display()),
            )));
        }
        let src = ro_dir.join(format!("file-{idx}"));
        tokio::fs::write(&src, content.as_bytes()).await?;
        tokio::fs::set_permissions(&src, std::fs::Permissions::from_mode(0o400)).await?;
        mounts.push((src, dst_path.clone()));
    }
    Ok(mounts)
}

#[cfg(target_os = "linux")]
async fn canonicalize_and_validate_sandbox(
    params: &SpawnSandboxParams<'_>,
) -> Result<(PathBuf, ResolvedSandbox, PathBuf), SandboxError> {
    use swarm_core::config::effective::ResolvedMcpTransport;
    use swarm_core::config::primitives::ExtraMount;
    use swarm_core::config::resolver::validate_mount_dir;

    let deny = |msg: String| {
        SandboxError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            msg,
        ))
    };

    // 1. Canonicalize workspace & scratch directories
    let canon_problem = tokio::fs::canonicalize(params.problem_dir).await?;
    validate_mount_dir(&canon_problem, params.username).map_err(|e| deny(e.to_string()))?;

    let canon_scratch = canonicalize_dir_for_create(&params.sandbox.scratch_dir).await?;
    validate_mount_dir(&canon_scratch, params.username).map_err(|e| deny(e.to_string()))?;

    let canon_agent_root = match &params.sandbox.agent_root_dir {
        Some(p) => {
            let c = tokio::fs::canonicalize(p).await?;
            validate_mount_dir(&c, params.username).map_err(|e| deny(e.to_string()))?;
            Some(c)
        }
        None => None,
    };

    let mut canon_mounts = Vec::with_capacity(params.sandbox.additional_mounts.len());
    for m in &params.sandbox.additional_mounts {
        let c = tokio::fs::canonicalize(&m.path).await?;
        validate_mount_dir(&c, params.username).map_err(|e| deny(e.to_string()))?;
        canon_mounts.push(ExtraMount {
            path: c,
            access: m.access,
        });
    }

    // 2. Canonicalize runtime_ro_dirs, harness binary, and stdio MCP binaries
    let mut canon_ro_dirs = Vec::with_capacity(params.sandbox.runtime_ro_dirs.len());
    for dir in &params.sandbox.runtime_ro_dirs {
        let c = tokio::fs::canonicalize(dir).await?;
        validate_canonical_ro_dir(&c).map_err(deny)?;
        canon_ro_dirs.push(c);
    }

    let canon_harness_bin = tokio::fs::canonicalize(params.harness_bin).await?;

    let mut canon_mcp_servers = params.sandbox.mcp_servers.clone();
    for server in &mut canon_mcp_servers {
        if let ResolvedMcpTransport::Stdio { bin, .. } = &mut server.transport {
            *bin = tokio::fs::canonicalize(&*bin).await?;
        }
    }

    // 3. Collect all canonicalized mTLS .pfx paths (LLM upstream + any HTTP MCP servers)
    let mut canon_pfx_paths = Vec::new();
    if let Some(id) = params.upstream.identity.as_ref()
        && (params.upstream.require_mtls
            || tokio::fs::try_exists(&id.pfx_path).await.unwrap_or(false))
    {
        canon_pfx_paths.push(tokio::fs::canonicalize(&id.pfx_path).await?);
    }
    for server in &canon_mcp_servers {
        if let ResolvedMcpTransport::Http {
            require_mtls,
            identity: Some(id),
            ..
        } = &server.transport
            && (*require_mtls || tokio::fs::try_exists(&id.pfx_path).await.unwrap_or(false))
        {
            canon_pfx_paths.push(tokio::fs::canonicalize(&id.pfx_path).await?);
        }
    }

    // 4. Re-verify no mount overlap and no mTLS key exposure on canonicalized paths
    let workspace_mounts: Vec<&Path> = std::iter::once(canon_problem.as_path())
        .chain(canon_agent_root.as_deref())
        .chain(canon_mounts.iter().map(|m| m.path.as_path()))
        .collect();

    for (i, a) in workspace_mounts.iter().enumerate() {
        for b in &workspace_mounts[i + 1..] {
            if a.starts_with(b) || b.starts_with(a) {
                return Err(deny(format!(
                    "canonicalized workspace mounts '{}' and '{}' overlap",
                    a.display(),
                    b.display()
                )));
            }
        }
        if a.starts_with(&canon_scratch) || canon_scratch.starts_with(a) {
            return Err(deny(format!(
                "canonicalized mount '{}' overlaps scratch_dir '{}'",
                a.display(),
                canon_scratch.display()
            )));
        }
    }

    for pfx in &canon_pfx_paths {
        for dir in workspace_mounts
            .iter()
            .copied()
            .chain(canon_ro_dirs.iter().map(PathBuf::as_path))
            .chain(std::iter::once(canon_scratch.as_path()))
        {
            if pfx.starts_with(dir) {
                return Err(deny(format!(
                    "canonicalized mount '{}' exposes host mTLS identity '{}'",
                    dir.display(),
                    pfx.display()
                )));
            }
        }
        if canon_harness_bin == *pfx {
            return Err(deny("harness binary resolves to host mTLS identity".into()));
        }
        for server in &canon_mcp_servers {
            if let ResolvedMcpTransport::Stdio { bin, .. } = &server.transport
                && bin == pfx
            {
                return Err(deny(
                    "stdio MCP binary resolves to host mTLS identity".into(),
                ));
            }
        }
    }

    let mut canon_sandbox = params.sandbox.clone();
    canon_sandbox.scratch_dir = canon_scratch;
    canon_sandbox.agent_root_dir = canon_agent_root;
    canon_sandbox.additional_mounts = canon_mounts;
    canon_sandbox.runtime_ro_dirs = canon_ro_dirs;
    canon_sandbox.mcp_servers = canon_mcp_servers;

    Ok((canon_problem, canon_sandbox, canon_harness_bin))
}

#[cfg(target_os = "linux")]
fn validate_canonical_ro_dir(dir: &Path) -> Result<(), String> {
    use std::path::Component;

    const FORBIDDEN_HOME_SUBDIRS: &[&str] = &[".swarm", ".ssh", ".gnupg", ".aws", ".kube"];

    if dir == Path::new("/") || dir == Path::new("/home") || dir.starts_with("/root") {
        return Err(format!(
            "canonicalized runtime_ro_dir '{}' is forbidden",
            dir.display()
        ));
    }
    if dir.components().any(|c| {
        matches!(
            c,
            Component::Normal(sub)
                if FORBIDDEN_HOME_SUBDIRS
                    .iter()
                    .any(|&f| sub == std::ffi::OsStr::new(f))
        )
    }) {
        return Err(format!(
            "canonicalized runtime_ro_dir '{}' exposes sensitive credential/config dir",
            dir.display()
        ));
    }
    if let Ok(rel) = dir.strip_prefix("/home") {
        let mut comps = rel.components();
        if comps.next().is_some() {
            match comps.next() {
                None => {
                    return Err(format!(
                        "canonicalized runtime_ro_dir '{}' is a user home root",
                        dir.display()
                    ));
                }
                Some(Component::Normal(sub))
                    if FORBIDDEN_HOME_SUBDIRS
                        .iter()
                        .any(|&f| sub == std::ffi::OsStr::new(f)) =>
                {
                    return Err(format!(
                        "canonicalized runtime_ro_dir '{}' exposes sensitive home subdir",
                        dir.display()
                    ));
                }
                _ => {}
            }
        }
    }
    Ok(())
}

/// Canonicalizes a directory that may not exist yet by canonicalizing its nearest
/// existing ancestor and re-appending the missing tail, rejecting dangling symlinks.
#[cfg(target_os = "linux")]
async fn canonicalize_dir_for_create(path: &Path) -> Result<PathBuf, SandboxError> {
    use std::path::Component;

    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(SandboxError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "scratch_dir '{}' must be absolute and normalized",
                path.display()
            ),
        )));
    }

    let mut tail = Vec::new();
    let mut cur = path;

    loop {
        if tokio::fs::try_exists(cur).await? {
            let mut resolved = tokio::fs::canonicalize(cur).await?;
            for part in tail.into_iter().rev() {
                resolved.push(part);
            }
            return Ok(resolved);
        }

        match tokio::fs::symlink_metadata(cur).await {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(SandboxError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("dangling symlink in scratch_dir path '{}'", cur.display()),
                )));
            }
            Ok(_) => {
                return Err(SandboxError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("unreadable path component '{}'", cur.display()),
                )));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let name = cur.file_name().ok_or_else(|| {
                    SandboxError::Io(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("invalid scratch_dir '{}'", path.display()),
                    ))
                })?;
                tail.push(name.to_os_string());
                cur = cur.parent().ok_or_else(|| {
                    SandboxError::Io(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        format!("no existing ancestor for '{}'", path.display()),
                    ))
                })?;
            }
            Err(err) => return Err(SandboxError::Io(err)),
        }
    }
}
