use std::{
    collections::BTreeMap,
    ffi::OsString,
    path::{Path, PathBuf},
};

use swarm_core::config::{effective::ResolvedSandbox, primitives::FsAccessMode};

use crate::proxy::SandboxProxyBinding;

/// Path inside the sandbox where the ephemeral CA PEM is bind-mounted read-only.
pub const SANDBOX_CA_PATH: &str = "/run/swarm/ca.pem";
pub const SANDBOX_HOME_PATH: &str = "/home/swarm";

#[derive(Debug, Clone)]
pub struct RunScratchPaths {
    /// Mounted to `/tmp` inside the sandbox.
    pub tmp_dir: PathBuf,
    /// Mounted to `/home/swarm` inside the sandbox (`HOME`).
    pub home_dir: PathBuf,
    /// Host path containing the public ephemeral CA PEM (mounted RO at `SANDBOX_CA_PATH`).
    pub ca_pem_file: PathBuf,
    /// `(host_src_path, sandbox_dst_path)` pairs bind-mounted read-only into `bwrap`
    /// (e.g., `/etc/claude-code/managed-settings.json`, `/etc/codex/hooks.json`, `/run/swarm/...`).
    pub staged_ro_mounts: Vec<(PathBuf, PathBuf)>,
}

#[derive(Debug, Clone)]
pub struct SandboxLaunchSpec<'a> {
    pub sandbox: &'a ResolvedSandbox,
    pub problem_dir: &'a Path,
    pub problem_access: FsAccessMode,
    pub proxy: &'a SandboxProxyBinding,
    pub scratch: &'a RunScratchPaths,
    pub host_uid: u32,
    pub host_gid: u32,
    /// Harness executable + arguments constructed by `swarm-harnesses`.
    pub harness_bin: &'a Path,
    pub harness_args: &'a [String],
    /// Harness-specific env vars (e.g., `ANTHROPIC_BASE_URL`, `ANTHROPIC_API_KEY`).
    pub harness_env: &'a BTreeMap<String, String>,
}

/// Pure, inspectable command description ready for `tokio::process::Command`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltSandboxCommand {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    pub env: BTreeMap<String, String>,
}

/// Builds the exact `pasta -4 ... -- bwrap ... -- <harness>` invocation verified on
/// `bwrap` 0.4/0.6 and `pasta` 0^20250217/0^20251210.
pub fn build_sandbox_command(spec: &SandboxLaunchSpec<'_>) -> BuiltSandboxCommand {
    let mut args: Vec<OsString> = Vec::with_capacity(64);

    // 1. pasta: IPv4-only loopback splice for LLM + external MCP ports (no --config-net)
    args.extend([
        OsString::from("-4"),
        OsString::from("-f"),
        OsString::from("-q"),
        OsString::from("-t"),
        OsString::from("none"),
        OsString::from("-u"),
        OsString::from("none"),
        OsString::from("-U"),
        OsString::from("none"),
    ]);
    let ports = spec
        .proxy
        .all_ports()
        .into_iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(",");
    args.push(OsString::from("-T"));
    args.push(OsString::from(ports));
    args.extend([
        OsString::from("--no-map-gw"),
        OsString::from("--no-udp"),
        OsString::from("--no-icmp"),
        OsString::from("--"),
    ]);

    // 2. bwrap: map back to host UID/GID (verified on 0.4 + 0.6), isolate PID/UTS/IPC
    args.push(spec.sandbox.bwrap_bin.as_os_str().to_os_string());
    args.extend([
        OsString::from("--unshare-user"),
        OsString::from("--uid"),
        OsString::from(spec.host_uid.to_string()),
        OsString::from("--gid"),
        OsString::from(spec.host_gid.to_string()),
        OsString::from("--unshare-pid"),
        OsString::from("--unshare-uts"),
        OsString::from("--unshare-ipc"),
        OsString::from("--die-with-parent"),
        OsString::from("--new-session"),
        OsString::from("--proc"),
        OsString::from("/proc"),
        OsString::from("--dev"),
        OsString::from("/dev"),
    ]);

    // Minimal read-only OS runtime trees
    for (flag, path) in [
        ("--ro-bind", "/usr"),
        ("--ro-bind", "/lib"),
        ("--ro-bind-try", "/lib64"),
        ("--ro-bind", "/bin"),
        ("--ro-bind-try", "/sbin"),
        ("--ro-bind-try", "/etc/ld.so.cache"),
        ("--ro-bind-try", "/etc/passwd"),
        ("--ro-bind-try", "/etc/group"),
    ] {
        push_bind(&mut args, flag, Path::new(path), Path::new(path));
    }

    // Per-run local EXT4 scratch mounts + ephemeral public CA cert
    push_bind(
        &mut args,
        "--bind",
        &spec.scratch.tmp_dir,
        Path::new("/tmp"),
    );
    push_bind(
        &mut args,
        "--bind",
        &spec.scratch.home_dir,
        Path::new(SANDBOX_HOME_PATH),
    );
    push_bind(
        &mut args,
        "--ro-bind",
        &spec.scratch.ca_pem_file,
        Path::new(SANDBOX_CA_PATH),
    );
    for (src, dst) in &spec.scratch.staged_ro_mounts {
        push_bind(&mut args, "--ro-bind", src, dst);
    }

    // Harness runtime dependencies (e.g., NVM Node / custom libs) — always RO
    for dir in &spec.sandbox.runtime_ro_dirs {
        push_bind(&mut args, "--ro-bind", dir, dir);
    }

    if !is_covered_by_ro_trees(spec.harness_bin, &spec.sandbox.runtime_ro_dirs) {
        push_bind(&mut args, "--ro-bind", spec.harness_bin, spec.harness_bin);
    }

    for mcp in &spec.sandbox.mcp_servers {
        if let swarm_core::config::effective::ResolvedMcpTransport::Stdio { bin, .. } =
            &mcp.transport
            && !is_covered_by_ro_trees(bin, &spec.sandbox.runtime_ro_dirs)
        {
            push_bind(&mut args, "--ro-bind", bin, bin);
        }
    }

    // Optional persistent agent root directory (if configured on ProblemSpec)
    if let Some(agent_root) = &spec.sandbox.agent_root_dir {
        let flag = bind_flag(spec.problem_access);
        push_bind(&mut args, flag, agent_root, agent_root);
    }

    // Primary problem workspace
    push_bind(
        &mut args,
        bind_flag(spec.problem_access),
        spec.problem_dir,
        spec.problem_dir,
    );

    // Validated additional workspace/reference mounts (already clamped by swarm-core)
    for mount in &spec.sandbox.additional_mounts {
        push_bind(&mut args, bind_flag(mount.access), &mount.path, &mount.path);
    }
    args.extend([OsString::from("--remount-ro"), OsString::from("/")]);
    args.push(OsString::from("--chdir"));
    args.push(spec.problem_dir.as_os_str().to_os_string());
    // Apply LD_LIBRARY_PATH strictly inside the sandbox so custom libs cannot break pasta/bwrap.
    if let Some(ld_lib_path) = spec.harness_env.get("LD_LIBRARY_PATH")
        && !ld_lib_path.is_empty()
    {
        args.push(OsString::from("--setenv"));
        args.push(OsString::from("LD_LIBRARY_PATH"));
        args.push(OsString::from(ld_lib_path));
    }
    args.push(OsString::from("--"));

    // 3. Harness binary + synthesized arguments
    args.push(spec.harness_bin.as_os_str().to_os_string());
    for arg in spec.harness_args {
        args.push(OsString::from(arg));
    }

    // 4. Clean allowlisted environment (applied after Command::env_clear())
    // Order: scrubbed user env -> mandatory sandbox invariants -> harness-specific vars.
    let mut env = BTreeMap::new();
    for (k, v) in &spec.sandbox.env {
        env.insert(k.clone(), v.clone());
    }
    env.insert("PATH".into(), "/usr/local/bin:/usr/bin:/bin".into());
    env.insert("HOME".into(), SANDBOX_HOME_PATH.into());
    env.insert("TMPDIR".into(), "/tmp".into());
    env.insert("LANG".into(), "C.UTF-8".into());
    // Force all TLS clients inside the sandbox to trust ONLY our ephemeral loopback CA
    env.insert("SSL_CERT_FILE".into(), SANDBOX_CA_PATH.into());
    env.insert("NODE_EXTRA_CA_CERTS".into(), SANDBOX_CA_PATH.into());
    env.insert("REQUESTS_CA_BUNDLE".into(), SANDBOX_CA_PATH.into());
    env.insert("CURL_CA_BUNDLE".into(), SANDBOX_CA_PATH.into());

    // Harness-specific vars (base URL -> proxy.base_url(), ephemeral bearer token, PATH) win last
    for (k, v) in spec.harness_env {
        if k == "LD_LIBRARY_PATH" {
            continue;
        }
        env.insert(k.clone(), v.clone());
    }

    BuiltSandboxCommand {
        program: spec.sandbox.pasta_bin.clone(),
        args,
        env,
    }
}

fn bind_flag(access: FsAccessMode) -> &'static str {
    match access {
        FsAccessMode::ReadOnly => "--ro-bind",
        FsAccessMode::ReadWrite => "--bind",
    }
}

fn push_bind(args: &mut Vec<OsString>, flag: &str, src: &Path, dst: &Path) {
    args.push(OsString::from(flag));
    args.push(src.as_os_str().to_os_string());
    args.push(dst.as_os_str().to_os_string());
}

fn is_covered_by_ro_trees(path: &Path, runtime_ro_dirs: &[PathBuf]) -> bool {
    const STANDARD_RO_TREES: &[&str] = &["/usr", "/lib", "/lib64", "/bin", "/sbin"];
    STANDARD_RO_TREES.iter().any(|root| path.starts_with(root))
        || runtime_ro_dirs.iter().any(|dir| path.starts_with(dir))
}
