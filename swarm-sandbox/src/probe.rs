use std::path::{Path, PathBuf};

use tokio::process::Command;

use crate::errors::SandboxError;
use swarm_core::config::host::{SandboxCapabilities, SandboxProfile};

/// Runs on `swarm node` startup: captures raw `bwrap`/`pasta` versions and executes
/// a 100ms live smoke test with our exact UID-mapped `pasta -4` + `bwrap` flags.
pub async fn probe_host_sandbox(
    bwrap_bin: PathBuf,
    pasta_bin: PathBuf,
    default_scratch_dir: PathBuf,
) -> Result<SandboxProfile, SandboxError> {
    let bwrap_version_raw = run_version(&bwrap_bin).await?;
    let pasta_version_raw = run_version(&pasta_bin).await?;

    #[cfg(target_os = "linux")]
    smoke_test_linux(&bwrap_bin, &pasta_bin).await?;

    Ok(SandboxProfile {
        bwrap_bin,
        bwrap_version_raw,
        pasta_bin,
        pasta_version_raw,
        capabilities: SandboxCapabilities {
            bwrap_clearenv: false, // Handled via Command::env_clear() across 0.4 + 0.6
            bwrap_die_with_parent: true,
            user_namespaces_enabled: true,
        },
        default_scratch_dir,
    })
}

async fn run_version(bin: &Path) -> Result<String, SandboxError> {
    let out = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        Command::new(bin).arg("--version").output(),
    )
    .await
    .map_err(|_| SandboxError::ProbeFailed(format!("{} --version timed out", bin.display())))??;
    if !out.status.success() {
        return Err(SandboxError::ProbeFailed(format!(
            "{} --version exited with {}",
            bin.display(),
            out.status
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

#[cfg(target_os = "linux")]
async fn smoke_test_linux(bwrap_bin: &Path, pasta_bin: &Path) -> Result<(), SandboxError> {
    let uid = rustix::process::getuid().as_raw().to_string();
    let gid = rustix::process::getgid().as_raw().to_string();

    let out = Command::new(pasta_bin)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .args([
            "-4",
            "-q",
            "-t",
            "none",
            "-u",
            "none",
            "-U",
            "none",
            "-T",
            "18443",
            "--no-map-gw",
            "--no-udp",
            "--no-icmp",
            "--",
        ])
        .arg(bwrap_bin)
        .args([
            "--unshare-user",
            "--uid",
            &uid,
            "--gid",
            &gid,
            "--unshare-pid",
            "--unshare-uts",
            "--unshare-ipc",
            "--die-with-parent",
            "--ro-bind",
            "/usr",
            "/usr",
            "--ro-bind",
            "/lib",
            "/lib",
            "--ro-bind-try",
            "/lib64",
            "/lib64",
            "--ro-bind",
            "/bin",
            "/bin",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--",
            "true",
        ])
        .output()
        .await?;

    if !out.status.success() {
        return Err(SandboxError::ProbeFailed(format!(
            "pasta + bwrap smoke test failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}
