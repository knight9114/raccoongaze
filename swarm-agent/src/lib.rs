pub mod auditor;
pub mod client;
pub mod config;
pub mod errors;
pub mod exec;
pub mod planner;
pub mod prompts;
pub mod runtime;
pub mod worker;

use std::path::Path;
use tokio::sync::watch;

use swarm_sandbox::probe_host_sandbox;

pub use config::{HostConfigFile, LoadedHostConfig};
pub use errors::AgentError;
pub use runtime::NodeRuntime;

#[cfg(unix)]
const MAX_PFX_PROMPT_ATTEMPTS: usize = 3;

/// Full `swarm-agent` entrypoint: loads `host.toml`, probes `bwrap` + `pasta`,
/// splits secrets out of `HostProfile`, optionally prompts for the `.pfx` password
/// on `/dev/tty` if omitted from config, registers with `swarm-server`, and runs SSE.
pub async fn run_node_from_config(
    config_path: &Path,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), AgentError> {
    let raw_cfg = HostConfigFile::load_from_path(config_path)?;
    let probed_sandbox = probe_host_sandbox(
        raw_cfg.sandbox.bwrap_bin.clone(),
        raw_cfg.sandbox.pasta_bin.clone(),
        raw_cfg.sandbox.default_scratch_dir.clone(),
    )
    .await?;
    cleanup_stale_scratch_runs(&probed_sandbox.default_scratch_dir);

    let mut loaded = raw_cfg.into_parts(probed_sandbox)?;
    if loaded.secrets.pfx_password.is_none() && loaded.profile.identity.pfx_path.exists() {
        prompt_and_unlock_pfx(&mut loaded, &mut shutdown).await?;
    }

    let runtime = NodeRuntime::bootstrap(
        loaded.server_url,
        loaded.server_mtls,
        loaded.server_tls_server_name,
        loaded.node_id,
        loaded.profile,
        loaded.secrets,
    )
    .await?;

    runtime.run(shutdown).await;
    Ok(())
}

#[cfg(not(unix))]
async fn prompt_and_unlock_pfx(
    _loaded: &mut LoadedHostConfig,
    _shutdown: &mut watch::Receiver<bool>,
) -> Result<(), AgentError> {
    Ok(())
}

#[cfg(unix)]
async fn prompt_and_unlock_pfx(
    loaded: &mut LoadedHostConfig,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<(), AgentError> {
    use std::io::Write;
    use swarm_core::config::host::HostSecrets;
    use swarm_core::config::primitives::SecretString;
    use swarm_sandbox::SandboxError;
    use swarm_sandbox::tls::build_upstream_client_tls;

    if *shutdown.borrow_and_update() {
        return Err(AgentError::Cancelled(
            "shutdown requested before PKCS#12 unlock".into(),
        ));
    }

    // Skip prompting for unencrypted/empty-password .pfx archives, and fail fast
    // on non-password errors (e.g., unreadable CA bundle).
    let empty_secrets = HostSecrets::default();
    match build_upstream_client_tls(true, Some(&loaded.profile.identity), &empty_secrets, None) {
        Ok(_) => return Ok(()),
        Err(SandboxError::PfxLoad { .. }) => {}
        Err(other) => {
            if loaded.server_mtls {
                return Err(AgentError::Sandbox(other));
            }
            return Ok(());
        }
    }

    let pfx_path = loaded.profile.identity.pfx_path.clone();
    let prompt = format!("Enter PKCS#12 password for '{}': ", pfx_path.display());

    for attempt in 1..=MAX_PFX_PROMPT_ATTEMPTS {
        let entered = match read_secret_from_tty(&prompt, shutdown).await? {
            TtyRead::Unavailable => return Ok(()),
            TtyRead::Eof => {
                return Err(AgentError::Cancelled(
                    "EOF on PKCS#12 password prompt".into(),
                ));
            }
            TtyRead::Input(line) => line,
        };

        let candidate = (!entered.is_empty()).then(|| SecretString::new(entered));
        let test_secrets = HostSecrets {
            pfx_password: candidate.clone(),
            ..Default::default()
        };

        match build_upstream_client_tls(true, Some(&loaded.profile.identity), &test_secrets, None) {
            Ok(_) => {
                loaded.secrets.pfx_password = candidate;
                return Ok(());
            }
            Err(SandboxError::PfxLoad { path, reason }) => {
                if attempt == MAX_PFX_PROMPT_ATTEMPTS {
                    return Err(AgentError::Sandbox(SandboxError::PfxLoad { path, reason }));
                }
                if let Ok(mut tty) = std::fs::OpenOptions::new().write(true).open("/dev/tty") {
                    let _ = writeln!(
                        tty,
                        "Failed to unlock '{}': {reason} (attempt {attempt}/{MAX_PFX_PROMPT_ATTEMPTS})",
                        path.display()
                    );
                }
            }
            Err(other) => return Err(AgentError::Sandbox(other)),
        }
    }

    Ok(())
}

#[cfg(unix)]
enum TtyRead {
    Unavailable,
    Eof,
    Input(String),
}

#[cfg(unix)]
struct EchoOffGuard {
    state: std::sync::Arc<std::sync::Mutex<Option<(std::fs::File, rustix::termios::Termios)>>>,
}

#[cfg(unix)]
impl EchoOffGuard {
    fn restore_now(
        state: &std::sync::Mutex<Option<(std::fs::File, rustix::termios::Termios)>>,
    ) {
        if let Some((tty, orig)) = state.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = rustix::termios::tcsetattr(&tty, rustix::termios::OptionalActions::Now, &orig);
        }
    }
}

#[cfg(unix)]
impl Drop for EchoOffGuard {
    fn drop(&mut self) {
        Self::restore_now(&self.state);
    }
}

#[cfg(unix)]
async fn read_secret_from_tty(
    prompt: &str,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<TtyRead, AgentError> {
    use std::io::{BufRead, BufReader, IsTerminal, Write};
    use std::sync::{Arc, Mutex as StdMutex};

    use rustix::termios::{LocalModes, OptionalActions, tcgetattr, tcsetattr};

    let Ok(mut tty) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
    else {
        return Ok(TtyRead::Unavailable);
    };
    if !tty.is_terminal() {
        return Ok(TtyRead::Unavailable);
    }

    let orig = tcgetattr(&tty)
        .map_err(|e| AgentError::Io(std::io::Error::from_raw_os_error(e.raw_os_error())))?;
    let mut no_echo = orig.clone();
    no_echo.local_modes.remove(LocalModes::ECHO);

    write!(tty, "{prompt}")?;
    tty.flush()?;

    let tty_for_restore = tty.try_clone()?;
    let tty_for_read = tty.try_clone()?;
    let saved_state = Arc::new(StdMutex::new(Some((tty_for_restore, orig))));
    let saved_for_task = Arc::clone(&saved_state);

    tcsetattr(&tty, OptionalActions::Now, &no_echo)
        .map_err(|e| AgentError::Io(std::io::Error::from_raw_os_error(e.raw_os_error())))?;

    let mut read_task = tokio::task::spawn_blocking(move || -> std::io::Result<Option<String>> {
        let _guard = EchoOffGuard {
            state: saved_for_task,
        };
        let mut reader = BufReader::new(tty_for_read);
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            return Ok(None);
        }
        while line.ends_with(['\n', '\r']) {
            line.pop();
        }
        Ok(Some(line))
    });

    tokio::select! {
        res = &mut read_task => {
            let maybe_line = res.map_err(|e| AgentError::Io(std::io::Error::other(e)))??;
            let _ = writeln!(tty);
            let _ = tty.flush();
            Ok(match maybe_line {
                Some(line) => TtyRead::Input(line),
                None => TtyRead::Eof,
            })
        }
        _ = shutdown.changed() => {
            EchoOffGuard::restore_now(&saved_state);
            let _ = writeln!(tty);
            let _ = tty.flush();
            Err(AgentError::Cancelled(
                "interrupted during PKCS#12 password prompt".into(),
            ))
        }
    }
}

fn cleanup_stale_scratch_runs(scratch_dir: &std::path::Path) {
    let Ok(entries) = std::fs::read_dir(scratch_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with("run-")
            && path.is_dir()
            && let Err(err) = std::fs::remove_dir_all(&path)
        {
            tracing::debug!(path = %path.display(), error = %err, "could not remove stale scratch dir");
        }
    }
}
