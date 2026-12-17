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

/// Full `swarm-agent` entrypoint: loads `host.toml`, probes `bwrap` + `pasta`,
/// splits secrets out of `HostProfile`, registers with `swarm-server`, and runs SSE.
pub async fn run_node_from_config(
    config_path: &Path,
    shutdown: watch::Receiver<bool>,
) -> Result<(), AgentError> {
    let raw_cfg = HostConfigFile::load_from_path(config_path)?;
    let probed_sandbox = probe_host_sandbox(
        raw_cfg.sandbox.bwrap_bin.clone(),
        raw_cfg.sandbox.pasta_bin.clone(),
        raw_cfg.sandbox.default_scratch_dir.clone(),
    )
    .await?;
    cleanup_stale_scratch_runs(&probed_sandbox.default_scratch_dir);

    let loaded = raw_cfg.into_parts(probed_sandbox)?;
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
