use std::collections::BTreeMap;

use serde_json::{Map, json};

use swarm_core::config::effective::{ResolvedMcpServer, ResolvedMcpTransport};
use swarm_sandbox::SandboxProxyBinding;

use crate::errors::HarnessError;

/// Shared `{"mcpServers": {...}}` JSON used by Claude (`--mcp-config`) and Pi (`$PI_CODING_AGENT_DIR/mcp.json`).
/// External HTTP/SSE servers point strictly to `https://127.0.0.1:<port>` with the ephemeral bearer token.
pub fn render_mcp_servers_json(
    servers: &[ResolvedMcpServer],
    proxy: &SandboxProxyBinding,
) -> Result<String, HarnessError> {
    let mut entries = Map::new();

    for server in servers {
        let entry = match &server.transport {
            ResolvedMcpTransport::Http { .. } => {
                let url = proxy
                    .mcp_url(&server.id)
                    .ok_or_else(|| HarnessError::MissingMcpProxyEndpoint(server.id.clone()))?;
                let token = proxy
                    .mcp_token(&server.id)
                    .ok_or_else(|| HarnessError::MissingMcpProxyEndpoint(server.id.clone()))?;
                json!({
                    "type": "http",
                    "url": url,
                    "headers": {
                        "Authorization": format!("Bearer {}", token.expose())
                    }
                })
            }
            ResolvedMcpTransport::Stdio { bin, args } => {
                json!({
                    "type": "stdio",
                    "command": bin.to_string_lossy(),
                    "args": args,
                })
            }
        };
        entries.insert(server.id.0.clone(), entry);
    }

    serde_json::to_string_pretty(&json!({ "mcpServers": entries })).map_err(|e| {
        HarnessError::ConfigSerialize {
            file: "mcp.json",
            reason: e.to_string(),
        }
    })
}

/// Renders Codex's `[mcp_servers.<id>]` TOML tables and returns `(toml_table, env_vars)`
/// with a distinct env var (`SWARM_MCP_TOKEN_0`, ...) per HTTP MCP server.
#[allow(clippy::type_complexity)]
pub fn render_codex_mcp_toml(
    servers: &[ResolvedMcpServer],
    proxy: &SandboxProxyBinding,
) -> Result<
    (
        toml::map::Map<String, toml::Value>,
        BTreeMap<String, String>,
    ),
    HarnessError,
> {
    let mut table = toml::map::Map::new();
    let mut env = BTreeMap::new();

    for (idx, server) in servers.iter().enumerate() {
        let mut entry = toml::map::Map::new();
        match &server.transport {
            ResolvedMcpTransport::Http { .. } => {
                let url = proxy
                    .mcp_url(&server.id)
                    .ok_or_else(|| HarnessError::MissingMcpProxyEndpoint(server.id.clone()))?;
                let token = proxy
                    .mcp_token(&server.id)
                    .ok_or_else(|| HarnessError::MissingMcpProxyEndpoint(server.id.clone()))?;
                let env_key = format!("SWARM_MCP_TOKEN_{idx}");
                entry.insert("url".into(), toml::Value::String(url));
                entry.insert(
                    "bearer_token_env_var".into(),
                    toml::Value::String(env_key.clone()),
                );
                env.insert(env_key, token.expose().to_string());
            }
            ResolvedMcpTransport::Stdio { bin, args } => {
                entry.insert(
                    "command".into(),
                    toml::Value::String(bin.to_string_lossy().into_owned()),
                );
                entry.insert(
                    "args".into(),
                    toml::Value::Array(args.iter().cloned().map(toml::Value::String).collect()),
                );
            }
        }
        table.insert(server.id.0.clone(), toml::Value::Table(entry));
    }

    Ok((table, env))
}
