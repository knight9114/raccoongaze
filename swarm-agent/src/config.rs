use std::{
    collections::BTreeMap,
    path::{Component, Path, PathBuf},
};

use serde::Deserialize;

use swarm_core::{
    config::{
        host::{
            HarnessHostConfig, HostMcpServerConfig, HostModelConfig, HostProfile, HostSecrets,
            IdentityProfile, MultiModelAgentConfig, SandboxProfile, SingleModelAgentConfig,
        },
        primitives::{
            FsAccessMode, HarnessKind, McpAuthScheme, McpServerId, ModelId, RLimitOverride,
            SecretString,
        },
    },
    protocol::NodeId,
};

use crate::errors::AgentError;

/// Analyst-authored single-file node configuration (`~/.swarm/host.toml`).
/// Split into non-secret `HostProfile` and in-memory `HostSecrets` at startup.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostConfigFile {
    /// Base URL of `swarm-server` (e.g., `"https://swarm.corp.internal"` or `"http://127.0.0.1:8090"`).
    pub server_url: String,
    /// Present `[identity]` client cert + CA bundle when talking to `swarm-server`.
    /// Defaults to `true` when `server_url` uses `https://`, `false` for `http://`.
    #[serde(default)]
    pub server_mtls: Option<bool>,
    /// Optional expected TLS certificate hostname/IP when `server_url` connects through
    /// an SSH tunnel or loopback forwarder whose URL host does not match the cert SAN.
    #[serde(default)]
    pub server_tls_server_name: Option<String>,
    /// Optional explicit node identifier; defaults to `"{username}@{hostname}"`.
    #[serde(default)]
    pub node_id: Option<String>,

    pub username: String,
    pub hostname: String,

    pub identity: HostIdentityFile,
    pub sandbox: HostSandboxFile,

    pub harnesses: BTreeMap<HarnessKind, HarnessHostConfig>,
    pub planner: SingleModelAgentConfig,
    pub worker: MultiModelAgentConfig,
    pub auditor: SingleModelAgentConfig,

    #[serde(default)]
    pub models: BTreeMap<ModelId, HostModelFile>,
    #[serde(default)]
    pub mcp_servers: BTreeMap<McpServerId, HostMcpServerFile>,
    #[serde(default)]
    pub local_rlimits_cap: Option<RLimitOverride>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostIdentityFile {
    pub ca_bundle_path: PathBuf,
    pub pfx_path: PathBuf,
    #[serde(default)]
    pub pfx_password: Option<SecretString>,
    #[serde(default)]
    pub pfx_password_env: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostSandboxFile {
    #[serde(default = "default_bwrap_bin")]
    pub bwrap_bin: PathBuf,
    #[serde(default = "default_pasta_bin")]
    pub pasta_bin: PathBuf,
    pub default_scratch_dir: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostModelFile {
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub max_context_size: Option<u64>,
    #[serde(default)]
    pub max_fs_access_mode: Option<FsAccessMode>,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub tls_server_name: Option<String>,
    #[serde(default)]
    pub api_key: Option<SecretString>,
    #[serde(default)]
    pub api_key_env: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "transport", rename_all = "snake_case", deny_unknown_fields)]
pub enum HostMcpServerFile {
    Http {
        #[serde(default)]
        url: Option<String>,
        #[serde(default)]
        auth_scheme: Option<McpAuthScheme>,
        #[serde(default)]
        token: Option<SecretString>,
        #[serde(default)]
        token_env: Option<String>,
    },
    Stdio {
        bin: PathBuf,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default)]
        runtime_ro_dirs: Vec<PathBuf>,
    },
}

pub struct LoadedHostConfig {
    pub server_url: String,
    pub server_mtls: bool,
    pub server_tls_server_name: Option<String>,
    pub node_id: NodeId,
    pub profile: HostProfile,
    pub secrets: HostSecrets,
}

impl HostConfigFile {
    pub fn load_from_path(path: &Path) -> Result<Self, AgentError> {
        warn_if_loose_permissions(path);
        let raw = std::fs::read_to_string(path)?;
        toml::from_str(&raw).map_err(|e| AgentError::ConfigParse {
            path: path.to_path_buf(),
            reason: e.to_string(),
        })
    }

    /// Consumes the raw TOML file and splits it into non-secret `HostProfile`
    /// (safe to hash and send to `swarm-server`) + in-memory `HostSecrets`.
    pub fn into_parts(
        self,
        probed_sandbox: SandboxProfile,
    ) -> Result<LoadedHostConfig, AgentError> {
        let server_url = self.server_url.trim_end_matches('/').to_string();
        let parsed_url = url::Url::parse(&server_url).map_err(|e| {
            AgentError::ConfigValidation(format!("invalid server_url '{server_url}': {e}"))
        })?;
        if !matches!(parsed_url.scheme(), "http" | "https") || parsed_url.host().is_none() {
            return Err(AgentError::ConfigValidation(
                "server_url must be a valid http:// or https:// URL with a host".into(),
            ));
        }

        let server_mtls = self
            .server_mtls
            .unwrap_or_else(|| parsed_url.scheme() == "https");
        if server_mtls && parsed_url.scheme() != "https" {
            return Err(AgentError::ConfigValidation(
                "server_mtls = true requires an https:// server_url".into(),
            ));
        }

        let server_tls_server_name = self
            .server_tls_server_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(validate_server_tls_server_name)
            .transpose()?;
        if server_tls_server_name.is_some() && parsed_url.scheme() != "https" {
            return Err(AgentError::ConfigValidation(
                "server_tls_server_name requires an https:// server_url".into(),
            ));
        }

        for (field, val) in [("username", &self.username), ("hostname", &self.hostname)] {
            validate_identifier(field, val)?;
        }

        let raw_node_id = self
            .node_id
            .unwrap_or_else(|| format!("{}@{}", self.username, self.hostname));
        validate_identifier("node_id", &raw_node_id)?;
        let node_id = NodeId(raw_node_id);

        validate_abs_normalized("identity.ca_bundle_path", &self.identity.ca_bundle_path)?;
        validate_abs_normalized("identity.pfx_path", &self.identity.pfx_path)?;
        validate_abs_normalized(
            "sandbox.default_scratch_dir",
            &probed_sandbox.default_scratch_dir,
        )?;

        let pfx_password = resolve_optional_secret(
            "identity.pfx_password",
            self.identity.pfx_password,
            self.identity.pfx_password_env.as_deref(),
        )?;

        let mut model_api_keys = BTreeMap::new();
        let mut models = BTreeMap::new();
        for (id, cfg) in self.models {
            let key = resolve_optional_secret(
                &format!("models.{}.api_key", id.0),
                cfg.api_key,
                cfg.api_key_env.as_deref(),
            )?;
            let has_local_api_key = key.is_some();
            if let Some(secret) = key {
                model_api_keys.insert(id.clone(), secret);
            }
            models.insert(
                id,
                HostModelConfig {
                    description: cfg.description,
                    max_context_size: cfg.max_context_size,
                    max_fs_access_mode: cfg.max_fs_access_mode,
                    base_url: cfg.base_url,
                    tls_server_name: cfg.tls_server_name,
                    has_local_api_key,
                },
            );
        }

        let mut mcp_auth_tokens = BTreeMap::new();
        let mut mcp_servers = BTreeMap::new();
        for (id, cfg) in self.mcp_servers {
            let mapped = match cfg {
                HostMcpServerFile::Http {
                    url,
                    auth_scheme,
                    token,
                    token_env,
                } => {
                    let resolved_tok = resolve_optional_secret(
                        &format!("mcp_servers.{}.token", id.0),
                        token,
                        token_env.as_deref(),
                    )?;
                    let has_local_token = resolved_tok.is_some();
                    if let Some(secret) = resolved_tok {
                        mcp_auth_tokens.insert(id.clone(), secret);
                    }
                    HostMcpServerConfig::Http {
                        url,
                        auth_scheme,
                        has_local_token,
                    }
                }
                HostMcpServerFile::Stdio {
                    bin,
                    args,
                    runtime_ro_dirs,
                } => HostMcpServerConfig::Stdio {
                    bin,
                    args,
                    runtime_ro_dirs,
                },
            };
            mcp_servers.insert(id, mapped);
        }

        let profile = HostProfile {
            username: self.username,
            hostname: self.hostname,
            identity: IdentityProfile {
                ca_bundle_path: self.identity.ca_bundle_path,
                pfx_path: self.identity.pfx_path,
            },
            harnesses: self.harnesses,
            mcps: mcp_servers,
            planner: self.planner,
            worker: self.worker,
            auditor: self.auditor,
            sandbox: probed_sandbox,
            models,
            local_rlimits_cap: self.local_rlimits_cap,
        };

        let secrets = HostSecrets {
            pfx_password,
            model_api_keys,
            mcp_auth_tokens,
        };

        Ok(LoadedHostConfig {
            server_url,
            server_mtls,
            server_tls_server_name,
            node_id,
            profile,
            secrets,
        })
    }
}

fn validate_identifier(field: &str, val: &str) -> Result<(), AgentError> {
    if val.is_empty()
        || val.chars().any(|c| {
            matches!(c, '/' | '\\' | '?' | '#' | '%') || c.is_whitespace() || c.is_control()
        })
    {
        return Err(AgentError::ConfigValidation(format!(
            "invalid {field} '{val}'"
        )));
    }
    Ok(())
}

fn validate_server_tls_server_name(raw: &str) -> Result<String, AgentError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains(':')
        || trimmed.chars().any(char::is_whitespace)
    {
        return Err(AgentError::ConfigValidation(format!(
            "server_tls_server_name ('{raw}') must be a bare hostname or IPv4 address"
        )));
    }
    match url::Host::parse(trimmed) {
        Ok(url::Host::Domain(d)) => Ok(d.to_ascii_lowercase()),
        Ok(url::Host::Ipv4(ip)) => Ok(ip.to_string()),
        Ok(url::Host::Ipv6(_)) => Err(AgentError::ConfigValidation(format!(
            "server_tls_server_name ('{raw}'): IPv6 is disallowed (IPv4-only policy)"
        ))),
        Err(_) => Err(AgentError::ConfigValidation(format!(
            "invalid server_tls_server_name '{raw}'"
        ))),
    }
}

fn validate_abs_normalized(field: &str, path: &Path) -> Result<(), AgentError> {
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(AgentError::ConfigValidation(format!(
            "{field} ('{}') must be an absolute normalized path",
            path.display()
        )));
    }
    Ok(())
}

fn resolve_optional_secret(
    field: &str,
    inline: Option<SecretString>,
    env_var: Option<&str>,
) -> Result<Option<SecretString>, AgentError> {
    let resolved = match (inline, env_var) {
        (Some(_), Some(_)) => {
            return Err(AgentError::ConfigValidation(format!(
                "{field}: specify either inline secret or *_env, not both"
            )));
        }
        (Some(s), None) => Some(s),
        (None, Some(var)) => {
            let val = std::env::var(var).map_err(|_| {
                AgentError::ConfigValidation(format!(
                    "{field}: environment variable '{var}' is not set"
                ))
            })?;
            Some(SecretString::new(val))
        }
        (None, None) => None,
    };

    if let Some(ref s) = resolved
        && s.expose().trim().is_empty()
    {
        return Err(AgentError::ConfigValidation(format!(
            "{field}: resolved secret must not be empty"
        )));
    }
    Ok(resolved)
}

fn default_bwrap_bin() -> PathBuf {
    PathBuf::from("/usr/bin/bwrap")
}

fn default_pasta_bin() -> PathBuf {
    PathBuf::from("/usr/bin/pasta")
}

#[cfg_attr(not(unix), allow(unused_variables))]
fn warn_if_loose_permissions(path: &Path) {
    #[cfg(unix)]
    if let Ok(meta) = std::fs::metadata(path) {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            tracing::warn!(
                path = %path.display(),
                mode = format!("{mode:o}"),
                "host config file is readable by group/others; recommend chmod 600"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use swarm_core::config::host::SandboxCapabilities;

    #[test]
    fn host_config_splits_secrets_and_marks_local_flags() {
        let raw = r#"
            server_url = "http://127.0.0.1:8090/"
            username = "ian"
            hostname = "workstation-1"

            [identity]
            ca_bundle_path = "/etc/ssl/corp-ca.pem"
            pfx_path = "/home/ian/.swarm/client.pfx"
            pfx_password = "super-secret-pfx-pass"

            [sandbox]
            default_scratch_dir = "/var/tmp/swarm"

            [harnesses.claude]
            bin = "/usr/local/bin/claude"

            [planner]
            model = "claude-opus"
            harness = "claude"

            [worker]
            models = ["claude-opus"]
            harness = "claude"

            [auditor]
            model = "claude-opus"
            harness = "claude"

            [models.claude-opus]
            base_url = "http://127.0.0.1:9931"
            api_key = "sk-local-secret"

            [mcp_servers.jira-ro]
            transport = "http"
            token = "jira-secret-tok"
        "#;

        let parsed: HostConfigFile = toml::from_str(raw).unwrap();
        let probed = SandboxProfile {
            bwrap_bin: PathBuf::from("/usr/bin/bwrap"),
            bwrap_version_raw: "bubblewrap 0.6.2".into(),
            pasta_bin: PathBuf::from("/usr/bin/pasta"),
            pasta_version_raw: "pasta 0^20251210".into(),
            capabilities: SandboxCapabilities::default(),
            default_scratch_dir: PathBuf::from("/var/tmp/swarm"),
        };

        let loaded = parsed.into_parts(probed).unwrap();
        assert_eq!(loaded.server_url, "http://127.0.0.1:8090");
        assert!(!loaded.server_mtls);
        assert_eq!(loaded.node_id, NodeId("ian@workstation-1".into()));

        // Verify secrets never appear in serialized HostProfile
        let profile_json = serde_json::to_string(&loaded.profile).unwrap();
        assert!(!profile_json.contains("super-secret-pfx-pass"));
        assert!(!profile_json.contains("sk-local-secret"));
        assert!(!profile_json.contains("jira-secret-tok"));

        // Verify local flags + HostSecrets populated
        assert!(loaded.profile.models[&ModelId("claude-opus".into())].has_local_api_key);
        assert_eq!(
            loaded.secrets.pfx_password.as_ref().unwrap().expose(),
            "super-secret-pfx-pass"
        );
        assert_eq!(
            loaded.secrets.model_api_keys[&ModelId("claude-opus".into())].expose(),
            "sk-local-secret"
        );
        assert_eq!(
            loaded.secrets.mcp_auth_tokens[&McpServerId("jira-ro".into())].expose(),
            "jira-secret-tok"
        );
    }

    #[test]
    fn server_tls_server_name_is_normalized_and_requires_https() {
        let probed = SandboxProfile {
            bwrap_bin: PathBuf::from("/usr/bin/bwrap"),
            bwrap_version_raw: "bubblewrap 0.6.2".into(),
            pasta_bin: PathBuf::from("/usr/bin/pasta"),
            pasta_version_raw: "pasta 0^20251210".into(),
            capabilities: SandboxCapabilities::default(),
            default_scratch_dir: PathBuf::from("/var/tmp/swarm"),
        };

        let make_toml = |server_url: &str, sni: &str| {
            format!(
                r#"
                server_url = "{server_url}"
                server_tls_server_name = "{sni}"
                username = "ian"
                hostname = "workstation-1"

                [identity]
                ca_bundle_path = "/etc/ssl/corp-ca.pem"
                pfx_path = "/home/ian/.swarm/client.pfx"

                [sandbox]
                default_scratch_dir = "/var/tmp/swarm"

                [harnesses.claude]
                bin = "/usr/local/bin/claude"

                [planner]
                model = "claude-opus"
                harness = "claude"

                [worker]
                models = ["claude-opus"]
                harness = "claude"

                [auditor]
                model = "claude-opus"
                harness = "claude"
                "#
            )
        };

        let ok: HostConfigFile = toml::from_str(&make_toml(
            "https://127.0.0.1:8090",
            " Swarm.Official.Corp ",
        ))
        .unwrap();
        let loaded = ok.into_parts(probed.clone()).unwrap();
        assert_eq!(
            loaded.server_tls_server_name.as_deref(),
            Some("swarm.official.corp")
        );

        let http_err: HostConfigFile =
            toml::from_str(&make_toml("http://127.0.0.1:8090", "swarm.official.corp")).unwrap();
        assert!(http_err.into_parts(probed.clone()).is_err());

        let with_port: HostConfigFile = toml::from_str(&make_toml(
            "https://127.0.0.1:8090",
            "swarm.official.corp:8090",
        ))
        .unwrap();
        assert!(with_port.into_parts(probed).is_err());
    }
}
