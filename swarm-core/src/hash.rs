use std::fmt::Write;

use sha2::{Digest, Sha256};

use crate::config::{host::HostProfile, primitives::HostProfileHash};

/// Computes a deterministic `sha256:<hex>` fingerprint of `HostProfile`.
/// Invariant: `HostProfile` and its nested types must only use ordered collections
/// (`BTreeMap`, `BTreeSet`, `Vec`) — never `HashMap` or `HashSet`.
pub fn hash_host_profile(profile: &HostProfile) -> Result<HostProfileHash, serde_json::Error> {
    let canonical_json = serde_json::to_vec(profile)?;
    let digest = Sha256::digest(&canonical_json);

    let mut hex = String::with_capacity(7 + digest.len() * 2);
    hex.push_str("sha256:");
    for byte in digest {
        let _ = write!(&mut hex, "{byte:02x}");
    }

    Ok(HostProfileHash(hex))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::host::{
        HarnessHostConfig, IdentityProfile, MultiModelAgentConfig, SandboxCapabilities,
        SandboxProfile, SingleModelAgentConfig,
    };
    use crate::config::primitives::{HarnessKind, ModelId};
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::PathBuf;

    #[test]
    fn identical_profiles_hash_deterministically_and_changes_invalidate_hash() {
        let mut p1 = HostProfile {
            username: "analyst".into(),
            hostname: "box-1".into(),
            identity: IdentityProfile {
                ca_bundle_path: PathBuf::from("/etc/ssl/ca.pem"),
                pfx_path: PathBuf::from("/home/analyst/.swarm/id.pfx"),
            },
            harnesses: BTreeMap::from([(
                HarnessKind::Claude,
                HarnessHostConfig {
                    bin: PathBuf::from("/usr/local/bin/claude"),
                    runtime_ro_dirs: vec![],
                },
            )]),
            planner: SingleModelAgentConfig {
                model: Some(ModelId("claude-opus".into())),
                harness: HarnessKind::Claude,
            },
            worker: MultiModelAgentConfig {
                models: BTreeSet::from([ModelId("claude-opus".into())]),
                harness: HarnessKind::Claude,
                inherit_policy_models: false,
            },
            auditor: SingleModelAgentConfig {
                model: Some(ModelId("claude-opus".into())),
                harness: HarnessKind::Claude,
            },
            sandbox: SandboxProfile {
                bwrap_bin: PathBuf::from("/usr/bin/bwrap"),
                bwrap_version_raw: "0.8.0".into(),
                pasta_bin: PathBuf::from("/usr/bin/pasta"),
                pasta_version_raw: "2024_12_11".into(),
                capabilities: SandboxCapabilities::default(),
                default_scratch_dir: PathBuf::from("/var/tmp/swarm"),
            },
            models: BTreeMap::new(),
            local_rlimits_cap: None,
            mcp_servers: BTreeMap::new(),
        };

        let h1 = hash_host_profile(&p1).unwrap();
        let h2 = hash_host_profile(&p1).unwrap();
        assert_eq!(h1, h2);
        assert!(h1.0.starts_with("sha256:"));
        assert_eq!(h1.0.len(), 7 + 64);

        p1.sandbox.bwrap_bin = PathBuf::from("/opt/bin/bwrap");
        let h3 = hash_host_profile(&p1).unwrap();
        assert_ne!(h1, h3);
    }
}
