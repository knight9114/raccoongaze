use std::{
    collections::BTreeSet,
    net::SocketAddr,
    path::{Path, PathBuf},
};

use tracing_subscriber::EnvFilter;

use swarm_core::config::{
    defaults::bootstrap_admin_policy, policy::AdminPolicy, primitives::PolicySet,
};
use swarm_server::{
    serve_dev_with_shutdown, serve_tls_with_shutdown,
    state::AppState,
    tls::{ServerMtlsPaths, build_mtls_server_config},
};
use swarm_store::{SqliteStore, StoreError, SwarmStore, open_sqlite_pool};

const DEFAULT_BIND_ADDR: &str = "127.0.0.1:8090";
const DEFAULT_DB_PATH: &str = "./swarm.db";
const DEFAULT_UPSTREAM_URL: &str = "http://127.0.0.1:8080/v1";
const DEFAULT_BROADCAST_CAPACITY: usize = 1024;
const BOOTSTRAP_ADMIN_USERS_ENV: &str = "SWARM_BOOTSTRAP_ADMIN_USERS";

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("swarm_server=info,tower_http=info")),
        )
        .init();

    let bind_addr: SocketAddr = std::env::var("SWARM_BIND_ADDR")
        .unwrap_or_else(|_| DEFAULT_BIND_ADDR.into())
        .parse()?;
    let db_path =
        PathBuf::from(std::env::var("SWARM_DB_PATH").unwrap_or_else(|_| DEFAULT_DB_PATH.into()));
    let default_upstream =
        std::env::var("SWARM_DEFAULT_UPSTREAM_URL").unwrap_or_else(|_| DEFAULT_UPSTREAM_URL.into());
    let broadcast_capacity: usize = std::env::var("SWARM_BROADCAST_CAPACITY")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_BROADCAST_CAPACITY);

    // Validate auth mode, TLS files, and bootstrap admins before touching SQLite.
    let mtls_paths = load_mtls_paths_from_env()?;
    let dev_user = if mtls_paths.is_none() {
        Some(
            std::env::var("SWARM_INSECURE_DEV_USER")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .ok_or(
                    "mTLS is required (set SWARM_TLS_CERT/KEY/CLIENT_CA), or set \
                     SWARM_INSECURE_DEV_USER=admin@localhost for local loopback testing",
                )?,
        )
    } else {
        None
    };
    let bootstrap_admins = load_bootstrap_admin_users_from_env(mtls_paths.is_some())?;
    let tls_cfg = mtls_paths
        .as_ref()
        .map(build_mtls_server_config)
        .transpose()?;

    let pool = open_sqlite_pool(&db_path).await?;
    let store = SqliteStore::new(pool);

    sync_bootstrap_policy(&store, &db_path, &default_upstream, &bootstrap_admins).await?;

    let (state, shutdown_tx) = AppState::new(store, broadcast_capacity);

    let prune_store = state.store.clone();
    let mut prune_shutdown = state.shutdown.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(600));
        loop {
            tokio::select! {
                _ = prune_shutdown.changed() => break,
                _ = interval.tick() => {
                    match prune_store.prune_outbox(10_000).await {
                        Ok(n) if n > 0 => tracing::info!(deleted = n, "pruned old outbox_events"),
                        Ok(_) => {}
                        Err(err) => tracing::warn!(error = %err, "outbox prune failed"),
                    }
                }
            }
        }
    });

    if let Some(tls_cfg) = tls_cfg {
        serve_tls_with_shutdown(bind_addr, state, shutdown_tx, tls_cfg).await?;
    } else {
        let dev_user = dev_user.expect("validated when mTLS is disabled");
        serve_dev_with_shutdown(bind_addr, state, shutdown_tx, dev_user).await?;
    }
    Ok(())
}

fn load_mtls_paths_from_env() -> Result<Option<ServerMtlsPaths>, Box<dyn std::error::Error>> {
    let cert = std::env::var("SWARM_TLS_CERT")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let key = std::env::var("SWARM_TLS_KEY")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let ca = std::env::var("SWARM_TLS_CLIENT_CA")
        .ok()
        .filter(|s| !s.trim().is_empty());

    match (cert, key, ca) {
        (None, None, None) => Ok(None),
        (Some(cert_pem), Some(key_pem), Some(client_ca_pem)) => Ok(Some(ServerMtlsPaths {
            cert_pem: PathBuf::from(cert_pem),
            key_pem: PathBuf::from(key_pem),
            client_ca_pem: PathBuf::from(client_ca_pem),
        })),
        _ => Err(
            "partial TLS config: set all of SWARM_TLS_CERT, SWARM_TLS_KEY, and SWARM_TLS_CLIENT_CA"
                .into(),
        ),
    }
}

fn load_bootstrap_admin_users_from_env(
    require_non_empty: bool,
) -> Result<BTreeSet<String>, Box<dyn std::error::Error>> {
    let raw = match std::env::var(BOOTSTRAP_ADMIN_USERS_ENV) {
        Ok(val) => Some(val),
        Err(std::env::VarError::NotPresent) => None,
        Err(err) => {
            return Err(format!("{BOOTSTRAP_ADMIN_USERS_ENV} is not valid UTF-8: {err}").into());
        }
    };
    Ok(resolve_bootstrap_admin_users(
        raw.as_deref(),
        require_non_empty,
    )?)
}

fn resolve_bootstrap_admin_users(
    raw: Option<&str>,
    require_non_empty: bool,
) -> Result<BTreeSet<String>, String> {
    let admins = match raw {
        Some(val) => parse_bootstrap_admin_users(val)?,
        None => BTreeSet::new(),
    };
    if require_non_empty && admins.is_empty() {
        return Err(format!(
            "{BOOTSTRAP_ADMIN_USERS_ENV} must be set to at least one comma-separated email \
             when mTLS is enabled"
        ));
    }
    Ok(admins)
}

fn parse_bootstrap_admin_users(raw: &str) -> Result<BTreeSet<String>, String> {
    let mut admins = BTreeSet::new();
    for segment in raw.split(',') {
        let trimmed = segment.trim();
        if trimmed.is_empty() {
            continue;
        }
        let email = trimmed.to_ascii_lowercase();
        let Some((local, domain)) = email.split_once('@') else {
            return Err(format!(
                "invalid email '{trimmed}' in {BOOTSTRAP_ADMIN_USERS_ENV}"
            ));
        };
        if local.is_empty()
            || domain.is_empty()
            || domain.contains('@')
            || domain.starts_with('.')
            || domain.ends_with('.')
            || email.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(format!(
                "invalid email '{trimmed}' in {BOOTSTRAP_ADMIN_USERS_ENV}"
            ));
        }
        admins.insert(email);
    }
    Ok(admins)
}

async fn sync_bootstrap_policy<S: SwarmStore>(
    store: &S,
    db_path: &Path,
    default_upstream: &str,
    bootstrap_admins: &BTreeSet<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    match store.latest_policy().await {
        Ok(mut policy) => {
            if bootstrap_admins.is_empty() {
                tracing::info!(
                    policy_version = %policy.version,
                    db = %db_path.display(),
                    "loaded existing AdminPolicy"
                );
                return Ok(());
            }

            let current_ver = policy.version.0;
            let changed = merge_bootstrap_admins_into_policy(&mut policy, bootstrap_admins)?;
            if changed {
                let (published, _) = store
                    .publish_policy(policy, "system-bootstrap-env", Some(current_ver))
                    .await?;
                tracing::info!(
                    previous_version = current_ver,
                    policy_version = %published.version,
                    bootstrap_admins = ?bootstrap_admins,
                    db = %db_path.display(),
                    "merged bootstrap admin users into existing AdminPolicy"
                );
            } else {
                tracing::info!(
                    policy_version = %policy.version,
                    db = %db_path.display(),
                    "loaded existing AdminPolicy (all bootstrap admin users already present)"
                );
            }
        }
        Err(StoreError::NotFound(_)) => {
            let mut seed = bootstrap_admin_policy(default_upstream);
            apply_fresh_bootstrap_admins(&mut seed, bootstrap_admins);
            let (published, _) = store
                .publish_policy(seed, "system-bootstrap", Some(0))
                .await?;
            tracing::info!(
                policy_version = %published.version,
                bootstrap_admins = ?bootstrap_admins,
                db = %db_path.display(),
                "seeded initial AdminPolicy into empty database"
            );
        }
        Err(err) => return Err(err.into()),
    }
    Ok(())
}

fn apply_fresh_bootstrap_admins(policy: &mut AdminPolicy, admins: &BTreeSet<String>) {
    if admins.is_empty() {
        return;
    }
    policy.access.admin_users = PolicySet::SupersetOf {
        default: admins.clone(),
        required: BTreeSet::new(),
    };
    policy.access.allowed_users = PolicySet::SupersetOf {
        default: admins.clone(),
        required: BTreeSet::new(),
    };
}

fn merge_bootstrap_admins_into_policy(
    policy: &mut AdminPolicy,
    admins: &BTreeSet<String>,
) -> Result<bool, String> {
    let admin_changed =
        merge_admins_into_set("access.admin_users", &mut policy.access.admin_users, admins)?;
    let allowed_changed = merge_admins_into_set(
        "access.allowed_users",
        &mut policy.access.allowed_users,
        admins,
    )?;
    Ok(admin_changed || allowed_changed)
}

fn merge_admins_into_set(
    field: &str,
    rule: &mut PolicySet<String>,
    admins: &BTreeSet<String>,
) -> Result<bool, String> {
    let mut changed = false;
    match rule {
        PolicySet::SupersetOf { default, .. } => {
            for email in admins {
                if default.insert(email.clone()) {
                    changed = true;
                }
            }
        }
        PolicySet::SubsetOf { default, allowed } => {
            let disallowed: Vec<&str> = admins
                .iter()
                .filter(|email| !allowed.contains(*email))
                .map(String::as_str)
                .collect();
            if !disallowed.is_empty() {
                return Err(format!(
                    "cannot merge {BOOTSTRAP_ADMIN_USERS_ENV} into {field}: \
                     not in policy allowed set: {}",
                    disallowed.join(", ")
                ));
            }
            for email in admins {
                if default.insert(email.clone()) {
                    changed = true;
                }
            }
        }
        PolicySet::Locked { values } => {
            for email in admins {
                if values.insert(email.clone()) {
                    changed = true;
                }
            }
        }
    }
    Ok(changed)
}

#[cfg(test)]
mod tests {
    use super::*;

    use swarm_core::config::primitives::PolicyVersion;
    use swarm_store::open_sqlite_in_memory_pool;

    #[test]
    fn resolve_bootstrap_admin_users_enforces_mtls_requirement_and_normalizes() {
        // Required when mTLS is on
        assert!(resolve_bootstrap_admin_users(None, true).is_err());
        assert!(resolve_bootstrap_admin_users(Some(""), true).is_err());
        assert!(resolve_bootstrap_admin_users(Some("   , ,  "), true).is_err());

        // Optional in dev mode
        assert!(
            resolve_bootstrap_admin_users(None, false)
                .unwrap()
                .is_empty()
        );
        assert!(
            resolve_bootstrap_admin_users(Some("  ,  "), false)
                .unwrap()
                .is_empty()
        );

        // Normalizes case, trims whitespace, ignores trailing commas, deduplicates
        let parsed = resolve_bootstrap_admin_users(
            Some(" Alice@Corp.Example.COM, bob@corp.example.com, alice@corp.example.com, "),
            true,
        )
        .unwrap();
        assert_eq!(
            parsed,
            BTreeSet::from([
                "alice@corp.example.com".to_string(),
                "bob@corp.example.com".to_string(),
            ])
        );

        // Rejects malformed entries
        for bad in [
            "not-an-email",
            "@corp.example.com",
            "alice@",
            "alice@@corp.example.com",
            "alice smith@corp.example.com",
            "alice@.corp.com",
            "alice@corp.com.",
            "alice@corp\n.com",
        ] {
            assert!(
                resolve_bootstrap_admin_users(Some(bad), true).is_err(),
                "expected '{bad}' to be rejected"
            );
            assert!(
                resolve_bootstrap_admin_users(Some(bad), false).is_err(),
                "expected '{bad}' to be rejected in dev mode too"
            );
        }
    }

    #[tokio::test]
    async fn sync_bootstrap_policy_seeds_merges_and_skips_noop_restarts() {
        let pool = open_sqlite_in_memory_pool().await.unwrap();
        let store = SqliteStore::new(pool);
        let db_path = Path::new(":memory:");
        let upstream = "http://127.0.0.1:8080/v1";

        // 1. Fresh DB replaces admin@localhost with configured admins
        let initial_admins = BTreeSet::from([
            "alice@corp.example.com".to_string(),
            "bob@corp.example.com".to_string(),
        ]);
        sync_bootstrap_policy(&store, db_path, upstream, &initial_admins)
            .await
            .unwrap();

        let p1 = store.latest_policy().await.unwrap();
        assert_eq!(p1.version, PolicyVersion(1));
        assert_eq!(
            p1.access.admin_users,
            PolicySet::SupersetOf {
                default: initial_admins.clone(),
                required: BTreeSet::new(),
            }
        );
        assert_eq!(
            p1.access.allowed_users,
            PolicySet::SupersetOf {
                default: initial_admins.clone(),
                required: BTreeSet::new(),
            }
        );

        // 2. Restart with the same set is a no-op (no policy version bump)
        sync_bootstrap_policy(&store, db_path, upstream, &initial_admins)
            .await
            .unwrap();
        assert_eq!(
            store.latest_policy().await.unwrap().version,
            PolicyVersion(1)
        );

        // 3. Restart adding a third admin merges into both sets and publishes v2
        let expanded_admins = BTreeSet::from([
            "alice@corp.example.com".to_string(),
            "bob@corp.example.com".to_string(),
            "carol@corp.example.com".to_string(),
        ]);
        sync_bootstrap_policy(&store, db_path, upstream, &expanded_admins)
            .await
            .unwrap();

        let p2 = store.latest_policy().await.unwrap();
        assert_eq!(p2.version, PolicyVersion(2));
        assert_eq!(
            p2.access.admin_users,
            PolicySet::SupersetOf {
                default: expanded_admins.clone(),
                required: BTreeSet::new(),
            }
        );
        assert_eq!(
            p2.access.allowed_users,
            PolicySet::SupersetOf {
                default: expanded_admins,
                required: BTreeSet::new(),
            }
        );
        let history = store.list_policy_versions(5).await.unwrap();
        assert_eq!(history[0].created_by, "system-bootstrap-env");
    }

    #[test]
    fn merge_handles_locked_and_subset_of_policies() {
        let mut policy = bootstrap_admin_policy("http://127.0.0.1:8080/v1");
        let alice = "alice@corp.example.com".to_string();
        let bob = "bob@corp.example.com".to_string();
        let admins = BTreeSet::from([alice.clone(), bob.clone()]);

        // Locked: merges missing entry into values
        policy.access.admin_users = PolicySet::Locked {
            values: BTreeSet::from([alice.clone()]),
        };
        policy.access.allowed_users = PolicySet::Locked {
            values: BTreeSet::from([alice.clone()]),
        };
        assert!(merge_bootstrap_admins_into_policy(&mut policy, &admins).unwrap());
        assert_eq!(
            policy.access.admin_users,
            PolicySet::Locked {
                values: admins.clone()
            }
        );
        assert!(!merge_bootstrap_admins_into_policy(&mut policy, &admins).unwrap());

        // SubsetOf: rejects when an admin is outside allowed, succeeds when permitted
        policy.access.admin_users = PolicySet::SubsetOf {
            default: BTreeSet::from([alice.clone()]),
            allowed: BTreeSet::from([alice.clone()]),
        };
        policy.access.allowed_users = PolicySet::SubsetOf {
            default: BTreeSet::from([alice.clone()]),
            allowed: BTreeSet::from([alice.clone()]),
        };
        assert!(merge_bootstrap_admins_into_policy(&mut policy, &admins).is_err());

        policy.access.admin_users = PolicySet::SubsetOf {
            default: BTreeSet::from([alice.clone()]),
            allowed: admins.clone(),
        };
        policy.access.allowed_users = PolicySet::SubsetOf {
            default: BTreeSet::from([alice]),
            allowed: admins.clone(),
        };
        assert!(merge_bootstrap_admins_into_policy(&mut policy, &admins).unwrap());
        assert_eq!(
            policy.access.admin_users,
            PolicySet::SubsetOf {
                default: admins.clone(),
                allowed: admins.clone(),
            }
        );
    }
}
