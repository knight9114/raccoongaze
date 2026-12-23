use std::{net::SocketAddr, path::Path, time::Duration};

use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType,
};
use tempfile::TempDir;
use tokio::net::TcpListener;

use swarm_core::{
    config::{
        defaults::bootstrap_admin_policy,
        host::{
            HarnessHostConfig, HostProfile, IdentityProfile, MultiModelAgentConfig,
            SandboxCapabilities, SandboxProfile, SingleModelAgentConfig,
        },
        policy::ModelSpec,
        primitives::{
            AgentRole, FsAccessMode, HarnessKind, ModelId, PolicyScalar, PolicySet, RLimitOverride,
        },
        turns::ProblemSpec,
    },
    protocol::NodeId,
};
use swarm_server::{
    build_api_app, serve_tls_with_shutdown,
    state::AppState,
    tls::{ServerMtlsPaths, build_mtls_server_config, extract_client_email},
};
use swarm_store::{SqliteStore, SwarmStore, open_sqlite_in_memory_pool, open_sqlite_pool};

struct TestPki {
    _dir: TempDir,
    ca_pem: String,
    ca_cert: Certificate,
    ca_key: KeyPair,
    server_paths: ServerMtlsPaths,
    valid_client_identity_pem: String,
    rogue_client_identity_pem: String,
}

fn generate_test_pki() -> TestPki {
    let dir = TempDir::new().expect("tempdir");

    // 1. Trusted Root CA
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params.distinguished_name = DistinguishedName::new();
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Swarm Test CA");
    let ca_key = KeyPair::generate().expect("ca key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");

    // 2. Server cert (SAN: 127.0.0.1, localhost; EKU: serverAuth)
    let mut srv_params = CertificateParams::new(vec!["localhost".into()]).expect("srv params");
    srv_params
        .subject_alt_names
        .push(SanType::IpAddress("127.0.0.1".parse().unwrap()));
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let srv_key = KeyPair::generate().expect("srv key");
    let srv_cert = srv_params
        .signed_by(&srv_key, &ca_cert, &ca_key)
        .expect("srv cert");

    // 3. Valid Client cert (EKU: clientAuth + email SAN)
    let mut cli_params = CertificateParams::default();
    cli_params
        .distinguished_name
        .push(DnType::CommonName, "admin@localhost");
    cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    cli_params.subject_alt_names.push(SanType::Rfc822Name(
        "admin@localhost".try_into().expect("valid rfc822Name"),
    ));
    let cli_key = KeyPair::generate().expect("cli key");
    let cli_cert = cli_params
        .signed_by(&cli_key, &ca_cert, &ca_key)
        .expect("cli cert");

    // 4. Rogue CA + Rogue Client cert (untrusted by server)
    let mut rogue_ca_params = CertificateParams::default();
    rogue_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let rogue_ca_key = KeyPair::generate().expect("rogue ca key");
    let rogue_ca_cert = rogue_ca_params
        .self_signed(&rogue_ca_key)
        .expect("rogue ca cert");

    let mut rogue_cli_params = CertificateParams::default();
    rogue_cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let rogue_cli_key = KeyPair::generate().expect("rogue cli key");
    let rogue_cli_cert = rogue_cli_params
        .signed_by(&rogue_cli_key, &rogue_ca_cert, &rogue_ca_key)
        .expect("rogue cli cert");

    let write = |name: &str, contents: &str| {
        let p = dir.path().join(name);
        std::fs::write(&p, contents).expect("write pem");
        p
    };

    let ca_pem = ca_cert.pem();
    let ca_path = write("ca.pem", &ca_pem);
    let server_cert_path = write("server.pem", &srv_cert.pem());
    let server_key_path = write("server.key", &srv_key.serialize_pem());

    let valid_client_identity_pem = format!("{}\n{}", cli_cert.pem(), cli_key.serialize_pem());
    let rogue_client_identity_pem = format!(
        "{}\n{}",
        rogue_cli_cert.pem(),
        rogue_cli_key.serialize_pem()
    );

    TestPki {
        _dir: dir,
        ca_pem,
        ca_cert,
        ca_key,
        server_paths: ServerMtlsPaths {
            cert_pem: server_cert_path,
            key_pem: server_key_path,
            client_ca_pem: ca_path,
        },
        valid_client_identity_pem,
        rogue_client_identity_pem,
    }
}

fn build_client_cert_with_email_san(
    ca_cert: &Certificate,
    ca_key: &KeyPair,
    email: &str,
) -> String {
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, email);
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params.subject_alt_names.push(SanType::Rfc822Name(
        email.try_into().expect("valid rfc822Name"),
    ));
    let key = KeyPair::generate().expect("client key");
    let cert = params
        .signed_by(&key, ca_cert, ca_key)
        .expect("sign client cert");
    format!("{}\n{}", cert.pem(), key.serialize_pem())
}

async fn pick_free_addr() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap()
}

#[tokio::test]
async fn mtls_enforces_client_certificate_verification() {
    let pki = generate_test_pki();
    let db_dir = TempDir::new().unwrap();
    let pool = open_sqlite_pool(&db_dir.path().join("mtls-test.db"))
        .await
        .unwrap();
    let store = SqliteStore::new(pool);
    let (state, shutdown_tx) = AppState::new(store, 64);

    let tls_cfg = build_mtls_server_config(&pki.server_paths).expect("valid server tls config");
    let addr = pick_free_addr().await;

    let server_shutdown = shutdown_tx.clone();
    let server_handle = tokio::spawn(async move {
        let _ = serve_tls_with_shutdown(addr, state, server_shutdown, tls_cfg).await;
    });

    // Give the listener a brief moment to bind.
    tokio::time::sleep(Duration::from_millis(50)).await;

    let url = format!("https://127.0.0.1:{}/api/v1/health", addr.port());
    let ca_cert = reqwest::Certificate::from_pem(pki.ca_pem.as_bytes()).unwrap();

    // Case 1: No client cert -> MUST fail TLS handshake
    let no_cert_client = reqwest::Client::builder()
        .tls_certs_only([ca_cert.clone()])
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();
    assert!(
        no_cert_client.get(&url).send().await.is_err(),
        "server accepted TLS connection without a client certificate"
    );

    // Case 2: Untrusted (rogue CA) client cert -> MUST fail TLS handshake
    let rogue_id = reqwest::Identity::from_pem(pki.rogue_client_identity_pem.as_bytes()).unwrap();
    let rogue_client = reqwest::Client::builder()
        .add_root_certificate(ca_cert.clone())
        .identity(rogue_id)
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();
    assert!(
        rogue_client.get(&url).send().await.is_err(),
        "server accepted client certificate signed by an untrusted CA"
    );

    // Case 3: Valid client cert -> MUST succeed with 200 OK
    let valid_id = reqwest::Identity::from_pem(pki.valid_client_identity_pem.as_bytes()).unwrap();
    let valid_client = reqwest::Client::builder()
        .add_root_certificate(ca_cert)
        .identity(valid_id)
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();
    let resp = valid_client
        .get(&url)
        .send()
        .await
        .expect("valid mTLS client should connect");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), server_handle).await;
}

#[test]
fn build_mtls_server_config_fails_closed_on_missing_files() {
    let missing = ServerMtlsPaths {
        cert_pem: Path::new("/nonexistent/server.pem").to_path_buf(),
        key_pem: Path::new("/nonexistent/server.key").to_path_buf(),
        client_ca_pem: Path::new("/nonexistent/ca.pem").to_path_buf(),
    };
    assert!(build_mtls_server_config(&missing).is_err());
}

#[tokio::test]
async fn mtls_enforces_user_allowlist_and_derives_created_by_from_cert_email() {
    let pki = generate_test_pki();
    let pool = open_sqlite_in_memory_pool().await.unwrap();
    let store = SqliteStore::new(pool);

    let admin_email = "admin@localhost";
    let analyst_email = "ian.dahlstrom@corp.example.com";

    let mut policy = bootstrap_admin_policy("http://127.0.0.1:8080/v1");
    policy.models.require_upstream_mtls = false;
    policy.access.admin_users = PolicySet::SupersetOf {
        default: std::collections::BTreeSet::from(["admin@localhost".into()]),
        required: std::collections::BTreeSet::new(),
    };
    policy.access.allowed_users = PolicySet::SupersetOf {
        default: std::collections::BTreeSet::from([admin_email.to_string()]),
        required: std::collections::BTreeSet::new(),
    };
    policy.models.models.insert(
        ModelId("inkling-2-mini".into()),
        ModelSpec {
            enabled: true,
            allowed_roles: PolicySet::Locked {
                values: std::collections::BTreeSet::from([
                    AgentRole::Planner,
                    AgentRole::Worker,
                    AgentRole::Auditor,
                ]),
            },
            description: "Local test model".into(),
            max_context_size: 128_000,
            fs_access_mode: PolicyScalar::Bounded {
                default: FsAccessMode::ReadOnly,
                min: Some(FsAccessMode::ReadOnly),
                max: Some(FsAccessMode::ReadWrite),
            },
            base_url: None,
            tls_server_name: None,
            api_key_ref: None,
        },
    );
    store
        .publish_policy(policy, "bootstrap", None)
        .await
        .unwrap();

    let node_id = NodeId("analyst@localhost".into());
    let profile = HostProfile {
        username: "analyst".into(),
        hostname: "localhost".into(),
        identity: IdentityProfile {
            ca_bundle_path: pki.server_paths.client_ca_pem.clone(),
            pfx_path: pki.server_paths.key_pem.clone(),
        },
        harnesses: std::collections::BTreeMap::from([(
            HarnessKind::Pi,
            HarnessHostConfig {
                bin: std::path::PathBuf::from("/usr/bin/true"),
                runtime_ro_dirs: vec![],
            },
        )]),
        mcps: std::collections::BTreeMap::new(),
        planner: SingleModelAgentConfig {
            model: Some(ModelId("inkling-2-mini".into())),
            harness: HarnessKind::Pi,
        },
        worker: MultiModelAgentConfig {
            models: std::collections::BTreeSet::from([ModelId("inkling-2-mini".into())]),
            harness: HarnessKind::Pi,
            inherit_policy_models: false,
        },
        auditor: SingleModelAgentConfig {
            model: Some(ModelId("inkling-2-mini".into())),
            harness: HarnessKind::Pi,
        },
        sandbox: SandboxProfile {
            bwrap_bin: std::path::PathBuf::from("/usr/bin/bwrap"),
            bwrap_version_raw: "0.6.2".into(),
            pasta_bin: std::path::PathBuf::from("/usr/bin/pasta"),
            pasta_version_raw: "0^20251210".into(),
            capabilities: SandboxCapabilities::default(),
            default_scratch_dir: std::path::PathBuf::from("/tmp/swarm-scratch"),
        },
        models: std::collections::BTreeMap::new(),
        local_rlimits_cap: None,
    };
    store
        .register_node(&node_id, analyst_email, &profile)
        .await
        .unwrap();

    let (state, shutdown_tx) = AppState::new(store.clone(), 64);
    let tls_cfg = build_mtls_server_config(&pki.server_paths).unwrap();
    let addr = pick_free_addr().await;
    let srv_shutdown = shutdown_tx.clone();
    let server_handle = tokio::spawn(async move {
        let _ = serve_tls_with_shutdown(addr, state, srv_shutdown, tls_cfg).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let base_api = format!("https://127.0.0.1:{}/api/v1", addr.port());
    let ca_cert = reqwest::Certificate::from_pem(pki.ca_pem.as_bytes()).unwrap();

    let analyst_pem = build_client_cert_with_email_san(&pki.ca_cert, &pki.ca_key, analyst_email);
    let analyst_client = reqwest::Client::builder()
        .add_root_certificate(ca_cert.clone())
        .identity(reqwest::Identity::from_pem(analyst_pem.as_bytes()).unwrap())
        .build()
        .unwrap();

    let problem_body = serde_json::json!({
        "target_node_id": "analyst@localhost",
        "created_by": "spoofed-body-user",
        "spec": ProblemSpec {
            statement: "Check repo".into(),
            problem_dir: std::path::PathBuf::from("/tmp/proj"),
            agent_root_directory: None,
            scratch_directory: None,
            additional_mounts: vec![],
            planner: None,
            worker: None,
            auditor: None,
            mcp_servers: std::collections::BTreeSet::new(),
            max_planner_turns: None,
            max_parallel_workers: None,
            task_timeout_secs: None,
            rlimits: RLimitOverride::default(),
            env: std::collections::BTreeMap::new(),
        }
    });

    // 1. Unlisted analyst cert is rejected with 403 Forbidden
    let denied_resp = analyst_client
        .post(format!("{base_api}/problems"))
        .json(&problem_body)
        .send()
        .await
        .unwrap();
    assert_eq!(denied_resp.status(), reqwest::StatusCode::FORBIDDEN);

    // 2. Approved admin cert publishes policy adding analyst_email
    let admin_client = reqwest::Client::builder()
        .add_root_certificate(ca_cert)
        .identity(reqwest::Identity::from_pem(pki.valid_client_identity_pem.as_bytes()).unwrap())
        .build()
        .unwrap();

    let mut latest = store.latest_policy().await.unwrap();
    latest.access.allowed_users = PolicySet::SupersetOf {
        default: std::collections::BTreeSet::from([
            admin_email.to_string(),
            analyst_email.to_string(),
        ]),
        required: std::collections::BTreeSet::new(),
    };
    let pub_resp = admin_client
        .post(format!("{base_api}/policy"))
        .json(&serde_json::json!({
            "created_by": "ignored-body-admin",
            "policy": latest
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(pub_resp.status(), reqwest::StatusCode::CREATED);

    // 3. Now analyst cert succeeds with 201 Created and records cert email as created_by
    let created_resp = analyst_client
        .post(format!("{base_api}/problems"))
        .json(&problem_body)
        .send()
        .await
        .unwrap();
    assert_eq!(created_resp.status(), reqwest::StatusCode::CREATED);
    let created_json: serde_json::Value = created_resp.json().await.unwrap();
    let prob_id = created_json["id"].as_str().unwrap();

    let view = store
        .get_problem_view(&swarm_core::protocol::ProblemId(prob_id.to_string()))
        .await
        .unwrap();
    assert_eq!(view.created_by, analyst_email);

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), server_handle).await;
    let _ = (
        extract_client_email(&[]),
        build_api_app::<swarm_store::SqliteStore>,
    );
}
