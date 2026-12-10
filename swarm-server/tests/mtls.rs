use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SanType,
};
use tempfile::TempDir;
use tokio::net::TcpListener;

use swarm_server::state::AppState;
use swarm_server::tls::{ServerMtlsPaths, build_mtls_server_config};
use swarm_server::serve_tls_with_shutdown;
use swarm_store::{SqliteStore, open_sqlite_pool};

struct TestPki {
    _dir: TempDir,
    ca_pem: String,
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
    ca_params.distinguished_name.push(DnType::CommonName, "Swarm Test CA");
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

    // 3. Valid Client cert (EKU: clientAuth)
    let mut cli_params = CertificateParams::default();
    cli_params.distinguished_name.push(DnType::CommonName, "test-node@localhost");
    cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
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
    let rogue_client_identity_pem =
        format!("{}\n{}", rogue_cli_cert.pem(), rogue_cli_key.serialize_pem());

    TestPki {
        _dir: dir,
        ca_pem,
        server_paths: ServerMtlsPaths {
            cert_pem: server_cert_path,
            key_pem: server_key_path,
            client_ca_pem: ca_path,
        },
        valid_client_identity_pem,
        rogue_client_identity_pem,
    }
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
        .add_root_certificate(ca_cert.clone())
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
