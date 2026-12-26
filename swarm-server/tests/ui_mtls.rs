use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    path::PathBuf,
    time::Duration,
};

use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType,
};
use reqwest::StatusCode;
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
        primitives::{AgentRole, FsAccessMode, HarnessKind, ModelId, PolicyScalar, PolicySet},
    },
    protocol::{NodeId, ProblemId},
};
use swarm_server::{
    build_app,
    state::AppState,
    tls::{ServerMtlsPaths, build_mtls_server_config},
};
use swarm_store::{SqliteStore, SwarmStore, open_sqlite_in_memory_pool};

struct UiTestPki {
    _dir: TempDir,
    ca_pem: String,
    ca_cert: Certificate,
    ca_key: KeyPair,
    server_paths: ServerMtlsPaths,
    admin_identity_pem: String,
}

fn generate_ui_pki() -> UiTestPki {
    let dir = TempDir::new().expect("tempdir");

    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params.distinguished_name = DistinguishedName::new();
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Swarm UI Test CA");
    let ca_key = KeyPair::generate().expect("ca key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");

    let mut srv_params = CertificateParams::new(vec!["localhost".into()]).expect("srv params");
    srv_params
        .subject_alt_names
        .push(SanType::IpAddress("127.0.0.1".parse().unwrap()));
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let srv_key = KeyPair::generate().expect("srv key");
    let srv_cert = srv_params
        .signed_by(&srv_key, &ca_cert, &ca_key)
        .expect("srv cert");

    let admin_identity_pem = cert_with_email(&ca_cert, &ca_key, "admin@localhost");

    let write = |name: &str, contents: &str| {
        let p = dir.path().join(name);
        std::fs::write(&p, contents).expect("write pem");
        p
    };

    let ca_pem = ca_cert.pem();
    let ca_path = write("ca.pem", &ca_pem);
    let server_cert_path = write("server.pem", &srv_cert.pem());
    let server_key_path = write("server.key", &srv_key.serialize_pem());

    UiTestPki {
        _dir: dir,
        ca_pem,
        ca_cert,
        ca_key,
        server_paths: ServerMtlsPaths {
            cert_pem: server_cert_path,
            key_pem: server_key_path,
            client_ca_pem: ca_path,
        },
        admin_identity_pem,
    }
}

fn cert_with_email(ca_cert: &Certificate, ca_key: &KeyPair, email: &str) -> String {
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, email);
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params.subject_alt_names = vec![SanType::Rfc822Name(
        email.try_into().expect("valid rfc822Name"),
    )];
    let key = KeyPair::generate().expect("client key");
    let cert = params
        .signed_by(&key, ca_cert, ca_key)
        .expect("sign client cert");
    format!("{}\n{}", cert.pem(), key.serialize_pem())
}

fn mtls_client(ca_pem: &str, identity_pem: &str) -> reqwest::Client {
    let ca = reqwest::Certificate::from_pem(ca_pem.as_bytes()).unwrap();
    let id = reqwest::Identity::from_pem(identity_pem.as_bytes()).unwrap();
    reqwest::Client::builder()
        .add_root_certificate(ca)
        .identity(id)
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap()
}

async fn seed_store_and_node(store: &SqliteStore, ca_path: PathBuf, key_path: PathBuf) {
    let admin = "admin@localhost".to_string();
    let mut policy = bootstrap_admin_policy("http://127.0.0.1:8080/v1");
    policy.models.require_upstream_mtls = false;
    policy.access.allowed_users = PolicySet::SupersetOf {
        default: BTreeSet::from([admin.clone()]),
        required: BTreeSet::new(),
    };
    policy.access.admin_users = PolicySet::SupersetOf {
        default: BTreeSet::from([admin]),
        required: BTreeSet::new(),
    };
    policy.models.models.insert(
        ModelId("inkling-2-mini".into()),
        ModelSpec {
            enabled: true,
            allowed_roles: PolicySet::Locked {
                values: BTreeSet::from([AgentRole::Planner, AgentRole::Worker, AgentRole::Auditor]),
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

    let profile = HostProfile {
        username: "analyst".into(),
        hostname: "localhost".into(),
        identity: IdentityProfile {
            ca_bundle_path: ca_path,
            pfx_path: key_path,
        },
        harnesses: BTreeMap::from([(
            HarnessKind::Pi,
            HarnessHostConfig {
                bin: PathBuf::from("/usr/bin/true"),
                runtime_ro_dirs: vec![],
            },
        )]),
        mcps: BTreeMap::new(),
        planner: SingleModelAgentConfig {
            model: Some(ModelId("inkling-2-mini".into())),
            harness: HarnessKind::Pi,
        },
        worker: MultiModelAgentConfig {
            models: BTreeSet::from([ModelId("inkling-2-mini".into())]),
            harness: HarnessKind::Pi,
            inherit_policy_models: false,
        },
        auditor: SingleModelAgentConfig {
            model: Some(ModelId("inkling-2-mini".into())),
            harness: HarnessKind::Pi,
        },
        sandbox: SandboxProfile {
            bwrap_bin: PathBuf::from("/usr/bin/bwrap"),
            bwrap_version_raw: "0.6.2".into(),
            pasta_bin: PathBuf::from("/usr/bin/pasta"),
            pasta_version_raw: "0^20251210".into(),
            capabilities: SandboxCapabilities::default(),
            default_scratch_dir: PathBuf::from("/tmp/swarm-ui-scratch"),
        },
        models: BTreeMap::new(),
        local_rlimits_cap: None,
    };
    store
        .register_node(
            &NodeId("analyst@localhost".into()),
            "analyst@corp.example.com",
            &profile,
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn ui_problems_flow_and_admin_allowlist_enforcement() {
    let pki = generate_ui_pki();
    let pool = open_sqlite_in_memory_pool().await.unwrap();
    let store = SqliteStore::new(pool);
    seed_store_and_node(
        &store,
        pki.server_paths.client_ca_pem.clone(),
        pki.server_paths.key_pem.clone(),
    )
    .await;

    let (state, shutdown_tx) = AppState::new(store.clone(), 64);
    let mut shutdown_rx = state.shutdown.clone();
    let app = build_app(state);
    let tls_cfg = build_mtls_server_config(&pki.server_paths).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();

    // Serve with build_app + TLS acceptor so /ui/* and AuthenticatedClient are both active.
    let acceptor = tokio_rustls::TlsAcceptor::from(tls_cfg);
    let srv_handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                res = listener.accept() => {
                    let Ok((tcp, _)) = res else { break; };
                    let acc = acceptor.clone();
                    let svc = app.clone();
                    tokio::spawn(async move {
                        let Ok(tls) = acc.accept(tcp).await else { return; };
                        let email = swarm_server::tls::extract_client_email(
                            tls.get_ref().1.peer_certificates().unwrap_or(&[]),
                        )
                        .ok();
                        let io = hyper_util::rt::TokioIo::new(tls);
                        let hyper_svc = hyper::service::service_fn(move |mut req| {
                            if let Some(ref e) = email {
                                req.extensions_mut().insert(swarm_server::tls::AuthenticatedClient {
                                    email: e.clone(),
                                });
                            }
                            use tower_service::Service;
                            svc.clone().call(req)
                        });
                        let _ = hyper_util::server::conn::auto::Builder::new(
                            hyper_util::rt::TokioExecutor::new(),
                        )
                        .serve_connection_with_upgrades(io, hyper_svc)
                        .await;
                    });
                }
            }
        }
    });

    tokio::time::sleep(Duration::from_millis(50)).await;
    let base_ui = format!("https://127.0.0.1:{}/ui", addr.port());

    let admin_http = mtls_client(&pki.ca_pem, &pki.admin_identity_pem);

    // 1. Admin loads /ui/problems and /ui/policy
    let probs_html = admin_http
        .get(format!("{base_ui}/problems"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(probs_html.contains("New Problem"));
    assert!(probs_html.contains("analyst@localhost"));
    assert!(probs_html.contains("Default: 20 (min 1, max 50)"));
    assert!(probs_html.contains("Default: 4 (min 1, max 8)"));
    assert!(probs_html.contains("Default: 7200s (min 60s, max 43200s)"));
    assert!(probs_html.contains("Node default (inkling-2-mini)"));

    let policy_html = admin_http
        .get(format!("{base_ui}/policy"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(policy_html.contains("admin@localhost"));

    // 2. Non-approved user gets 403 on /ui/problems and /ui/policy
    let outsider_pem = cert_with_email(&pki.ca_cert, &pki.ca_key, "outsider@corp.example.com");
    let outsider_http = mtls_client(&pki.ca_pem, &outsider_pem);
    assert_eq!(
        outsider_http
            .get(format!("{base_ui}/problems"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        outsider_http
            .get(format!("{base_ui}/policy"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // 3. Admin adds analyst@corp.example.com to allowed_users (NOT admin_users) via HTMX form
    let analyst_email = "analyst@corp.example.com";
    let add_resp = admin_http
        .post(format!("{base_ui}/policy/allowed-users/add"))
        .header("HX-Request", "true")
        .header("Sec-Fetch-Site", "same-origin")
        .form(&[("email", analyst_email)])
        .send()
        .await
        .unwrap();
    assert_eq!(add_resp.status(), StatusCode::OK);
    let updated_policy_html = add_resp.text().await.unwrap();
    assert!(updated_policy_html.contains(analyst_email));

    let csrf_resp = admin_http
        .post(format!("{base_ui}/policy/allowed-users/add"))
        .header("Sec-Fetch-Site", "cross-site")
        .form(&[("email", "attacker@corp.example.com")])
        .send()
        .await
        .unwrap();
    assert_eq!(csrf_resp.status(), StatusCode::FORBIDDEN);

    // 4. Approved non-admin user can access /ui/problems and create a problem,
    //    but gets 403 Forbidden on /ui/policy
    let analyst_pem = cert_with_email(&pki.ca_cert, &pki.ca_key, analyst_email);
    let analyst_http = mtls_client(&pki.ca_pem, &analyst_pem);

    assert_eq!(
        analyst_http
            .get(format!("{base_ui}/policy"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Do not follow HX-Redirect automatically so we can assert 201 + HX-Redirect header
    let no_redir_client = {
        let ca = reqwest::Certificate::from_pem(pki.ca_pem.as_bytes()).unwrap();
        let id = reqwest::Identity::from_pem(analyst_pem.as_bytes()).unwrap();
        reqwest::Client::builder()
            .add_root_certificate(ca)
            .identity(id)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap()
    };

    let create_resp = no_redir_client
        .post(format!("{base_ui}/problems"))
        .header("HX-Request", "true")
        .header("Sec-Fetch-Site", "same-origin")
        .form(&[
            ("target_node_id", "analyst@localhost"),
            ("problem_directory", "/tmp/proj"),
            ("statement", "Summarize workspace"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let hx_redir = create_resp
        .headers()
        .get("HX-Redirect")
        .and_then(|v| v.to_str().ok())
        .expect("HX-Redirect header")
        .to_string();
    assert!(hx_redir.starts_with("/ui/problems/"));

    let prob_id = hx_redir.trim_start_matches("/ui/problems/");
    let view = store
        .get_problem_view(&ProblemId(prob_id.to_string()))
        .await
        .unwrap();
    assert_eq!(view.created_by, analyst_email);

    let detail_html = analyst_http
        .get(format!("https://127.0.0.1:{}{hx_redir}", addr.port()))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(detail_html.contains("Summarize workspace"));
    assert!(detail_html.contains(analyst_email));

    // 5. Collaborator workflow: approve a second user, grant access to analyst's problem,
    //    verify view + message (attributed) + cancel + isolation from node/manager ops + revocation.
    let collab_email = "collab@corp.example.com";
    let add_collab_user = admin_http
        .post(format!("{base_ui}/policy/allowed-users/add"))
        .header("HX-Request", "true")
        .header("Sec-Fetch-Site", "same-origin")
        .form(&[("email", collab_email)])
        .send()
        .await
        .unwrap();
    assert_eq!(add_collab_user.status(), StatusCode::OK);

    let collab_pem = cert_with_email(&pki.ca_cert, &pki.ca_key, collab_email);
    let collab_http = mtls_client(&pki.ca_pem, &collab_pem);
    let base_api = format!("https://127.0.0.1:{}/api/v1", addr.port());

    // Before sharing: collaborator cannot view analyst's problem
    assert_eq!(
        collab_http
            .get(format!("https://127.0.0.1:{}{hx_redir}", addr.port()))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Owner adds collaborator via UI
    let share_resp = analyst_http
        .post(format!("{base_ui}/problems/{prob_id}/collaborators/add"))
        .header("HX-Request", "true")
        .header("Sec-Fetch-Site", "same-origin")
        .form(&[("email", collab_email)])
        .send()
        .await
        .unwrap();
    assert_eq!(share_resp.status(), StatusCode::OK);
    let share_html = share_resp.text().await.unwrap();
    assert!(
        share_html.contains(collab_email) && !share_html.contains("class=\"alert\""),
        "add collaborator returned unexpected HTML: {share_html}"
    );

    // Collaborator sees shared problem in list and detail page (without Add Collaborator controls)
    let collab_list_resp = collab_http
        .get(format!("{base_ui}/problems"))
        .send()
        .await
        .unwrap();
    let collab_list_status = collab_list_resp.status();
    let collab_list_html = collab_list_resp.text().await.unwrap();
    assert_eq!(
        collab_list_status,
        StatusCode::OK,
        "GET /ui/problems failed: {collab_list_html}"
    );
    assert!(
        collab_list_html.contains(prob_id),
        "collaborator problems list missing {prob_id}: {collab_list_html}"
    );

    let collab_detail_html = collab_http
        .get(format!("https://127.0.0.1:{}{hx_redir}", addr.port()))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(collab_detail_html.contains("Summarize workspace"));
    assert!(!collab_detail_html.contains("Add Collaborator"));

    // Collaborator CANNOT manage collaborators or claim planner turns on owner's host
    assert_eq!(
        collab_http
            .post(format!("{base_ui}/problems/{prob_id}/collaborators/add"))
            .header("HX-Request", "true")
            .header("Sec-Fetch-Site", "same-origin")
            .form(&[("email", "admin@localhost")])
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        collab_http
            .post(format!("{base_api}/problems/{prob_id}/planner/claim"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Collaborator CAN send a message (attributed to collab_email) and cancel the problem
    let msg_resp = collab_http
        .post(format!("{base_ui}/problems/{prob_id}/messages"))
        .header("HX-Request", "true")
        .header("Sec-Fetch-Site", "same-origin")
        .form(&[("body", "Checking in from on-call")])
        .send()
        .await
        .unwrap();
    assert_eq!(msg_resp.status(), StatusCode::OK);
    let msg_html = msg_resp.text().await.unwrap();
    assert!(msg_html.contains("Checking in from on-call"));
    assert!(msg_html.contains(&format!("user ({collab_email})")));

    let cancel_resp = collab_http
        .post(format!("{base_ui}/problems/{prob_id}/cancel"))
        .header("HX-Request", "true")
        .header("Sec-Fetch-Site", "same-origin")
        .send()
        .await
        .unwrap();
    assert_eq!(cancel_resp.status(), StatusCode::OK);
    assert!(
        cancel_resp
            .text()
            .await
            .unwrap()
            .contains("CancelledByUser")
    );

    // Owner removes collaborator -> access is immediately revoked
    let unshare_resp = analyst_http
        .post(format!("{base_ui}/problems/{prob_id}/collaborators/remove"))
        .header("HX-Request", "true")
        .header("Sec-Fetch-Site", "same-origin")
        .form(&[("email", collab_email)])
        .send()
        .await
        .unwrap();
    assert_eq!(unshare_resp.status(), StatusCode::OK);
    assert_eq!(
        collab_http
            .get(format!("https://127.0.0.1:{}{hx_redir}", addr.port()))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // 6. /ui/nodes visibility, HostProfile rendering, Reconcile authz, and /ui/usage limit
    let owner_nodes_html = analyst_http
        .get(format!("{base_ui}/nodes"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(owner_nodes_html.contains("analyst@localhost"));
    assert!(owner_nodes_html.contains("/tmp/swarm-ui-scratch"));
    assert!(owner_nodes_html.contains("inkling-2-mini"));

    // Non-owner collaborator sees no owned nodes and cannot reconcile analyst's node
    let collab_nodes_html = collab_http
        .get(format!("{base_ui}/nodes"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!collab_nodes_html.contains("analyst@localhost"));
    assert_eq!(
        collab_http
            .post(format!("{base_ui}/nodes/analyst@localhost/reconcile"))
            .header("HX-Request", "true")
            .header("Sec-Fetch-Site", "same-origin")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Owner can reconcile their own node cleanly
    let reconcile_resp = analyst_http
        .post(format!("{base_ui}/nodes/analyst@localhost/reconcile"))
        .header("HX-Request", "true")
        .header("Sec-Fetch-Site", "same-origin")
        .send()
        .await
        .unwrap();
    assert_eq!(reconcile_resp.status(), StatusCode::OK);
    let reconcile_html = reconcile_resp.text().await.unwrap();
    assert!(reconcile_html.contains("analyst@localhost"));

    // /ui/usage respects limit query parameter
    let usage_html = analyst_http
        .get(format!("{base_ui}/usage?limit=250"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(usage_html.contains(r#"<option value="250" selected>250</option>"#));

    // 7. Full ProblemSpec creation (harnesses, auditor, mounts, rlimits, env) + Spec & Task Inspectors
    let adv_resp = no_redir_client
        .post(format!("{base_ui}/problems"))
        .header("HX-Request", "true")
        .header("Sec-Fetch-Site", "same-origin")
        .form(&[
            ("target_node_id", "analyst@localhost"),
            ("problem_directory", "/tmp/proj-adv"),
            ("statement", "Run advanced check"),
            ("agent_root_directory", "/tmp/agent-root"),
            ("scratch_directory", "/tmp/custom-scratch"),
            ("additional_mounts", "ro:/tmp/ref-docs\nrw:/tmp/shared-lib"),
            ("planner_harness", "pi"),
            ("worker_harness", "pi"),
            ("auditor_model", "inkling-2-mini"),
            ("auditor_harness", "pi"),
            ("rlimit_max_memory_mib", "1024"),
            ("rlimit_max_cpu_secs", "120"),
            ("rlimit_max_open_files", "256"),
            ("rlimit_max_processes", "128"),
            ("env", "FOO_VAR=hello=world"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(adv_resp.status(), StatusCode::CREATED);
    let adv_redir = adv_resp
        .headers()
        .get("HX-Redirect")
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .to_string();
    let adv_id = ProblemId(adv_redir.trim_start_matches("/ui/problems/").to_string());

    let adv_view = store.get_problem_view(&adv_id).await.unwrap();
    assert_eq!(
        adv_view.spec.agent_root_directory,
        Some(PathBuf::from("/tmp/agent-root"))
    );
    assert_eq!(
        adv_view.spec.scratch_directory,
        Some(PathBuf::from("/tmp/custom-scratch"))
    );
    assert_eq!(adv_view.spec.additional_mounts.len(), 2);
    assert_eq!(
        adv_view.spec.rlimits.max_memory_bytes,
        Some(1024 * 1024 * 1024)
    );
    assert_eq!(
        adv_view.spec.env.get("FOO_VAR").map(String::as_str),
        Some("hello=world")
    );

    let adv_detail_html = analyst_http
        .get(format!("https://127.0.0.1:{}{adv_redir}", addr.port()))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(adv_detail_html.contains("Problem Configuration (Spec)"));
    assert!(adv_detail_html.contains("/tmp/ref-docs"));
    assert!(adv_detail_html.contains("FOO_VAR"));

    // Spawn a task on the advanced problem and verify the on-demand Task Inspector partial
    store.claim_planner_turn(&adv_id).await.unwrap();
    let turn_res = store
        .complete_planner_turn(
            &adv_id,
            1,
            swarm_core::protocol::PlannerOutput {
                status_messages: vec![],
                cancel_tasks: vec![],
                decision: swarm_core::protocol::PlannerDecision::Continue {
                    new_tasks: vec![swarm_core::config::turns::TaskSpec {
                        role: "inspector-test".into(),
                        instructions: "Check full instructions visibility".into(),
                        model: ModelId("inkling-2-mini".into()),
                        requested_fs_access_mode: FsAccessMode::ReadOnly,
                        mcps: None,
                        timeout_secs: Some(90),
                    }],
                },
            },
            None,
        )
        .await
        .unwrap();
    let created_tid = &turn_res.created_task_ids[0].0;

    let task_insp_html = analyst_http
        .get(format!(
            "{base_ui}/partials/problems/{}/tasks/{created_tid}",
            adv_id.0
        ))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(task_insp_html.contains("Check full instructions visibility"));
    assert!(task_insp_html.contains("90s"));

    // Reserved env var is rejected cleanly with 422 inline alert
    let bad_env_resp = analyst_http
        .post(format!("{base_ui}/problems"))
        .header("HX-Request", "true")
        .header("Sec-Fetch-Site", "same-origin")
        .form(&[
            ("target_node_id", "analyst@localhost"),
            ("problem_directory", "/tmp/proj-bad"),
            ("statement", "Bad env"),
            ("env", "LD_PRELOAD=/tmp/evil.so"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(bad_env_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // 8. Full /ui/policy parity: audit, rlimits, MCP upstream + server CRUD, model edit prefill,
    //    historical version JSON viewer, and Raw JSON publisher with optimistic lock + admin guard.
    let audit_resp = admin_http
        .post(format!("{base_ui}/policy/audit"))
        .header("HX-Request", "true")
        .header("Sec-Fetch-Site", "same-origin")
        .form(&[
            ("on_task_proposed", "default_true"),
            ("on_worker_tool", "locked_true"),
            ("fail_closed_on_error", "1"),
            ("default_shell_exec", "1"),
            ("required_shell_exec", "1"),
            ("default_file_delete", "1"),
            ("required_file_delete", "1"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(audit_resp.status(), StatusCode::OK);
    assert!(audit_resp.text().await.unwrap().contains("Updated audit governance policy"));

    let rlimits_resp = admin_http
        .post(format!("{base_ui}/policy/rlimits"))
        .header("HX-Request", "true")
        .header("Sec-Fetch-Site", "same-origin")
        .form(&[
            ("mem_default_mib", "4096"),
            ("mem_min_mib", "512"),
            ("mem_max_mib", "8192"),
            ("cpu_default", "300"),
            ("cpu_min", "30"),
            ("cpu_max", "600"),
            ("fd_default", "1024"),
            ("fd_min", "128"),
            ("fd_max", "4096"),
            ("procs_default", "1024"),
            ("procs_min", "64"),
            ("procs_max", "4096"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(rlimits_resp.status(), StatusCode::OK);
    assert!(rlimits_resp.text().await.unwrap().contains("Updated sandbox resource limits"));

    // Add MCP upstream + MCP server + verify click-to-edit prefill
    let mcp_up_resp = admin_http
        .post(format!("{base_ui}/policy/mcp-upstreams/add"))
        .header("HX-Request", "true")
        .header("Sec-Fetch-Site", "same-origin")
        .form(&[
            ("scheme", "https_only"),
            ("host", "mcp.corp.internal"),
            ("port_mode", "exact"),
            ("port_exact", "443"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(mcp_up_resp.status(), StatusCode::OK);
    assert!(mcp_up_resp.text().await.unwrap().contains("mcp.corp.internal:443"));

    let mcp_srv_resp = admin_http
        .post(format!("{base_ui}/policy/mcp-servers/upsert"))
        .header("HX-Request", "true")
        .header("Sec-Fetch-Site", "same-origin")
        .form(&[
            ("server_id", "docs-ro"),
            ("access_tier", "read_only"),
            ("role_planner", "1"),
            ("role_worker", "1"),
            ("url", "https://mcp.corp.internal/docs"),
            ("auth_scheme_mode", "raw_header"),
            ("auth_header_name", "X-Docs-Key"),
            ("allowed_tools", "search_docs\nget_page"),
            ("enabled", "1"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(mcp_srv_resp.status(), StatusCode::OK);
    let mcp_srv_html = mcp_srv_resp.text().await.unwrap();
    assert!(mcp_srv_html.contains("Saved MCP server"));
    assert!(mcp_srv_html.contains("X-Docs-Key"));

    let mcp_edit_form = admin_http
        .get(format!("{base_ui}/partials/policy/mcp-server-form?server_id=docs-ro"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(mcp_edit_form.contains("Edit MCP Server"));
    assert!(mcp_edit_form.contains("X-Docs-Key"));

    // Upsert model with explicit max_context_size + tls_server_name & verify prefill
    let model_resp = admin_http
        .post(format!("{base_ui}/policy/models/upsert"))
        .header("HX-Request", "true")
        .header("Sec-Fetch-Site", "same-origin")
        .form(&[
            ("model_id", "inkling-2-mini"),
            ("description", "Updated local model"),
            ("max_context_size", "256000"),
            ("role_planner", "1"),
            ("role_worker", "1"),
            ("role_auditor", "1"),
            ("max_fs_mode", "read_write"),
            ("tls_server_name", "llm.corp.internal"),
            ("enabled", "1"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(model_resp.status(), StatusCode::OK);
    let model_html = model_resp.text().await.unwrap();
    assert!(model_html.contains("256,000"));
    assert!(model_html.contains("llm.corp.internal"));

    let model_edit_form = admin_http
        .get(format!("{base_ui}/partials/policy/model-form?model_id=inkling-2-mini"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(model_edit_form.contains("256000"));
    assert!(model_edit_form.contains("llm.corp.internal"));

    // Historical version JSON viewer (v1)
    let v1_html = admin_http
        .get(format!("{base_ui}/partials/policy/version/1"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(v1_html.contains("Policy v1 Snapshot"));
    assert!(v1_html.contains("inkling-2-mini"));

    // Raw JSON editor: rejects empty admin_users, succeeds with valid JSON + expected_version
    let latest_pol = store.latest_policy().await.unwrap();
    let cur_ver = latest_pol.version.0;

    let mut bad_pol = latest_pol.clone();
    bad_pol.access.admin_users = PolicySet::Locked {
        values: BTreeSet::new(),
    };
    let bad_raw_resp = admin_http
        .post(format!("{base_ui}/policy/raw"))
        .header("HX-Request", "true")
        .header("Sec-Fetch-Site", "same-origin")
        .form(&[
            ("expected_version", cur_ver.to_string()),
            ("policy_json", serde_json::to_string(&bad_pol).unwrap()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(bad_raw_resp.status(), StatusCode::OK);
    assert!(
        bad_raw_resp
            .text()
            .await
            .unwrap()
            .contains("at least one admin identity")
    );

    let mut good_pol = latest_pol;
    good_pol.mcp.allow_stdio_servers = true;
    let good_raw_resp = admin_http
        .post(format!("{base_ui}/policy/raw"))
        .header("HX-Request", "true")
        .header("Sec-Fetch-Site", "same-origin")
        .form(&[
            ("expected_version", cur_ver.to_string()),
            ("policy_json", serde_json::to_string(&good_pol).unwrap()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(good_raw_resp.status(), StatusCode::OK);
    let good_raw_html = good_raw_resp.text().await.unwrap();
    assert!(good_raw_html.contains("Published raw AdminPolicy"));
    assert!(store.latest_policy().await.unwrap().mcp.allow_stdio_servers);

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), srv_handle).await;
}
