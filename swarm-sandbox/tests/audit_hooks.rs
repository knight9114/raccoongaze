use std::time::Duration;

use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue};
use serde_json::{Value, json};
use swarm_core::config::effective::{ApiKeySource, ResolvedUpstream};
use swarm_core::config::host::HostSecrets;
use swarm_core::config::primitives::ModelId;
use swarm_sandbox::{
    AuditHookDecision, AuditHookHandler, ProxyHandle, SandboxProxyBinding, start_sandbox_proxy,
};

async fn spawn_hook_proxy(
    decision: AuditHookDecision,
) -> (String, String, String, SandboxProxyBinding, ProxyHandle) {
    let model = ModelId("claude-opus".into());
    let upstream = ResolvedUpstream {
        base_url: "http://127.0.0.1:1".into(), // unused by /hook/* routes
        tls_server_name: None,
        require_mtls: false,
        identity: None,
        api_key_source: ApiKeySource::None,
    };
    let secrets = HostSecrets::default();

    let hook_cb: AuditHookHandler = std::sync::Arc::new(move |_req| {
        let d = decision.clone();
        Box::pin(async move { d })
    });

    let (binding, handle) = start_sandbox_proxy(&model, &upstream, &[], &secrets, Some(hook_cb))
        .await
        .expect("start sandbox proxy");

    let base_url = binding
        .audit_url()
        .expect("audit_endpoint should be bound when handler is provided");
    let ca_pem = binding.ca_cert_pem.clone();
    let token = binding
        .audit_token()
        .expect("`audit_token` should be set when handler is provided")
        .expose()
        .to_string();
    (base_url, ca_pem, token, binding, handle)
}

fn proxy_client(ca_pem: &str, token: &str) -> reqwest::Client {
    let ca = reqwest::Certificate::from_pem(ca_pem.as_bytes()).unwrap();
    let mut headers = HeaderMap::new();
    let mut auth_val = HeaderValue::from_str(&format!("Bearer {token}")).unwrap();
    auth_val.set_sensitive(true);
    headers.insert(AUTHORIZATION, auth_val);

    reqwest::Client::builder()
        .add_root_certificate(ca)
        .default_headers(headers)
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap()
}

#[tokio::test]
async fn hook_pi_allow_and_deny() {
    let (base, ca, token, _b1, _h1) = spawn_hook_proxy(AuditHookDecision::Allow).await;
    let client = proxy_client(&ca, &token);
    let res: Value = client
        .post(format!("{base}/hook/pi"))
        .json(&json!({ "toolName": "bash", "input": { "command": "ls -la" } }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(res["allow"], json!(true));

    let (base, ca, token, _b2, _h2) = spawn_hook_proxy(AuditHookDecision::Deny {
        reason: "destructive rm blocked".into(),
    })
    .await;
    let client = proxy_client(&ca, &token);
    let res: Value = client
        .post(format!("{base}/hook/pi"))
        .json(&json!({ "toolName": "bash", "input": { "command": "rm -rf /" } }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(res["allow"], json!(false));
    assert!(
        res["reason"]
            .as_str()
            .unwrap_or_default()
            .contains("destructive rm blocked")
    );
}

#[tokio::test]
async fn hook_claude_allow_and_deny() {
    let (base, ca, token, _b1, _h1) = spawn_hook_proxy(AuditHookDecision::Allow).await;
    let client = proxy_client(&ca, &token);
    let res: Value = client
        .post(format!("{base}/hook/claude"))
        .json(&json!({ "tool_name": "Bash", "tool_input": { "command": "git status" } }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        res["hookSpecificOutput"]["permissionDecision"],
        json!("allow")
    );

    let (base, ca, token, _b2, _h2) = spawn_hook_proxy(AuditHookDecision::Deny {
        reason: "policy denied".into(),
    })
    .await;
    let client = proxy_client(&ca, &token);
    let res: Value = client
        .post(format!("{base}/hook/claude"))
        .json(&json!({ "tool_name": "Bash", "tool_input": { "command": "rm -rf ." } }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        res["hookSpecificOutput"]["permissionDecision"],
        json!("deny")
    );
    assert!(
        res["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap_or_default()
            .contains("policy denied")
    );
}

#[tokio::test]
async fn hook_codex_allow_and_deny() {
    let (base, ca, token, _b1, _h1) = spawn_hook_proxy(AuditHookDecision::Allow).await;
    let client = proxy_client(&ca, &token);
    let res: Value = client
        .post(format!("{base}/hook/codex"))
        .json(&json!({ "tool_name": "shell", "tool_input": { "command": "echo hi" } }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        res["hookSpecificOutput"]["permissionDecision"],
        json!("allow")
    );

    let (base, ca, token, _b2, _h2) = spawn_hook_proxy(AuditHookDecision::Deny {
        reason: "codex block".into(),
    })
    .await;
    let client = proxy_client(&ca, &token);
    let res: Value = client
        .post(format!("{base}/hook/codex"))
        .json(&json!({ "tool_name": "shell", "tool_input": { "command": "rm -rf ." } }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        res["hookSpecificOutput"]["permissionDecision"],
        json!("deny")
    );
    assert_eq!(res["continue"], json!(false));
    assert!(
        res["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap_or_default()
            .contains("codex block")
    );
}

#[tokio::test]
async fn hooks_fail_closed_on_malformed_json() {
    let (base, ca, token, _b, _h) = spawn_hook_proxy(AuditHookDecision::Allow).await;
    let client = proxy_client(&ca, &token);

    for path in ["/hook/pi", "/hook/claude", "/hook/codex"] {
        let resp = client
            .post(format!("{base}{path}"))
            .header("Content-Type", "application/json")
            .body("{not valid json")
            .send()
            .await
            .unwrap();

        if resp.status().is_success() {
            let body: Value = resp.json().await.unwrap();
            let allowed = body["allow"] == json!(true)
                || body["hookSpecificOutput"]["permissionDecision"] == json!("allow");
            assert!(!allowed, "{path} failed open on malformed JSON: {body}");
        }
    }
}

#[tokio::test]
async fn hooks_soft_deny_omits_continue_false_for_claude_and_codex() {
    let (base, ca, token, _b, _h) = spawn_hook_proxy(AuditHookDecision::DenyTool {
        reason: "use read-only inspection commands".into(),
    })
    .await;
    let client = proxy_client(&ca, &token);

    for path in ["/hook/claude", "/hook/codex"] {
        let res: Value = client
            .post(format!("{base}{path}"))
            .json(&json!({ "tool_name": "Bash", "tool_input": { "command": "rm foo" } }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            res["hookSpecificOutput"]["permissionDecision"],
            json!("deny")
        );
        assert!(
            res["hookSpecificOutput"]["permissionDecisionReason"]
                .as_str()
                .unwrap_or_default()
                .contains("read-only inspection commands")
        );
        assert!(
            res.get("continue").is_none(),
            "{path} soft-deny should omit 'continue': {res}"
        );
    }

    let pi_res: Value = client
        .post(format!("{base}/hook/pi"))
        .json(&json!({ "toolName": "bash", "input": { "command": "rm foo" } }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pi_res["allow"], json!(false));
    assert!(
        pi_res["reason"]
            .as_str()
            .unwrap_or_default()
            .contains("read-only inspection commands")
    );
}
