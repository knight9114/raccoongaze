use std::{pin::Pin, time::Duration};

use bytes::Bytes;
use futures_util::{Stream, StreamExt};
use reqwest::{Client, Response, StatusCode};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::json;

use swarm_core::{
    config::{
        host::{HostProfile, HostSecrets, IdentityProfile},
        policy::AdminPolicy,
        primitives::HostProfileHash,
        turns::TaskSpec,
    },
    protocol::{NodeId, PlannerOutput, ProblemId, SseEvent, TaskId, TokenUsage},
    state::ProblemAggregate,
};
use swarm_sandbox::tls::build_upstream_client_tls;
use swarm_store::{
    NewAuditEvent, PlannerTurnContext, ProblemDetailView, TaskExecutionContext, WorkerClaimOutcome, WorkerCompletion, store::{AuditEventResult, ClaimedPlannerTurn, PendingNodeWork, PlannerTurnResult},
};

use crate::errors::AgentError;

const MAX_SSE_BUF_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone)]
pub struct ControlPlaneClient {
    base_url: String,
    http: Client,
    sse_http: Client,
}

#[derive(Debug, Deserialize)]
pub struct RegisterNodeResponse {
    pub node_id: NodeId,
    pub profile_hash: HostProfileHash,
}

#[derive(Debug)]
pub struct SseFrame {
    pub seq: i64,
    pub event: SseEvent,
}

pub struct SseStream {
    stream: Pin<Box<dyn Stream<Item = Result<Bytes, reqwest::Error>> + Send>>,
    buf: Vec<u8>,
}

impl ControlPlaneClient {
    /// Creates a client for `swarm-server`. When `identity` is `Some`, loads the
    /// corporate CA bundle, optional `tls_server_name` SAN override (for SSH tunnels),
    /// and (when `require_mtls` is `true`) the PKCS#12 client identity.
    pub fn new(
        server_url: impl Into<String>,
        require_mtls: bool,
        identity: Option<(&IdentityProfile, &HostSecrets)>,
        tls_server_name: Option<&str>,
    ) -> Result<Self, AgentError> {
        swarm_sandbox::ensure_rustls_provider();
        let base_url = format!("{}/api/v1", server_url.into().trim_end_matches('/'));

        let tls_cfg = match identity {
            Some((id, secrets)) => {
                build_upstream_client_tls(require_mtls, Some(id), secrets, tls_server_name)?
            }
            None => build_upstream_client_tls(
                require_mtls,
                None,
                &HostSecrets::default(),
                tls_server_name,
            )?,
        };

        let mut http_builder = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30));
        let mut sse_builder = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(Duration::from_secs(45));

        if let Some(cfg) = tls_cfg {
            http_builder = http_builder.tls_backend_preconfigured(cfg.clone());
            sse_builder = sse_builder.tls_backend_preconfigured(cfg);
        }

        Ok(Self {
            base_url,
            http: http_builder.build()?,
            sse_http: sse_builder.build()?,
        })
    }

    pub async fn register_node(
        &self,
        node_id: &NodeId,
        profile: &HostProfile,
    ) -> Result<RegisterNodeResponse, AgentError> {
        let url = format!("{}/nodes/{}", self.base_url, node_id.0);
        let resp = self.http.put(&url).json(profile).send().await?;
        parse_json_response(&url, resp).await
    }

    pub async fn latest_policy(&self) -> Result<AdminPolicy, AgentError> {
        let url = format!("{}/policy/latest", self.base_url);
        let resp = self.http.get(&url).send().await?;
        parse_json_response(&url, resp).await
    }

    pub async fn get_problem_view(
        &self,
        problem_id: &ProblemId,
    ) -> Result<ProblemDetailView, AgentError> {
        let url = format!("{}/problems/{}", self.base_url, problem_id.0);
        let resp = self.http.get(&url).send().await?;
        parse_json_response(&url, resp).await
    }

    pub async fn get_task_spec(
        &self,
        problem_id: &ProblemId,
        task_id: &TaskId,
    ) -> Result<TaskSpec, AgentError> {
        let url = format!(
            "{}/problems/{}/tasks/{}/spec",
            self.base_url, problem_id.0, task_id.0
        );
        let resp = self.http.get(&url).send().await?;
        parse_json_response(&url, resp).await
    }

    /// Returns `Ok(None)` on `409 Conflict` (turn already claimed or problem no longer WakePending).
    pub async fn claim_planner_turn(
        &self,
        problem_id: &ProblemId,
    ) -> Result<Option<ClaimedPlannerTurn>, AgentError> {
        let url = format!("{}/problems/{}/planner/claim", self.base_url, problem_id.0);
        let resp = self.http.post(&url).send().await?;
        if resp.status() == StatusCode::CONFLICT {
            return Ok(None);
        }
        parse_json_response(&url, resp).await.map(Some)
    }

    pub async fn complete_planner_turn(
        &self,
        problem_id: &ProblemId,
        turn: u64,
        output: &PlannerOutput,
        usage: Option<TokenUsage>,
    ) -> Result<PlannerTurnResult, AgentError> {
        let url = format!(
            "{}/problems/{}/planner/turns/{turn}/complete",
            self.base_url, problem_id.0
        );
        self.post_json_with_retry(&url, &json!({ "output": output, "usage": usage }))
            .await
    }

    pub async fn fail_planner_turn(
        &self,
        problem_id: &ProblemId,
        turn: u64,
        error: impl Into<String>,
        usage: Option<TokenUsage>,
    ) -> Result<ProblemAggregate, AgentError> {
        let url = format!(
            "{}/problems/{}/planner/turns/{turn}/fail",
            self.base_url, problem_id.0
        );
        self.post_json_with_retry(&url, &json!({ "error": error.into(), "usage": usage }))
            .await
    }

    /// Returns `Ok(None)` on `409 Conflict` (task already claimed, cancelled, or finished).
    pub async fn claim_worker_task(
        &self,
        problem_id: &ProblemId,
        task_id: &TaskId,
    ) -> Result<Option<WorkerClaimOutcome>, AgentError> {
        let url = format!(
            "{}/problems/{}/tasks/{}/claim",
            self.base_url, problem_id.0, task_id.0
        );
        let resp = self.http.post(&url).send().await?;
        if resp.status() == StatusCode::CONFLICT {
            return Ok(None);
        }
        parse_json_response(&url, resp).await.map(Some)
    }

    pub async fn complete_worker_task(
        &self,
        problem_id: &ProblemId,
        task_id: &TaskId,
        completion: &WorkerCompletion,
    ) -> Result<ProblemAggregate, AgentError> {
        let url = format!(
            "{}/problems/{}/tasks/{}/complete",
            self.base_url, problem_id.0, task_id.0
        );
        self.post_json_with_retry(&url, completion).await
    }

    pub async fn record_audit_event(
        &self,
        event: &NewAuditEvent,
    ) -> Result<AuditEventResult, AgentError> {
        let url = format!(
            "{}/problems/{}/tasks/{}/audit",
            self.base_url, event.problem_id.0, event.task_id.0
        );
        self.post_json_with_retry(&url, event).await
    }

    pub async fn open_event_stream(
        &self,
        node_id: &NodeId,
        last_event_id: i64,
    ) -> Result<SseStream, AgentError> {
        let url = format!(
            "{}/nodes/{}/events?include_problem_updates=false",
            self.base_url, node_id.0
        );
        let mut req = self.sse_http.get(&url);
        if last_event_id > 0 {
            req = req.header("Last-Event-ID", last_event_id.to_string());
        }
        let resp = req.send().await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(AgentError::ServerStatus {
                endpoint: url,
                status,
                body,
            });
        }
        Ok(SseStream {
            stream: Box::pin(resp.bytes_stream()),
            buf: Vec::new(),
        })
    }

    pub async fn get_pending_work(&self, node_id: &NodeId) -> Result<PendingNodeWork, AgentError> {
        let url = format!("{}/nodes/{}/pending-work", self.base_url, node_id.0);
        let resp = self.http.get(&url).send().await?;
        parse_json_response(&url, resp).await
    }

    pub async fn reconcile_node(&self, node_id: &NodeId) -> Result<(), AgentError> {
        let url = format!("{}/nodes/{}/reconcile", self.base_url, node_id.0);
        let resp = self.http.post(&url).send().await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(AgentError::ServerStatus {
                endpoint: url,
                status,
                body,
            });
        }
        Ok(())
    }

    async fn post_json_with_retry<B, T>(&self, url: &str, body: &B) -> Result<T, AgentError>
    where
        B: serde::Serialize + ?Sized,
        T: serde::de::DeserializeOwned,
    {
        const MAX_ATTEMPTS: usize = 4;
        let mut backoff = Duration::from_millis(500);

        for attempt in 1..=MAX_ATTEMPTS {
            match self.http.post(url).json(body).send().await {
                Ok(resp) => {
                    let status = resp.status();
                    if matches!(
                        status,
                        StatusCode::TOO_MANY_REQUESTS
                            | StatusCode::INTERNAL_SERVER_ERROR
                            | StatusCode::BAD_GATEWAY
                            | StatusCode::SERVICE_UNAVAILABLE
                            | StatusCode::GATEWAY_TIMEOUT
                    ) && attempt < MAX_ATTEMPTS
                    {
                        tracing::warn!(
                            endpoint = url,
                            %status,
                            attempt,
                            "transient server error on POST; retrying"
                        );
                        tokio::time::sleep(backoff).await;
                        backoff = (backoff * 2).min(Duration::from_secs(5));
                        continue;
                    }
                    return parse_json_response(url, resp).await;
                }
                Err(err) if attempt < MAX_ATTEMPTS && (err.is_connect() || err.is_timeout()) => {
                    tracing::warn!(
                        endpoint = url,
                        attempt,
                        error = %err,
                        "transient transport error on POST; retrying"
                    );
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_secs(5));
                }
                Err(err) => return Err(AgentError::Http(err)),
            }
        }
        unreachable!("loop always returns on attempt == MAX_ATTEMPTS")
    }

    pub async fn get_planner_turn_context(
        &self,
        problem_id: &ProblemId,
        turn: u64,
        cold_start: bool,
    ) -> Result<PlannerTurnContext, AgentError> {
        let url = format!(
            "{}/problems/{}/planner/turns/{turn}/context?cold_start={cold_start}",
            self.base_url, problem_id.0
        );
        let resp = self.http.get(&url).send().await?;
        parse_json_response(&url, resp).await
    }

    pub async fn get_task_context(
        &self,
        problem_id: &ProblemId,
        task_id: &TaskId,
    ) -> Result<TaskExecutionContext, AgentError> {
        let url = format!(
            "{}/problems/{}/tasks/{}/context",
            self.base_url, problem_id.0, task_id.0
        );
        let resp = self.http.get(&url).send().await?;
        parse_json_response(&url, resp).await
    }
}

impl SseStream {
    pub async fn next_frame(&mut self) -> Result<Option<SseFrame>, AgentError> {
        loop {
            if let Some(frame) = self.take_buffered_frame()? {
                return Ok(Some(frame));
            }
            match self.stream.next().await {
                Some(Ok(chunk)) => {
                    if self.buf.len() + chunk.len() > MAX_SSE_BUF_BYTES {
                        return Err(AgentError::SseProtocol(
                            "SSE frame exceeded maximum buffer size".into(),
                        ));
                    }
                    self.buf.extend_from_slice(&chunk);
                }
                Some(Err(e)) => return Err(AgentError::Http(e)),
                None => return Ok(None),
            }
        }
    }

    fn take_buffered_frame(&mut self) -> Result<Option<SseFrame>, AgentError> {
        loop {
            let Some((end, delim_len)) = find_sse_delimiter(&self.buf) else {
                return Ok(None);
            };
            let raw_bytes: Vec<u8> = self.buf.drain(..end + delim_len).collect();
            let raw_block = String::from_utf8_lossy(&raw_bytes[..end]);

            let mut seq = None;
            let mut data_lines = Vec::new();
            for line in raw_block.lines() {
                let line = line.strip_suffix('\r').unwrap_or(line);
                if line.is_empty() || line.starts_with(':') {
                    continue; // keep-alive comment
                }
                if let Some(v) = line.strip_prefix("id:") {
                    seq = v.trim().parse::<i64>().ok();
                } else if let Some(v) = line.strip_prefix("data:") {
                    data_lines.push(v.strip_prefix(' ').unwrap_or(v));
                }
            }

            if let (Some(seq), false) = (seq, data_lines.is_empty()) {
                let data_str = data_lines.join("\n");
                match serde_json::from_str::<SseEvent>(&data_str) {
                    Ok(event) => return Ok(Some(SseFrame { seq, event })),
                    Err(err) => {
                        tracing::error!(
                            seq,
                            error = %err,
                            "failed to deserialize SSE event; skipping frame"
                        );
                        continue;
                    }
                }
            }
        }
    }
}

fn find_sse_delimiter(buf: &[u8]) -> Option<(usize, usize)> {
    let lf = buf.windows(2).position(|w| w == b"\n\n").map(|i| (i, 2));
    let crlf = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| (i, 4));
    match (lf, crlf) {
        (Some(a), Some(b)) => Some(if a.0 <= b.0 { a } else { b }),
        (a, b) => a.or(b),
    }
}

async fn parse_json_response<T: DeserializeOwned>(
    endpoint: &str,
    resp: Response,
) -> Result<T, AgentError> {
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(AgentError::ServerStatus {
            endpoint: endpoint.to_string(),
            status,
            body,
        });
    }
    Ok(resp.json::<T>().await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
    use std::sync::Arc;

    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
        KeyUsagePurpose,
    };
    use rustls::RootCertStore;
    use rustls::server::WebPkiClientVerifier;
    use swarm_core::config::primitives::SecretString;
    use swarm_sandbox::ensure_rustls_provider;
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    #[tokio::test]
    async fn control_plane_client_verifies_tls_server_name_override_over_loopback() {
        ensure_rustls_provider();
        let dir = TempDir::new().unwrap();

        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Corp CA");
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        // Server cert only has DNS:swarm.official.corp (no 127.0.0.1 SAN)
        let mut srv_params = CertificateParams::new(vec!["swarm.official.corp".into()]).unwrap();
        srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let srv_key = KeyPair::generate().unwrap();
        let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

        let mut cli_params = CertificateParams::default();
        cli_params
            .distinguished_name
            .push(DnType::CommonName, "agent-client");
        cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let cli_key = KeyPair::generate().unwrap();
        let cli_cert = cli_params.signed_by(&cli_key, &ca_cert, &ca_key).unwrap();

        let ca_path = dir.path().join("ca.pem");
        std::fs::write(&ca_path, ca_cert.pem()).unwrap();

        let pfx_path = dir.path().join("client.pfx");
        let mut ks = p12_keystore::KeyStore::new();
        let pkey = p12_keystore::PrivateKey::from_der(&cli_key.serialize_der()).unwrap();
        let entry = p12_keystore::PrivateKeyChain::new(
            "client-key",
            pkey,
            vec![p12_keystore::Certificate::from_der(cli_cert.der().as_ref()).unwrap()],
        );
        ks.add_entry(
            "client",
            p12_keystore::KeyStoreEntry::PrivateKeyChain(entry),
        );
        std::fs::write(&pfx_path, ks.writer("secret-pass").write().unwrap()).unwrap();

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut roots = RootCertStore::empty();
        roots.add(ca_cert.der().clone()).unwrap();
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .unwrap();
        let srv_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("failed `with_safe_default_protocol_versions`")
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![srv_cert.der().clone(), ca_cert.der().clone()],
                rustls_pki_types::PrivateKeyDer::Pkcs8(rustls_pki_types::PrivatePkcs8KeyDer::from(
                    srv_key.serialize_der(),
                )),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));

        let listener = TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls) = acceptor.accept(tcp).await {
                        let mut buf = [0u8; 2048];
                        let _ = tls.read(&mut buf).await;
                        let resp = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = tls.write_all(resp.as_bytes()).await;
                        let _ = tls.shutdown().await;
                    }
                });
            }
        });

        let server_url = format!("https://127.0.0.1:{}", addr.port());
        let identity = IdentityProfile {
            ca_bundle_path: ca_path,
            pfx_path,
        };
        let secrets = HostSecrets {
            pfx_password: Some(SecretString::new("secret-pass")),
            ..Default::default()
        };
        let node = NodeId("node-1".into());

        // 1. Without override -> fails SAN check against 127.0.0.1
        assert!(
            ControlPlaneClient::new(&server_url, true, Some((&identity, &secrets)), None)
                .unwrap()
                .reconcile_node(&node)
                .await
                .is_err()
        );

        // 2. With wrong override -> fails SAN check
        assert!(
            ControlPlaneClient::new(
                &server_url,
                true,
                Some((&identity, &secrets)),
                Some("wrong.official.corp"),
            )
            .unwrap()
            .reconcile_node(&node)
            .await
            .is_err()
        );

        // 3. With matching override -> verifies CA chain + SAN + mTLS client cert and succeeds
        assert!(
            ControlPlaneClient::new(
                &server_url,
                true,
                Some((&identity, &secrets)),
                Some("swarm.official.corp"),
            )
            .unwrap()
            .reconcile_node(&node)
            .await
            .is_ok()
        );

        server_task.abort();
    }
}
