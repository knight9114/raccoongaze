use std::{
    fs::File,
    io::{self, BufReader},
    path::PathBuf,
    sync::{Arc, Once},
};

use rustls::{RootCertStore, ServerConfig, server::WebPkiClientVerifier};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use x509_parser::{
    extensions::{GeneralName, ParsedExtension},
    oid_registry::Oid,
    prelude::*,
};

use swarm_core::{
    config::resolver::resolve_set,
    protocol::{NodeId, ProblemId},
};
use swarm_store::SwarmStore;

use crate::errors::ApiError;

static INSTALL_CRYPTO_PROVIDER: Once = Once::new();
const OID_EMAIL_ADDRESS: &[u64] = &[1, 2, 840, 113549, 1, 9, 1];

pub fn ensure_rustls_provider() {
    INSTALL_CRYPTO_PROVIDER.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

#[derive(Debug, Clone)]
pub struct ServerMtlsPaths {
    pub cert_pem: PathBuf,
    pub key_pem: PathBuf,
    pub client_ca_pem: PathBuf,
}

/// Builds a `rustls::ServerConfig` that enforces mandatory client-certificate auth (mTLS)
/// against `paths.client_ca_pem` and advertises HTTP/2 + HTTP/1.1 via ALPN.
pub fn build_mtls_server_config(paths: &ServerMtlsPaths) -> io::Result<Arc<ServerConfig>> {
    ensure_rustls_provider();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());

    // 1. Load trusted client CA roots
    let mut ca_reader = BufReader::new(File::open(&paths.client_ca_pem)?);
    let mut client_roots = RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut ca_reader) {
        let cert = cert?;
        client_roots.add(cert).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid client CA cert: {e}"),
            )
        })?;
    }
    if client_roots.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "no certificates found in '{}'",
                paths.client_ca_pem.display()
            ),
        ));
    }

    let client_verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(client_roots), provider.clone())
            .build()
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("client verifier error: {e}"),
                )
            })?;

    // 2. Load server certificate chain + private key
    let mut cert_reader = BufReader::new(File::open(&paths.cert_pem)?);
    let certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut cert_reader).collect::<Result<Vec<_>, _>>()?;
    if certs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "no server certificates found in '{}'",
                paths.cert_pem.display()
            ),
        ));
    }

    let mut key_reader = BufReader::new(File::open(&paths.key_pem)?);
    let key: PrivateKeyDer<'static> =
        rustls_pemfile::private_key(&mut key_reader)?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("no private key found in '{}'", paths.key_pem.display()),
            )
        })?;

    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("TLS protocol version config error: {e}"),
            )
        })?
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(certs, key)
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid server TLS cert/key: {e}"),
            )
        })?;

    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedClient {
    pub email: String,
}

/// Extracts and normalizes the client's email identity from the verified mTLS leaf certificate.
pub fn extract_client_email(peer_certs: &[CertificateDer<'_>]) -> Result<String, io::Error> {
    let leaf = peer_certs.first().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "mTLS peer presented no client certificate",
        )
    })?;

    let (_, cert) = X509Certificate::from_der(leaf.as_ref()).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("failed to parse client X.509 certificate: {e}"),
        )
    })?;

    // 1. Prefer SAN rfc822Name (standard for modern corporate email certificates)
    if let Ok(Some(san_ext)) = cert.subject_alternative_name() {
        for name in &san_ext.value.general_names {
            if let GeneralName::RFC822Name(email) = name {
                let normalized = email.trim().to_ascii_lowercase();
                if !normalized.is_empty() {
                    return Ok(normalized);
                }
            }
        }
    }

    // 2. Fallback to Subject DN emailAddress (1.2.840.113549.1.9.1)
    let email_oid = Oid::from(OID_EMAIL_ADDRESS).expect("valid emailAddress OID");
    for rdn in cert.subject().iter() {
        for attr in rdn.iter() {
            if attr.attr_type() == &email_oid
                && let Ok(val) = attr.as_str()
            {
                let normalized = val.trim().to_ascii_lowercase();
                if is_plausible_email(&normalized) {
                    return Ok(normalized);
                }
            }
        }
    }

    // Check any other extension defensively in case SAN wasn't parsed via helper
    for ext in cert.extensions() {
        if let ParsedExtension::SubjectAlternativeName(san) = ext.parsed_extension() {
            for name in &san.general_names {
                if let GeneralName::RFC822Name(email) = name {
                    let normalized = email.trim().to_ascii_lowercase();
                    if !normalized.is_empty() {
                        return Ok(normalized);
                    }
                }
            }
        }
    }

    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "client certificate contains no rfc822Name SAN or emailAddress DN attribute",
    ))
}

/// Verifies that an email address is permitted by the latest `AdminPolicy`
/// (`allowed_users` or `admin_users`).
pub async fn ensure_email_allowed_by_policy<S: SwarmStore>(
    store: &S,
    email: &str,
) -> Result<String, ApiError> {
    let policy = store.latest_policy().await?;
    let approved = resolve_set(
        "access.allowed_users",
        policy.version,
        &policy.access.allowed_users,
        None,
    )
    .map_err(|err| ApiError::Forbidden(err.to_string()))?;
    let admins = resolve_set(
        "access.admin_users",
        policy.version,
        &policy.access.admin_users,
        None,
    )
    .map_err(|err| ApiError::Forbidden(err.to_string()))?;

    let normalized = email.trim().to_ascii_lowercase();
    if !approved.contains(&normalized) && !admins.contains(&normalized) {
        return Err(ApiError::Forbidden(format!(
            "user '{}' is not in approved users for policy v{}",
            normalized, policy.version.0
        )));
    }
    Ok(normalized)
}

/// Verifies that the authenticated mTLS client email is permitted by the latest `AdminPolicy`.
pub async fn ensure_user_allowed<S: SwarmStore>(
    store: &S,
    client: &AuthenticatedClient,
) -> Result<String, ApiError> {
    ensure_email_allowed_by_policy(store, &client.email).await
}

/// Verifies that the authenticated mTLS client email is permitted by the latest `AdminPolicy`.
pub async fn ensure_admin_user<S: SwarmStore>(
    store: &S,
    client: &AuthenticatedClient,
) -> Result<String, ApiError> {
    let policy = store.latest_policy().await?;
    let admins = resolve_set(
        "access.admin_users",
        policy.version,
        &policy.access.admin_users,
        None,
    )
    .map_err(|err| ApiError::Forbidden(err.to_string()))?;

    let normalized = client.email.trim().to_ascii_lowercase();
    if !admins.contains(&normalized) {
        return Err(ApiError::Forbidden(format!(
            "user '{}' is not an admin user for policy v{}",
            normalized, policy.version.0
        )));
    }
    Ok(normalized)
}

/// For `PUT /nodes/{node_id}`: allows registering a new node (binding it to `client.email`),
/// or updating an existing node owned by `client.email` (or an admin).
pub async fn ensure_can_register_node<S: SwarmStore>(
    store: &S,
    client: &AuthenticatedClient,
    node_id: &NodeId,
) -> Result<String, ApiError> {
    let caller = client.email.trim().to_ascii_lowercase();
    if let Some(existing_owner) = store.node_owner_email(node_id).await? {
        let existing_norm = existing_owner.trim().to_ascii_lowercase();
        if !existing_norm.is_empty() && existing_norm != caller {
            if ensure_admin_user(store, client).await.is_ok() {
                return Ok(existing_norm);
            }
            return Err(ApiError::Forbidden(format!(
                "node '{}' is already owned by another user",
                node_id.0
            )));
        }
    }
    Ok(caller)
}

/// For existing-node routes (`node_events_sse`, planner/worker/audit callbacks).
pub async fn ensure_node_owner<S: SwarmStore>(
    store: &S,
    client: &AuthenticatedClient,
    node_id: &NodeId,
) -> Result<(), ApiError> {
    let caller = client.email.trim().to_ascii_lowercase();
    let owner = store.node_owner_email(node_id).await?.ok_or_else(|| {
        ApiError::Store(swarm_store::StoreError::NotFound(format!(
            "node '{}'",
            node_id.0
        )))
    })?;

    if !owner.is_empty() && owner.eq_ignore_ascii_case(&caller) {
        return Ok(());
    }
    if ensure_admin_user(store, client).await.is_ok() {
        return Ok(());
    }
    Err(ApiError::Forbidden(format!(
        "user '{caller}' does not own node '{}'",
        node_id.0
    )))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProblemAccessLevel {
    OwnerOrAdmin,
    Collaborator,
}

/// Verifies that the caller can manage collaborators on a problem
/// (the node owner, the problem creator, or an admin).
pub async fn ensure_problem_manager<S: SwarmStore>(
    store: &S,
    client: &AuthenticatedClient,
    problem_id: &ProblemId,
) -> Result<String, ApiError> {
    let caller = client.email.trim().to_ascii_lowercase();
    let info = store.problem_access_info(problem_id).await?;

    let is_owner = (!info.node_owner_email.is_empty()
        && info.node_owner_email.eq_ignore_ascii_case(&caller))
        || (!info.created_by.is_empty() && info.created_by.eq_ignore_ascii_case(&caller));

    if is_owner || ensure_admin_user(store, client).await.is_ok() {
        return Ok(caller);
    }

    Err(ApiError::Forbidden(format!(
        "user '{caller}' is not permitted to manage collaborators for problem '{}'",
        problem_id.0
    )))
}

/// Verifies that the caller can view, message, or cancel a problem/its tasks:
/// allowed for the node owner, problem creator, admin, or an added collaborator.
pub async fn ensure_problem_access<S: SwarmStore>(
    store: &S,
    client: &AuthenticatedClient,
    problem_id: &ProblemId,
) -> Result<(String, ProblemAccessLevel), ApiError> {
    let caller = client.email.trim().to_ascii_lowercase();
    let info = store.problem_access_info(problem_id).await?;

    let is_owner = (!info.node_owner_email.is_empty()
        && info.node_owner_email.eq_ignore_ascii_case(&caller))
        || (!info.created_by.is_empty() && info.created_by.eq_ignore_ascii_case(&caller));

    if is_owner || ensure_admin_user(store, client).await.is_ok() {
        return Ok((caller, ProblemAccessLevel::OwnerOrAdmin));
    }

    if info
        .collaborators
        .iter()
        .any(|c| c.eq_ignore_ascii_case(&caller))
    {
        return Ok((caller, ProblemAccessLevel::Collaborator));
    }

    Err(ApiError::Forbidden(format!(
        "user '{caller}' does not have access to problem '{}'",
        problem_id.0
    )))
}

fn is_plausible_email(s: &str) -> bool {
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && !s.chars().any(|c| c.is_whitespace() || c.is_control())
}
