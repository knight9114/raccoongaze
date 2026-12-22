use std::{
    fs::File,
    io::BufReader,
    net::{IpAddr, Ipv4Addr},
    sync::{Arc, Once},
};

use p12_keystore::{KeyStore, Pkcs12ImportPolicy};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SanType,
};
use rustls::{
    ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
};

use swarm_core::config::host::HostSecrets;

use crate::errors::SandboxError;

static INSTALL_CRYPTO_PROVIDER: Once = Once::new();

pub fn ensure_rustls_provider() {
    INSTALL_CRYPTO_PROVIDER.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

/// Delegates full WebPKI chain, validity, and signature verification to `rustls`,
/// substituting a configured `ServerName` for SAN matching (for SSH-tunneled loopback proxies).
#[derive(Debug)]
struct OverrideNameServerVerifier {
    inner: Arc<dyn ServerCertVerifier>,
    expected_name: ServerName<'static>,
}

impl ServerCertVerifier for OverrideNameServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.inner.verify_server_cert(
            end_entity,
            intermediates,
            &self.expected_name,
            ocsp_response,
            now,
        )
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Output of ephemeral loopback TLS generation.
/// Notice `server_config` encapsulates the leaf private key; only `ca_cert_pem`
/// is ever mounted read-only into `bwrap`.
pub struct EphemeralLoopbackTls {
    pub ca_cert_pem: String,
    pub server_config: Arc<ServerConfig>,
}

/// Generates a fresh per-task CA and IPv4 `127.0.0.1` SAN leaf certificate in memory.
pub fn generate_ephemeral_loopback_tls() -> Result<EphemeralLoopbackTls, SandboxError> {
    ensure_rustls_provider();

    // 1. Ephemeral CA (CA:TRUE)
    let ca_key = KeyPair::generate().map_err(|e| SandboxError::CertGen(e.to_string()))?;
    let mut ca_params = CertificateParams::default();
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "Swarm Ephemeral Sandbox CA");
    ca_params.distinguished_name = ca_dn;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_cert = ca_params
        .self_signed(&ca_key)
        .map_err(|e| SandboxError::CertGen(e.to_string()))?;

    // 2. Ephemeral leaf cert with IP:127.0.0.1 SAN (required by rustls/Node for IP URLs)
    let leaf_key = KeyPair::generate().map_err(|e| SandboxError::CertGen(e.to_string()))?;
    let mut leaf_params = CertificateParams::default();
    let mut leaf_dn = DistinguishedName::new();
    leaf_dn.push(DnType::CommonName, "127.0.0.1");
    leaf_params.distinguished_name = leaf_dn;
    leaf_params.is_ca = IsCa::NoCa;
    leaf_params.subject_alt_names = vec![SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST))];
    leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &ca_cert, &ca_key)
        .map_err(|e| SandboxError::CertGen(e.to_string()))?;

    let cert_chain = vec![leaf_cert.der().clone(), ca_cert.der().clone()];
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server_config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| SandboxError::Tls(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(cert_chain, key_der)
        .map_err(|e| SandboxError::Tls(e.to_string()))?;

    Ok(EphemeralLoopbackTls {
        ca_cert_pem: ca_cert.pem(),
        server_config: Arc::new(server_config),
    })
}

/// Builds the host-side upstream `rustls::ClientConfig` using the corporate CA bundle,
/// optional `tls_server_name` SAN override (for SSH-forwarded endpoints), and (when
/// `require_mtls` is true) the analyst's `.pfx` client identity.
pub fn build_upstream_client_tls(
    require_mtls: bool,
    identity: Option<&swarm_core::config::host::IdentityProfile>,
    secrets: &HostSecrets,
    tls_server_name: Option<&str>,
) -> Result<Option<ClientConfig>, SandboxError> {
    ensure_rustls_provider();

    let Some(identity) = identity else {
        if !require_mtls && tls_server_name.is_none() {
            return Ok(None);
        }
        return Err(SandboxError::Tls(
            "upstream requires mTLS or tls_server_name verification, but IdentityProfile is None"
                .into(),
        ));
    };

    let ca_file = File::open(&identity.ca_bundle_path)?;
    let mut ca_reader = BufReader::new(ca_file);
    let mut root_store = RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut ca_reader) {
        let cert = cert.map_err(|e| SandboxError::Tls(format!("invalid CA PEM: {e}")))?;
        root_store
            .add(cert)
            .map_err(|e| SandboxError::Tls(format!("failed to add CA cert: {e}")))?;
    }
    if root_store.is_empty() {
        return Err(SandboxError::Tls(format!(
            "CA bundle '{}' contained no valid PEM certificates",
            identity.ca_bundle_path.display()
        )));
    }

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let base_builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| SandboxError::Tls(e.to_string()))?;

    let client_builder = if let Some(override_name) = tls_server_name {
        let expected_name = ServerName::try_from(override_name.to_string()).map_err(|e| {
            SandboxError::Tls(format!("invalid tls_server_name '{override_name}': {e}"))
        })?;
        let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(root_store), provider)
            .build()
            .map_err(|e| SandboxError::Tls(format!("failed to build server verifier: {e}")))?;
        base_builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(OverrideNameServerVerifier {
                inner,
                expected_name,
            }))
    } else {
        base_builder.with_root_certificates(root_store)
    };

    if !require_mtls {
        return Ok(Some(client_builder.with_no_client_auth()));
    }

    let pfx_bytes = std::fs::read(&identity.pfx_path)?;
    let password = secrets
        .pfx_password
        .as_ref()
        .map(|s| s.expose())
        .unwrap_or("");

    let keystore =
        KeyStore::from_pkcs12(&pfx_bytes, password, Pkcs12ImportPolicy::Strict).map_err(|e| {
            SandboxError::PfxLoad {
                path: identity.pfx_path.clone(),
                reason: e.to_string(),
            }
        })?;

    let (_, key_chain) = keystore
        .private_key_chain()
        .ok_or_else(|| SandboxError::PfxLoad {
            path: identity.pfx_path.clone(),
            reason: "no private key chain found in PKCS#12 archive".into(),
        })?;

    let client_certs: Vec<CertificateDer<'static>> = key_chain
        .certs()
        .iter()
        .map(|c| CertificateDer::from(c.as_der().to_vec()))
        .collect();
    let client_key =
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_chain.key().as_der().to_vec()));

    let cfg = client_builder
        .with_client_auth_cert(client_certs, client_key)
        .map_err(|e| SandboxError::Tls(format!("invalid mTLS client cert/key: {e}")))?;

    Ok(Some(cfg))
}
