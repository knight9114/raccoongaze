use std::fs::File;
use std::io::{self, BufReader};
use std::path::PathBuf;
use std::sync::{Arc, Once};

use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

static INSTALL_CRYPTO_PROVIDER: Once = Once::new();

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

    // 1. Load trusted client CA roots
    let mut ca_reader = BufReader::new(File::open(&paths.client_ca_pem)?);
    let mut client_roots = RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut ca_reader) {
        let cert = cert?;
        client_roots
            .add(cert)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("invalid client CA cert: {e}")))?;
    }
    if client_roots.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("no certificates found in '{}'", paths.client_ca_pem.display()),
        ));
    }

    let client_verifier = WebPkiClientVerifier::builder(Arc::new(client_roots))
        .build()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("client verifier error: {e}")))?;

    // 2. Load server certificate chain + private key
    let mut cert_reader = BufReader::new(File::open(&paths.cert_pem)?);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()?;
    if certs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("no server certificates found in '{}'", paths.cert_pem.display()),
        ));
    }

    let mut key_reader = BufReader::new(File::open(&paths.key_pem)?);
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("no private key found in '{}'", paths.key_pem.display()),
        )
    })?;

    let mut config = ServerConfig::builder()
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(certs, key)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("invalid server TLS cert/key: {e}")))?;

    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}
