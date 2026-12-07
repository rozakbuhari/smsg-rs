use arc_swap::ArcSwap;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};
use rustls_pki_types::pem::{self, PemObject};
use smsg_core::SmppTlsConfig;
use std::fs::File;
use std::io::{self, BufReader, Cursor};
use std::path::Path;
use std::sync::Arc;
use thiserror::Error;
use tokio_rustls::TlsAcceptor;
use tracing::warn;

#[derive(Debug, Error)]
pub enum TlsError {
    #[error("failed reading TLS file '{path}': {source}")]
    ReadFile { path: String, source: io::Error },
    #[error("failed parsing PEM certificates: {0}")]
    InvalidCertPem(io::Error),
    #[error("no certificates found in PEM")]
    EmptyCertChain,
    #[error("failed parsing PEM private key: {0}")]
    InvalidKeyPem(io::Error),
    #[error("no private key found in PEM")]
    MissingPrivateKey,
    #[error("rustls configuration error: {0}")]
    Rustls(#[from] rustls::Error),
    #[error("invalid TLS server name '{0}'")]
    InvalidServerName(String),
}

#[allow(deprecated)]
fn ring_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn pem_error_to_io(err: pem::Error) -> io::Error {
    match err {
        pem::Error::Io(io_err) => io_err,
        other => io::Error::new(io::ErrorKind::InvalidData, other.to_string()),
    }
}

fn load_certs_from_reader(
    reader: &mut dyn io::BufRead,
) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let certs = CertificateDer::pem_reader_iter(reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| TlsError::InvalidCertPem(pem_error_to_io(e)))?;
    if certs.is_empty() {
        return Err(TlsError::EmptyCertChain);
    }
    Ok(certs)
}

fn load_key_from_reader(reader: &mut dyn io::BufRead) -> Result<PrivateKeyDer<'static>, TlsError> {
    match PrivateKeyDer::from_pem_reader(reader) {
        Ok(key) => Ok(key),
        Err(pem::Error::NoItemsFound) => Err(TlsError::MissingPrivateKey),
        Err(err) => Err(TlsError::InvalidKeyPem(pem_error_to_io(err))),
    }
}

fn load_certs_from_file(path: &Path) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let f = File::open(path).map_err(|source| TlsError::ReadFile {
        path: path.display().to_string(),
        source,
    })?;
    let mut reader = BufReader::new(f);
    load_certs_from_reader(&mut reader)
}

fn load_key_from_file(path: &Path) -> Result<PrivateKeyDer<'static>, TlsError> {
    let f = File::open(path).map_err(|source| TlsError::ReadFile {
        path: path.display().to_string(),
        source,
    })?;
    let mut reader = BufReader::new(f);
    load_key_from_reader(&mut reader)
}

/// Builds a `rustls::ClientConfig` (using the `ring` crypto provider) from [`SmppTlsConfig`].
///
/// Supports custom CA bundles, client mTLS certs, and `danger_accept_invalid_certs`.
pub fn build_client_tls_config(cfg: &SmppTlsConfig) -> Result<Arc<ClientConfig>, TlsError> {
    let provider = ring_provider();
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?;

    let client_auth = match (&cfg.cert_path, &cfg.key_path) {
        (Some(cert), Some(key)) => Some((
            load_certs_from_file(Path::new(cert))?,
            load_key_from_file(Path::new(key))?,
        )),
        _ => None,
    };

    let config = if cfg.danger_accept_invalid_certs {
        let verifier = Arc::new(NoCertificateVerification::new(provider));
        let danger_builder = builder
            .dangerous()
            .with_custom_certificate_verifier(verifier);
        match client_auth {
            Some((certs, key)) => danger_builder.with_client_auth_cert(certs, key)?,
            None => danger_builder.with_no_client_auth(),
        }
    } else {
        let mut roots = RootCertStore::empty();
        if let Some(ca_path) = &cfg.ca_path {
            let ca_certs = load_certs_from_file(Path::new(ca_path))?;
            roots.add_parsable_certificates(ca_certs);
        } else {
            // Load native platform root CA certificates (Linux, macOS, Windows, containers).
            let native = rustls_native_certs::load_native_certs();
            for err in &native.errors {
                warn!(error = %err, "error loading native system root CA certificate");
            }
            let (added, ignored) = roots.add_parsable_certificates(native.certs);
            if added == 0 {
                warn!(
                    ignored,
                    errors = native.errors.len(),
                    "no native system root CA certificates were loaded for SMPP client TLS"
                );
            }
        }
        let root_builder = builder.with_root_certificates(roots);
        match client_auth {
            Some((certs, key)) => root_builder.with_client_auth_cert(certs, key)?,
            None => root_builder.with_no_client_auth(),
        }
    };

    Ok(Arc::new(config))
}

/// Builds a `rustls::ClientConfig` trusting a specific PEM-encoded CA certificate (useful in tests).
pub fn build_client_tls_config_from_ca_pem(ca_pem: &[u8]) -> Result<Arc<ClientConfig>, TlsError> {
    let provider = ring_provider();
    let mut reader = Cursor::new(ca_pem);
    let ca_certs = load_certs_from_reader(&mut reader)?;
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(ca_certs);
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Parses a host string (DNS name or IP address) into a `rustls::pki_types::ServerName`.
pub fn parse_server_name(host: &str) -> Result<ServerName<'static>, TlsError> {
    ServerName::try_from(host.to_string())
        .map_err(|_| TlsError::InvalidServerName(host.to_string()))
}

/// Builds a `rustls::ServerConfig` (using the `ring` crypto provider) from PEM byte slices.
pub fn build_server_tls_config_from_pem(
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<Arc<ServerConfig>, TlsError> {
    let mut cert_reader = Cursor::new(cert_pem);
    let mut key_reader = Cursor::new(key_pem);
    let certs = load_certs_from_reader(&mut cert_reader)?;
    let key = load_key_from_reader(&mut key_reader)?;

    let config = ServerConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    Ok(Arc::new(config))
}

/// Builds a `rustls::ServerConfig` from PEM files on disk.
pub fn build_server_tls_config(
    cert_path: &Path,
    key_path: &Path,
) -> Result<Arc<ServerConfig>, TlsError> {
    let certs = load_certs_from_file(cert_path)?;
    let key = load_key_from_file(key_path)?;
    let config = ServerConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    Ok(Arc::new(config))
}

/// Lock-free hot-reloadable TLS server configuration backed by [`ArcSwap<ServerConfig>`].
///
/// Existing connections continue using the config they shook hands with, while every
/// newly accepted connection immediately observes reloaded certificates.
#[derive(Clone)]
pub struct ReloadableServerTls {
    inner: Arc<ArcSwap<ServerConfig>>,
}

impl ReloadableServerTls {
    pub fn new(initial: Arc<ServerConfig>) -> Self {
        Self {
            inner: Arc::new(ArcSwap::from(initial)),
        }
    }

    pub fn from_files(cert_path: &Path, key_path: &Path) -> Result<Self, TlsError> {
        Ok(Self::new(build_server_tls_config(cert_path, key_path)?))
    }

    pub fn from_pem(cert_pem: &[u8], key_pem: &[u8]) -> Result<Self, TlsError> {
        Ok(Self::new(build_server_tls_config_from_pem(
            cert_pem, key_pem,
        )?))
    }

    pub fn reload_from_files(&self, cert_path: &Path, key_path: &Path) -> Result<(), TlsError> {
        let next = build_server_tls_config(cert_path, key_path)?;
        self.inner.store(next);
        Ok(())
    }

    pub fn reload_from_pem(&self, cert_pem: &[u8], key_pem: &[u8]) -> Result<(), TlsError> {
        let next = build_server_tls_config_from_pem(cert_pem, key_pem)?;
        self.inner.store(next);
        Ok(())
    }

    /// Returns a [`TlsAcceptor`] bound to the current active certificate configuration.
    pub fn acceptor(&self) -> TlsAcceptor {
        TlsAcceptor::from(self.inner.load_full())
    }
}

#[derive(Debug)]
struct NoCertificateVerification {
    provider: Arc<CryptoProvider>,
}

impl NoCertificateVerification {
    fn new(provider: Arc<CryptoProvider>) -> Self {
        Self { provider }
    }
}

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}
