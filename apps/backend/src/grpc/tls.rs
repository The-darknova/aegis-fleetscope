use std::future::Future;
use std::io::Cursor;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use rustls::server::WebPkiClientVerifier;
use rustls::RootCertStore;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::server::Connected;

use crate::error::BackendError;

/// Connection metadata attached to every incoming gRPC request over TLS 1.3.
#[derive(Debug, Clone)]
pub struct PeerCertConnectInfo {
    pub remote_addr: SocketAddr,
    pub peer_leaf_der: Option<Vec<u8>>,
}

pub struct MtlsStream {
    inner: TlsStream<TcpStream>,
    remote_addr: SocketAddr,
}

impl AsyncRead for MtlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for MtlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl Connected for MtlsStream {
    type ConnectInfo = PeerCertConnectInfo;

    fn connect_info(&self) -> Self::ConnectInfo {
        let (_, session) = self.inner.get_ref();
        let peer_leaf_der = session
            .peer_certificates()
            .and_then(|certs| certs.first())
            .map(|c| c.as_ref().to_vec());
        PeerCertConnectInfo {
            remote_addr: self.remote_addr,
            peer_leaf_der,
        }
    }
}

/// Builds a TLS 1.3-only `rustls::ServerConfig` using `WebPkiClientVerifier::allow_unauthenticated()`.
///
/// Unauthenticated connections are permitted at the TLS handshake layer solely so
/// `AgentService.Enroll` can accept a CSR + join token on the same port; all other
/// RPCs reject missing client certs in the async mTLS middleware.
pub fn build_mtls_server_config(
    ca_cert_pem: &[u8],
    server_cert_pem: &[u8],
    server_key_pem: &[u8],
) -> Result<Arc<rustls::ServerConfig>, BackendError> {
    // Use ring consistently with sqlx and tonic TLS stacks.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    let mut root_store = RootCertStore::empty();
    let mut ca_reader = Cursor::new(ca_cert_pem);
    let ca_certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut ca_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| BackendError::Pki(format!("failed to parse CA cert PEM: {e}")))?;
    if ca_certs.is_empty() {
        return Err(BackendError::Pki(
            "CA cert PEM contains no certificates".to_string(),
        ));
    }
    for cert in ca_certs {
        root_store
            .add(cert)
            .map_err(|e| BackendError::Pki(format!("failed to add CA cert to store: {e}")))?;
    }

    let mut cert_reader = Cursor::new(server_cert_pem);
    let cert_chain: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| BackendError::Pki(format!("failed to parse server cert PEM: {e}")))?;
    if cert_chain.is_empty() {
        return Err(BackendError::Pki(
            "server cert PEM contains no certificates".to_string(),
        ));
    }

    let mut key_reader = Cursor::new(server_key_pem);
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| BackendError::Pki(format!("failed to parse server key PEM: {e}")))?
        .ok_or_else(|| BackendError::Pki("server key PEM contains no private key".to_string()))?;

    let client_verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(root_store), Arc::clone(&provider))
            .allow_unauthenticated()
            .build()
            .map_err(|e| BackendError::Pki(format!("failed to build mTLS client verifier: {e}")))?;

    let mut server_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| BackendError::Pki(format!("failed to configure TLS 1.3 versions: {e}")))?
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(cert_chain, key)
        .map_err(|e| BackendError::Pki(format!("failed to configure server TLS cert/key: {e}")))?;

    server_config.alpn_protocols = vec![b"h2".to_vec()];
    Ok(Arc::new(server_config))
}

/// Accepts TCP connections and performs concurrent TLS 1.3 handshakes without stalling the accept loop.
pub fn incoming_mtls_stream(
    listener: TcpListener,
    tls_config: Arc<rustls::ServerConfig>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> ReceiverStream<Result<MtlsStream, std::io::Error>> {
    let acceptor = TlsAcceptor::from(tls_config);
    let (tx, rx) = mpsc::channel::<Result<MtlsStream, std::io::Error>>(256);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((tcp, remote_addr)) => {
                            let acceptor = acceptor.clone();
                            let tx = tx.clone();
                            tokio::spawn(async move {
                                match acceptor.accept(tcp).await {
                                    Ok(tls) => {
                                        let _ = tx.send(Ok(MtlsStream { inner: tls, remote_addr })).await;
                                    }
                                    Err(err) => {
                                        tracing::debug!(%remote_addr, error = %err, "gRPC TLS 1.3 handshake failed");
                                    }
                                }
                            });
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "gRPC TCP accept error");
                        }
                    }
                }
            }
        }
    });

    ReceiverStream::new(rx)
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};

    #[test]
    fn builds_tls13_only_server_config() {
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.distinguished_name.push(DnType::CommonName, "CA");
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        let srv_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let srv_key = KeyPair::generate().unwrap();
        let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

        let cfg = build_mtls_server_config(
            ca_cert.pem().as_bytes(),
            srv_cert.pem().as_bytes(),
            srv_key.serialize_pem().as_bytes(),
        )
        .expect("build TLS 1.3 mTLS ServerConfig");

        assert_eq!(cfg.alpn_protocols, vec![b"h2".to_vec()]);
    }
}
