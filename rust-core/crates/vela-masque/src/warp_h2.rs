use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use http::{Uri, uri::Authority};
use p256::pkcs8::EncodePrivateKey;
use rustls::client::ResolvesClientCert;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::sign::CertifiedKey;
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, Error, SignatureScheme};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{
    CertificateDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer, UnixTime,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::TlsConnector;
use x509_parser::prelude::{ASN1Time, FromDer, X509Certificate};
use zeroize::Zeroizing;

use crate::{ConnectIp, ConnectRejected};

#[derive(Default)]
struct Progress {
    sent: AtomicBool,
    received: AtomicBool,
}

struct Observed<T> {
    stream: T,
    progress: Arc<Progress>,
}

impl<T: AsyncRead + Unpin> AsyncRead for Observed<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.stream).poll_read(cx, buf);
        if buf.filled().len() > before {
            self.progress.received.store(true, Ordering::Relaxed);
        }
        result
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Observed<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(cx, buf);
        if matches!(result, Poll::Ready(Ok(n)) if n > 0) {
            self.progress.sent.store(true, Ordering::Relaxed);
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[derive(Debug)]
struct TlsDeadline;
impl std::fmt::Display for TlsDeadline {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("TLS deadline")
    }
}
impl std::error::Error for TlsDeadline {}

/// Authenticates a protected consumer WARP socket. Results are safe to log.
pub async fn probe_warp_h2(
    transport: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    device_key: &str,
    server_spki_pem: &str,
    sni: &str,
) -> Result<ConnectIp, &'static str> {
    let Some(name) = warp_server_name(sni) else {
        return Err("invalid_sni");
    };
    let authority = Authority::from_static("cloudflareaccess.com:443");
    let progress = Arc::new(Progress::default());
    let transport = Observed {
        stream: transport,
        progress: progress.clone(),
    };
    let status = match open_warp_h2(transport, name, authority, device_key, server_spki_pem).await {
        Ok(tunnel) => return Ok(tunnel),
        Err(err) if err.kind() == io::ErrorKind::InvalidInput => "invalid_identity",
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => "client_auth_missing",
        Err(err) if err.kind() == io::ErrorKind::Unsupported => "alpn_h2_missing",
        Err(err) if err.kind() == io::ErrorKind::TimedOut => {
            if !err.get_ref().is_some_and(|e| e.is::<TlsDeadline>()) {
                "connect_timeout"
            } else if !progress.sent.load(Ordering::Relaxed) {
                "tls_timeout_before_write"
            } else if !progress.received.load(Ordering::Relaxed) {
                "tls_timeout_after_client_hello_no_rx"
            } else {
                "tls_timeout_after_rx"
            }
        }
        Err(err) if err.get_ref().is_some_and(|e| e.is::<ConnectRejected>()) => {
            match err
                .get_ref()
                .and_then(|e| e.downcast_ref::<ConnectRejected>())
                .map(|e| e.0.as_u16())
            {
                Some(401 | 403) => "connect_access_denied",
                Some(404) => "connect_not_found",
                Some(500..=599) => "connect_server_error",
                _ => "connect_response_rejected",
            }
        }
        Err(err) => match err.get_ref().and_then(|e| e.downcast_ref::<Error>()) {
            Some(Error::InvalidCertificate(CertificateError::UnknownIssuer)) => {
                "server_pin_mismatch"
            }
            Some(Error::InvalidCertificate(_)) => "server_cert_rejected",
            Some(Error::AlertReceived(rustls::AlertDescription::AccessDenied)) => "access_denied",
            Some(_) => "tls_failed",
            None => "h2_connect_failed",
        },
    };
    Err(status)
}

fn warp_server_name(sni: &str) -> Option<ServerName<'static>> {
    let host = match sni.trim() {
        "" => "speed.cloudflare.com", // Default observed on the Android HTTP/2 transport.
        host => host,
    };
    match ServerName::try_from(host.to_owned()).ok()? {
        name @ ServerName::DnsName(_) => Some(name),
        _ => None,
    }
}

/// Opens WARP over a TCP stream that the caller has already protected and bound.
/// `device_key` is the borrowed base64 SEC1 P-256 key from the portable Vela
/// profile. The pin must be provisioned for the selected HTTP/2 endpoint.
pub async fn open_warp_h2(
    transport: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    server_name: ServerName<'static>,
    authority: Authority,
    device_key: &str,
    server_spki_pem: &str,
) -> io::Result<ConnectIp> {
    let (config, client_auth) = tls_config(device_key, server_spki_pem)?;
    let handshake = TlsConnector::from(Arc::new(config)).connect(server_name, transport);
    let tls = tokio::time::timeout(Duration::from_secs(6), handshake)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, TlsDeadline))??;
    if tls.get_ref().1.alpn_protocol() != Some(b"h2") {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "WARP did not negotiate h2",
        ));
    }
    if !client_auth.selected.load(Ordering::Relaxed) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "WARP did not request the client certificate",
        ));
    }
    let uri = Uri::builder()
        .authority(authority)
        .build()
        .map_err(io::Error::other)?;
    tokio::time::timeout(
        Duration::from_secs(6),
        ConnectIp::open_request(tls, uri, false),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "CONNECT deadline"))?
}

fn tls_config(
    device_key: &str,
    server_spki_pem: &str,
) -> io::Result<(ClientConfig, Arc<DeviceCredential>)> {
    if device_key.len() > 1024 || server_spki_pem.len() > 4096 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "oversized TLS identity",
        ));
    }
    let pin = SubjectPublicKeyInfoDer::from_pem_slice(server_spki_pem.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid WARP server pin"))?;
    let sec1 = Zeroizing::new(
        STANDARD
            .decode(device_key)
            .map_err(|_| invalid_device_key())?,
    );
    // Vela can store SEC1 without the optional public point. Normalize with P-256
    // before ring imports the PKCS#8 representation for signing.
    let key = p256::SecretKey::from_sec1_der(&sec1).map_err(|_| invalid_device_key())?;
    let pkcs8 = key.to_pkcs8_der().map_err(|_| invalid_device_key())?;
    let private_key = PrivatePkcs8KeyDer::from(pkcs8.as_bytes());
    let signing_key = Zeroizing::new(
        rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&private_key, &rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(|_| invalid_device_key())?,
    );
    let mut params = rcgen::CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.not_before = time::OffsetDateTime::now_utc() - time::Duration::minutes(5);
    params.not_after = params.not_before + time::Duration::days(1);
    let cert = params
        .self_signed(&*signing_key)
        .map_err(|_| invalid_device_key())?;

    #[allow(deprecated)] // Preserve the Android workspace's configured TLS provider.
    let provider = rustls::crypto::ring::default_provider();
    let verifier = Arc::new(PinnedServer {
        pin,
        algorithms: provider.signature_verification_algorithms,
    });
    let signing_key = rustls::crypto::ring::sign::any_supported_type(&private_key.into())
        .map_err(|_| invalid_device_key())?;
    let client_auth = Arc::new(DeviceCredential {
        cert: Arc::new(CertifiedKey::new(vec![cert.der().clone()], signing_key)),
        selected: AtomicBool::new(false),
    });
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_cert_resolver(client_auth.clone());
    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok((config, client_auth))
}

#[derive(Debug)]
struct DeviceCredential {
    cert: Arc<CertifiedKey>,
    selected: AtomicBool,
}

impl ResolvesClientCert for DeviceCredential {
    fn resolve(&self, _names: &[&[u8]], schemes: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        if !schemes.contains(&SignatureScheme::ECDSA_NISTP256_SHA256) {
            return None;
        }
        self.selected.store(true, Ordering::Relaxed);
        Some(self.cert.clone())
    }

    fn has_certs(&self) -> bool {
        true
    }
}

fn invalid_device_key() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid WARP P-256 device identity",
    )
}

#[derive(Debug)]
struct PinnedServer {
    pin: SubjectPublicKeyInfoDer<'static>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinnedServer {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        _chain: &[CertificateDer<'_>],
        _name: &ServerName<'_>,
        _ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let (_, leaf) = X509Certificate::from_der(leaf.as_ref())
            .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
        if leaf.public_key().raw != self.pin.as_ref() {
            return Err(Error::InvalidCertificate(CertificateError::UnknownIssuer));
        }
        // The provisioned SPKI is the trust anchor. Keep the certificate validity
        // bound too, even when WARP presents a self-signed leaf.
        let now = i64::try_from(now.as_secs())
            .ok()
            .and_then(|secs| ASN1Time::from_timestamp(secs).ok())
            .ok_or(Error::FailedToGetCurrentTime)?;
        if !leaf.validity().is_valid_at(now) {
            return Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(message, cert, signature, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use http::{Method, Response};
    use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
    use rustls::{DistinguishedName, ServerConfig};
    use tokio::io::duplex;
    use tokio_rustls::TlsAcceptor;

    #[derive(Debug)]
    struct EnrolledDevice(PinnedServer);

    impl ClientCertVerifier for EnrolledDevice {
        fn root_hint_subjects(&self) -> &[DistinguishedName] {
            &[]
        }

        fn verify_client_cert(
            &self,
            leaf: &CertificateDer<'_>,
            chain: &[CertificateDer<'_>],
            now: UnixTime,
        ) -> Result<ClientCertVerified, Error> {
            self.0
                .verify_server_cert(leaf, chain, &server_name(), &[], now)?;
            Ok(ClientCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            signature: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            self.0.verify_tls12_signature(message, cert, signature)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            signature: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            self.0.verify_tls13_signature(message, cert, signature)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.supported_verify_schemes()
        }
    }

    fn server_name() -> ServerName<'static> {
        ServerName::try_from("transport.example").unwrap()
    }

    fn public_key_pem(key: &rcgen::KeyPair) -> String {
        use rcgen::PublicKeyData;
        format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            STANDARD.encode(key.subject_public_key_info()),
        )
    }

    async fn handshake(expect_success: bool) {
        let client_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let client_pkcs8 = Zeroizing::new(client_key.serialize_der());
        use p256::pkcs8::DecodePrivateKey;
        let client_scalar = p256::SecretKey::from_pkcs8_der(&client_pkcs8)
            .unwrap()
            .to_bytes();
        // SEC1 version, scalar, and P-256 OID. No optional public point.
        let mut client_sec1 = Zeroizing::new(vec![0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20]);
        client_sec1.extend_from_slice(&client_scalar);
        client_sec1.extend_from_slice(&[
            0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
        ]);
        let portable_key = Zeroizing::new(STANDARD.encode(&client_sec1));
        let client_pin =
            SubjectPublicKeyInfoDer::from_pem_slice(public_key_pem(&client_key).as_bytes())
                .unwrap();

        let server_key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["transport.example".to_owned()])
            .unwrap()
            .self_signed(&server_key)
            .unwrap();
        let server_pin = if expect_success {
            public_key_pem(&server_key)
        } else {
            public_key_pem(&rcgen::KeyPair::generate().unwrap())
        };
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let verifier = EnrolledDevice(PinnedServer {
            pin: client_pin,
            algorithms: provider.signature_verification_algorithms,
        });
        let mut server = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_client_cert_verifier(Arc::new(verifier))
            .with_single_cert(
                vec![cert.der().clone()],
                PrivatePkcs8KeyDer::from(server_key.serialize_der()).into(),
            )
            .unwrap();
        server.alpn_protocols = vec![b"h2".to_vec()];
        let (client_io, server_io) = duplex(4096);
        let peer = tokio::spawn(async move {
            let tls = TlsAcceptor::from(Arc::new(server)).accept(server_io).await;
            if !expect_success {
                assert!(tls.is_err());
                return;
            }
            let mut connection = h2::server::handshake::<_>(tls.unwrap()).await.unwrap();
            let (mut request, mut reply) = connection.accept().await.unwrap().unwrap();
            assert_eq!(request.method(), Method::CONNECT);
            assert_eq!(request.uri().authority().unwrap(), "proxy.example:443");
            assert!(request.extensions().get::<h2::ext::Protocol>().is_none());
            assert_eq!(request.headers()["cf-connect-proto"], "cf-connect-ip");
            let mut send = reply.send_response(Response::new(()), false).unwrap();
            let echo = tokio::spawn(async move {
                let mut capsule = vec![0, 20, 0x45, 0, 0, 20];
                capsule.resize(22, 0);
                let frame = request.body_mut().data().await.unwrap().unwrap();
                assert_eq!(frame.as_ref(), capsule.as_slice());
                send.send_data(Bytes::from(capsule), true).unwrap();
            });
            while connection.accept().await.is_some() {}
            echo.await.unwrap();
        });
        let result = open_warp_h2(
            client_io,
            server_name(),
            Authority::from_static("proxy.example:443"),
            &portable_key,
            &server_pin,
        )
        .await;
        if expect_success {
            let mut stream = result.ok().expect("mutual TLS and CONNECT succeed");
            let mut query = [0; 20];
            query[0] = 0x45;
            query[3] = 20;
            stream.send_packet(&query).await.unwrap();
            let packet = stream.receive_packet().await.unwrap().unwrap();
            assert_eq!(packet[0], 0x45);
            assert_eq!(packet.len(), 20);
        } else {
            assert_eq!(result.err().unwrap().kind(), io::ErrorKind::InvalidData);
        }
        tokio::time::timeout(Duration::from_secs(2), peer)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn progress_tracks_transport_directions_independently() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (stream, mut peer) = duplex(8);
        let progress = Arc::new(Progress::default());
        let mut io = Observed {
            stream,
            progress: progress.clone(),
        };
        io.write_all(b"hello").await.unwrap();
        assert!(progress.sent.load(Ordering::Relaxed));
        assert!(!progress.received.load(Ordering::Relaxed));
        peer.write_all(b"x").await.unwrap();
        assert_eq!(io.read_u8().await.unwrap(), b'x');
        assert!(progress.received.load(Ordering::Relaxed));
    }

    #[test]
    fn warp_sni_uses_android_default_and_honors_explicit_dns_name() {
        assert_eq!(
            warp_server_name("").unwrap().to_str(),
            "speed.cloudflare.com"
        );
        assert_eq!(
            warp_server_name(" custom.example ").unwrap().to_str(),
            "custom.example"
        );
        assert!(warp_server_name("invalid host").is_none());
        assert!(warp_server_name("127.0.0.1").is_none());
    }

    #[tokio::test]
    async fn portable_device_identity_authenticates_warp_h2_connect() {
        handshake(true).await;
    }

    #[tokio::test]
    async fn wrong_server_pin_rejects_warp_h2_before_connect() {
        handshake(false).await;
    }
}
