use std::{
    collections::HashMap,
    sync::{Arc, Once, RwLock},
};

use tokio_rustls::rustls::crypto::{
    aws_lc_rs::{self, kx_group},
    CryptoProvider,
};

use crate::config::allow_insecure_tls_fallback;

/// aws-lc-rs with the hybrid key exchange X25519MLKEM768 first. The groups are named here because
/// rustls' own order changes between releases. rustls sends a key for the first hybrid and the
/// first classical group; with X25519 as that one, a server that knows only X25519 answers without
/// another round trip.
fn crypto_provider() -> CryptoProvider {
    CryptoProvider {
        kx_groups: vec![
            kx_group::X25519MLKEM768,
            kx_group::X25519,
            kx_group::SECP256R1,
            kx_group::SECP384R1,
        ],
        ..aws_lc_rs::default_provider()
    }
}

/// Makes [`crypto_provider`] the crypto of every rustls connection of the process and returns it.
///
/// Call it before anything builds a rustls configuration of its own: reqwest and tokio-tungstenite
/// take the process default, and reqwest panics without one.
pub fn install_crypto_provider() -> Arc<CryptoProvider> {
    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| {
        if crypto_provider().install_default().is_err() {
            log::warn!("Another TLS crypto provider was installed first");
        }
    });
    CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(crypto_provider()))
}

#[derive(Debug, Clone, Copy)]
pub enum TlsType {
    Plain,
    NativeTls,
    Rustls,
}

lazy_static::lazy_static! {
    static ref URL_TLS_TYPE: RwLock<HashMap<String, TlsType>> = RwLock::new(HashMap::new());
    static ref URL_TLS_DANGER_ACCEPT_INVALID_CERTS: RwLock<HashMap<String, bool>> = RwLock::new(HashMap::new());
}

#[inline]
pub fn is_plain(url: &str) -> bool {
    url.starts_with("ws://") || url.starts_with("http://")
}

// Extract domain from URL.
// e.g., "https://example.com/path" -> "example.com"
//       "https://example.com:8080/path" -> "example.com:8080"
// See the tests for more examples.
#[inline]
fn get_domain_and_port_from_url(url: &str) -> &str {
    // Remove scheme (e.g., http://, https://, ws://, wss://)
    let scheme_end = url.find("://").map(|pos| pos + 3).unwrap_or(0);
    let url2 = &url[scheme_end..];
    // If userinfo is present, domain is after last '@'
    let after_at = match url2.rfind('@') {
        Some(pos) => &url2[pos + 1..],
        None => url2,
    };
    // Find the end of domain (before '/' or '?')
    let domain_end = after_at.find(&['/', '?'][..]).unwrap_or(after_at.len());
    &after_at[..domain_end]
}

#[inline]
pub fn upsert_tls_cache(url: &str, tls_type: TlsType, danger_accept_invalid_cert: bool) {
    if is_plain(url) {
        return;
    }

    let domain_port = get_domain_and_port_from_url(url);
    // Use curly braces to ensure the lock is released immediately.
    {
        URL_TLS_TYPE
            .write()
            .unwrap()
            .insert(domain_port.to_string(), tls_type);
    }
    {
        URL_TLS_DANGER_ACCEPT_INVALID_CERTS
            .write()
            .unwrap()
            .insert(domain_port.to_string(), danger_accept_invalid_cert);
    }
}

#[inline]
pub fn reset_tls_cache() {
    // Use curly braces to ensure the lock is released immediately.
    {
        URL_TLS_TYPE.write().unwrap().clear();
    }
    {
        URL_TLS_DANGER_ACCEPT_INVALID_CERTS.write().unwrap().clear();
    }
}

#[inline]
pub fn get_cached_tls_type(url: &str) -> Option<TlsType> {
    if is_plain(url) {
        return Some(TlsType::Plain);
    }
    let domain_port = get_domain_and_port_from_url(url);
    URL_TLS_TYPE.read().unwrap().get(domain_port).cloned()
}

#[inline]
pub fn get_cached_tls_accept_invalid_cert(url: &str) -> Option<bool> {
    if !allow_insecure_tls_fallback() {
        return Some(false);
    }

    if is_plain(url) {
        return Some(false);
    }
    let domain_port = get_domain_and_port_from_url(url);
    URL_TLS_DANGER_ACCEPT_INVALID_CERTS
        .read()
        .unwrap()
        .get(domain_port)
        .cloned()
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_get_domain_and_port_from_url() {
        for (url, expected_domain_port) in vec![
            ("http://example.com", "example.com"),
            ("https://example.com", "example.com"),
            ("ws://example.com/path", "example.com"),
            ("wss://example.com:8080/path", "example.com:8080"),
            ("https://user:pass@example.com", "example.com"),
            ("https://example.com?query=param", "example.com"),
            ("https://example.com:8443?query=param", "example.com:8443"),
            ("ftp://example.com/resource", "example.com"), // ftp scheme
            ("example.com/path", "example.com"),           // no scheme
            ("example.com:8080/path", "example.com:8080"),
        ] {
            let domain_port = get_domain_and_port_from_url(url);
            assert_eq!(domain_port, expected_domain_port);
        }
    }

    /// A Go server (src/testdata/tls_server.go) with one listener per kind of peer. It ends when
    /// its stdin closes.
    struct GoServer {
        child: std::process::Child,
        ports: HashMap<String, u16>,
    }

    impl GoServer {
        fn start() -> Self {
            use std::io::BufRead;
            let go = std::env::var("GO").unwrap_or_else(|_| "go".to_owned());
            let mut child = std::process::Command::new(go)
                .args([
                    "run",
                    concat!(env!("CARGO_MANIFEST_DIR"), "/src/testdata/tls_server.go"),
                ])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .expect("this test needs Go 1.24 or newer, on PATH or named by GO");
            let mut ports = HashMap::new();
            for line in std::io::BufReader::new(child.stdout.take().unwrap()).lines() {
                let line = line.unwrap();
                if line == "ready" {
                    break;
                }
                let (name, port) = line.split_once(' ').unwrap();
                ports.insert(name.to_owned(), port.parse().unwrap());
            }
            Self { child, ports }
        }

        async fn connect(&self, name: &str) -> tokio::net::TcpStream {
            tokio::net::TcpStream::connect(("127.0.0.1", self.ports[name]))
                .await
                .unwrap()
        }
    }

    impl Drop for GoServer {
        fn drop(&mut self) {
            drop(self.child.stdin.take());
            let _ = self.child.wait();
        }
    }

    #[tokio::test]
    async fn the_key_exchange_is_hybrid_where_the_server_knows_it() {
        use tokio_rustls::rustls::{HandshakeKind, NamedGroup, ProtocolVersion};

        let server = GoServer::start();
        let name_of_server = rustls_pki_types::ServerName::from(std::net::Ipv4Addr::LOCALHOST);
        for (name, group, version, kind) in [
            // What the server and console are: Go with its defaults
            (
                "default",
                NamedGroup::X25519MLKEM768,
                ProtocolVersion::TLSv1_3,
                HandshakeKind::Full,
            ),
            // Full, not FullWithHelloRetryRequest: no extra round trip
            (
                "x25519",
                NamedGroup::X25519,
                ProtocolVersion::TLSv1_3,
                HandshakeKind::Full,
            ),
            (
                "p256",
                NamedGroup::secp256r1,
                ProtocolVersion::TLSv1_3,
                HandshakeKind::FullWithHelloRetryRequest,
            ),
            (
                "tls12",
                NamedGroup::X25519,
                ProtocolVersion::TLSv1_2,
                HandshakeKind::Full,
            ),
        ] {
            // One each: a configuration remembers the group a server chose
            let config = Arc::new(crate::verifier::client_config(true).unwrap());
            let stream = tokio_rustls::TlsConnector::from(config)
                .connect(name_of_server.clone(), server.connect(name).await)
                .await
                .unwrap_or_else(|e| panic!("{}: {}", name, e));
            let (_, tls) = stream.get_ref();
            assert_eq!(
                tls.negotiated_key_exchange_group().map(|g| g.name()),
                Some(group),
                "{name}"
            );
            assert_eq!(tls.protocol_version(), Some(version), "{name}");
            assert_eq!(tls.handshake_kind(), Some(kind), "{name}");
        }
    }

    /// The native-tls retry: OpenSSL on Linux, which is built with the app.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn native_tls_reaches_the_same_servers() {
        let server = GoServer::start();
        let connector = tokio_native_tls::native_tls::TlsConnector::builder()
            .danger_accept_invalid_certs(true)
            .build()
            .unwrap();
        for name in ["default", "x25519", "p256", "tls12"] {
            tokio_native_tls::TlsConnector::from(connector.clone())
                .connect("localhost", server.connect(name).await)
                .await
                .unwrap_or_else(|e| panic!("{}: {}", name, e));
        }
    }
}
