//! On-demand HTTPS checks. Only the engine's loopback SOCKS port is dialled.
//! The DNS probe is independent: a server may resolve domains itself even if
//! the configured DNS service is unreachable from that exit.

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;
use tokio_rustls::{rustls, TlsConnector};

use crate::{dns, hub, resolver};

#[derive(Deserialize)]
pub struct Request {
    pub host: String,
    pub nodes: Vec<String>,
    pub since_ms: u64,
    pub dns: bool,
}

#[derive(Serialize)]
pub struct Report {
    pub host: String,
    pub route: hub::RoutePreview,
    pub results: Vec<Check>,
}

#[derive(Serialize, Default)]
pub struct Check {
    pub dns: Option<&'static str>,
    pub proxy_ms: Option<u64>,
    pub tls: Option<&'static str>,
    pub tls_ms: Option<u64>,
    pub status: Option<u16>,
    pub elapsed_ms: u64,
    pub error: Option<&'static str>,
}

// Accept only a bare public-looking DNS name. Never pass a pasted path, query,
// fragment, credentials or arbitrary port to the network.
pub(crate) fn domain(input: &str) -> Option<String> {
    if input.len() > 253 || input.contains(['/', '\\', '@', ':', '?', '#', '%']) {
        return None;
    }
    let url::Host::Domain(host) = url::Host::parse(input).ok()? else {
        return None;
    };
    let host = host.strip_suffix('.').unwrap_or(&host);
    if !host.contains('.')
        || host.len() > 253
        || host.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        || [
            ".local",
            ".localhost",
            ".internal",
            ".lan",
            ".home.arpa",
            ".onion",
        ]
        .iter()
        .any(|suffix| host.ends_with(suffix))
    {
        return None;
    }
    Some(host.to_owned())
}

fn connector() -> TlsConnector {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    let config = CONFIG.get_or_init(|| {
        let roots =
            rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        // Match ureq's provider explicitly even if a desktop dependency enables a second one.
        #[allow(deprecated)]
        let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("ring supports TLS 1.2 and 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        // Compare independent handshakes even when the same host is checked twice.
        cfg.resumption = rustls::client::Resumption::disabled();
        Arc::new(cfg)
    });
    TlsConnector::from(config.clone())
}

fn tls_error(err: io::Error) -> &'static str {
    if matches!(
        err.get_ref()
            .and_then(|e| e.downcast_ref::<rustls::Error>()),
        Some(rustls::Error::InvalidCertificate(_) | rustls::Error::NoCertificatesPresented)
    ) {
        return "certificate";
    }
    match err.kind() {
        io::ErrorKind::UnexpectedEof => "tls_eof",
        io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe => "tls_reset",
        _ => "tls_failed",
    }
}

async fn http_status(stream: impl AsyncRead + Unpin) -> Result<u16, &'static str> {
    use tokio::io::{AsyncBufReadExt, BufReader};
    let mut reader = BufReader::new(stream.take(8192));
    let mut line = Vec::new();
    loop {
        line.clear();
        reader
            .read_until(b'\n', &mut line)
            .await
            .map_err(|_| "http_failed")?;
        if !line.ends_with(b"\r\n") {
            return Err("http_failed");
        }
        let mut parts = line.split(|&b| b == b' ');
        if !matches!(parts.next(), Some(b"HTTP/1.0" | b"HTTP/1.1")) {
            return Err("http_failed");
        }
        let code = parts
            .next()
            .and_then(|v| std::str::from_utf8(v).ok())
            .and_then(|v| v.trim_end().parse::<u16>().ok())
            .filter(|v| (100..600).contains(v))
            .ok_or("http_failed")?;
        if code >= 200 || code == 101 {
            return Ok(code);
        }
        // Ignore interim headers (e.g. 103 Early Hints), within the same cap.
        loop {
            line.clear();
            if reader
                .read_until(b'\n', &mut line)
                .await
                .map_err(|_| "http_failed")?
                == 0
            {
                return Err("http_failed");
            }
            if line == b"\r\n" {
                break;
            }
        }
    }
}

async fn https(port: u16, host: &str, check: &mut Check) -> Result<(), &'static str> {
    let name = rustls::pki_types::ServerName::try_from(host.to_owned()).map_err(|_| "invalid")?;
    let start = Instant::now();
    let socket = timeout(Duration::from_secs(4), hub::socks_connect(port, host, 443))
        .await
        .map_err(|_| "proxy_timeout")?
        .map_err(|_| "proxy_failed")?;
    check.proxy_ms = Some(start.elapsed().as_millis() as u64);
    let tls_start = Instant::now();
    let mut stream = timeout(Duration::from_secs(7), connector().connect(name, socket))
        .await
        .map_err(|_| "tls_timeout")?
        .map_err(tls_error)?;
    check.tls_ms = Some(tls_start.elapsed().as_millis() as u64);
    check.tls = Some(match stream.get_ref().1.protocol_version() {
        Some(rustls::ProtocolVersion::TLSv1_3) => "1.3",
        _ => "1.2",
    });
    // HEAD gives misleading 405s on some sites. Read just the GET response
    // status; don't save content, execute scripts, send cookies or follow redirects.
    let request = format!(
        "GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mosaic\r\nConnection: close\r\n\r\n"
    );
    check.status = Some(
        timeout(Duration::from_secs(5), async {
            stream
                .write_all(request.as_bytes())
                .await
                .map_err(|_| "http_failed")?;
            stream.flush().await.map_err(|_| "http_failed")?;
            http_status(stream).await
        })
        .await
        .map_err(|_| "http_timeout")??,
    );
    Ok(())
}

async fn dns_probe(port: u16, server: SocketAddr, host: &str) -> &'static str {
    for (qtype, family) in [(dns::TYPE_A, "ipv4"), (dns::TYPE_AAAA, "ipv6")] {
        let id = (crate::util::now_ms() as u16) ^ qtype;
        let query = dns::build_query(id, host, qtype);
        let Ok(reply) = resolver::exchange_via_socks(port, server, &query).await else {
            return "failed";
        };
        let Some((reply_id, code, addresses)) = dns::parse_response(&reply) else {
            return "failed";
        };
        if reply_id != id
            || reply[2] & 0x82 != 0x80
            || dns::parse_query(&reply) != dns::parse_query(&query)
        {
            return "failed";
        }
        if code == 3 {
            return "nxdomain";
        }
        if code != 0 {
            return "failed";
        }
        if addresses
            .iter()
            .any(|(a, _)| a.is_ipv4() == (qtype == dns::TYPE_A))
        {
            return family;
        }
    }
    "empty"
}

pub(crate) async fn probe(port: Option<u16>, host: &str, dns: Option<SocketAddr>) -> Check {
    let Some(port) = port else {
        return Check {
            error: Some("unavailable"),
            ..Default::default()
        };
    };
    let mut check = Check::default();
    let start = Instant::now();
    let ((), answer) = tokio::join!(
        async {
            check.error = https(port, host, &mut check).await.err();
            check.elapsed_ms = start.elapsed().as_millis() as u64;
        },
        async {
            let server = dns?;
            Some(
                timeout(Duration::from_secs(4), dns_probe(port, server, host))
                    .await
                    .unwrap_or("timeout"),
            )
        }
    );
    check.dns = answer;
    check
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_domain_names() {
        assert_eq!(domain("EXAMPLE.com.").as_deref(), Some("example.com"));
        assert_eq!(
            domain("пример.рф").as_deref(),
            Some("xn--e1afmkfd.xn--p1ai")
        );
        for bad in [
            "localhost",
            "a.lan",
            "127.1",
            "0x7f000001",
            "127.0.0.1",
            "[::1]",
            "a..b",
            "a.b:80",
            "a.b/path",
            "secret@a.b",
            "a.b?token",
            "a.b\r\nHost",
        ] {
            assert!(domain(bad).is_none(), "{bad}");
        }
    }

    #[tokio::test]
    async fn http_status_only() {
        assert_eq!(
            http_status(
                &b"HTTP/1.1 103 Early Hints\r\nLink: ...\r\n\r\nHTTP/1.1 302 Found\r\n"[..]
            )
            .await,
            Ok(302)
        );
        assert_eq!(
            http_status(&b"HTTP/1.1 403 Forbidden\r\n"[..]).await,
            Ok(403)
        );
        assert!(http_status(&b"garbage 200 OK\r\n"[..]).await.is_err());
        assert!(http_status(&vec![b'a'; 9000][..]).await.is_err());
    }

    #[tokio::test]
    async fn failures_are_independent_and_redacted() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let (a, b) = tokio::join!(
            probe(None, "example.org", None),
            probe(
                Some(port),
                "example.org",
                Some("192.0.2.1:53".parse().unwrap())
            )
        );
        assert_eq!(a.error, Some("unavailable"));
        assert_eq!(b.error, Some("proxy_failed"));
        assert_eq!(b.dns, Some("failed"));
        assert!(!serde_json::to_string(&b).unwrap().contains("example.org"));
        assert_eq!(
            http_status(&b"HTTP/1.1 405 Method Not Allowed\r\n"[..]).await,
            Ok(405)
        );
        assert_eq!(
            tls_error(io::Error::new(
                io::ErrorKind::InvalidData,
                rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer)
            )),
            "certificate"
        );
    }

    #[tokio::test]
    async fn dns_nxdomain_via_socks() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut hello = [0; 3];
            stream.read_exact(&mut hello).await.unwrap();
            stream.write_all(&[5, 0]).await.unwrap();
            let mut request = [0; 10];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(request, [5, 1, 0, 1, 192, 0, 2, 1, 0, 53]);
            stream
                .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            let len = stream.read_u16().await.unwrap();
            let mut reply = vec![0; len as usize];
            stream.read_exact(&mut reply).await.unwrap();
            reply[2] = 0x81;
            reply[3] = 0x83;
            stream.write_u16(len).await.unwrap();
            stream.write_all(&reply).await.unwrap();
        };
        let (answer, ()) = tokio::join!(
            dns_probe(port, "192.0.2.1:53".parse().unwrap(), "example.org"),
            server
        );
        assert_eq!(answer, "nxdomain");
    }

    #[tokio::test]
    async fn stalled_proxy_times_out_and_closes() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            stream.read_to_end(&mut buf).await.unwrap();
            assert_eq!(buf, [5, 1, 0]);
        };
        let (result, ()) = tokio::join!(probe(Some(port), "example.org", None), server);
        assert_eq!(result.error, Some("proxy_timeout"));
    }

    #[tokio::test]
    async fn socks_domain_then_tls_eof() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut hello = [0; 3];
            stream.read_exact(&mut hello).await.unwrap();
            stream.write_all(&[5, 0]).await.unwrap();
            let mut request = [0; 18];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, b"\x05\x01\x00\x03\x0bexample.org\x01\xbb");
            stream
                .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            let mut hello = [0; 4096];
            assert!(stream.read(&mut hello).await.unwrap() > 0);
            stream.shutdown().await.unwrap();
        };
        let (res, ()) = tokio::join!(probe(Some(port), "example.org", None), server);
        assert_eq!(res.error, Some("tls_eof"));
        assert!(res.proxy_ms.is_some() && res.tls.is_none() && res.status.is_none());
    }
}
