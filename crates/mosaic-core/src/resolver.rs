//! DNS resolution for the hub's own needs: direct connections in TUN modes
//! and IP rules (geoip / ip_cidr) applied to domain destinations.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::dns;

const CACHE_TTL: Duration = Duration::from_secs(120);

/// Parse "1.1.1.1", "1.1.1.1:53", "[2606:4700::1111]:53"; `default` if invalid.
pub fn parse_dns_server(s: &str, default: &str) -> SocketAddr {
    let s = s.trim();
    s.parse::<SocketAddr>()
        .ok()
        .or_else(|| s.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, 53)))
        .unwrap_or_else(|| default.parse().unwrap())
}

/// Small TTL cache shared by remote lookups.
#[derive(Default)]
pub struct DnsCache(Mutex<HashMap<String, (Vec<IpAddr>, Instant)>>);

impl DnsCache {
    pub fn get(&self, host: &str) -> Option<Vec<IpAddr>> {
        let g = self.0.lock().unwrap();
        g.get(host).filter(|(_, at)| at.elapsed() < CACHE_TTL).map(|(v, _)| v.clone())
    }

    pub fn put(&self, host: &str, ips: Vec<IpAddr>) {
        let mut g = self.0.lock().unwrap();
        if g.len() > 4096 {
            g.clear();
        }
        g.insert(host.to_string(), (ips, Instant::now()));
    }
}

/// One DNS exchange over TCP (RFC 1035 length-prefixed) through a local
/// engine SOCKS inbound — i.e. through the tunnel.
pub async fn exchange_via_socks(engine_port: u16, server: SocketAddr, query: &[u8]) -> io::Result<Vec<u8>> {
    let stream = crate::hub::socks_connect(engine_port, &server.ip().to_string(), server.port()).await?;
    exchange_tcp(stream, query).await
}

async fn exchange_tcp(mut s: TcpStream, query: &[u8]) -> io::Result<Vec<u8>> {
    let mut msg = Vec::with_capacity(query.len() + 2);
    msg.extend_from_slice(&(query.len() as u16).to_be_bytes());
    msg.extend_from_slice(query);
    s.write_all(&msg).await?;
    let len = s.read_u16().await? as usize;
    let mut buf = vec![0u8; len];
    s.read_exact(&mut buf).await?;
    Ok(buf)
}

pub enum Upstream {
    /// Operating-system resolver.
    System,
    /// Plain DNS to this server, UDP first with TCP fallback. Sockets follow the TUN bypass.
    Udp(SocketAddr),
}

pub struct Resolver {
    upstream: Upstream,
    cache: Mutex<HashMap<String, (Vec<IpAddr>, Instant)>>,
}

impl Resolver {
    pub fn system() -> Self {
        Self { upstream: Upstream::System, cache: Mutex::new(HashMap::new()) }
    }

    pub fn udp(server: SocketAddr) -> Self {
        Self { upstream: Upstream::Udp(server), cache: Mutex::new(HashMap::new()) }
    }

    /// Parse "8.8.8.8", "1.1.1.1:53" or "[2606:4700::1111]:53"; falls back to 8.8.8.8.
    pub fn udp_from_setting(s: &str) -> Self {
        Self::udp(parse_dns_server(s, "8.8.8.8:53"))
    }

    pub fn is_system(&self) -> bool {
        matches!(self.upstream, Upstream::System)
    }

    pub fn server(&self) -> Option<SocketAddr> {
        match self.upstream {
            Upstream::Udp(a) => Some(a),
            Upstream::System => None,
        }
    }

    pub async fn resolve(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        if let Ok(ip) = host.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        let key = host.to_ascii_lowercase();
        if let Some((ips, at)) = self.cache.lock().unwrap().get(&key) {
            if at.elapsed() < CACHE_TTL {
                return Ok(ips.clone());
            }
        }
        let ips: Vec<IpAddr> = match self.upstream {
            Upstream::System => tokio::net::lookup_host((key.as_str(), 0)).await?.map(|a| a.ip()).collect(),
            Upstream::Udp(server) => {
                let ipv4 = query(server, &key, dns::TYPE_A).await;
                if ipv4.as_ref().is_ok_and(|addrs| !addrs.is_empty()) {
                    ipv4?
                } else {
                    let ipv6 = query(server, &key, dns::TYPE_AAAA).await?;
                    if ipv6.is_empty() { ipv4? } else { ipv6 }
                }
            }
        };
        if ips.is_empty() {
            return Err(io::Error::new(io::ErrorKind::NotFound, format!("{host}: no addresses")));
        }
        let mut c = self.cache.lock().unwrap();
        if c.len() > 4096 {
            c.clear();
        }
        c.insert(key, (ips.clone(), Instant::now()));
        Ok(ips)
    }
}

async fn query(server: SocketAddr, name: &str, qtype: u16) -> io::Result<Vec<IpAddr>> {
    let id = (crate::util::now_ms() as u16) ^ (crate::util::fnv64(name) as u16);
    let q = dns::build_query(id, name, qtype);
    let response = match query_udp(server, id, &q).await {
        Ok(response) if response[2] & 0x02 == 0 => response,
        _ => {
            // UDP can be filtered, or the resolver can mark its response as truncated.
            // The TCP socket follows the same physical-interface bypass as UDP.
            let exchange = async {
                let stream = crate::net::tcp_connect(server).await?;
                exchange_tcp(stream, &q).await
            };
            tokio::time::timeout(Duration::from_secs(2), exchange)
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, format!("Direct DNS {server}: TCP fallback timed out"))
                })?
                .map_err(|e| io::Error::new(e.kind(), format!("Direct DNS {server}: TCP fallback failed: {e}")))?
        }
    };
    if !is_reply(&response, id) || response[2] & 0x02 != 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("Direct DNS {server}: invalid or truncated response")));
    }
    let (_, rcode, addrs) = dns::parse_response(&response)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, format!("Direct DNS {server}: malformed response")))?;
    if rcode != 0 && rcode != 3 {
        return Err(io::Error::new(io::ErrorKind::Other, format!("Direct DNS {server}: rcode {rcode}")));
    }
    Ok(addrs.into_iter().map(|(ip, _)| ip).collect())
}

fn is_reply(buf: &[u8], id: u16) -> bool {
    buf.len() >= 12 && buf[..2] == id.to_be_bytes() && buf[2] & 0x80 != 0
}

async fn query_udp(server: SocketAddr, id: u16, query: &[u8]) -> io::Result<Vec<u8>> {
    let sock = crate::net::udp_socket(server.is_ipv6())?;
    let mut buf = vec![0u8; 1500];
    for _ in 0..2 {
        sock.send_to(query, server).await?;
        let deadline = Instant::now() + Duration::from_millis(2500);
        while let Some(left) = deadline.checked_duration_since(Instant::now()) {
            match tokio::time::timeout(left, sock.recv_from(&mut buf)).await {
                Ok(Ok((n, from))) if from == server && is_reply(&buf[..n], id) => return Ok(buf[..n].to_vec()),
                Ok(Ok(_)) => {}
                Ok(Err(e)) => return Err(e),
                Err(_) => break,
            }
        }
    }
    Err(io::Error::new(io::ErrorKind::TimedOut, format!("DNS {server}: timeout")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use tokio::net::{TcpListener, UdpSocket};

    #[tokio::test]
    async fn a_query_failure_still_allows_an_ipv6_answer() {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver = Resolver::udp(udp.local_addr().unwrap());
        let expected = "2001:db8::10".parse().unwrap();
        let fixture = async {
            let mut datagram = [0; 512];
            for qtype in [dns::TYPE_A, dns::TYPE_AAAA] {
                let (len, client) = udp.recv_from(&mut datagram).await.unwrap();
                let (_, question, end) = dns::parse_query(&datagram[..len]).unwrap();
                assert_eq!(question.qtype, qtype);
                let (answers, rcode) = if qtype == dns::TYPE_A { (&[][..], 2) } else { (std::slice::from_ref(&expected), 0) };
                let reply = dns::build_response(&datagram[..len], end, qtype, answers, 60, rcode);
                udp.send_to(&reply, client).await.unwrap();
            }
        };
        let (_, actual) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(fixture, resolver.resolve("ipv6.example"))
        }).await.unwrap();
        assert_eq!(actual.unwrap(), vec![expected]);
    }

    #[tokio::test]
    async fn truncated_direct_dns_uses_tcp_on_the_same_server() {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = tcp.local_addr().unwrap();
        let udp = UdpSocket::bind(server).await.unwrap();
        let expected = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        let fixture = async {
            let mut datagram = [0; 512];
            let (udp_len, client) = udp.recv_from(&mut datagram).await.unwrap();
            let (_, question, end) = dns::parse_query(&datagram[..udp_len]).unwrap();
            let mut truncated = dns::build_response(&datagram[..udp_len], end, question.qtype, &[], 0, 0);
            truncated[2] |= 0x02;
            udp.send_to(&truncated, client).await.unwrap();

            let (mut stream, _) = tcp.accept().await.unwrap();
            let len = stream.read_u16().await.unwrap() as usize;
            let mut query = vec![0; len];
            stream.read_exact(&mut query).await.unwrap();
            assert_eq!(query, datagram[..udp_len]);
            let answer = dns::build_response(&query, end, question.qtype, &[expected], 60, 0);
            stream.write_u16(answer.len() as u16).await.unwrap();
            stream.write_all(&answer).await.unwrap();
        };

        let resolver = Resolver::udp(server);
        let (_, actual) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(fixture, resolver.resolve("direct.example"))
        }).await.unwrap();
        assert_eq!(actual.unwrap(), vec![expected]);
    }
}
