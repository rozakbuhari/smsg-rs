use axum::extract::ConnectInfo;
use axum::http::{Extensions, HeaderMap};
use ipnet::IpNet;
use smsg_core::{extract_forwarded_client_ip, is_trusted_proxy};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

/// Configured set of trusted reverse-proxy CIDRs allowed to forward client IPs via
/// `X-Forwarded-For` / `X-Real-IP`.
///
/// Empty by default: forwarded headers are NEVER honored unless the direct TCP peer
/// (`ConnectInfo<SocketAddr>`) belongs to a configured trusted proxy CIDR.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustedProxies {
    cidrs: Arc<[IpNet]>,
}

impl TrustedProxies {
    /// Creates a [`TrustedProxies`] matcher from a list of parsed CIDRs.
    pub fn new(cidrs: Vec<IpNet>) -> Self {
        Self {
            cidrs: Arc::from(cidrs),
        }
    }

    /// Parses CIDR strings (e.g. `"10.0.0.0/8"`) or bare IP addresses (e.g. `"127.0.0.1"`,
    /// converted to `/32` or `/128`).
    pub fn from_strings<I, S>(entries: I) -> Result<Self, ipnet::AddrParseError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut cidrs = Vec::new();
        for raw in entries {
            let trimmed = raw.as_ref().trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(net) = trimmed.parse::<IpNet>() {
                cidrs.push(net);
            } else {
                let ip: IpAddr = trimmed.parse().map_err(|_| {
                    // Produce a standard ipnet::AddrParseError via a guaranteed-invalid parse.
                    trimmed.parse::<IpNet>().unwrap_err()
                })?;
                cidrs.push(IpNet::from(ip));
            }
        }
        Ok(Self::new(cidrs))
    }

    pub fn is_empty(&self) -> bool {
        self.cidrs.is_empty()
    }

    pub fn as_slice(&self) -> &[IpNet] {
        &self.cidrs
    }

    pub fn is_trusted(&self, ip: IpAddr) -> bool {
        is_trusted_proxy(ip, &self.cidrs)
    }
}

impl From<Vec<IpNet>> for TrustedProxies {
    fn from(cidrs: Vec<IpNet>) -> Self {
        Self::new(cidrs)
    }
}

/// Extracts the effective client IP address from the socket peer (`connect_info`) and
/// optional forwarded headers (`X-Forwarded-For`, `X-Real-IP`).
///
/// Security invariants:
/// - If `connect_info` is `None`, forwarded headers are NEVER trusted (returns `None`).
/// - If `connect_info.ip()` is NOT in `trusted`, forwarded headers are ignored and the
///   canonical socket peer IP is returned.
/// - When `connect_info.ip()` IS in `trusted`, delegates to
///   [`smsg_core::extract_forwarded_client_ip`]: scans `X-Forwarded-For` raw bytes from
///   **right to left**, tolerates `[IPv6]` and `:port` tokens, never falls back to
///   `X-Real-IP` when any `X-Forwarded-For` header is present, and uses the rightmost
///   `X-Real-IP` header only when `X-Forwarded-For` is absent.
pub fn extract_client_ip(
    connect_info: Option<SocketAddr>,
    headers: &HeaderMap,
    trusted: &[IpNet],
) -> Option<IpAddr> {
    let sock_addr = connect_info?;
    Some(extract_forwarded_client_ip(
        sock_addr.ip(),
        trusted,
        headers
            .get_all("x-forwarded-for")
            .iter()
            .map(|v| v.as_bytes()),
        headers.get_all("x-real-ip").iter().map(|v| v.as_bytes()),
    ))
}

/// Convenience helper extracting `ConnectInfo<SocketAddr>` from request [`Extensions`]
/// and delegating to [`extract_client_ip`].
pub(crate) fn extract_client_ip_from_extensions(
    extensions: &Extensions,
    headers: &HeaderMap,
    trusted: &TrustedProxies,
) -> Option<IpAddr> {
    let connect_info = extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(addr)| *addr);
    extract_client_ip(connect_info, headers, trusted.as_slice())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn extract_client_ip_handles_obs_text_xff_without_x_real_ip_fallback() {
        let trusted: Vec<IpNet> = vec!["10.0.0.0/8".parse().unwrap()];
        let peer = Some(SocketAddr::from((Ipv4Addr::new(10, 0, 0, 5), 50000)));

        let mut headers = HeaderMap::new();
        headers.append(
            "x-forwarded-for",
            HeaderValue::from_bytes(b"\x80, 198.51.100.7").unwrap(),
        );
        headers.append("x-real-ip", HeaderValue::from_static("10.0.0.99"));

        assert_eq!(
            extract_client_ip(peer, &headers, &trusted),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)))
        );
    }

    #[test]
    fn extract_client_ip_malformed_xff_never_falls_back_to_x_real_ip() {
        let trusted: Vec<IpNet> = vec!["10.0.0.0/8".parse().unwrap()];
        let peer = Some(SocketAddr::from((Ipv4Addr::new(10, 0, 0, 5), 50000)));

        let mut headers = HeaderMap::new();
        headers.append(
            "x-forwarded-for",
            HeaderValue::from_static("1.2.3.4, not-an-ip"),
        );
        headers.append("x-real-ip", HeaderValue::from_static("198.51.100.88"));

        assert_eq!(
            extract_client_ip(peer, &headers, &trusted),
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)))
        );
    }

    #[test]
    fn extract_client_ip_parses_bracketed_ipv6_and_port_suffixes() {
        let trusted: Vec<IpNet> = vec!["10.0.0.0/8".parse().unwrap()];
        let peer = Some(SocketAddr::from((Ipv4Addr::new(10, 0, 0, 5), 50000)));

        for (raw, expected) in [
            (
                "[2001:db8::1]:443",
                "2001:db8::1".parse::<IpAddr>().unwrap(),
            ),
            ("[2001:db8::1]", "2001:db8::1".parse::<IpAddr>().unwrap()),
            (
                "203.0.113.5:54321",
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
            ),
        ] {
            let mut headers = HeaderMap::new();
            headers.append("x-forwarded-for", HeaderValue::from_str(raw).unwrap());
            assert_eq!(
                extract_client_ip(peer, &headers, &trusted),
                Some(expected),
                "failed to parse XFF token {raw}"
            );
        }
    }

    #[test]
    fn extract_client_ip_uses_rightmost_x_real_ip_when_xff_absent() {
        let trusted: Vec<IpNet> = vec!["10.0.0.0/8".parse().unwrap()];
        let peer = Some(SocketAddr::from((Ipv4Addr::new(10, 0, 0, 5), 50000)));

        let mut headers = HeaderMap::new();
        headers.append("x-real-ip", HeaderValue::from_static("1.2.3.4"));
        headers.append("x-real-ip", HeaderValue::from_static("198.51.100.77"));

        assert_eq!(
            extract_client_ip(peer, &headers, &trusted),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)))
        );
    }

    #[test]
    fn extract_client_ip_matches_ipv4_mapped_ipv6_trusted_proxy_cidrs() {
        let trusted = TrustedProxies::from_strings(["::ffff:10.0.0.0/104"]).unwrap();
        let mapped_peer =
            SocketAddr::from((Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x0a00, 0x0005), 50000));
        let v4_peer = SocketAddr::from((Ipv4Addr::new(10, 0, 0, 5), 50000));

        assert!(trusted.is_trusted(mapped_peer.ip()));
        assert!(trusted.is_trusted(v4_peer.ip()));

        let mut headers = HeaderMap::new();
        headers.append(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.42, 10.0.0.9"),
        );

        assert_eq!(
            extract_client_ip(Some(mapped_peer), &headers, trusted.as_slice()),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)))
        );
        assert_eq!(
            extract_client_ip(Some(v4_peer), &headers, trusted.as_slice()),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)))
        );
    }
}
