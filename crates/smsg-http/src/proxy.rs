use axum::extract::ConnectInfo;
use axum::http::{Extensions, HeaderMap};
use ipnet::IpNet;
use smsg_engine::normalize_ip;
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
        is_trusted_ip(ip, &self.cidrs)
    }
}

impl From<Vec<IpNet>> for TrustedProxies {
    fn from(cidrs: Vec<IpNet>) -> Self {
        Self::new(cidrs)
    }
}

#[inline]
fn is_trusted_ip(ip: IpAddr, trusted: &[IpNet]) -> bool {
    if trusted.is_empty() {
        return false;
    }
    let normalized = normalize_ip(ip);
    trusted.iter().any(|cidr| cidr.contains(&normalized))
}

/// Extracts the effective client IP address from the socket peer (`connect_info`) and
/// optional forwarded headers (`X-Forwarded-For`, `X-Real-IP`).
///
/// Security invariants:
/// - If `connect_info` is `None`, forwarded headers are NEVER trusted (returns `None`).
/// - If `connect_info.ip()` is NOT in `trusted`, forwarded headers are ignored and the
///   normalized socket peer IP is returned.
/// - When `connect_info.ip()` IS in `trusted`:
///   - Scans `X-Forwarded-For` hops from **right to left** and returns the rightmost
///     syntactically valid `IpAddr` that is NOT itself a trusted proxy.
///   - Rejects malformed/spoofed non-IP strings (never propagates arbitrary header text).
///   - Falls back to a valid `X-Real-IP` header if `X-Forwarded-For` is absent or empty,
///     and finally to the normalized socket peer IP.
pub fn extract_client_ip(
    connect_info: Option<SocketAddr>,
    headers: &HeaderMap,
    trusted: &[IpNet],
) -> Option<IpAddr> {
    let sock_addr = connect_info?;
    let peer_ip = normalize_ip(sock_addr.ip());

    if !is_trusted_ip(peer_ip, trusted) {
        return Some(peer_ip);
    }

    // Collect all X-Forwarded-For entries left-to-right across possibly multiple header lines.
    let mut xff_tokens: Vec<&str> = Vec::new();
    for val in headers.get_all("x-forwarded-for") {
        if let Ok(s) = val.to_str() {
            for part in s.split(',') {
                let trimmed = part.trim();
                if !trimmed.is_empty() {
                    xff_tokens.push(trimmed);
                }
            }
        }
    }

    if !xff_tokens.is_empty() {
        let mut leftmost_valid_trusted: Option<IpAddr> = None;
        for token in xff_tokens.into_iter().rev() {
            let Ok(parsed) = token.parse::<IpAddr>() else {
                // Reject spoofed/malformed X-Forwarded-For hop; do not walk further left.
                if let Some(valid) = leftmost_valid_trusted {
                    return Some(valid);
                }
                break;
            };
            let ip = normalize_ip(parsed);
            if !is_trusted_ip(ip, trusted) {
                return Some(ip);
            }
            leftmost_valid_trusted = Some(ip);
        }
        if let Some(valid) = leftmost_valid_trusted {
            return Some(valid);
        }
    }

    if let Some(real_ip_str) = headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && let Ok(parsed) = real_ip_str.parse::<IpAddr>()
    {
        return Some(normalize_ip(parsed));
    }

    Some(peer_ip)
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
