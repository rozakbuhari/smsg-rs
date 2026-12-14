use ipnet::IpNet;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

/// Normalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to `IpAddr::V4`.
#[inline]
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

/// Returns `true` if `ip` belongs to any CIDR in `trusted_proxies`.
///
/// Matches both the raw address and its canonical IPv4 form, and also matches
/// IPv4 addresses against IPv4-mapped IPv6 CIDRs (`::ffff:0.0.0.0/96` and
/// narrower, such as `::ffff:10.0.0.0/104`) without widening unrelated IPv6
/// prefixes such as `::/0`.
#[inline]
pub fn is_trusted_proxy(ip: IpAddr, trusted_proxies: &[IpNet]) -> bool {
    if trusted_proxies.is_empty() {
        return false;
    }
    let canonical = canonical_ip(ip);
    trusted_proxies.iter().any(|net| {
        net.contains(&ip)
            || net.contains(&canonical)
            || matches!(
                (canonical, net),
                (IpAddr::V4(v4), IpNet::V6(v6_net))
                    if v6_net.prefix_len() >= 96
                        && v6_net.network().to_ipv4_mapped().is_some()
                        && v6_net.contains(&v4.to_ipv6_mapped())
            )
    })
}

/// Parses a single forwarded IP token, tolerating optional IPv6 brackets
/// (`[2001:db8::1]`) and optional `:port` suffixes (`203.0.113.5:54321` or
/// `[2001:db8::1]:443`).
pub fn parse_forwarded_ip_token(raw: &[u8]) -> Option<IpAddr> {
    let trimmed = raw.trim_ascii();
    let s = std::str::from_utf8(trimmed).ok()?;
    if s.is_empty() {
        return None;
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some(canonical_ip(ip));
    }
    if let Ok(sock) = s.parse::<SocketAddr>() {
        return Some(canonical_ip(sock.ip()));
    }
    let unbracketed = s.strip_prefix('[')?.strip_suffix(']')?;
    unbracketed
        .parse::<Ipv6Addr>()
        .ok()
        .map(|v6| canonical_ip(IpAddr::V6(v6)))
}

/// Extracts the effective client IP from a direct peer IP and raw forwarded
/// header byte slices (`X-Forwarded-For` and `X-Real-IP`).
///
/// Security invariants:
/// - If `trusted_proxies` is empty or `peer_ip` is not in `trusted_proxies`,
///   forwarded headers are ignored and canonical `peer_ip` is returned.
/// - `X-Forwarded-For` header values are scanned as raw bytes from right to
///   left (rightmost header, rightmost comma-separated token first) so
///   non-ASCII `obs-text` bytes on the left of a header can never invalidate
///   proxy-appended IPs on the right.
/// - Returns the first valid untrusted IP from the right; if a malformed token
///   is encountered after at least one valid trusted hop, returns the leftmost
///   valid trusted hop; if no valid hop exists, falls back to canonical
///   `peer_ip` — never to `X-Real-IP` when any `X-Forwarded-For` header is
///   present.
/// - Only when no `X-Forwarded-For` header is present, inspects the rightmost
///   `X-Real-IP` header value and falls back to canonical `peer_ip` if absent
///   or malformed.
pub fn extract_forwarded_client_ip<'a, I, J>(
    peer_ip: IpAddr,
    trusted_proxies: &[IpNet],
    xff_headers: I,
    real_ip_headers: J,
) -> IpAddr
where
    I: IntoIterator<Item = &'a [u8]>,
    J: IntoIterator<Item = &'a [u8]>,
{
    let canonical_peer = canonical_ip(peer_ip);
    if !is_trusted_proxy(peer_ip, trusted_proxies) {
        return canonical_peer;
    }

    let xff_values: Vec<&'a [u8]> = xff_headers.into_iter().collect();
    if !xff_values.is_empty() {
        let mut leftmost_valid_trusted: Option<IpAddr> = None;
        'outer: for raw_header in xff_values.into_iter().rev() {
            for segment in raw_header.rsplit(|&b| b == b',') {
                let trimmed = segment.trim_ascii();
                if trimmed.is_empty() {
                    continue;
                }
                let Some(ip) = parse_forwarded_ip_token(trimmed) else {
                    break 'outer;
                };
                if !is_trusted_proxy(ip, trusted_proxies) {
                    return ip;
                }
                leftmost_valid_trusted = Some(ip);
            }
        }
        return leftmost_valid_trusted.unwrap_or(canonical_peer);
    }

    if let Some(real_ip_raw) = real_ip_headers.into_iter().last()
        && let Some(ip) = parse_forwarded_ip_token(real_ip_raw)
    {
        return ip;
    }

    canonical_peer
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn cidrs(list: &[&str]) -> Vec<IpNet> {
        list.iter().map(|s| s.parse().unwrap()).collect()
    }

    #[test]
    fn parse_forwarded_ip_token_handles_ipv4_ipv6_brackets_ports_and_rejects_garbage() {
        assert_eq!(
            parse_forwarded_ip_token(b" 203.0.113.5 \t"),
            Some(ip("203.0.113.5"))
        );
        assert_eq!(
            parse_forwarded_ip_token(b"203.0.113.5:54321"),
            Some(ip("203.0.113.5"))
        );
        assert_eq!(
            parse_forwarded_ip_token(b"2001:db8::1"),
            Some(ip("2001:db8::1"))
        );
        assert_eq!(
            parse_forwarded_ip_token(b"[2001:db8::1]"),
            Some(ip("2001:db8::1"))
        );
        assert_eq!(
            parse_forwarded_ip_token(b"[2001:db8::1]:443"),
            Some(ip("2001:db8::1"))
        );
        assert_eq!(
            parse_forwarded_ip_token(b"[::ffff:198.51.100.7]:443"),
            Some(ip("198.51.100.7"))
        );
        assert_eq!(
            parse_forwarded_ip_token(b"[::ffff:198.51.100.7]"),
            Some(ip("198.51.100.7"))
        );

        assert_eq!(parse_forwarded_ip_token(b""), None);
        assert_eq!(parse_forwarded_ip_token(b"   "), None);
        assert_eq!(parse_forwarded_ip_token(b"\x80"), None);
        assert_eq!(parse_forwarded_ip_token(b"not-an-ip"), None);
        assert_eq!(parse_forwarded_ip_token(b"[203.0.113.5]"), None);
        assert_eq!(parse_forwarded_ip_token(b"[2001:db8::1]:notaport"), None);
    }

    #[test]
    fn is_trusted_proxy_matches_ipv4_mapped_cidrs_without_widening_ipv6_catchall() {
        let mapped_net = cidrs(&["::ffff:10.0.0.0/104"]);
        assert!(is_trusted_proxy(ip("::ffff:10.0.0.5"), &mapped_net));
        assert!(is_trusted_proxy(ip("10.0.0.5"), &mapped_net));
        assert!(!is_trusted_proxy(ip("192.168.1.1"), &mapped_net));
        assert!(!is_trusted_proxy(ip("2001:db8::1"), &mapped_net));

        let v4_net = cidrs(&["10.0.0.0/8"]);
        assert!(is_trusted_proxy(ip("::ffff:10.0.0.5"), &v4_net));
        assert!(is_trusted_proxy(ip("10.0.0.5"), &v4_net));

        // Catch-all IPv6 ::/0 must NOT trust bare IPv4 peers.
        let v6_all = cidrs(&["::/0"]);
        assert!(is_trusted_proxy(ip("2001:db8::1"), &v6_all));
        assert!(!is_trusted_proxy(ip("203.0.113.5"), &v6_all));

        assert!(!is_trusted_proxy(ip("10.0.0.5"), &[]));
    }

    #[test]
    fn extract_forwarded_client_ip_scans_raw_bytes_right_to_left_and_blocks_real_ip_fallback() {
        let trusted = cidrs(&["10.0.0.0/8"]);
        let peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));

        // obs-text on the left must not invalidate valid IP on the right.
        assert_eq!(
            extract_forwarded_client_ip(
                peer,
                &trusted,
                [b"\x80, 198.51.100.7".as_slice()],
                [b"10.0.0.99".as_slice()],
            ),
            ip("198.51.100.7")
        );

        // Malformed rightmost XFF must never fall back to X-Real-IP.
        assert_eq!(
            extract_forwarded_client_ip(
                peer,
                &trusted,
                [b"1.2.3.4, not-an-ip".as_slice()],
                [b"198.51.100.88".as_slice()],
            ),
            peer
        );

        // Empty XFF header still counts as XFF present -> falls back to peer, not X-Real-IP.
        assert_eq!(
            extract_forwarded_client_ip(
                peer,
                &trusted,
                [b"  ,  ".as_slice()],
                [b"198.51.100.88".as_slice()],
            ),
            peer
        );

        // Malformed token left of a valid trusted hop stops walking and returns leftmost valid trusted hop.
        assert_eq!(
            extract_forwarded_client_ip(
                peer,
                &trusted,
                [b"\x80, 10.0.0.2".as_slice()],
                [b"198.51.100.88".as_slice()],
            ),
            ip("10.0.0.2")
        );

        // All hops trusted -> returns leftmost valid trusted hop.
        assert_eq!(
            extract_forwarded_client_ip(
                peer,
                &trusted,
                [b"10.0.0.3, 10.0.0.2".as_slice()],
                std::iter::empty::<&[u8]>(),
            ),
            ip("10.0.0.3")
        );

        // Multiple XFF headers with obs-text in earlier header and trusted hop in later header.
        assert_eq!(
            extract_forwarded_client_ip(
                peer,
                &trusted,
                [b"\x80, 198.51.100.7".as_slice(), b"10.0.0.2".as_slice()],
                [b"10.0.0.99".as_slice()],
            ),
            ip("198.51.100.7")
        );
    }

    #[test]
    fn extract_forwarded_client_ip_uses_rightmost_real_ip_only_when_xff_absent() {
        let trusted = cidrs(&["10.0.0.0/8"]);
        let peer = ip("10.0.0.5");

        assert_eq!(
            extract_forwarded_client_ip(
                peer,
                &trusted,
                std::iter::empty::<&[u8]>(),
                [b"1.2.3.4".as_slice(), b"198.51.100.77".as_slice()],
            ),
            ip("198.51.100.77")
        );

        // Malformed rightmost X-Real-IP falls back to peer, NOT an earlier X-Real-IP header.
        assert_eq!(
            extract_forwarded_client_ip(
                peer,
                &trusted,
                std::iter::empty::<&[u8]>(),
                [b"1.2.3.4".as_slice(), b"not-an-ip".as_slice()],
            ),
            peer
        );

        // Untrusted peer ignores all headers and returns canonical peer.
        assert_eq!(
            extract_forwarded_client_ip(
                ip("::ffff:203.0.113.9"),
                &trusted,
                [b"198.51.100.7".as_slice()],
                [b"198.51.100.8".as_slice()],
            ),
            ip("203.0.113.9")
        );
    }
}
