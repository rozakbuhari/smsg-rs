use ipnet::IpNet;
use smsg_core::GatewayError;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;
use url::Url;

/// Builds a `reqwest::Client` hardened against SSRF redirect chains (`Policy::none()`).
///
/// Callers MUST also invoke [`validate_webhook_url`] before dispatching each outbound
/// HTTP request so DNS resolution and IP blocklist enforcement are applied fresh.
pub fn build_ssrf_safe_client(
    _allow_private: bool,
    _allowed_cidrs: &[IpNet],
    timeout: Duration,
) -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .connect_timeout(timeout.min(Duration::from_secs(10)))
        .build()
        .expect("failed to build reqwest HTTP client")
}

/// Normalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to `IpAddr::V4`.
#[inline]
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// Returns `true` if `ip` is blocked for outbound webhook requests under the given policy.
///
/// Blocks loopback, RFC1918 (`10/8`, `172.16/12`, `192.168/16`), link-local (`169.254/16`,
/// `fe80::/10`), CGNAT/Tailscale (`100.64.0.0/10`), IPv6 unique-local (`fc00::/7`),
/// multicast, unspecified, and IPv4-mapped IPv6 equivalents unless `allow_private` is
/// `true` or the address matches an entry in `allowed_cidrs`.
pub fn is_ip_blocked(ip: IpAddr, allow_private: bool, allowed_cidrs: &[IpNet]) -> bool {
    if allow_private {
        return false;
    }

    let normalized = normalize_ip(ip);
    if allowed_cidrs.iter().any(|cidr| cidr.contains(&normalized)) {
        return false;
    }

    match normalized {
        IpAddr::V4(v4) => is_blocked_v4(v4),
        IpAddr::V6(v6) => is_blocked_v6(v6),
    }
}

fn is_blocked_v4(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    // Loopback 127.0.0.0/8, RFC1918 10/8 172.16/12 192.168/16, link-local 169.254/16,
    // multicast 224.0.0.0/4, unspecified 0.0.0.0, broadcast 255.255.255.255
    if v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_multicast()
        || v4.is_unspecified()
        || v4.is_broadcast()
    {
        return true;
    }
    // CGNAT / Tailscale: 100.64.0.0/10 (100.64.0.0 - 100.127.255.255)
    if octets[0] == 100 && (octets[1] & 0xC0) == 64 {
        return true;
    }
    // Current network 0.0.0.0/8
    if octets[0] == 0 {
        return true;
    }
    false
}

fn is_blocked_v6(v6: Ipv6Addr) -> bool {
    if v6.is_loopback() || v6.is_multicast() || v6.is_unspecified() {
        return true;
    }
    let seg0 = v6.segments()[0];
    // Link-local fe80::/10
    if (seg0 & 0xFFC0) == 0xFE80 {
        return true;
    }
    // Unique local fc00::/7
    if (seg0 & 0xFE00) == 0xFC00 {
        return true;
    }
    false
}

/// Validates a webhook/callback URL against SSRF rules by checking the scheme (`http`/`https`)
/// and resolving the host via `tokio::net::lookup_host`, rejecting any blocked IP address.
pub async fn validate_webhook_url(
    raw_url: &str,
    allow_private: bool,
    allowed_cidrs: &[IpNet],
) -> Result<Url, GatewayError> {
    let parsed = Url::parse(raw_url)
        .map_err(|e| GatewayError::Validation(format!("invalid webhook url: {e}")))?;

    match parsed.scheme() {
        "http" | "https" => {}
        other => {
            return Err(GatewayError::Validation(format!(
                "unsupported webhook url scheme '{other}'"
            )));
        }
    }

    let host = parsed
        .host_str()
        .ok_or_else(|| GatewayError::Validation("webhook url missing host".into()))?;
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| GatewayError::Validation("webhook url missing port".into()))?;

    // Fast path for IP literals (strip brackets for IPv6 literals).
    let stripped = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = stripped.parse::<IpAddr>() {
        if is_ip_blocked(ip, allow_private, allowed_cidrs) {
            return Err(GatewayError::Validation(format!(
                "webhook target IP {ip} is blocked by SSRF policy"
            )));
        }
        return Ok(parsed);
    }

    let addrs = tokio::net::lookup_host((host, port)).await.map_err(|e| {
        GatewayError::Validation(format!("failed to resolve webhook host '{host}': {e}"))
    })?;

    let mut resolved_any = false;
    for sock_addr in addrs {
        resolved_any = true;
        let ip = sock_addr.ip();
        if is_ip_blocked(ip, allow_private, allowed_cidrs) {
            return Err(GatewayError::Validation(format!(
                "webhook host '{host}' resolved to blocked IP {ip}"
            )));
        }
    }

    if !resolved_any {
        return Err(GatewayError::Validation(format!(
            "webhook host '{host}' resolved to no addresses"
        )));
    }

    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssrf_blocks_private_loopback_link_local_cgnat_and_v4_mapped() {
        let blocked = [
            "127.0.0.1",
            "10.0.0.5",
            "172.16.1.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "100.127.255.254",
            "0.0.0.0",
            "224.0.0.1",
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:100.74.40.77",
        ];
        for raw in blocked {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(
                is_ip_blocked(ip, false, &[]),
                "expected {raw} to be blocked"
            );
            assert!(
                !is_ip_blocked(ip, true, &[]),
                "expected {raw} to be allowed when allow_private=true"
            );
        }

        // Public IPs allowed
        for raw in ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"] {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(
                !is_ip_blocked(ip, false, &[]),
                "expected {raw} to be allowed"
            );
        }

        // Explicit CIDR allowlist overrides block
        let allow: Vec<IpNet> = vec!["10.10.0.0/16".parse().unwrap()];
        assert!(!is_ip_blocked("10.10.1.2".parse().unwrap(), false, &allow));
        assert!(!is_ip_blocked(
            "::ffff:10.10.1.2".parse().unwrap(),
            false,
            &allow
        ));
        assert!(is_ip_blocked("10.11.1.2".parse().unwrap(), false, &allow));
    }

    #[tokio::test]
    async fn validate_webhook_url_enforces_scheme_and_ip_rules() {
        assert!(
            validate_webhook_url("ftp://example.com/hook", false, &[])
                .await
                .is_err()
        );
        assert!(
            validate_webhook_url("http://127.0.0.1:8080/hook", false, &[])
                .await
                .is_err()
        );
        assert!(
            validate_webhook_url("http://169.254.169.254/latest", false, &[])
                .await
                .is_err()
        );
        assert!(
            validate_webhook_url("http://127.0.0.1:8080/hook", true, &[])
                .await
                .is_ok()
        );
    }
}
