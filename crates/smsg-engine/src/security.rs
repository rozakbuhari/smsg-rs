use hmac::{Hmac, Mac};
use ipnet::IpNet;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use sha2::Sha256;
use smsg_core::GatewayError;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use url::Url;

/// HTTP header carrying the HMAC-SHA256 webhook signature (`"sha256=<hex>"`).
pub const WEBHOOK_SIGNATURE_HEADER: &str = "X-Smsg-Signature";
/// HTTP header carrying the Unix timestamp (seconds) covered by [`WEBHOOK_SIGNATURE_HEADER`].
pub const WEBHOOK_TIMESTAMP_HEADER: &str = "X-Smsg-Timestamp";
/// W3C Trace Context header propagated across outbound webhooks.
pub const TRACEPARENT_HEADER: &str = "traceparent";
/// Default byte limit when reading outbound DLR/MO webhook ACK responses (4 KiB).
pub const DEFAULT_WEBHOOK_ACK_MAX_BYTES: usize = 4 * 1024;
/// Default byte limit when reading outbound webhook interceptor JSON responses (256 KiB).
pub const DEFAULT_INTERCEPTOR_MAX_BYTES: usize = 256 * 1024;
/// Maximum byte length for sanitized webhook body excerpts written to logs.
pub const MAX_LOG_BODY_EXCERPT_BYTES: usize = 256;

type HmacSha256 = Hmac<Sha256>;

/// Computes an outbound webhook HMAC-SHA256 signature header value:
/// `"sha256=" + hex(HMAC-SHA256(secret, "{timestamp_secs}." || payload))`.
pub fn sign_webhook_payload(secret: &str, timestamp_secs: i64, payload: &[u8]) -> String {
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC-SHA256 accepts any key length");
    let ts_prefix = format!("{timestamp_secs}.");
    mac.update(ts_prefix.as_bytes());
    mac.update(payload);
    let digest = mac.finalize().into_bytes();
    format!("sha256={}", hex::encode(digest))
}

/// Verifies an inbound webhook HMAC-SHA256 signature header with replay-window enforcement
/// (`(now_secs - timestamp_secs).abs() <= max_skew_secs`) and constant-time equality.
///
/// Rejects empty secrets, negative skew bounds, missing `"sha256="` prefix, malformed hex,
/// timestamps outside the allowed skew window, and mismatched MAC digests.
pub fn verify_webhook_signature(
    secret: &str,
    timestamp_secs: i64,
    payload: &[u8],
    signature_header: &str,
    now_secs: i64,
    max_skew_secs: i64,
) -> bool {
    if secret.is_empty() || max_skew_secs < 0 {
        return false;
    }

    if now_secs.abs_diff(timestamp_secs) > max_skew_secs as u64 {
        return false;
    }

    let Some(provided_hex) = signature_header.strip_prefix("sha256=") else {
        return false;
    };
    let Ok(provided_bytes) = hex::decode(provided_hex) else {
        return false;
    };

    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC-SHA256 accepts any key length");
    let ts_prefix = format!("{timestamp_secs}.");
    mac.update(ts_prefix.as_bytes());
    mac.update(payload);
    let expected_bytes = mac.finalize().into_bytes();

    if provided_bytes.len() != expected_bytes.len() {
        return false;
    }
    bool::from(provided_bytes.as_slice().ct_eq(expected_bytes.as_slice()))
}

/// Custom `reqwest::dns::Resolve` implementation that enforces SSRF IP blocklists
/// atomically during DNS resolution before hyper dials the resolved address, eliminating
/// DNS rebinding TOCTOU bypasses.
#[derive(Debug, Clone)]
pub struct SsrfSafeResolver {
    allow_private: bool,
    allowed_cidrs: Arc<[IpNet]>,
}

impl SsrfSafeResolver {
    pub fn new(allow_private: bool, allowed_cidrs: &[IpNet]) -> Self {
        Self {
            allow_private,
            allowed_cidrs: Arc::from(allowed_cidrs.to_vec()),
        }
    }
}

impl Resolve for SsrfSafeResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        let allow_private = self.allow_private;
        let allowed_cidrs = Arc::clone(&self.allowed_cidrs);

        Box::pin(async move {
            let stripped = host.trim_start_matches('[').trim_end_matches(']');
            if let Ok(ip) = stripped.parse::<IpAddr>() {
                if is_ip_blocked(ip, allow_private, &allowed_cidrs) {
                    return Err(Box::new(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("webhook target IP {ip} is blocked by SSRF policy"),
                    ))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
                let addrs: Addrs = Box::new(std::iter::once(SocketAddr::new(ip, 0)));
                return Ok(addrs);
            }

            let resolved = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;

            let mut allowed_addrs: Vec<SocketAddr> = Vec::new();
            for sock_addr in resolved {
                let ip = sock_addr.ip();
                if is_ip_blocked(ip, allow_private, &allowed_cidrs) {
                    return Err(Box::new(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("webhook host '{host}' resolved to blocked IP {ip}"),
                    ))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
                allowed_addrs.push(sock_addr);
            }

            if allowed_addrs.is_empty() {
                return Err(Box::new(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!("webhook host '{host}' resolved to no addresses"),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }

            let addrs: Addrs = Box::new(allowed_addrs.into_iter());
            Ok(addrs)
        })
    }
}

/// Builds a `reqwest::Client` hardened against SSRF redirect chains (`Policy::none()`)
/// and DNS rebinding attacks (via [`SsrfSafeResolver`]).
pub fn try_build_ssrf_safe_client(
    allow_private: bool,
    allowed_cidrs: &[IpNet],
    timeout: Duration,
) -> Result<reqwest::Client, GatewayError> {
    let resolver = Arc::new(SsrfSafeResolver::new(allow_private, allowed_cidrs));
    reqwest::Client::builder()
        .dns_resolver(resolver)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(timeout)
        .connect_timeout(timeout.min(Duration::from_secs(10)))
        .build()
        .map_err(|e| GatewayError::Internal(format!("failed to build SSRF-safe HTTP client: {e}")))
}

/// Backward-compatible wrapper around [`try_build_ssrf_safe_client`].
///
/// New callers should prefer [`try_build_ssrf_safe_client`] and reuse the resulting client
/// rather than constructing a fresh TLS pool per request.
pub fn build_ssrf_safe_client(
    allow_private: bool,
    allowed_cidrs: &[IpNet],
    timeout: Duration,
) -> reqwest::Client {
    try_build_ssrf_safe_client(allow_private, allowed_cidrs, timeout)
        .expect("failed to build reqwest HTTP client")
}

/// Streams a `reqwest::Response` body up to `max_bytes`, returning an error if the
/// response exceeds `max_bytes` (preventing unbounded memory allocation / OOM DoS).
pub async fn read_bounded_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, GatewayError> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(GatewayError::Validation(format!(
            "webhook response body length {len} exceeds {max_bytes}-byte limit"
        )));
    }
    let mut buf = Vec::with_capacity(
        resp.content_length()
            .map(|l| (l as usize).min(max_bytes))
            .unwrap_or(0)
            .min(8 * 1024),
    );
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| GatewayError::Internal(format!("failed to read webhook response body: {e}")))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(GatewayError::Validation(format!(
                "webhook response body exceeded {max_bytes}-byte limit"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Streams a `reqwest::Response` body up to `max_bytes`, stopping early and returning
/// `(bytes, was_truncated)` if more than `max_bytes` are sent.
pub async fn read_bounded_body_truncating(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<(Vec<u8>, bool), GatewayError> {
    let mut buf = Vec::with_capacity(
        resp.content_length()
            .map(|l| (l as usize).min(max_bytes))
            .unwrap_or(0)
            .min(4 * 1024),
    );
    let mut truncated = false;
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| GatewayError::Internal(format!("failed to read webhook response body: {e}")))?
    {
        let remaining = max_bytes.saturating_sub(buf.len());
        if chunk.len() > remaining {
            buf.extend_from_slice(&chunk[..remaining]);
            truncated = true;
            break;
        }
        buf.extend_from_slice(&chunk);
    }
    Ok((buf, truncated))
}

/// Produces a log-safe, control-character-free, byte-capped excerpt of a response body.
pub fn sanitize_log_excerpt(bytes: &[u8], max_bytes: usize) -> String {
    let cap = max_bytes.min(bytes.len());
    let truncated = bytes.len() > max_bytes;
    let raw = String::from_utf8_lossy(&bytes[..cap]);
    let mut out = String::with_capacity(raw.len().min(max_bytes));
    for ch in raw.chars() {
        let mapped = if ch == '\r' || ch == '\n' || ch == '\t' {
            ' '
        } else if ch.is_control() {
            continue;
        } else {
            ch
        };
        if out.len() + mapped.len_utf8() > max_bytes {
            break;
        }
        out.push(mapped);
    }
    let trimmed = out.trim().to_owned();
    if truncated {
        format!("{trimmed}...")
    } else {
        trimmed
    }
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
    // IETF Protocol Assignments 192.0.0.0/24
    if octets[0] == 192 && octets[1] == 0 && octets[2] == 0 {
        return true;
    }
    // Benchmarking 198.18.0.0/15
    if octets[0] == 198 && (octets[1] & 0xFE) == 18 {
        return true;
    }
    // Reserved / Future Use 240.0.0.0/4
    if octets[0] >= 240 {
        return true;
    }
    false
}

fn is_blocked_v6(v6: Ipv6Addr) -> bool {
    if v6.is_loopback() || v6.is_multicast() || v6.is_unspecified() {
        return true;
    }
    let segs = v6.segments();
    let seg0 = segs[0];
    // Link-local fe80::/10
    if (seg0 & 0xFFC0) == 0xFE80 {
        return true;
    }
    // Unique local fc00::/7
    if (seg0 & 0xFE00) == 0xFC00 {
        return true;
    }
    // NAT64 well-known prefix 64:ff9b::/96 and local-use 64:ff9b:1::/48
    if seg0 == 0x0064
        && segs[1] == 0xFF9B
        && ((segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0) || segs[2] == 0x0001)
    {
        return true;
    }
    // IPv4-translated ::ffff:0:0:0/96
    if segs[0] == 0
        && segs[1] == 0
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0xFFFF
        && segs[5] == 0
    {
        return true;
    }
    // IPv4-compatible ::/96
    if segs[0] == 0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0
    {
        return true;
    }
    // 6to4 2002::/16
    if seg0 == 0x2002 {
        return true;
    }
    // Teredo 2001::/32
    if seg0 == 0x2001 && segs[1] == 0x0000 {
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

    #[test]
    fn webhook_hmac_sign_and_verify_valid_and_skew() {
        let secret = "whsec_super_secret_key_123";
        let ts = 1_700_000_000i64;
        let payload = b"id=abc&message_status=DELIVRD";

        let sig = sign_webhook_payload(secret, ts, payload);
        assert!(sig.starts_with("sha256="));
        assert_eq!(sig.len(), "sha256=".len() + 64);

        // Exact timestamp and within +/- 300s skew window succeed.
        assert!(verify_webhook_signature(secret, ts, payload, &sig, ts, 300));
        assert!(verify_webhook_signature(
            secret,
            ts,
            payload,
            &sig,
            ts + 300,
            300
        ));
        assert!(verify_webhook_signature(
            secret,
            ts,
            payload,
            &sig,
            ts - 300,
            300
        ));

        // Expired (too old) or too far in the future fail.
        assert!(!verify_webhook_signature(
            secret,
            ts,
            payload,
            &sig,
            ts + 301,
            300
        ));
        assert!(!verify_webhook_signature(
            secret,
            ts,
            payload,
            &sig,
            ts - 301,
            300
        ));
        assert!(!verify_webhook_signature(secret, ts, payload, &sig, ts, -1));
    }

    #[test]
    fn webhook_hmac_rejects_tampering_wrong_secret_prefix_and_empty_secret() {
        let secret = "whsec_test_key";
        let ts = 1_700_000_500i64;
        let payload = br#"{"mode":"send","destination_addr":"628111"}"#;
        let sig = sign_webhook_payload(secret, ts, payload);

        // Tampered payload
        let tampered = br#"{"mode":"send","destination_addr":"628999"}"#;
        assert!(!verify_webhook_signature(
            secret, ts, tampered, &sig, ts, 300
        ));

        // Tampered timestamp (re-labeled without re-signing)
        assert!(!verify_webhook_signature(
            secret,
            ts + 1,
            payload,
            &sig,
            ts + 1,
            300
        ));

        // Wrong secret
        assert!(!verify_webhook_signature(
            "whsec_wrong_key",
            ts,
            payload,
            &sig,
            ts,
            300
        ));

        // Missing sha256= prefix
        let bare_hex = sig.strip_prefix("sha256=").unwrap();
        assert!(!verify_webhook_signature(
            secret, ts, payload, bare_hex, ts, 300
        ));

        // Invalid hex or truncated digest
        assert!(!verify_webhook_signature(
            secret,
            ts,
            payload,
            "sha256=zzzz",
            ts,
            300
        ));
        assert!(!verify_webhook_signature(
            secret,
            ts,
            payload,
            "sha256=deadbeef",
            ts,
            300
        ));

        // Empty secret: sign produces deterministic string without panicking, verify always rejects.
        let empty_sig = sign_webhook_payload("", ts, payload);
        assert!(empty_sig.starts_with("sha256="));
        assert!(!verify_webhook_signature(
            "", ts, payload, &empty_sig, ts, 300
        ));
    }

    #[test]
    fn ssrf_expanded_blocklist_covers_nat64_6to4_teredo_translated_compatible_and_reserved_v4() {
        let blocked = [
            // NAT64
            "64:ff9b::127.0.0.1",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::1",
            // IPv4-translated ::ffff:0:0:0/96
            "::ffff:0:127.0.0.1",
            "::ffff:0:10.0.0.1",
            // IPv4-compatible ::/96
            "::127.0.0.1",
            "::10.0.0.1",
            "::169.254.169.254",
            // 6to4 2002::/16
            "2002:7f00:0001::1",
            "2002:a9fe:a9fe::1",
            // Teredo 2001::/32
            "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
            // IPv4 reserved / benchmarking / IETF protocol assignments
            "192.0.0.1",
            "198.18.0.1",
            "198.19.255.254",
            "240.0.0.1",
            "250.1.2.3",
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
        // Adjacent non-blocked public ranges remain allowed.
        for raw in [
            "192.0.1.1",
            "198.17.255.254",
            "198.20.0.1",
            "2001:4860:4860::8888",
        ] {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(
                !is_ip_blocked(ip, false, &[]),
                "expected {raw} to remain allowed"
            );
        }
    }

    #[test]
    fn sanitize_log_excerpt_strips_control_chars_and_caps_length() {
        let raw = b"hello\r\nworld\x00\x1b[31m\tfoo";
        let sanitized = sanitize_log_excerpt(raw, 256);
        assert_eq!(sanitized, "hello  world[31m foo");
        assert!(!sanitized.chars().any(char::is_control));

        let long = vec![b'A'; 500];
        let excerpt = sanitize_log_excerpt(&long, 32);
        assert!(excerpt.ends_with("..."));
        assert!(excerpt.len() <= 35);
    }

    #[tokio::test]
    async fn ssrf_safe_client_blocks_loopback_via_custom_dns_resolver() {
        use axum::{Router, routing::get};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = hits.clone();
        let app = Router::new().route(
            "/hook",
            get(move || {
                let h = hits_bg.clone();
                async move {
                    h.fetch_add(1, Ordering::SeqCst);
                    "ACK/Jasmin"
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let strict_client = try_build_ssrf_safe_client(false, &[], Duration::from_secs(3)).unwrap();
        // Both literal IP and hostname `localhost` must be blocked at dial time by SsrfSafeResolver.
        assert!(
            strict_client
                .get(format!("http://localhost:{port}/hook"))
                .send()
                .await
                .is_err()
        );
        assert_eq!(hits.load(Ordering::SeqCst), 0);

        let allow_client = try_build_ssrf_safe_client(true, &[], Duration::from_secs(3)).unwrap();
        let resp = allow_client
            .get(format!("http://127.0.0.1:{port}/hook"))
            .send()
            .await
            .unwrap();
        let body = read_bounded_body(resp, 1024).await.unwrap();
        assert_eq!(body, b"ACK/Jasmin");
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        server.abort();
    }
}
