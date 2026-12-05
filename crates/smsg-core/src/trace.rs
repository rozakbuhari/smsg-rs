use rand::RngCore;
use std::fmt;

/// Standard W3C Trace Context HTTP / gRPC / NATS header name.
pub const TRACEPARENT_HEADER: &str = "traceparent";

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Lightweight W3C Trace Context (`00-<32-hex-trace-id>-<16-hex-span-id>-<2-hex-flags>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceContext {
    pub trace_id: [u8; 16],
    pub parent_id: [u8; 8],
    pub flags: u8,
}

impl TraceContext {
    /// Strictly parses a W3C `traceparent` header value (`00-<trace-id>-<parent-id>-<flags>`).
    ///
    /// Rejects non-`00` versions, malformed delimiters or lengths, non-hex characters,
    /// and all-zero `trace_id` or `parent_id` fields.
    pub fn parse(header: &str) -> Option<Self> {
        let bytes = header.trim().as_bytes();
        // Exact length: "00-" (3) + trace_id (32) + "-" (1) + parent_id (16) + "-" (1) + flags (2) = 55
        if bytes.len() != 55
            || bytes[0] != b'0'
            || bytes[1] != b'0'
            || bytes[2] != b'-'
            || bytes[35] != b'-'
            || bytes[52] != b'-'
        {
            return None;
        }

        let mut trace_id = [0u8; 16];
        decode_hex_exact(&bytes[3..35], &mut trace_id)?;
        if trace_id.iter().all(|&b| b == 0) {
            return None;
        }

        let mut parent_id = [0u8; 8];
        decode_hex_exact(&bytes[36..52], &mut parent_id)?;
        if parent_id.iter().all(|&b| b == 0) {
            return None;
        }

        let mut flags_buf = [0u8; 1];
        decode_hex_exact(&bytes[53..55], &mut flags_buf)?;

        Some(Self {
            trace_id,
            parent_id,
            flags: flags_buf[0],
        })
    }

    /// Generates a new root trace context with random non-zero 128-bit `trace_id`,
    /// random non-zero 64-bit `parent_id`, and `flags = 0x01` (sampled).
    pub fn new_root() -> Self {
        Self {
            trace_id: random_nonzero_16(),
            parent_id: random_nonzero_8(),
            flags: 0x01,
        }
    }

    /// Preserves an incoming valid `trace_id` (and `flags`) with a fresh child `parent_id`,
    /// or creates a fresh root trace context if the header is absent or invalid.
    pub fn from_header_or_new(header: Option<&str>) -> Self {
        header
            .and_then(Self::parse)
            .map(|ctx| ctx.child())
            .unwrap_or_else(Self::new_root)
    }

    /// Derives a child context keeping `trace_id` and `flags` with a fresh random non-zero `parent_id`.
    pub fn child(&self) -> Self {
        Self {
            trace_id: self.trace_id,
            parent_id: random_nonzero_8(),
            flags: self.flags,
        }
    }

    /// Formats this context as a canonical lowercase W3C `traceparent` header value.
    pub fn to_traceparent(&self) -> String {
        let mut out = String::with_capacity(55);
        out.push_str("00-");
        push_hex(&mut out, &self.trace_id);
        out.push('-');
        push_hex(&mut out, &self.parent_id);
        out.push('-');
        push_hex(&mut out, &[self.flags]);
        out
    }

    /// Formats the 128-bit `trace_id` as a 32-character lowercase hex string.
    pub fn trace_id_hex(&self) -> String {
        let mut out = String::with_capacity(32);
        push_hex(&mut out, &self.trace_id);
        out
    }
}

impl fmt::Display for TraceContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_traceparent())
    }
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[inline]
fn decode_hex_exact(src: &[u8], dst: &mut [u8]) -> Option<()> {
    if src.len() != dst.len() * 2 {
        return None;
    }
    for (i, slot) in dst.iter_mut().enumerate() {
        let hi = hex_nibble(src[i * 2])?;
        let lo = hex_nibble(src[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(())
}

#[inline]
fn push_hex(out: &mut String, bytes: &[u8]) {
    for &b in bytes {
        out.push(HEX_LOWER[(b >> 4) as usize] as char);
        out.push(HEX_LOWER[(b & 0x0f) as usize] as char);
    }
}

fn random_nonzero_16() -> [u8; 16] {
    let mut rng = rand::rng();
    let mut buf = [0u8; 16];
    loop {
        rng.fill_bytes(&mut buf);
        if buf.iter().any(|&b| b != 0) {
            return buf;
        }
    }
}

fn random_nonzero_8() -> [u8; 8] {
    let mut rng = rand::rng();
    let mut buf = [0u8; 8];
    loop {
        rng.fill_bytes(&mut buf);
        if buf.iter().any(|&b| b != 0) {
            return buf;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_valid_traceparent_and_round_trip() {
        let raw = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let ctx = TraceContext::parse(raw).expect("valid traceparent");
        assert_eq!(ctx.trace_id_hex(), "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(ctx.flags, 0x01);
        assert_eq!(ctx.to_traceparent(), raw);
        assert_eq!(ctx.to_string(), raw);

        // Leading/trailing whitespace is trimmed.
        let padded = format!("  {raw}\r\n");
        assert_eq!(TraceContext::parse(&padded), Some(ctx));
    }

    #[test]
    fn parse_rejects_invalid_traceparent_values() {
        // All-zero trace_id
        assert!(
            TraceContext::parse("00-00000000000000000000000000000000-00f067aa0ba902b7-01")
                .is_none()
        );
        // All-zero parent_id
        assert!(
            TraceContext::parse("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01")
                .is_none()
        );
        // Wrong version
        assert!(
            TraceContext::parse("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
                .is_none()
        );
        assert!(
            TraceContext::parse("ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
                .is_none()
        );
        // Bad length (too short / too long)
        assert!(TraceContext::parse("00-4bf92f35-00f067aa0ba902b7-01").is_none());
        assert!(
            TraceContext::parse("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-010")
                .is_none()
        );
        // Non-hex characters
        assert!(
            TraceContext::parse("00-4bf92f3577b34da6a3ce929d0e0e473z-00f067aa0ba902b7-01")
                .is_none()
        );
        assert!(
            TraceContext::parse("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902bg-01")
                .is_none()
        );
        assert!(
            TraceContext::parse("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-xx")
                .is_none()
        );
        // Wrong separators / empty
        assert!(TraceContext::parse("").is_none());
        assert!(
            TraceContext::parse("00_4bf92f3577b34da6a3ce929d0e0e4736_00f067aa0ba902b7_01")
                .is_none()
        );
    }

    #[test]
    fn child_preserves_trace_id_and_flags_with_fresh_parent_id() {
        let parent =
            TraceContext::parse("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00").unwrap();
        let child = parent.child();
        assert_eq!(child.trace_id, parent.trace_id);
        assert_eq!(child.flags, parent.flags);
        assert_ne!(child.parent_id, parent.parent_id);
        assert!(child.parent_id.iter().any(|&b| b != 0));
        assert_eq!(TraceContext::parse(&child.to_traceparent()), Some(child));
    }

    #[test]
    fn from_header_or_new_preserves_valid_or_generates_root() {
        let incoming = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let derived = TraceContext::from_header_or_new(Some(incoming));
        assert_eq!(derived.trace_id_hex(), "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(derived.flags, 0x01);
        assert_ne!(
            derived.to_traceparent(),
            incoming,
            "child span ID must be freshly generated"
        );

        let fallback_none = TraceContext::from_header_or_new(None);
        assert_eq!(fallback_none.flags, 0x01);
        assert!(fallback_none.trace_id.iter().any(|&b| b != 0));
        assert!(fallback_none.parent_id.iter().any(|&b| b != 0));
        assert_eq!(
            TraceContext::parse(&fallback_none.to_traceparent()),
            Some(fallback_none)
        );

        let fallback_bad = TraceContext::from_header_or_new(Some("not-a-traceparent"));
        assert_eq!(fallback_bad.flags, 0x01);
        assert_eq!(
            TraceContext::parse(&fallback_bad.to_traceparent()),
            Some(fallback_bad)
        );
    }
}
