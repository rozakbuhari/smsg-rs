/// Formats message content for structured logging, redacting payload bytes when
/// `log_privacy` is enabled (matching Jasmin's `** <N> byte content **` format).
#[inline]
pub fn redact_content(bytes: &[u8], log_privacy: bool) -> String {
    if log_privacy {
        format!("** {} byte content **", bytes.len())
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_when_log_privacy_enabled() {
        assert_eq!(redact_content(b"OTP 1234", true), "** 8 byte content **");
        assert_eq!(redact_content(b"", true), "** 0 byte content **");
        assert_eq!(redact_content(b"OTP 1234", false), "OTP 1234");
    }
}
