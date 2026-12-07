//! Structured security and control-plane audit logging with a bounded in-memory ring
//! buffer and optional append-only JSONL persistence.

use chrono::{DateTime, Utc};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use tracing::{info, warn};

/// Maximum number of recent [`AuditEvent`] records retained in memory.
pub const AUDIT_RING_CAPACITY: usize = 1_000;

/// Structured audit record for security and control-plane events.
///
/// Callers MUST NEVER place plaintext passwords, password hashes, or Bearer tokens into
/// `detail` or any other field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub ts: DateTime<Utc>,
    pub event: String,
    pub actor: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ip: Option<String>,
    pub resource_type: String,
    pub resource_id: String,
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Thread-safe audit logger writing events to structured `tracing` (`target: "smsg_audit"`),
/// a bounded 1,000-entry in-memory ring buffer, and an optional append-only JSONL file.
pub struct AuditLogger {
    ring: Mutex<VecDeque<AuditEvent>>,
    file: Mutex<Option<File>>,
}

impl AuditLogger {
    /// Creates an [`AuditLogger`]. If `audit_log_path` is `Some`, creates any missing parent
    /// directories and opens the file in append mode; on I/O error, logs a warning and
    /// degrades gracefully to tracing + in-memory ring buffer.
    pub fn new(audit_log_path: Option<&Path>) -> Self {
        let file = audit_log_path.and_then(|path| {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
                && let Err(err) = std::fs::create_dir_all(parent)
            {
                warn!(
                    path = %path.display(),
                    error = %err,
                    "failed to create parent directories for audit log; degrading to memory+tracing"
                );
                return None;
            }
            let mut opts = OpenOptions::new();
            opts.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            match opts.open(path) {
                Ok(f) => Some(f),
                Err(err) => {
                    warn!(
                        path = %path.display(),
                        error = %err,
                        "failed to open audit log file; degrading to memory+tracing"
                    );
                    None
                }
            }
        });

        Self {
            ring: Mutex::new(VecDeque::with_capacity(AUDIT_RING_CAPACITY)),
            file: Mutex::new(file),
        }
    }

    /// Records an [`AuditEvent`] to `tracing` (`target: "smsg_audit"`), optional JSONL file,
    /// and the bounded in-memory ring buffer.
    pub fn record(&self, event: AuditEvent) {
        info!(
            target: "smsg_audit",
            event = %event.event,
            actor = %event.actor,
            source_ip = ?event.source_ip,
            resource_type = %event.resource_type,
            resource_id = %event.resource_id,
            outcome = %event.outcome,
            detail = ?event.detail,
            "audit"
        );

        {
            let mut file_guard = self.file.lock();
            if let Some(ref mut f) = *file_guard {
                match serde_json::to_string(&event) {
                    Ok(mut line) => {
                        line.push('\n');
                        if let Err(err) = f.write_all(line.as_bytes()).and_then(|()| f.flush()) {
                            warn!(error = %err, "failed to append audit event to JSONL file");
                        }
                    }
                    Err(err) => {
                        warn!(error = %err, "failed to serialize audit event to JSON");
                    }
                }
            }
        }

        let mut ring = self.ring.lock();
        while ring.len() >= AUDIT_RING_CAPACITY {
            ring.pop_front();
        }
        ring.push_back(event);
    }

    /// Returns up to `limit.clamp(1, 1000)` most recent audit events, ordered newest-first.
    pub fn recent(&self, limit: usize) -> Vec<AuditEvent> {
        let cap = limit.clamp(1, AUDIT_RING_CAPACITY);
        let ring = self.ring.lock();
        ring.iter().rev().take(cap).cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sample_event(id: usize) -> AuditEvent {
        AuditEvent {
            ts: Utc::now(),
            event: format!("user.upsert.{id}"),
            actor: "admin_bearer".to_owned(),
            source_ip: Some("127.0.0.1".to_owned()),
            resource_type: "user".to_owned(),
            resource_id: format!("u{id}"),
            outcome: "ok".to_owned(),
            detail: Some(format!("seq={id}")),
        }
    }

    #[test]
    fn ring_buffer_orders_newest_first_and_evicts_past_capacity() {
        let logger = AuditLogger::new(None);
        for i in 0..1_050 {
            logger.record(sample_event(i));
        }

        let all = logger.recent(5_000);
        assert_eq!(all.len(), AUDIT_RING_CAPACITY);
        assert_eq!(all[0].resource_id, "u1049");
        assert_eq!(all[AUDIT_RING_CAPACITY - 1].resource_id, "u50");

        // limit=0 clamps to 1
        let one = logger.recent(0);
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].resource_id, "u1049");

        let five = logger.recent(5);
        assert_eq!(five.len(), 5);
        assert_eq!(five[0].resource_id, "u1049");
        assert_eq!(five[4].resource_id, "u1045");
    }

    #[test]
    fn jsonl_file_persistence_creates_parents_and_appends_valid_lines() {
        let dir = TempDir::new().expect("tempdir");
        let log_path = dir.path().join("nested").join("audit").join("events.jsonl");

        let logger = AuditLogger::new(Some(&log_path));
        logger.record(sample_event(1));
        logger.record(sample_event(2));

        let raw = std::fs::read_to_string(&log_path).expect("read audit log");
        let lines: Vec<&str> = raw.lines().collect();
        assert_eq!(lines.len(), 2);

        let first: AuditEvent = serde_json::from_str(lines[0]).expect("parse line 1");
        let second: AuditEvent = serde_json::from_str(lines[1]).expect("parse line 2");
        assert_eq!(first.resource_id, "u1");
        assert_eq!(second.resource_id, "u2");

        // Re-opening appends without truncating existing entries.
        let logger2 = AuditLogger::new(Some(&log_path));
        logger2.record(sample_event(3));
        let raw2 = std::fs::read_to_string(&log_path).expect("read audit log after reopen");
        assert_eq!(raw2.lines().count(), 3);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&log_path)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "audit log must be created with 0600 perms");
        }
    }

    #[test]
    fn degrades_gracefully_when_path_is_unwritable() {
        let dir = TempDir::new().expect("tempdir");
        // Opening a directory path as a file fails; logger should still record in ring buffer.
        let logger = AuditLogger::new(Some(dir.path()));
        logger.record(sample_event(42));
        let recent = logger.recent(10);
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].resource_id, "u42");
    }
}
