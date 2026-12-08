//! Non-blocking, opt-in structured CDR (Call Detail Record) and message lifecycle event
//! pipeline with pluggable sinks:
//!
//! 1. Bounded in-memory ring buffer + optional append-only JSONL file (`cdr.jsonl_path`)
//! 2. Optional NATS publish (`{cdr.nats_subject_prefix}.{kind}`) in cluster mode
//! 3. Optional SQLite/PostgreSQL `submit_log` persistence via [`smsg_store::CdrStore`]
//!
//! When `cdr.enabled = false` (the default), no background tasks or channels are allocated
//! and [`CdrPipeline::emit`] is a single boolean no-op.

use crate::config::CdrConfig;
use crate::privacy::redact_content;
use chrono::{DateTime, Utc};
use compact_str::CompactString;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use smsg_core::CustomTlv;
use smsg_store::{AnyCdrStore, CdrBatchOp, CdrStore, SubmitLogStatusUpdate, SubmitLogUpsert};
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tracing::{debug, warn};
use uuid::Uuid;

/// Maximum number of recent [`CdrEvent`] records retained in memory.
pub const CDR_RING_CAPACITY: usize = 1_000;

/// Bounded MPSC capacity for decoupling hot ingress/egress paths from CDR sinks.
pub const CDR_CHANNEL_CAPACITY: usize = 32_768;

/// Maximum CDR events coalesced into a single JSONL write + SQL transaction batch.
pub const CDR_BATCH_SIZE: usize = 256;

/// Minimum interval (seconds) between repeated CDR drop warnings to avoid log storms.
const CDR_DROP_WARN_INTERVAL_SECS: u64 = 10;

/// Lifecycle event kind emitted by the SMS gateway engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CdrEventKind {
    Submitted,
    Acked,
    DlrUpdated,
    DeadLettered,
    MoReceived,
}

impl CdrEventKind {
    /// Subject suffix appended to `cdr.nats_subject_prefix`.
    #[inline]
    pub const fn as_subject_suffix(self) -> &'static str {
        match self {
            Self::Submitted => "submitted",
            Self::Acked => "acked",
            Self::DlrUpdated => "dlr_updated",
            Self::DeadLettered => "dead_lettered",
            Self::MoReceived => "mo_received",
        }
    }
}

/// Structured message lifecycle event streamed to CDR sinks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CdrEvent {
    pub kind: CdrEventKind,
    pub ts: DateTime<Utc>,
    pub msg_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_msgid: Option<CompactString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_ref: Option<CompactString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<CompactString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gid: Option<CompactString>,
    pub source_connector: CompactString,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routed_cid: Option<CompactString>,
    pub source_addr: CompactString,
    pub destination_addr: CompactString,
    pub parts: u8,
    pub unit_rate_micros: i64,
    pub total_charge_micros: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short_message: Option<String>,
    pub status: CompactString,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<CompactString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dlr_err: Option<CompactString>,
    pub trials: u32,
    #[serde(default)]
    pub tags: Vec<CompactString>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_tlvs: Vec<CustomTlv>,
}

/// Formats a numeric SMPP command status code as fixed-width lowercase hex (`0x00000000`).
#[inline]
pub fn format_status_code(code: u32) -> CompactString {
    CompactString::from(format!("0x{code:08x}"))
}

enum CdrCommand {
    Event(Box<CdrEvent>),
    Flush(oneshot::Sender<()>),
}

/// Non-blocking, opt-in CDR pipeline dispatching lifecycle events to ring buffer,
/// optional JSONL file, optional NATS subject, and optional SQLite/PostgreSQL `CdrStore`.
pub struct CdrPipeline {
    enabled: bool,
    log_body: bool,
    retention_days: u32,
    ring: Arc<Mutex<VecDeque<CdrEvent>>>,
    store: Option<Arc<AnyCdrStore>>,
    tx: Option<mpsc::Sender<CdrCommand>>,
    dropped: Arc<AtomicU64>,
    last_drop_warn_secs: Arc<AtomicU64>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl CdrPipeline {
    /// Creates a completely disabled CDR pipeline with zero background tasks or allocations.
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            log_body: false,
            retention_days: 0,
            ring: Arc::new(Mutex::new(VecDeque::new())),
            store: None,
            tx: None,
            dropped: Arc::new(AtomicU64::new(0)),
            last_drop_warn_secs: Arc::new(AtomicU64::new(0)),
            worker: Mutex::new(None),
        }
    }

    /// Creates a [`CdrPipeline`] from runtime [`CdrConfig`] and optional storage/NATS sinks.
    pub fn new(
        config: CdrConfig,
        store: Option<Arc<AnyCdrStore>>,
        nats: Option<async_nats::Client>,
    ) -> Self {
        if !config.enabled {
            return Self::disabled();
        }

        let effective_store = if config.store_enabled { store } else { None };
        let file = config.jsonl_path.as_deref().and_then(open_jsonl_file);
        let nats_prefix = {
            let trimmed = config.nats_subject_prefix.trim().trim_end_matches('.');
            if trimmed.is_empty() {
                "smsg.cdr".to_owned()
            } else {
                trimmed.to_owned()
            }
        };

        let ring = Arc::new(Mutex::new(VecDeque::with_capacity(CDR_RING_CAPACITY)));
        let dropped = Arc::new(AtomicU64::new(0));
        let (tx, rx) = mpsc::channel::<CdrCommand>(CDR_CHANNEL_CAPACITY);

        let worker_ring = Arc::clone(&ring);
        let worker_store = effective_store.clone();
        let handle = tokio::runtime::Handle::try_current().ok().map(|rt| {
            rt.spawn(run_cdr_worker(
                rx,
                worker_ring,
                file,
                worker_store,
                nats,
                nats_prefix,
            ))
        });

        if handle.is_none() {
            warn!("CDR enabled outside a Tokio runtime; background sink worker not spawned");
        }

        Self {
            enabled: true,
            log_body: config.log_body,
            retention_days: config.retention_days,
            ring,
            store: effective_store,
            tx: Some(tx),
            dropped,
            last_drop_warn_secs: Arc::new(AtomicU64::new(0)),
            worker: Mutex::new(handle),
        }
    }

    /// Returns `true` when CDR event emission is active.
    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Returns `true` when the persistent `submit_log` store is enabled and attached.
    #[inline]
    pub fn store_enabled(&self) -> bool {
        self.enabled && self.store.is_some()
    }

    /// Returns the attached persistent [`AnyCdrStore`], if enabled.
    #[inline]
    pub fn store(&self) -> Option<&Arc<AnyCdrStore>> {
        self.store.as_ref()
    }

    /// Configured retention window in days (`0` disables automatic pruning).
    #[inline]
    pub fn retention_days(&self) -> u32 {
        self.retention_days
    }

    /// Formats `short_message` respecting both `cdr.log_body` and `log_privacy`.
    ///
    /// - When `cdr.log_body = false`: returns `None`.
    /// - When `cdr.log_body = true` and `log_privacy = true`: returns `Some("** <N> byte content **")`.
    /// - When `cdr.log_body = true` and `log_privacy = false`: returns lossy UTF-8 string.
    #[inline]
    pub fn format_short_message(&self, bytes: &[u8], log_privacy: bool) -> Option<String> {
        if !self.log_body {
            return None;
        }
        Some(redact_content(bytes, log_privacy))
    }

    /// Non-blocking submission of a [`CdrEvent`] to the background sink worker.
    ///
    /// Never blocks or awaits on the SMS hot path; if the bounded queue is full, increments
    /// [`Self::dropped_count`] and drops the event.
    #[inline]
    pub fn emit(&self, event: CdrEvent) {
        if !self.enabled {
            return;
        }
        let Some(ref tx) = self.tx else {
            return;
        };
        if tx.try_send(CdrCommand::Event(Box::new(event))).is_err() {
            let count = self.dropped.fetch_add(1, Ordering::Relaxed) + 1;
            let now_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            let prev = self.last_drop_warn_secs.load(Ordering::Relaxed);
            if count == 1
                || (now_secs.saturating_sub(prev) >= CDR_DROP_WARN_INTERVAL_SECS
                    && self
                        .last_drop_warn_secs
                        .compare_exchange(prev, now_secs, Ordering::Relaxed, Ordering::Relaxed)
                        .is_ok())
            {
                warn!(
                    dropped = count,
                    "CDR channel full or closed; dropping event"
                );
            }
        }
    }

    /// Number of events dropped due to channel backpressure.
    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Returns up to `limit.clamp(1, CDR_RING_CAPACITY)` most recent CDR events, newest-first.
    pub fn recent(&self, limit: usize) -> Vec<CdrEvent> {
        let cap = limit.clamp(1, CDR_RING_CAPACITY);
        let ring = self.ring.lock();
        ring.iter().rev().take(cap).cloned().collect()
    }

    /// Waits until all previously emitted events have been processed by every configured sink.
    pub async fn flush(&self) {
        let Some(ref tx) = self.tx else {
            return;
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        if tx.send(CdrCommand::Flush(reply_tx)).await.is_ok() {
            let _ = reply_rx.await;
        }
    }

    /// Flushes all pending CDR events before shutdown.
    pub async fn shutdown(&self) {
        self.flush().await;
    }
}

impl Drop for CdrPipeline {
    fn drop(&mut self) {
        if let Some(handle) = self.worker.lock().take() {
            handle.abort();
        }
    }
}

fn open_jsonl_file(path: &Path) -> Option<File> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && let Err(err) = std::fs::create_dir_all(parent)
    {
        warn!(
            path = %path.display(),
            error = %err,
            "failed to create parent directories for CDR JSONL file; degrading to memory/other sinks"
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
                "failed to open CDR JSONL file; degrading to memory/other sinks"
            );
            None
        }
    }
}

async fn run_cdr_worker(
    mut rx: mpsc::Receiver<CdrCommand>,
    ring: Arc<Mutex<VecDeque<CdrEvent>>>,
    mut file: Option<File>,
    store: Option<Arc<AnyCdrStore>>,
    nats: Option<async_nats::Client>,
    nats_prefix: String,
) {
    let mut cmds = Vec::with_capacity(CDR_BATCH_SIZE);
    let mut events = Vec::with_capacity(CDR_BATCH_SIZE);
    let mut flushes = Vec::new();
    let mut store_ops = Vec::with_capacity(CDR_BATCH_SIZE);
    let mut jsonl_buf = Vec::new();

    loop {
        cmds.clear();
        let n = rx.recv_many(&mut cmds, CDR_BATCH_SIZE).await;
        if n == 0 {
            break;
        }

        events.clear();
        flushes.clear();
        for cmd in cmds.drain(..) {
            match cmd {
                CdrCommand::Event(event) => events.push(*event),
                CdrCommand::Flush(reply) => flushes.push(reply),
            }
        }

        if !events.is_empty() {
            process_cdr_batch(
                &mut events,
                &mut store_ops,
                &mut jsonl_buf,
                &ring,
                file.as_mut(),
                store.as_ref(),
                nats.as_ref(),
                &nats_prefix,
            )
            .await;
        }

        if !flushes.is_empty() {
            if let Some(ref mut f) = file {
                let _ = f.flush();
            }
            for reply in flushes.drain(..) {
                let _ = reply.send(());
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn process_cdr_batch(
    events: &mut Vec<CdrEvent>,
    store_ops: &mut Vec<CdrBatchOp>,
    jsonl_buf: &mut Vec<u8>,
    ring: &Arc<Mutex<VecDeque<CdrEvent>>>,
    file: Option<&mut File>,
    store: Option<&Arc<AnyCdrStore>>,
    nats: Option<&async_nats::Client>,
    nats_prefix: &str,
) {
    jsonl_buf.clear();
    store_ops.clear();

    for event in events.iter() {
        debug!(
            target: "smsg_cdr",
            kind = event.kind.as_subject_suffix(),
            msg_id = %event.msg_id,
            server_msgid = ?event.server_msgid,
            client_ref = ?event.client_ref,
            uid = ?event.uid,
            gid = ?event.gid,
            source_connector = %event.source_connector,
            routed_cid = ?event.routed_cid,
            status = %event.status,
            status_code = ?event.status_code,
            trials = event.trials,
            "cdr"
        );

        if file.is_some() || nats.is_some() {
            match serde_json::to_string(event) {
                Ok(json_str) => {
                    if file.is_some() {
                        jsonl_buf.extend_from_slice(json_str.as_bytes());
                        jsonl_buf.push(b'\n');
                    }
                    if let Some(nats_client) = nats {
                        let subject = format!("{nats_prefix}.{}", event.kind.as_subject_suffix());
                        if let Err(err) =
                            nats_client.publish(subject.clone(), json_str.into()).await
                        {
                            warn!(subject = %subject, error = %err, "failed to publish CDR event to NATS");
                        }
                    }
                }
                Err(err) => {
                    warn!(error = %err, "failed to serialize CDR event to JSON");
                }
            }
        }

        if store.is_some()
            && let Some(op) = event_to_batch_op(event)
        {
            store_ops.push(op);
        }
    }

    if let Some(f) = file
        && !jsonl_buf.is_empty()
        && let Err(err) = f.write_all(jsonl_buf).and_then(|()| f.flush())
    {
        warn!(error = %err, "failed to append CDR batch to JSONL file");
    }

    if let Some(cdr_store) = store
        && !store_ops.is_empty()
        && let Err(err) = cdr_store.apply_cdr_batch(store_ops).await
    {
        warn!(
            batch_len = store_ops.len(),
            error = %err,
            "CdrStore::apply_cdr_batch failed"
        );
    }

    let mut guard = ring.lock();
    for event in events.drain(..) {
        while guard.len() >= CDR_RING_CAPACITY {
            guard.pop_front();
        }
        guard.push_back(event);
    }
}

fn event_to_upsert(event: &CdrEvent, increment_trials: bool) -> SubmitLogUpsert {
    SubmitLogUpsert {
        msg_id: event.msg_id,
        server_msgid: event.server_msgid.clone(),
        client_ref: event.client_ref.clone(),
        uid: event.uid.clone(),
        gid: event.gid.clone(),
        source_connector: event.source_connector.clone(),
        routed_cid: event.routed_cid.clone(),
        source_addr: event.source_addr.clone(),
        destination_addr: event.destination_addr.clone(),
        parts: event.parts,
        unit_rate_micros: event.unit_rate_micros,
        total_charge_micros: event.total_charge_micros,
        short_message: event.short_message.clone(),
        status: event.status.clone(),
        status_code: event.status_code.clone(),
        dlr_err: event.dlr_err.clone(),
        trials: event.trials,
        increment_trials,
        tags: event.tags.clone(),
        ts: event.ts,
    }
}

fn event_to_batch_op(event: &CdrEvent) -> Option<CdrBatchOp> {
    match event.kind {
        CdrEventKind::Submitted => Some(CdrBatchOp::Upsert(event_to_upsert(event, false))),
        CdrEventKind::Acked => Some(CdrBatchOp::Upsert(event_to_upsert(event, true))),
        CdrEventKind::DlrUpdated => Some(CdrBatchOp::UpdateStatus(SubmitLogStatusUpdate {
            msg_id: event.msg_id,
            server_msgid: event.server_msgid.clone(),
            status: event.status.clone(),
            status_code: event.status_code.clone(),
            dlr_err: event.dlr_err.clone(),
            trials: None,
            ts: event.ts,
        })),
        CdrEventKind::DeadLettered => Some(CdrBatchOp::UpdateOrUpsert {
            update: SubmitLogStatusUpdate {
                msg_id: event.msg_id,
                server_msgid: event.server_msgid.clone(),
                status: event.status.clone(),
                status_code: event.status_code.clone(),
                dlr_err: event.dlr_err.clone(),
                trials: Some(event.trials),
                ts: event.ts,
            },
            fallback: event_to_upsert(event, false),
        }),
        CdrEventKind::MoReceived => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use smsg_store::{StandaloneCdrStore, open_sqlite_pool};
    use tempfile::TempDir;

    fn sample_event(kind: CdrEventKind, msg_id: Uuid, status: &str) -> CdrEvent {
        CdrEvent {
            kind,
            ts: Utc::now(),
            msg_id,
            server_msgid: (kind != CdrEventKind::Submitted).then(|| CompactString::new("SM-1")),
            client_ref: Some(CompactString::new("camp-42")),
            uid: Some(CompactString::new("u1")),
            gid: Some(CompactString::new("g1")),
            source_connector: CompactString::new("v2"),
            routed_cid: Some(CompactString::new("smsc1")),
            source_addr: CompactString::new("ACME"),
            destination_addr: CompactString::new("628123456789"),
            parts: 1,
            unit_rate_micros: 15_000,
            total_charge_micros: 15_000,
            short_message: Some("** 5 byte content **".to_owned()),
            status: CompactString::new(status),
            status_code: (kind == CdrEventKind::Acked).then(|| format_status_code(0)),
            dlr_err: (kind == CdrEventKind::DlrUpdated).then(|| CompactString::new("000")),
            trials: u32::from(kind == CdrEventKind::Acked),
            tags: vec![CompactString::new("otp")],
            custom_tlvs: Vec::new(),
        }
    }

    #[test]
    fn disabled_pipeline_is_noop() {
        let pipe = CdrPipeline::disabled();
        assert!(!pipe.is_enabled());
        assert!(!pipe.store_enabled());
        pipe.emit(sample_event(
            CdrEventKind::Submitted,
            Uuid::now_v7(),
            "SUBMITTED",
        ));
        assert!(pipe.recent(10).is_empty());
    }

    #[tokio::test]
    async fn jsonl_ring_and_sqlite_store_pipeline_end_to_end() {
        let dir = TempDir::new().expect("tempdir");
        let jsonl_path = dir.path().join("nested").join("cdr.jsonl");
        let pool = open_sqlite_pool(dir.path().join("cdr.db"))
            .await
            .expect("sqlite");
        let store = AnyCdrStore::standalone(Arc::new(
            StandaloneCdrStore::from_pool(pool).await.expect("store"),
        ));

        let cfg = CdrConfig {
            enabled: true,
            store_enabled: true,
            jsonl_path: Some(jsonl_path.clone()),
            nats_subject_prefix: "smsg.cdr".to_owned(),
            retention_days: 30,
            log_body: true,
        };
        let pipe = CdrPipeline::new(cfg, Some(store.clone()), None);
        assert!(pipe.is_enabled());
        assert!(pipe.store_enabled());
        assert_eq!(
            pipe.format_short_message(b"OTP 99", true).as_deref(),
            Some("** 6 byte content **")
        );
        assert_eq!(
            pipe.format_short_message(b"OTP 99", false).as_deref(),
            Some("OTP 99")
        );

        let id = Uuid::now_v7();
        pipe.emit(sample_event(CdrEventKind::Submitted, id, "SUBMITTED"));
        pipe.emit(sample_event(CdrEventKind::Acked, id, "ESME_ROK"));
        pipe.emit(sample_event(CdrEventKind::DlrUpdated, id, "DELIVRD"));
        pipe.emit(sample_event(
            CdrEventKind::MoReceived,
            Uuid::now_v7(),
            "MO_RECEIVED",
        ));
        pipe.flush().await;

        // Ring buffer has all 4 events newest-first.
        let recent = pipe.recent(10);
        assert_eq!(recent.len(), 4);
        assert_eq!(recent[0].kind, CdrEventKind::MoReceived);
        assert_eq!(recent[1].kind, CdrEventKind::DlrUpdated);
        assert_eq!(recent[2].kind, CdrEventKind::Acked);
        assert_eq!(recent[3].kind, CdrEventKind::Submitted);

        // JSONL file has all 4 valid JSON lines.
        let raw = std::fs::read_to_string(&jsonl_path).expect("read jsonl");
        let lines: Vec<&str> = raw.lines().collect();
        assert_eq!(lines.len(), 4);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&jsonl_path)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                mode, 0o600,
                "CDR JSONL file must be created with 0600 perms"
            );
        }
        let parsed: CdrEvent = serde_json::from_str(lines[1]).expect("parse acked line");
        assert_eq!(parsed.kind, CdrEventKind::Acked);
        assert_eq!(parsed.status_code.as_deref(), Some("0x00000000"));
        assert_eq!(parsed.client_ref.as_deref(), Some("camp-42"));

        // SQLite submit_log has the MT lifecycle row updated to DELIVRD (and excludes MO).
        let row = store
            .get_submit_log(id)
            .await
            .expect("get")
            .expect("present");
        assert_eq!(row.status, "DELIVRD");
        assert_eq!(row.trials, 1);
        assert_eq!(row.server_msgid.as_deref(), Some("SM-1"));
        assert_eq!(row.dlr_err.as_deref(), Some("000"));
        assert_eq!(row.short_message.as_deref(), Some("** 5 byte content **"));
    }

    #[tokio::test]
    async fn log_body_false_omits_short_message() {
        let cfg = CdrConfig {
            enabled: true,
            log_body: false,
            ..Default::default()
        };
        let pipe = CdrPipeline::new(cfg, None, None);
        assert_eq!(pipe.format_short_message(b"secret", false), None);
        assert_eq!(pipe.format_short_message(b"secret", true), None);
    }
}
