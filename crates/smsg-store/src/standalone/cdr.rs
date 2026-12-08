use crate::error::{StoreError, StoreResult};
use crate::traits::{
    CdrAnalyticsFilter, CdrAnalyticsSummary, CdrBatchOp, CdrStore, DailyCdrStats, SubmitLogEntry,
    SubmitLogPage, SubmitLogQuery, SubmitLogStatusUpdate, SubmitLogUpsert,
};
use chrono::{DateTime, SecondsFormat, Utc};
use compact_str::CompactString;
use sqlx::{Executor, QueryBuilder, Row, Sqlite, SqlitePool};
use uuid::Uuid;

const CDR_SCHEMA_STATEMENTS: &[&str] = &[
    r#"CREATE TABLE IF NOT EXISTS submit_log (
        msg_id TEXT PRIMARY KEY NOT NULL,
        server_msgid TEXT,
        client_ref TEXT,
        uid TEXT,
        gid TEXT,
        source_connector TEXT NOT NULL,
        routed_cid TEXT,
        source_addr TEXT NOT NULL,
        destination_addr TEXT NOT NULL,
        parts INTEGER NOT NULL DEFAULT 1,
        unit_rate_micros INTEGER NOT NULL DEFAULT 0,
        total_charge_micros INTEGER NOT NULL DEFAULT 0,
        short_message TEXT,
        status TEXT NOT NULL,
        status_code TEXT,
        dlr_err TEXT,
        trials INTEGER NOT NULL DEFAULT 0,
        tags_json TEXT NOT NULL DEFAULT '[]',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )"#,
    r#"CREATE INDEX IF NOT EXISTS idx_submit_log_created_at ON submit_log(created_at DESC)"#,
    r#"CREATE INDEX IF NOT EXISTS idx_submit_log_uid_created ON submit_log(uid, created_at DESC)"#,
    r#"CREATE INDEX IF NOT EXISTS idx_submit_log_gid_created ON submit_log(gid, created_at DESC)"#,
    r#"CREATE INDEX IF NOT EXISTS idx_submit_log_cid_created ON submit_log(routed_cid, created_at DESC)"#,
    r#"CREATE INDEX IF NOT EXISTS idx_submit_log_status ON submit_log(status)"#,
    r#"CREATE INDEX IF NOT EXISTS idx_submit_log_client_ref ON submit_log(client_ref)"#,
    r#"CREATE INDEX IF NOT EXISTS idx_submit_log_dest ON submit_log(destination_addr)"#,
    r#"CREATE INDEX IF NOT EXISTS idx_submit_log_server_msgid ON submit_log(server_msgid)"#,
];

/// Ensures the SQLite `submit_log` table and indexes exist.
pub async fn init_cdr_schema(pool: &SqlitePool) -> StoreResult<()> {
    for stmt in CDR_SCHEMA_STATEMENTS {
        sqlx::query(stmt).execute(pool).await?;
    }
    Ok(())
}

/// SQLite-backed [`CdrStore`] persisting MT lifecycle logs and serving analytics queries.
#[derive(Debug, Clone)]
pub struct StandaloneCdrStore {
    pool: SqlitePool,
}

impl StandaloneCdrStore {
    /// Initializes the `submit_log` schema on an existing SQLite pool.
    pub async fn from_pool(pool: SqlitePool) -> StoreResult<Self> {
        init_cdr_schema(&pool).await?;
        Ok(Self { pool })
    }

    /// Returns a reference to the underlying SQLite pool.
    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }
}

fn format_ts(ts: DateTime<Utc>) -> String {
    ts.to_rfc3339_opts(SecondsFormat::Micros, true)
}

fn parse_ts(raw: &str) -> StoreResult<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|e| StoreError::Codec(format!("invalid RFC3339 timestamp '{raw}': {e}")))
}

fn decode_row(row: &sqlx::sqlite::SqliteRow) -> StoreResult<SubmitLogEntry> {
    let msg_id_str: String = row.try_get("msg_id")?;
    let msg_id = Uuid::parse_str(&msg_id_str)
        .map_err(|e| StoreError::Codec(format!("invalid msg_id UUID '{msg_id_str}': {e}")))?;
    let server_msgid: Option<String> = row.try_get("server_msgid")?;
    let client_ref: Option<String> = row.try_get("client_ref")?;
    let uid: Option<String> = row.try_get("uid")?;
    let gid: Option<String> = row.try_get("gid")?;
    let source_connector: String = row.try_get("source_connector")?;
    let routed_cid: Option<String> = row.try_get("routed_cid")?;
    let source_addr: String = row.try_get("source_addr")?;
    let destination_addr: String = row.try_get("destination_addr")?;
    let parts: i64 = row.try_get("parts")?;
    let unit_rate_micros: i64 = row.try_get("unit_rate_micros")?;
    let total_charge_micros: i64 = row.try_get("total_charge_micros")?;
    let short_message: Option<String> = row.try_get("short_message")?;
    let status: String = row.try_get("status")?;
    let status_code: Option<String> = row.try_get("status_code")?;
    let dlr_err: Option<String> = row.try_get("dlr_err")?;
    let trials: i64 = row.try_get("trials")?;
    let tags_json: String = row.try_get("tags_json")?;
    let tags: Vec<CompactString> = serde_json::from_str(&tags_json).unwrap_or_default();
    let created_at_str: String = row.try_get("created_at")?;
    let updated_at_str: String = row.try_get("updated_at")?;

    Ok(SubmitLogEntry {
        msg_id,
        server_msgid: server_msgid.map(CompactString::from),
        client_ref: client_ref.map(CompactString::from),
        uid: uid.map(CompactString::from),
        gid: gid.map(CompactString::from),
        source_connector: CompactString::from(source_connector),
        routed_cid: routed_cid.map(CompactString::from),
        source_addr: CompactString::from(source_addr),
        destination_addr: CompactString::from(destination_addr),
        parts: u8::try_from(parts).unwrap_or(1),
        unit_rate_micros,
        total_charge_micros,
        short_message,
        status: CompactString::from(status),
        status_code: status_code.map(CompactString::from),
        dlr_err: dlr_err.map(CompactString::from),
        trials: u32::try_from(trials.max(0)).unwrap_or(0),
        tags,
        created_at: parse_ts(&created_at_str)?,
        updated_at: parse_ts(&updated_at_str)?,
    })
}

fn push_query_filters<'a>(qb: &mut QueryBuilder<'a, Sqlite>, q: &'a SubmitLogQuery) {
    let mut has_where = false;
    let mut push_cond = |qb: &mut QueryBuilder<'a, Sqlite>| {
        if has_where {
            qb.push(" AND ");
        } else {
            qb.push(" WHERE ");
            has_where = true;
        }
    };

    if let Some(ref uid) = q.uid {
        push_cond(qb);
        qb.push("uid = ").push_bind(uid.as_str());
    }
    if let Some(ref gid) = q.gid {
        push_cond(qb);
        qb.push("gid = ").push_bind(gid.as_str());
    }
    if let Some(ref cid) = q.cid {
        push_cond(qb);
        qb.push("routed_cid = ").push_bind(cid.as_str());
    }
    if let Some(ref status) = q.status {
        push_cond(qb);
        qb.push("UPPER(status) = UPPER(")
            .push_bind(status.as_str())
            .push(")");
    }
    if let Some(ref dest) = q.destination_addr {
        push_cond(qb);
        qb.push("destination_addr = ").push_bind(dest.as_str());
    }
    if let Some(ref client_ref) = q.client_ref {
        push_cond(qb);
        qb.push("client_ref = ").push_bind(client_ref.as_str());
    }
    if let Some(from) = q.from {
        push_cond(qb);
        qb.push("created_at >= ").push_bind(format_ts(from));
    }
    if let Some(to) = q.to {
        push_cond(qb);
        qb.push("created_at <= ").push_bind(format_ts(to));
    }
}

fn push_analytics_filters<'a>(qb: &mut QueryBuilder<'a, Sqlite>, f: &'a CdrAnalyticsFilter) {
    let mut has_where = false;
    let mut push_cond = |qb: &mut QueryBuilder<'a, Sqlite>| {
        if has_where {
            qb.push(" AND ");
        } else {
            qb.push(" WHERE ");
            has_where = true;
        }
    };

    if let Some(ref gid) = f.gid {
        push_cond(qb);
        qb.push("gid = ").push_bind(gid.as_str());
    }
    if let Some(ref uid) = f.uid {
        push_cond(qb);
        qb.push("uid = ").push_bind(uid.as_str());
    }
    if let Some(ref client_ref) = f.client_ref {
        push_cond(qb);
        qb.push("client_ref = ").push_bind(client_ref.as_str());
    }
    if let Some(from) = f.from {
        push_cond(qb);
        qb.push("created_at >= ").push_bind(format_ts(from));
    }
    if let Some(to) = f.to {
        push_cond(qb);
        qb.push("created_at <= ").push_bind(format_ts(to));
    }
}

async fn exec_upsert_submit_log<'e, E>(executor: E, entry: &SubmitLogUpsert) -> StoreResult<()>
where
    E: Executor<'e, Database = Sqlite>,
{
    let tags_json =
        serde_json::to_string(&entry.tags).map_err(|e| StoreError::Codec(e.to_string()))?;
    let ts_str = format_ts(entry.ts);
    let initial_trials = if entry.increment_trials {
        i64::from(entry.trials.max(1))
    } else {
        i64::from(entry.trials)
    };

    let sql = if entry.increment_trials {
        r#"INSERT INTO submit_log (
                msg_id, server_msgid, client_ref, uid, gid, source_connector, routed_cid,
                source_addr, destination_addr, parts, unit_rate_micros, total_charge_micros,
                short_message, status, status_code, dlr_err, trials, tags_json, created_at, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20)
            ON CONFLICT(msg_id) DO UPDATE SET
                server_msgid = COALESCE(excluded.server_msgid, submit_log.server_msgid),
                client_ref = COALESCE(submit_log.client_ref, excluded.client_ref),
                uid = COALESCE(submit_log.uid, excluded.uid),
                gid = COALESCE(submit_log.gid, excluded.gid),
                routed_cid = COALESCE(excluded.routed_cid, submit_log.routed_cid),
                short_message = COALESCE(submit_log.short_message, excluded.short_message),
                status = CASE
                    WHEN UPPER(submit_log.status) IN ('DELIVRD', 'UNDELIV', 'EXPIRED', 'REJECTD', 'DELETED', 'DEAD_LETTER')
                    THEN submit_log.status
                    ELSE excluded.status
                END,
                status_code = COALESCE(excluded.status_code, submit_log.status_code),
                dlr_err = COALESCE(excluded.dlr_err, submit_log.dlr_err),
                trials = MAX(submit_log.trials + 1, excluded.trials),
                updated_at = MAX(submit_log.updated_at, excluded.updated_at)"#
    } else {
        r#"INSERT INTO submit_log (
                msg_id, server_msgid, client_ref, uid, gid, source_connector, routed_cid,
                source_addr, destination_addr, parts, unit_rate_micros, total_charge_micros,
                short_message, status, status_code, dlr_err, trials, tags_json, created_at, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20)
            ON CONFLICT(msg_id) DO UPDATE SET
                server_msgid = COALESCE(submit_log.server_msgid, excluded.server_msgid),
                client_ref = COALESCE(submit_log.client_ref, excluded.client_ref),
                uid = COALESCE(submit_log.uid, excluded.uid),
                gid = COALESCE(submit_log.gid, excluded.gid),
                source_connector = CASE WHEN submit_log.source_connector = '' THEN excluded.source_connector ELSE submit_log.source_connector END,
                routed_cid = COALESCE(submit_log.routed_cid, excluded.routed_cid),
                unit_rate_micros = CASE WHEN submit_log.unit_rate_micros = 0 THEN excluded.unit_rate_micros ELSE submit_log.unit_rate_micros END,
                total_charge_micros = CASE WHEN submit_log.total_charge_micros = 0 THEN excluded.total_charge_micros ELSE submit_log.total_charge_micros END,
                short_message = COALESCE(submit_log.short_message, excluded.short_message),
                dlr_err = COALESCE(submit_log.dlr_err, excluded.dlr_err),
                trials = MAX(submit_log.trials, excluded.trials),
                tags_json = CASE WHEN submit_log.tags_json = '[]' THEN excluded.tags_json ELSE submit_log.tags_json END,
                updated_at = MAX(submit_log.updated_at, excluded.updated_at)"#
    };

    sqlx::query(sql)
        .bind(entry.msg_id.to_string())
        .bind(entry.server_msgid.as_deref())
        .bind(entry.client_ref.as_deref())
        .bind(entry.uid.as_deref())
        .bind(entry.gid.as_deref())
        .bind(entry.source_connector.as_str())
        .bind(entry.routed_cid.as_deref())
        .bind(entry.source_addr.as_str())
        .bind(entry.destination_addr.as_str())
        .bind(i64::from(entry.parts.max(1)))
        .bind(entry.unit_rate_micros)
        .bind(entry.total_charge_micros)
        .bind(entry.short_message.as_deref())
        .bind(entry.status.as_str())
        .bind(entry.status_code.as_deref())
        .bind(entry.dlr_err.as_deref())
        .bind(initial_trials)
        .bind(tags_json)
        .bind(&ts_str)
        .bind(&ts_str)
        .execute(executor)
        .await?;

    Ok(())
}

async fn exec_update_submit_status<'e, E>(
    executor: E,
    update: &SubmitLogStatusUpdate,
) -> StoreResult<bool>
where
    E: Executor<'e, Database = Sqlite>,
{
    let ts_str = format_ts(update.ts);
    let trials_opt = update.trials.map(i64::from);
    let res = sqlx::query(
        r#"UPDATE submit_log
               SET status = ?1,
                   server_msgid = COALESCE(?2, server_msgid),
                   status_code = COALESCE(?3, status_code),
                   dlr_err = COALESCE(?4, dlr_err),
                   trials = CASE WHEN ?5 IS NOT NULL THEN MAX(trials, ?5) ELSE trials END,
                   updated_at = MAX(updated_at, ?6)
               WHERE msg_id = ?7"#,
    )
    .bind(update.status.as_str())
    .bind(update.server_msgid.as_deref())
    .bind(update.status_code.as_deref())
    .bind(update.dlr_err.as_deref())
    .bind(trials_opt)
    .bind(&ts_str)
    .bind(update.msg_id.to_string())
    .execute(executor)
    .await?;

    Ok(res.rows_affected() > 0)
}

impl CdrStore for StandaloneCdrStore {
    async fn upsert_submit_log(&self, entry: &SubmitLogUpsert) -> StoreResult<()> {
        exec_upsert_submit_log(&self.pool, entry).await
    }

    async fn update_submit_status(&self, update: &SubmitLogStatusUpdate) -> StoreResult<bool> {
        exec_update_submit_status(&self.pool, update).await
    }

    async fn apply_cdr_batch(&self, ops: &[CdrBatchOp]) -> StoreResult<()> {
        if ops.is_empty() {
            return Ok(());
        }
        let mut tx = self.pool.begin().await?;
        for op in ops {
            match op {
                CdrBatchOp::Upsert(entry) => {
                    exec_upsert_submit_log(&mut *tx, entry).await?;
                }
                CdrBatchOp::UpdateStatus(update) => {
                    let _ = exec_update_submit_status(&mut *tx, update).await?;
                }
                CdrBatchOp::UpdateOrUpsert { update, fallback } => {
                    if !exec_update_submit_status(&mut *tx, update).await? {
                        exec_upsert_submit_log(&mut *tx, fallback).await?;
                    }
                }
            }
        }
        tx.commit().await?;
        Ok(())
    }

    async fn get_submit_log(&self, msg_id: Uuid) -> StoreResult<Option<SubmitLogEntry>> {
        let row = sqlx::query(
            r#"SELECT msg_id, server_msgid, client_ref, uid, gid, source_connector, routed_cid,
                      source_addr, destination_addr, parts, unit_rate_micros, total_charge_micros,
                      short_message, status, status_code, dlr_err, trials, tags_json, created_at, updated_at
               FROM submit_log
               WHERE msg_id = ?1"#,
        )
        .bind(msg_id.to_string())
        .fetch_optional(&self.pool)
        .await?;

        row.as_ref().map(decode_row).transpose()
    }

    async fn query_submit_logs(&self, query: &SubmitLogQuery) -> StoreResult<SubmitLogPage> {
        let limit = if query.limit == 0 {
            50
        } else {
            query.limit.min(500)
        };
        let offset = query.offset;

        let mut count_qb: QueryBuilder<'_, Sqlite> =
            QueryBuilder::new("SELECT COUNT(*) AS cnt FROM submit_log");
        push_query_filters(&mut count_qb, query);
        let count_row = count_qb.build().fetch_one(&self.pool).await?;
        let total: i64 = count_row.try_get("cnt")?;

        let mut data_qb: QueryBuilder<'_, Sqlite> = QueryBuilder::new(
            "SELECT msg_id, server_msgid, client_ref, uid, gid, source_connector, routed_cid, \
                    source_addr, destination_addr, parts, unit_rate_micros, total_charge_micros, \
                    short_message, status, status_code, dlr_err, trials, tags_json, created_at, updated_at \
             FROM submit_log",
        );
        push_query_filters(&mut data_qb, query);
        data_qb
            .push(" ORDER BY created_at DESC, msg_id DESC LIMIT ")
            .push_bind(limit as i64)
            .push(" OFFSET ")
            .push_bind(offset as i64);

        let rows = data_qb.build().fetch_all(&self.pool).await?;
        let mut items = Vec::with_capacity(rows.len());
        for row in &rows {
            items.push(decode_row(row)?);
        }

        Ok(SubmitLogPage {
            total: total.max(0) as u64,
            limit,
            offset,
            items,
        })
    }

    async fn analytics_summary(
        &self,
        filter: &CdrAnalyticsFilter,
    ) -> StoreResult<CdrAnalyticsSummary> {
        let mut qb: QueryBuilder<'_, Sqlite> = QueryBuilder::new(
            "SELECT \
                COUNT(*) AS total_messages, \
                COALESCE(SUM(CASE WHEN UPPER(status) = 'DELIVRD' THEN 1 ELSE 0 END), 0) AS delivered, \
                COALESCE(SUM(CASE WHEN UPPER(status) IN ('SUBMITTED', 'ESME_ROK', 'ACCEPTD', 'ENROUTE') THEN 1 ELSE 0 END), 0) AS sent, \
                COALESCE(SUM(CASE WHEN UPPER(status) IN ('UNDELIV', 'EXPIRED', 'REJECTD', 'DELETED', 'UNKNOWN', 'DEAD_LETTER') OR (UPPER(status) LIKE 'ESME_%' AND UPPER(status) != 'ESME_ROK') THEN 1 ELSE 0 END), 0) AS failed, \
                COALESCE(SUM(total_charge_micros), 0) AS total_charge_micros \
             FROM submit_log",
        );
        push_analytics_filters(&mut qb, filter);

        let row = qb.build().fetch_one(&self.pool).await?;
        Ok(CdrAnalyticsSummary {
            total_messages: row.try_get::<i64, _>("total_messages")?.max(0) as u64,
            delivered: row.try_get::<i64, _>("delivered")?.max(0) as u64,
            sent: row.try_get::<i64, _>("sent")?.max(0) as u64,
            failed: row.try_get::<i64, _>("failed")?.max(0) as u64,
            total_charge_micros: row.try_get::<i64, _>("total_charge_micros")?,
        })
    }

    async fn analytics_daily(
        &self,
        filter: &CdrAnalyticsFilter,
    ) -> StoreResult<Vec<DailyCdrStats>> {
        let mut qb: QueryBuilder<'_, Sqlite> = QueryBuilder::new(
            "SELECT \
                substr(created_at, 1, 10) AS day, \
                COUNT(*) AS total_messages, \
                COALESCE(SUM(CASE WHEN UPPER(status) = 'DELIVRD' THEN 1 ELSE 0 END), 0) AS delivered, \
                COALESCE(SUM(CASE WHEN UPPER(status) IN ('SUBMITTED', 'ESME_ROK', 'ACCEPTD', 'ENROUTE') THEN 1 ELSE 0 END), 0) AS sent, \
                COALESCE(SUM(CASE WHEN UPPER(status) IN ('UNDELIV', 'EXPIRED', 'REJECTD', 'DELETED', 'UNKNOWN', 'DEAD_LETTER') OR (UPPER(status) LIKE 'ESME_%' AND UPPER(status) != 'ESME_ROK') THEN 1 ELSE 0 END), 0) AS failed, \
                COALESCE(SUM(total_charge_micros), 0) AS total_charge_micros \
             FROM submit_log",
        );
        push_analytics_filters(&mut qb, filter);
        qb.push(" GROUP BY day ORDER BY day ASC");

        let rows = qb.build().fetch_all(&self.pool).await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(DailyCdrStats {
                date: row.try_get("day")?,
                total_messages: row.try_get::<i64, _>("total_messages")?.max(0) as u64,
                delivered: row.try_get::<i64, _>("delivered")?.max(0) as u64,
                sent: row.try_get::<i64, _>("sent")?.max(0) as u64,
                failed: row.try_get::<i64, _>("failed")?.max(0) as u64,
                total_charge_micros: row.try_get::<i64, _>("total_charge_micros")?,
            });
        }
        Ok(out)
    }

    async fn prune_before(&self, cutoff: DateTime<Utc>) -> StoreResult<u64> {
        let res = sqlx::query("DELETE FROM submit_log WHERE created_at < ?1")
            .bind(format_ts(cutoff))
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected())
    }
}
