use crate::error::{StoreError, StoreResult};
use crate::traits::{
    ConfigStore, FilterRecord, InterceptorDirection, InterceptorRecord, MoRouteRecord,
    MtRouteRecord,
};
use compact_str::CompactString;
use smsg_core::{Cid, Fid, Gid, Group, HttpConnector, PasswordHash, SmppClientConfig, Uid, User};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{Row, SqlitePool};
use std::path::Path;
use std::time::Duration;

const SCHEMA_STATEMENTS: &[&str] = &[
    r#"CREATE TABLE IF NOT EXISTS groups (
        gid TEXT PRIMARY KEY NOT NULL,
        enabled INTEGER NOT NULL
    )"#,
    r#"CREATE TABLE IF NOT EXISTS users (
        uid TEXT PRIMARY KEY NOT NULL,
        gid TEXT NOT NULL,
        username TEXT NOT NULL UNIQUE,
        payload_json TEXT NOT NULL,
        FOREIGN KEY (gid) REFERENCES groups(gid) ON DELETE CASCADE
    )"#,
    r#"CREATE INDEX IF NOT EXISTS idx_users_gid ON users(gid)"#,
    r#"CREATE TABLE IF NOT EXISTS smpp_connectors (
        cid TEXT PRIMARY KEY NOT NULL,
        payload_json TEXT NOT NULL
    )"#,
    r#"CREATE TABLE IF NOT EXISTS http_connectors (
        cid TEXT PRIMARY KEY NOT NULL,
        payload_json TEXT NOT NULL
    )"#,
    r#"CREATE TABLE IF NOT EXISTS filters (
        fid TEXT PRIMARY KEY NOT NULL,
        kind TEXT NOT NULL,
        payload_json TEXT NOT NULL
    )"#,
    r#"CREATE TABLE IF NOT EXISTS mt_routes (
        route_order INTEGER PRIMARY KEY NOT NULL,
        kind TEXT NOT NULL,
        payload_json TEXT NOT NULL
    )"#,
    r#"CREATE TABLE IF NOT EXISTS mo_routes (
        route_order INTEGER PRIMARY KEY NOT NULL,
        kind TEXT NOT NULL,
        payload_json TEXT NOT NULL
    )"#,
    r#"CREATE TABLE IF NOT EXISTS mt_interceptors (
        interceptor_order INTEGER PRIMARY KEY NOT NULL,
        kind TEXT NOT NULL,
        payload_json TEXT NOT NULL
    )"#,
    r#"CREATE TABLE IF NOT EXISTS mo_interceptors (
        interceptor_order INTEGER PRIMARY KEY NOT NULL,
        kind TEXT NOT NULL,
        payload_json TEXT NOT NULL
    )"#,
    r#"CREATE TABLE IF NOT EXISTS user_quotas (
        uid TEXT PRIMARY KEY NOT NULL,
        balance_micros INTEGER,
        sms_count INTEGER,
        early_percent INTEGER,
        http_throughput REAL,
        smpps_throughput REAL,
        wal_seq INTEGER NOT NULL DEFAULT 0,
        lease_seq INTEGER NOT NULL DEFAULT 0
    )"#,
    r#"CREATE TABLE IF NOT EXISTS settled_bills (
        parent_msg_id TEXT NOT NULL,
        part_no INTEGER NOT NULL,
        settled_at INTEGER NOT NULL,
        PRIMARY KEY (parent_msg_id, part_no)
    )"#,
    r#"CREATE INDEX IF NOT EXISTS idx_settled_bills_settled_at ON settled_bills(settled_at)"#,
];

/// Opens a WAL-mode SQLite pool at `path` and ensures the gateway schema exists.
pub async fn open_sqlite_pool(path: impl AsRef<Path>) -> StoreResult<SqlitePool> {
    let opts = SqliteConnectOptions::new()
        .filename(path.as_ref())
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(5));

    let pool = SqlitePoolOptions::new()
        .max_connections(8)
        .connect_with(opts)
        .await?;

    init_schema(&pool).await?;
    Ok(pool)
}

/// Ensures all SQLite tables (config + `user_quotas` + `settled_bills`) exist.
pub async fn init_schema(pool: &SqlitePool) -> StoreResult<()> {
    for stmt in SCHEMA_STATEMENTS {
        sqlx::query(stmt).execute(pool).await?;
    }
    // Migrate pre-existing `user_quotas` tables that predate the `lease_seq` column.
    let cols = sqlx::query("PRAGMA table_info(user_quotas)")
        .fetch_all(pool)
        .await?;
    let has_lease_seq = cols
        .iter()
        .any(|row| row.try_get::<String, _>(1).is_ok_and(|c| c == "lease_seq"));
    if !has_lease_seq {
        sqlx::query("ALTER TABLE user_quotas ADD COLUMN lease_seq INTEGER NOT NULL DEFAULT 0")
            .execute(pool)
            .await?;
    }
    Ok(())
}

/// SQLite-backed `ConfigStore` operating in WAL mode.
#[derive(Debug, Clone)]
pub struct StandaloneConfigStore {
    pool: SqlitePool,
}

impl StandaloneConfigStore {
    pub async fn open(path: impl AsRef<Path>) -> StoreResult<Self> {
        let pool = open_sqlite_pool(path).await?;
        Ok(Self { pool })
    }

    pub async fn from_pool(pool: SqlitePool) -> StoreResult<Self> {
        init_schema(&pool).await?;
        Ok(Self { pool })
    }

    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }
}

fn to_json<T: serde::Serialize>(value: &T) -> StoreResult<String> {
    serde_json::to_string(value).map_err(|e| StoreError::Codec(e.to_string()))
}

fn from_json<T: serde::de::DeserializeOwned>(raw: &str) -> StoreResult<T> {
    serde_json::from_str(raw).map_err(|e| StoreError::Codec(e.to_string()))
}

impl ConfigStore for StandaloneConfigStore {
    async fn upsert_group(&self, group: &Group) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO groups (gid, enabled) VALUES (?1, ?2)
             ON CONFLICT(gid) DO UPDATE SET enabled = excluded.enabled",
        )
        .bind(group.gid.as_str())
        .bind(i64::from(group.enabled))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_group(&self, gid: &Gid) -> StoreResult<Option<Group>> {
        let row = sqlx::query("SELECT gid, enabled FROM groups WHERE gid = ?1")
            .bind(gid.as_str())
            .fetch_optional(&self.pool)
            .await?;

        match row {
            Some(r) => {
                let raw_gid: String = r.try_get(0)?;
                let enabled: i64 = r.try_get(1)?;
                Ok(Some(Group {
                    gid: Gid::new_unchecked(raw_gid),
                    enabled: enabled != 0,
                }))
            }
            None => Ok(None),
        }
    }

    async fn list_groups(&self) -> StoreResult<Vec<Group>> {
        let rows = sqlx::query("SELECT gid, enabled FROM groups ORDER BY gid")
            .fetch_all(&self.pool)
            .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let raw_gid: String = r.try_get(0)?;
            let enabled: i64 = r.try_get(1)?;
            out.push(Group {
                gid: Gid::new_unchecked(raw_gid),
                enabled: enabled != 0,
            });
        }
        Ok(out)
    }

    async fn delete_group(&self, gid: &Gid) -> StoreResult<bool> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM users WHERE gid = ?1")
            .bind(gid.as_str())
            .execute(&mut *tx)
            .await?;
        let res = sqlx::query("DELETE FROM groups WHERE gid = ?1")
            .bind(gid.as_str())
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(res.rows_affected() > 0)
    }

    async fn upsert_user(&self, user: &User) -> StoreResult<()> {
        let payload = to_json(user)?;
        sqlx::query(
            "INSERT INTO users (uid, gid, username, payload_json) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(uid) DO UPDATE SET
                gid = excluded.gid,
                username = excluded.username,
                payload_json = excluded.payload_json",
        )
        .bind(user.uid.as_str())
        .bind(user.gid.as_str())
        .bind(user.username.as_str())
        .bind(payload)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_user(&self, uid: &Uid) -> StoreResult<Option<User>> {
        let row = sqlx::query("SELECT payload_json FROM users WHERE uid = ?1")
            .bind(uid.as_str())
            .fetch_optional(&self.pool)
            .await?;

        match row {
            Some(r) => {
                let raw: String = r.try_get(0)?;
                Ok(Some(from_json(&raw)?))
            }
            None => Ok(None),
        }
    }

    async fn get_user_by_username(&self, username: &str) -> StoreResult<Option<User>> {
        let row = sqlx::query("SELECT payload_json FROM users WHERE username = ?1")
            .bind(username)
            .fetch_optional(&self.pool)
            .await?;

        match row {
            Some(r) => {
                let raw: String = r.try_get(0)?;
                Ok(Some(from_json(&raw)?))
            }
            None => Ok(None),
        }
    }

    async fn list_users(&self) -> StoreResult<Vec<User>> {
        let rows = sqlx::query("SELECT payload_json FROM users ORDER BY uid")
            .fetch_all(&self.pool)
            .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let raw: String = r.try_get(0)?;
            out.push(from_json(&raw)?);
        }
        Ok(out)
    }

    async fn delete_user(&self, uid: &Uid) -> StoreResult<bool> {
        let res = sqlx::query("DELETE FROM users WHERE uid = ?1")
            .bind(uid.as_str())
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn upgrade_user_password_if_epoch(
        &self,
        uid: &Uid,
        expected_epoch: u64,
        new_hash: &PasswordHash,
    ) -> StoreResult<bool> {
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query("SELECT payload_json FROM users WHERE uid = ?1")
            .bind(uid.as_str())
            .fetch_optional(&mut *tx)
            .await?;
        let Some(r) = row else {
            return Ok(false);
        };
        let raw: String = r.try_get(0)?;
        let mut user: User = from_json(&raw)?;
        if !user.enabled || user.auth_epoch != expected_epoch || !user.password.is_legacy_md5() {
            return Ok(false);
        }
        user.password = new_hash.clone();
        let payload = to_json(&user)?;
        sqlx::query("UPDATE users SET payload_json = ?1 WHERE uid = ?2")
            .bind(payload)
            .bind(uid.as_str())
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn upsert_smpp_connector(&self, cfg: &SmppClientConfig) -> StoreResult<()> {
        let payload = to_json(cfg)?;
        sqlx::query(
            "INSERT INTO smpp_connectors (cid, payload_json) VALUES (?1, ?2)
             ON CONFLICT(cid) DO UPDATE SET payload_json = excluded.payload_json",
        )
        .bind(cfg.cid.as_str())
        .bind(payload)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_smpp_connector(&self, cid: &Cid) -> StoreResult<Option<SmppClientConfig>> {
        let row = sqlx::query("SELECT payload_json FROM smpp_connectors WHERE cid = ?1")
            .bind(cid.as_str())
            .fetch_optional(&self.pool)
            .await?;

        match row {
            Some(r) => {
                let raw: String = r.try_get(0)?;
                Ok(Some(from_json(&raw)?))
            }
            None => Ok(None),
        }
    }

    async fn list_smpp_connectors(&self) -> StoreResult<Vec<SmppClientConfig>> {
        let rows = sqlx::query("SELECT payload_json FROM smpp_connectors ORDER BY cid")
            .fetch_all(&self.pool)
            .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let raw: String = r.try_get(0)?;
            out.push(from_json(&raw)?);
        }
        Ok(out)
    }

    async fn delete_smpp_connector(&self, cid: &Cid) -> StoreResult<bool> {
        let res = sqlx::query("DELETE FROM smpp_connectors WHERE cid = ?1")
            .bind(cid.as_str())
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn upsert_http_connector(&self, cfg: &HttpConnector) -> StoreResult<()> {
        let payload = to_json(cfg)?;
        sqlx::query(
            "INSERT INTO http_connectors (cid, payload_json) VALUES (?1, ?2)
             ON CONFLICT(cid) DO UPDATE SET payload_json = excluded.payload_json",
        )
        .bind(cfg.cid.as_str())
        .bind(payload)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_http_connector(&self, cid: &Cid) -> StoreResult<Option<HttpConnector>> {
        let row = sqlx::query("SELECT payload_json FROM http_connectors WHERE cid = ?1")
            .bind(cid.as_str())
            .fetch_optional(&self.pool)
            .await?;

        match row {
            Some(r) => {
                let raw: String = r.try_get(0)?;
                Ok(Some(from_json(&raw)?))
            }
            None => Ok(None),
        }
    }

    async fn list_http_connectors(&self) -> StoreResult<Vec<HttpConnector>> {
        let rows = sqlx::query("SELECT payload_json FROM http_connectors ORDER BY cid")
            .fetch_all(&self.pool)
            .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let raw: String = r.try_get(0)?;
            out.push(from_json(&raw)?);
        }
        Ok(out)
    }

    async fn delete_http_connector(&self, cid: &Cid) -> StoreResult<bool> {
        let res = sqlx::query("DELETE FROM http_connectors WHERE cid = ?1")
            .bind(cid.as_str())
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn upsert_filter(&self, record: &FilterRecord) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO filters (fid, kind, payload_json) VALUES (?1, ?2, ?3)
             ON CONFLICT(fid) DO UPDATE SET kind = excluded.kind, payload_json = excluded.payload_json",
        )
        .bind(record.fid.as_str())
        .bind(record.kind.as_str())
        .bind(&record.payload_json)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn list_filters(&self) -> StoreResult<Vec<FilterRecord>> {
        let rows = sqlx::query("SELECT fid, kind, payload_json FROM filters ORDER BY fid")
            .fetch_all(&self.pool)
            .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let fid: String = r.try_get(0)?;
            let kind: String = r.try_get(1)?;
            let payload_json: String = r.try_get(2)?;
            out.push(FilterRecord {
                fid: Fid::new_unchecked(fid),
                kind: CompactString::from(kind),
                payload_json,
            });
        }
        Ok(out)
    }

    async fn delete_filter(&self, fid: &Fid) -> StoreResult<bool> {
        let res = sqlx::query("DELETE FROM filters WHERE fid = ?1")
            .bind(fid.as_str())
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn upsert_mt_route(&self, record: &MtRouteRecord) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO mt_routes (route_order, kind, payload_json) VALUES (?1, ?2, ?3)
             ON CONFLICT(route_order) DO UPDATE SET kind = excluded.kind, payload_json = excluded.payload_json",
        )
        .bind(i64::from(record.order))
        .bind(record.kind.as_str())
        .bind(&record.payload_json)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn list_mt_routes(&self) -> StoreResult<Vec<MtRouteRecord>> {
        let rows = sqlx::query(
            "SELECT route_order, kind, payload_json FROM mt_routes ORDER BY route_order",
        )
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let order: i64 = r.try_get(0)?;
            let kind: String = r.try_get(1)?;
            let payload_json: String = r.try_get(2)?;
            out.push(MtRouteRecord {
                order: u32::try_from(order).unwrap_or(0),
                kind: CompactString::from(kind),
                payload_json,
            });
        }
        Ok(out)
    }

    async fn delete_mt_route(&self, order: u32) -> StoreResult<bool> {
        let res = sqlx::query("DELETE FROM mt_routes WHERE route_order = ?1")
            .bind(i64::from(order))
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn upsert_mo_route(&self, record: &MoRouteRecord) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO mo_routes (route_order, kind, payload_json) VALUES (?1, ?2, ?3)
             ON CONFLICT(route_order) DO UPDATE SET kind = excluded.kind, payload_json = excluded.payload_json",
        )
        .bind(i64::from(record.order))
        .bind(record.kind.as_str())
        .bind(&record.payload_json)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn list_mo_routes(&self) -> StoreResult<Vec<MoRouteRecord>> {
        let rows = sqlx::query(
            "SELECT route_order, kind, payload_json FROM mo_routes ORDER BY route_order",
        )
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let order: i64 = r.try_get(0)?;
            let kind: String = r.try_get(1)?;
            let payload_json: String = r.try_get(2)?;
            out.push(MoRouteRecord {
                order: u32::try_from(order).unwrap_or(0),
                kind: CompactString::from(kind),
                payload_json,
            });
        }
        Ok(out)
    }

    async fn delete_mo_route(&self, order: u32) -> StoreResult<bool> {
        let res = sqlx::query("DELETE FROM mo_routes WHERE route_order = ?1")
            .bind(i64::from(order))
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn upsert_interceptor(&self, record: &InterceptorRecord) -> StoreResult<()> {
        let table = match record.direction {
            InterceptorDirection::Mt => "mt_interceptors",
            InterceptorDirection::Mo => "mo_interceptors",
        };
        let sql = format!(
            "INSERT INTO {table} (interceptor_order, kind, payload_json) VALUES (?1, ?2, ?3)
             ON CONFLICT(interceptor_order) DO UPDATE SET kind = excluded.kind, payload_json = excluded.payload_json"
        );
        sqlx::query(&sql)
            .bind(i64::from(record.order))
            .bind(record.kind.as_str())
            .bind(&record.payload_json)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn list_interceptors(
        &self,
        direction: InterceptorDirection,
    ) -> StoreResult<Vec<InterceptorRecord>> {
        let table = match direction {
            InterceptorDirection::Mt => "mt_interceptors",
            InterceptorDirection::Mo => "mo_interceptors",
        };
        let sql = format!(
            "SELECT interceptor_order, kind, payload_json FROM {table} ORDER BY interceptor_order"
        );
        let rows = sqlx::query(&sql).fetch_all(&self.pool).await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let order: i64 = r.try_get(0)?;
            let kind: String = r.try_get(1)?;
            let payload_json: String = r.try_get(2)?;
            out.push(InterceptorRecord {
                order: u32::try_from(order).unwrap_or(0),
                direction,
                kind: CompactString::from(kind),
                payload_json,
            });
        }
        Ok(out)
    }

    async fn delete_interceptor(
        &self,
        direction: InterceptorDirection,
        order: u32,
    ) -> StoreResult<bool> {
        let table = match direction {
            InterceptorDirection::Mt => "mt_interceptors",
            InterceptorDirection::Mo => "mo_interceptors",
        };
        let sql = format!("DELETE FROM {table} WHERE interceptor_order = ?1");
        let res = sqlx::query(&sql)
            .bind(i64::from(order))
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }
}
