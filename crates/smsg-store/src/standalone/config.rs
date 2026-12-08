use crate::error::{StoreError, StoreResult};
use crate::migrations::run_sqlite_migrations;
use crate::traits::{
    ApiKeyRecord, ConfigStore, FilterRecord, InterceptorDirection, InterceptorRecord,
    MoRouteRecord, MtRouteRecord,
};
use compact_str::CompactString;
use serde::{Deserialize, Serialize};
use smsg_core::{Cid, Fid, Gid, Group, HttpConnector, PasswordHash, SmppClientConfig, Uid, User};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{Row, SqlitePool};
use std::path::Path;
use std::time::Duration;

fn default_sqlite_max_connections() -> u32 {
    8
}

/// Configuration for the standalone SQLite pool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StandaloneStoreConfig {
    /// Maximum number of concurrent SQLite connections in the pool (default: 8).
    #[serde(default = "default_sqlite_max_connections")]
    pub sqlite_max_connections: u32,
}

impl Default for StandaloneStoreConfig {
    fn default() -> Self {
        Self {
            sqlite_max_connections: default_sqlite_max_connections(),
        }
    }
}

/// Opens a WAL-mode SQLite pool at `path` with default pool settings and runs all migrations.
pub async fn open_sqlite_pool(path: impl AsRef<Path>) -> StoreResult<SqlitePool> {
    open_sqlite_pool_with_config(path, &StandaloneStoreConfig::default()).await
}

/// Opens a WAL-mode SQLite pool at `path` using `config` and runs all numbered SQLite migrations.
pub async fn open_sqlite_pool_with_config(
    path: impl AsRef<Path>,
    config: &StandaloneStoreConfig,
) -> StoreResult<SqlitePool> {
    let opts = SqliteConnectOptions::new()
        .filename(path.as_ref())
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(5));

    let pool = SqlitePoolOptions::new()
        .max_connections(config.sqlite_max_connections.max(1))
        .connect_with(opts)
        .await?;

    init_schema(&pool).await?;
    Ok(pool)
}

/// Runs all numbered SQLite migrations (config, quotas, CDR, and API keys).
pub async fn init_schema(pool: &SqlitePool) -> StoreResult<()> {
    run_sqlite_migrations(pool).await
}

/// SQLite-backed `ConfigStore` operating in WAL mode.
#[derive(Debug, Clone)]
pub struct StandaloneConfigStore {
    pool: SqlitePool,
}

impl StandaloneConfigStore {
    pub async fn open(path: impl AsRef<Path>) -> StoreResult<Self> {
        Self::open_with_config(path, &StandaloneStoreConfig::default()).await
    }

    pub async fn open_with_config(
        path: impl AsRef<Path>,
        config: &StandaloneStoreConfig,
    ) -> StoreResult<Self> {
        let pool = open_sqlite_pool_with_config(path, config).await?;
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
        sqlx::query("DELETE FROM api_keys WHERE uid IN (SELECT uid FROM users WHERE gid = ?1)")
            .bind(gid.as_str())
            .execute(&mut *tx)
            .await?;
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
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM api_keys WHERE uid = ?1")
            .bind(uid.as_str())
            .execute(&mut *tx)
            .await?;
        let res = sqlx::query("DELETE FROM users WHERE uid = ?1")
            .bind(uid.as_str())
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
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

    async fn create_api_key(&self, record: &ApiKeyRecord) -> StoreResult<()> {
        let scopes_json = to_json(&record.scopes)?;
        sqlx::query(
            "INSERT INTO api_keys (
                key_id, key_prefix, key_hash, uid, name, scopes_json,
                created_at, expires_at, revoked_at, last_used_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        )
        .bind(&record.key_id)
        .bind(&record.key_prefix)
        .bind(&record.key_hash)
        .bind(record.uid.as_str())
        .bind(&record.name)
        .bind(scopes_json)
        .bind(record.created_at)
        .bind(record.expires_at)
        .bind(record.revoked_at)
        .bind(record.last_used_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_api_key_by_prefix(&self, key_prefix: &str) -> StoreResult<Option<ApiKeyRecord>> {
        let row = sqlx::query(
            "SELECT key_id, key_prefix, key_hash, uid, name, scopes_json,
                    created_at, expires_at, revoked_at, last_used_at
             FROM api_keys WHERE key_prefix = ?1",
        )
        .bind(key_prefix)
        .fetch_optional(&self.pool)
        .await?;

        row.as_ref().map(decode_api_key_row).transpose()
    }

    async fn list_api_keys(&self, uid: Option<&Uid>) -> StoreResult<Vec<ApiKeyRecord>> {
        let rows = match uid {
            Some(u) => {
                sqlx::query(
                    "SELECT key_id, key_prefix, key_hash, uid, name, scopes_json,
                            created_at, expires_at, revoked_at, last_used_at
                     FROM api_keys WHERE uid = ?1 ORDER BY created_at DESC, key_id ASC",
                )
                .bind(u.as_str())
                .fetch_all(&self.pool)
                .await?
            }
            None => {
                sqlx::query(
                    "SELECT key_id, key_prefix, key_hash, uid, name, scopes_json,
                            created_at, expires_at, revoked_at, last_used_at
                     FROM api_keys ORDER BY created_at DESC, key_id ASC",
                )
                .fetch_all(&self.pool)
                .await?
            }
        };

        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            out.push(decode_api_key_row(row)?);
        }
        Ok(out)
    }

    async fn revoke_api_key(&self, key_id: &str, revoked_at: i64) -> StoreResult<bool> {
        let res = sqlx::query(
            "UPDATE api_keys SET revoked_at = ?1 WHERE key_id = ?2 AND revoked_at IS NULL",
        )
        .bind(revoked_at)
        .bind(key_id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    async fn touch_api_key_last_used(&self, key_id: &str, used_at: i64) -> StoreResult<bool> {
        let res = sqlx::query(
            "UPDATE api_keys SET last_used_at = MAX(COALESCE(last_used_at, 0), ?1) WHERE key_id = ?2",
        )
        .bind(used_at)
        .bind(key_id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }
}

fn decode_api_key_row(row: &sqlx::sqlite::SqliteRow) -> StoreResult<ApiKeyRecord> {
    let key_id: String = row.try_get(0)?;
    let key_prefix: String = row.try_get(1)?;
    let key_hash: String = row.try_get(2)?;
    let uid: String = row.try_get(3)?;
    let name: String = row.try_get(4)?;
    let scopes_json: String = row.try_get(5)?;
    let scopes: Vec<String> = from_json(&scopes_json)?;
    let created_at: i64 = row.try_get(6)?;
    let expires_at: Option<i64> = row.try_get(7)?;
    let revoked_at: Option<i64> = row.try_get(8)?;
    let last_used_at: Option<i64> = row.try_get(9)?;
    Ok(ApiKeyRecord {
        key_id,
        key_prefix,
        key_hash,
        uid: Uid::new_unchecked(uid),
        name,
        scopes,
        created_at,
        expires_at,
        revoked_at,
        last_used_at,
    })
}
