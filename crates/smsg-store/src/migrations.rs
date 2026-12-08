//! Numbered `sqlx::migrate!` runners for standalone SQLite and cluster PostgreSQL databases.

use crate::error::{StoreError, StoreResult};
use sqlx::migrate::Migrator;
use sqlx::postgres::PgPoolOptions;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{PgPool, Row, SqlitePool};
use std::path::Path;
use std::time::Duration;
use tracing::warn;

/// Session-level PostgreSQL advisory lock key serializing concurrent K8s pod startup DDL.
pub const PG_MIGRATION_ADVISORY_LOCK_KEY: i64 = 7_382_910_451_234_567;

static SQLITE_MIGRATOR: Migrator = sqlx::migrate!("./migrations/sqlite");
static POSTGRES_MIGRATOR: Migrator = sqlx::migrate!("./migrations/postgres");

/// Runs all pending numbered SQLite migrations against an open [`SqlitePool`].
///
/// Pre-existing v0.5.3 SQLite databases (without `_sqlx_migrations`) are upgraded cleanly in-place
/// with zero data loss.
pub async fn run_sqlite_migrations(pool: &SqlitePool) -> StoreResult<()> {
    // Handle pre-0.5.3 SQLite `user_quotas` tables that predate the `lease_seq` column.
    let cols = sqlx::query("PRAGMA table_info(user_quotas)")
        .fetch_all(pool)
        .await?;
    if !cols.is_empty() {
        let has_lease_seq = cols
            .iter()
            .any(|row| row.try_get::<String, _>(1).is_ok_and(|c| c == "lease_seq"));
        if !has_lease_seq {
            sqlx::query("ALTER TABLE user_quotas ADD COLUMN lease_seq INTEGER NOT NULL DEFAULT 0")
                .execute(pool)
                .await?;
        }
    }

    SQLITE_MIGRATOR
        .run(pool)
        .await
        .map_err(|e| StoreError::Internal(format!("sqlite migration failed: {e}")))?;
    Ok(())
}

/// Opens the SQLite database at `path` and runs all pending numbered SQLite migrations.
pub async fn run_sqlite_migrations_at_path(path: impl AsRef<Path>) -> StoreResult<()> {
    let opts = SqliteConnectOptions::new()
        .filename(path.as_ref())
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(5));

    let pool = SqlitePoolOptions::new()
        .max_connections(2)
        .connect_with(opts)
        .await?;

    let res = run_sqlite_migrations(&pool).await;
    pool.close().await;
    res
}

/// Runs all pending numbered PostgreSQL migrations against an open [`PgPool`], serialized by a
/// session-level PostgreSQL advisory lock (`7382910451234567`) that is always unlocked on exit
/// (including error paths) so concurrent K8s pod boots never race DDL.
pub async fn run_postgres_migrations(pool: &PgPool) -> StoreResult<()> {
    let mut conn = pool.acquire().await?;
    sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(PG_MIGRATION_ADVISORY_LOCK_KEY)
        .execute(&mut *conn)
        .await?;

    let res = POSTGRES_MIGRATOR.run(&mut *conn).await;

    if let Err(unlock_err) = sqlx::query("SELECT pg_advisory_unlock($1)")
        .bind(PG_MIGRATION_ADVISORY_LOCK_KEY)
        .execute(&mut *conn)
        .await
    {
        warn!(
            lock_key = PG_MIGRATION_ADVISORY_LOCK_KEY,
            error = %unlock_err,
            "failed to release PostgreSQL migration advisory lock"
        );
    }

    res.map_err(|e| StoreError::Internal(format!("postgres migration failed: {e}")))?;
    Ok(())
}

/// Connects to `postgres_url` and runs all pending numbered PostgreSQL migrations under the
/// session-level advisory lock.
pub async fn run_postgres_migrations_url(postgres_url: &str) -> StoreResult<()> {
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(postgres_url)
        .await?;

    let res = run_postgres_migrations(&pool).await;
    pool.close().await;
    res
}
