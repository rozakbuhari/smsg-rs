//! Numbered `sqlx::migrate!` runners for standalone SQLite and cluster PostgreSQL databases.

use crate::error::{StoreError, StoreResult};
use sqlx::migrate::Migrator;
use sqlx::postgres::PgPoolOptions;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{Connection, PgPool, Row, SqlitePool};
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
    // Serialize the pre-0.5.3 SQLite `user_quotas.lease_seq` compatibility check/ALTER under a
    // SQLite write lock (`BEGIN IMMEDIATE`) so concurrent processes cannot race on `ALTER TABLE`.
    let mut conn = pool.acquire().await?;
    sqlx::query("BEGIN IMMEDIATE").execute(&mut *conn).await?;
    let compat_res: StoreResult<()> = async {
        let cols = sqlx::query("PRAGMA table_info(user_quotas)")
            .fetch_all(&mut *conn)
            .await?;
        if !cols.is_empty() {
            let has_lease_seq = cols
                .iter()
                .any(|row| row.try_get::<String, _>(1).is_ok_and(|c| c == "lease_seq"));
            if !has_lease_seq {
                sqlx::query(
                    "ALTER TABLE user_quotas ADD COLUMN lease_seq INTEGER NOT NULL DEFAULT 0",
                )
                .execute(&mut *conn)
                .await?;
            }
        }
        Ok(())
    }
    .await;

    match compat_res {
        Ok(()) => {
            sqlx::query("COMMIT").execute(&mut *conn).await?;
        }
        Err(err) => {
            let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
            return Err(err);
        }
    }
    drop(conn);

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
/// session-level PostgreSQL advisory lock (`7382910451234567`) on a detached connection that is
/// always closed on exit (including cancellation or unlock error paths) so session locks can
/// never leak onto a recycled pool connection.
pub async fn run_postgres_migrations(pool: &PgPool) -> StoreResult<()> {
    let mut conn = pool.acquire().await?.detach();
    let lock_res = sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(PG_MIGRATION_ADVISORY_LOCK_KEY)
        .execute(&mut conn)
        .await;
    if let Err(err) = lock_res {
        let _ = conn.close().await;
        return Err(err.into());
    }

    let res = POSTGRES_MIGRATOR.run(&mut conn).await;

    if let Err(unlock_err) = sqlx::query("SELECT pg_advisory_unlock($1)")
        .bind(PG_MIGRATION_ADVISORY_LOCK_KEY)
        .execute(&mut conn)
        .await
    {
        warn!(
            lock_key = PG_MIGRATION_ADVISORY_LOCK_KEY,
            error = %unlock_err,
            "failed to release PostgreSQL migration advisory lock"
        );
    }

    let _ = conn.close().await;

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
