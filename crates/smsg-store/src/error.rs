use smsg_core::GatewayError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("storage engine error: {0}")]
    Fjall(#[from] fjall::Error),

    #[error("SQLite error: {0}")]
    Sqlite(#[from] sqlx::Error),

    #[error("serialization error: {0}")]
    Codec(String),

    #[error("unsupported wire schema version: {0}")]
    UnsupportedSchemaVersion(String),

    #[error("gateway error: {0}")]
    Gateway(#[from] GatewayError),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("conflict: {0}")]
    Conflict(String),

    #[error("storage flusher channel closed")]
    ChannelClosed,

    #[error("queue capacity exceeded (current: {current}, max: {max})")]
    QueueFull { current: usize, max: usize },

    #[error("NATS error: {0}")]
    Nats(String),

    #[error("cluster storage error: {0}")]
    Cluster(String),

    #[error("internal storage error: {0}")]
    Internal(String),
}

pub type StoreResult<T> = Result<T, StoreError>;
