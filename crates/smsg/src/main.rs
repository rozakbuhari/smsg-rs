mod config;
mod migrate;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use config::{AppConfig, redact_db_url, redact_nats_url};
use opentelemetry::trace::TracerProvider as _;
use opentelemetry_otlp::WithExportConfig;
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::propagation::TraceContextPropagator;
use opentelemetry_sdk::trace::{Sampler, SdkTracerProvider};
use smsg_core::PasswordHash;
use smsg_engine::{CdrPipeline, EngineConfig, GatewayEngine};
use smsg_grpc::{
    ReloadableGrpcTls, bind_reuseport_listener as bind_grpc_reuseport_listener,
    serve_grpc_listener_with_config,
};
use smsg_http::{
    DEFAULT_TLS_WATCH_INTERVAL, ReloadableHttpTls, TlsReloadRegistry, bind_reuseport_listener,
    build_admin_router_with_options, build_legacy_router_with_options, build_metrics_router,
    build_rest_router_with_options, serve_http, serve_http_reloadable,
};
use smsg_sim::{
    EsmeBindMode, EsmeLoadConfig, EsmeStreamEvent, GrpcLoadConfig, HttpLoadConfig,
    LoadTestWebConfig, LoadTestWebServer, SmscSimConfig, SmscSimulator, WebhookSink,
    run_esme_load_with_observer, run_grpc_load, run_http_load,
};
use smsg_smpp::{ReloadableServerTls, SmppServer};
use smsg_store::{
    AnyCdrStore, AnyConfigStore, AnyDlrStore, AnyLedger, AnyMessageLog, StandaloneCdrStore,
    StandaloneConfigStore, StandaloneDlrStore, StandaloneLedger, StandaloneMessageLog,
    open_sqlite_pool_with_config, run_postgres_migrations_url, run_sqlite_migrations_at_path,
};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

#[derive(Parser)]
#[command(
    name = "smsg",
    version,
    about = "High-performance Rust SMS Gateway (Jasmin drop-in replacement)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run the SMS gateway server (Legacy HTTP, REST/v2, Admin, SMPP Server, optional gRPC v2).
    Run {
        /// Path to TOML configuration file.
        #[arg(short = 'c', long = "config")]
        config: PathBuf,
    },
    /// Built-in simulators and load generators (SMSC, ESME, HTTP, gRPC, webhook sink).
    Sim {
        #[command(subcommand)]
        sim: SimCommands,
    },
    /// Configuration utilities (validate, declarative export/apply).
    Config {
        #[command(subcommand)]
        cfg: ConfigCommands,
    },
    /// Database lifecycle utilities (run numbered SQLite or PostgreSQL migrations offline).
    Db(DbArgs),
    /// Migration utilities (import from Jasmin SMS Gateway without executing pickle).
    Migrate {
        #[command(subcommand)]
        migrate: MigrateCommands,
    },
    /// User credential utilities.
    User {
        #[command(subcommand)]
        user: UserCommands,
    },
    /// Remote Admin CLI (`smsgctl`) for managing a running smsg gateway over HTTP.
    Ctl(smsg::ctl::CtlArgs),
}

#[derive(Subcommand)]
enum SimCommands {
    /// Start an in-process high-speed SMPP SMSC simulator.
    Smsc {
        #[arg(long, default_value = "127.0.0.1:2776")]
        bind: SocketAddr,
        #[arg(long = "latency-ms", default_value_t = 0)]
        latency_ms: u64,
        #[arg(long, default_value_t = 512)]
        window: usize,
        #[arg(long, default_value_t = false)]
        dlr: bool,
        #[arg(long = "dlr-before-resp-prob", default_value_t = 0.0)]
        dlr_before_resp_prob: f64,
    },
    /// Run a pipelined multi-bind ESME SMPP load generator.
    Esme(Box<EsmeSimArgs>),
    /// Start an embedded browser-based SMPP Load Test UI with live TPS & latency charts.
    Web {
        /// Listen address for the load test web UI (default loopback only).
        #[arg(long, default_value = "127.0.0.1:8999")]
        bind: SocketAddr,
        /// Pre-filled target SMPP server host.
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        /// Pre-filled target SMPP server port.
        #[arg(long, default_value_t = 2775)]
        port: u16,
        /// Pre-filled SMPP system_id.
        #[arg(long = "system-id", default_value = "bench")]
        system_id: String,
        /// Pre-filled SMPP password.
        #[arg(long, default_value = "benchpw")]
        password: String,
    },
    /// Run an HTTP/1.1 keep-alive pooled load generator.
    Http {
        #[arg(long)]
        url: String,
        #[arg(long, default_value_t = 64)]
        concurrency: usize,
        #[arg(long = "duration-secs", default_value_t = 10)]
        duration_secs: u64,
    },
    /// Run a bidirectional streaming gRPC v2 load generator.
    Grpc {
        #[arg(long, default_value = "http://127.0.0.1:50051")]
        target: String,
        #[arg(long, default_value = "bench")]
        username: String,
        #[arg(long, default_value = "benchpw")]
        password: String,
        #[arg(long, default_value_t = 8)]
        streams: usize,
        #[arg(long, default_value_t = 64)]
        in_flight: usize,
        #[arg(long, default_value_t = 10)]
        duration_secs: u64,
        #[arg(long, default_value = "628123456789")]
        to: String,
        #[arg(long, default_value = "hello")]
        content: String,
    },
    /// Start an HTTP DLR/MO webhook sink server.
    Sink {
        #[arg(long, default_value = "127.0.0.1:18080")]
        bind: SocketAddr,
    },
}

#[derive(clap::Args)]
struct EsmeSimArgs {
    /// Target SMPP server host:port (accepts IP:port or hostname:port).
    #[arg(long, default_value = "127.0.0.1:2775")]
    target: String,
    #[arg(long = "system-id", default_value = "bench")]
    system_id: String,
    #[arg(long, default_value = "benchpw")]
    password: String,
    #[arg(long = "system-type", default_value = "")]
    system_type: String,
    /// SMPP interface version: 3.4 or 5.0.
    #[arg(long, default_value = "3.4")]
    version: String,
    /// Bind mode: transceiver or transmitter.
    #[arg(long = "bind-mode", default_value = "transceiver")]
    bind_mode: String,
    #[arg(long, default_value_t = 4)]
    binds: usize,
    #[arg(long, default_value_t = 512)]
    window: usize,
    /// Target submit_sm/sec across all binds (0 = uncapped).
    #[arg(long, default_value_t = 0)]
    rate: u64,
    /// Maximum test duration in seconds (0 = unlimited when --count is set).
    #[arg(long = "duration-secs", default_value_t = 10)]
    duration_secs: u64,
    /// Optional total message cap across all binds.
    #[arg(long)]
    count: Option<u64>,
    /// Shorthand to request final delivery receipts (registered_delivery = 1).
    #[arg(long, default_value_t = false)]
    dlr: bool,
    /// Explicit SMPP registered_delivery byte (overrides --dlr when set).
    #[arg(long = "registered-delivery")]
    registered_delivery: Option<u8>,
    #[arg(long = "source-addr", default_value = "SMSG")]
    source_addr: String,
    #[arg(long = "source-ton", default_value_t = 0)]
    source_ton: u8,
    #[arg(long = "source-npi", default_value_t = 0)]
    source_npi: u8,
    #[arg(long = "source-range", default_value_t = 1)]
    source_range: u64,
    #[arg(long = "dest-addr", default_value = "628123456789")]
    dest_addr: String,
    #[arg(long = "dest-ton", default_value_t = 0)]
    dest_ton: u8,
    #[arg(long = "dest-npi", default_value_t = 0)]
    dest_npi: u8,
    #[arg(long = "dest-range", default_value_t = 1)]
    dest_range: u64,
    #[arg(long = "service-type", default_value = "")]
    service_type: String,
    #[arg(long = "esm-class", default_value_t = 0)]
    esm_class: u8,
    #[arg(long = "protocol-id", default_value_t = 0)]
    protocol_id: u8,
    #[arg(long = "priority", default_value_t = 0)]
    priority_flag: u8,
    #[arg(long = "data-coding")]
    data_coding: Option<u8>,
    #[arg(long = "schedule-delivery-time", default_value = "")]
    schedule_delivery_time: String,
    #[arg(long = "validity-period", default_value = "")]
    validity_period: String,
    #[arg(long, default_value = "Hello from smsg-sim")]
    message: String,
    /// Connect using SMPP over TLS.
    #[arg(long, default_value_t = false)]
    tls: bool,
    #[arg(long = "tls-server-name")]
    tls_server_name: Option<String>,
    #[arg(long = "tls-ca-path")]
    tls_ca_path: Option<String>,
    #[arg(long = "tls-insecure-skip-verify", default_value_t = false)]
    tls_insecure_skip_verify: bool,
    /// Post-submit grace window in seconds to keep TRX binds open for trailing DLRs (0 = skip).
    #[arg(long = "dlr-drain-secs", default_value_t = 3)]
    dlr_drain_secs: u64,
    /// Print 1-second live progress summaries to stderr during the test.
    #[arg(long, default_value_t = false)]
    live: bool,
}

#[derive(Subcommand)]
enum ConfigCommands {
    /// Validate a TOML configuration file and exit.
    Check {
        #[arg(short = 'c', long = "config")]
        config: PathBuf,
    },
    /// Export all gateway entities (groups, users, connectors, filters, routes, interceptors) to JSON.
    Export {
        /// Path to smsg TOML configuration file (standalone SQLite or cluster PostgreSQL).
        #[arg(short = 'c', long = "config")]
        config: PathBuf,
        /// Destination JSON snapshot path (use '-' for stdout).
        #[arg(short = 'o', long = "output")]
        output: PathBuf,
    },
    /// Validate and idempotently apply a JSON configuration snapshot into the configured ConfigStore.
    Apply {
        /// Path to smsg TOML configuration file (standalone SQLite or cluster PostgreSQL).
        #[arg(short = 'c', long = "config")]
        config: PathBuf,
        /// Source JSON snapshot file.
        #[arg(short = 'f', long = "file")]
        file: PathBuf,
        /// Validate and show planned changes without writing to the store.
        #[arg(long = "dry-run", default_value_t = false)]
        dry_run: bool,
    },
}

#[derive(clap::Args)]
struct DbArgs {
    #[command(subcommand)]
    command: DbCommands,
}

#[derive(Subcommand)]
enum DbCommands {
    /// Run pending numbered database migrations (SQLite standalone or PostgreSQL cluster) and exit.
    Migrate {
        /// Path to smsg TOML configuration file (optional when --sqlite-path or --postgres-url is provided).
        #[arg(short = 'c', long = "config")]
        config: Option<PathBuf>,
        /// Explicit SQLite database file path override (runs SQLite migrations without starting listeners).
        #[arg(long = "sqlite-path", conflicts_with = "postgres_url")]
        sqlite_path: Option<PathBuf>,
        /// Explicit PostgreSQL connection URL override (runs PostgreSQL migrations under an advisory lock).
        #[arg(long = "postgres-url", conflicts_with = "sqlite_path")]
        postgres_url: Option<String>,
    },
}

#[derive(Subcommand)]
enum MigrateCommands {
    /// Convert a Jasmin jcli text dump or JSON export into smsg-rs TOML or JSON (never executes pickle).
    Jasmin {
        /// Path to Jasmin jcli text dump or structured JSON export.
        #[arg(short = 'i', long = "input")]
        input: PathBuf,
        /// Output path for generated smsg-rs TOML or JSON file.
        #[arg(short = 'o', long = "output")]
        output: PathBuf,
        /// Output format: 'toml' or 'json' (defaults to extension, or 'toml').
        #[arg(short = 'f', long = "format")]
        format: Option<String>,
    },
}

#[derive(Subcommand)]
enum UserCommands {
    /// Hash a plaintext password with Argon2id (PHC format).
    HashPassword {
        /// Plaintext password (prefer `--stdin` to avoid leaking secrets in argv/shell history).
        #[arg(required_unless_present = "stdin", conflicts_with = "stdin")]
        plain: Option<String>,
        /// Read plaintext password from stdin (trims trailing CR/LF).
        #[arg(long, default_value_t = false)]
        stdin: bool,
    },
}

fn read_password_from_reader<R: std::io::BufRead>(mut reader: R) -> Result<String> {
    let mut buf = String::new();
    reader
        .read_to_string(&mut buf)
        .context("failed to read password from stdin")?;
    let trimmed = buf.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        anyhow::bail!("password read from stdin must not be empty");
    }
    Ok(trimmed.to_owned())
}

#[tokio::main]
async fn main() -> Result<()> {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let cli = Cli::parse();

    match cli.command {
        Commands::Run { config } => cmd_run(config).await,
        Commands::Sim { sim } => cmd_sim(sim).await,
        Commands::Config { cfg } => match cfg {
            ConfigCommands::Check { config } => {
                let loaded = AppConfig::load(&config)?;
                for warning in &loaded.deprecation_warnings {
                    eprintln!("WARNING: {warning}");
                }
                println!(
                    "OK: schema_version={}, mode={}, data_dir={}, legacy={}, rest={}, smpp={}, admin={}",
                    loaded.schema_version,
                    loaded.mode,
                    loaded.data_dir.display(),
                    loaded.http.legacy_bind,
                    loaded.http.rest_bind,
                    loaded.smpp_server.bind,
                    loaded.admin.bind
                );
                Ok(())
            }
            ConfigCommands::Export { config, output } => {
                migrate::cmd_config_export(&config, &output).await
            }
            ConfigCommands::Apply {
                config,
                file,
                dry_run,
            } => migrate::cmd_config_apply(&config, &file, dry_run).await,
        },
        Commands::Db(db) => match db.command {
            DbCommands::Migrate {
                config,
                sqlite_path,
                postgres_url,
            } => cmd_db_migrate(config, sqlite_path, postgres_url).await,
        },
        Commands::Migrate { migrate } => match migrate {
            MigrateCommands::Jasmin {
                input,
                output,
                format,
            } => {
                let _ = migrate::cmd_migrate_jasmin(&input, &output, format.as_deref())?;
                Ok(())
            }
        },
        Commands::User { user } => match user {
            UserCommands::HashPassword { plain, stdin } => {
                let secret = if stdin {
                    read_password_from_reader(std::io::stdin().lock())?
                } else {
                    plain.context("password argument is required unless --stdin is specified")?
                };
                let hash = PasswordHash::hash_argon2(&secret)
                    .map_err(|e| anyhow::anyhow!("failed to hash password: {e}"))?;
                if let PasswordHash::Argon2id(phc) = hash {
                    println!("{phc}");
                }
                Ok(())
            }
        },
        Commands::Ctl(args) => smsg::ctl::run_ctl(args).await,
    }
}

struct TelemetryGuard {
    tracer_provider: Option<SdkTracerProvider>,
}

/// Flushes and shuts down `provider` on a dedicated OS thread.
///
/// `SdkTracerProvider::shutdown` blocks until the batch processor finishes its final
/// export (and drops the blocking reqwest client, which owns an internal runtime).
/// Running it off the caller's thread keeps it safe when invoked from inside a Tokio
/// runtime (including `current_thread`), where blocking or dropping a runtime panics.
fn shutdown_tracer_provider(provider: SdkTracerProvider) -> Result<(), String> {
    std::thread::Builder::new()
        .name("smsg-otel-shutdown".to_owned())
        .spawn(move || provider.shutdown().map_err(|err| err.to_string()))
        .map_err(|err| format!("failed to spawn shutdown thread: {err}"))?
        .join()
        .map_err(|_| "tracer provider shutdown thread panicked".to_owned())?
}

impl TelemetryGuard {
    fn shutdown(mut self) {
        if let Some(provider) = self.tracer_provider.take()
            && let Err(err) = shutdown_tracer_provider(provider)
        {
            eprintln!("warning: failed to shut down OpenTelemetry tracer provider: {err}");
        }
    }
}

impl Drop for TelemetryGuard {
    fn drop(&mut self) {
        if let Some(provider) = self.tracer_provider.take() {
            let _ = shutdown_tracer_provider(provider);
        }
    }
}

fn init_plain_tracing(filter: EnvFilter, json: bool) {
    if json {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .json()
            .try_init();
    } else {
        let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
    }
}

/// Builds the OTLP/HTTP batch tracer provider for `endpoint`.
///
/// The batch span processor exports from its own dedicated OS thread (outside any
/// Tokio runtime), so the exporter must use the blocking reqwest client; an async
/// client there panics with "no reactor running".
fn build_otlp_tracer_provider(
    endpoint: &str,
    tel: &config::TelemetryConfig,
) -> Result<SdkTracerProvider, opentelemetry_otlp::ExporterBuildError> {
    let exporter = opentelemetry_otlp::SpanExporter::builder()
        .with_http()
        .with_endpoint(endpoint)
        .build()?;
    let resource = Resource::builder()
        .with_service_name(tel.service_name.clone())
        .build();
    Ok(SdkTracerProvider::builder()
        .with_batch_exporter(exporter)
        .with_sampler(Sampler::TraceIdRatioBased(tel.sample_ratio))
        .with_resource(resource)
        .build())
}

fn init_tracing(
    level: &str,
    json: bool,
    telemetry: Option<&config::TelemetryConfig>,
) -> TelemetryGuard {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(level));

    let Some(tel) = telemetry else {
        init_plain_tracing(filter, json);
        return TelemetryGuard {
            tracer_provider: None,
        };
    };

    let Some(endpoint) = tel
        .otlp_endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        init_plain_tracing(filter, json);
        return TelemetryGuard {
            tracer_provider: None,
        };
    };

    let provider = match build_otlp_tracer_provider(endpoint, tel) {
        Ok(provider) => provider,
        Err(err) => {
            eprintln!(
                "warning: failed to initialize OTLP span exporter ({endpoint}): {err}; falling back to plain tracing"
            );
            init_plain_tracing(filter, json);
            return TelemetryGuard {
                tracer_provider: None,
            };
        }
    };

    opentelemetry::global::set_text_map_propagator(TraceContextPropagator::new());
    opentelemetry::global::set_tracer_provider(provider.clone());

    let otel_layer = tracing_opentelemetry::layer().with_tracer(provider.tracer("smsg-rs"));

    if json {
        let _ = tracing_subscriber::registry()
            .with(filter)
            .with(otel_layer)
            .with(tracing_subscriber::fmt::layer().json())
            .try_init();
    } else {
        let _ = tracing_subscriber::registry()
            .with(filter)
            .with(otel_layer)
            .with(tracing_subscriber::fmt::layer())
            .try_init();
    }

    TelemetryGuard {
        tracer_provider: Some(provider),
    }
}

async fn wait_for_shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DbMigrateSummary {
    mode: &'static str,
    target: String,
}

async fn run_db_migrate(
    config: Option<PathBuf>,
    sqlite_path: Option<PathBuf>,
    postgres_url: Option<String>,
) -> Result<DbMigrateSummary> {
    if let Some(path) = sqlite_path {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).with_context(|| {
                format!(
                    "failed to create parent directory for SQLite path '{}'",
                    path.display()
                )
            })?;
        }
        run_sqlite_migrations_at_path(&path)
            .await
            .with_context(|| format!("failed to run SQLite migrations on '{}'", path.display()))?;
        return Ok(DbMigrateSummary {
            mode: "standalone",
            target: path.display().to_string(),
        });
    }

    let effective_pg_url = postgres_url.or_else(|| {
        if config.is_none() {
            std::env::var("SMSG_POSTGRES_URL")
                .ok()
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        } else {
            None
        }
    });

    if let Some(raw_url) = effective_pg_url {
        let url = raw_url.trim();
        if url.is_empty() {
            anyhow::bail!("--postgres-url must not be empty");
        }
        let redacted = redact_db_url(url);
        run_postgres_migrations_url(url).await.map_err(|err| {
            anyhow::anyhow!(
                "failed to run PostgreSQL migrations on '{redacted}': {}",
                redact_db_url(&err.to_string())
            )
        })?;
        return Ok(DbMigrateSummary {
            mode: "cluster",
            target: redacted,
        });
    }

    let Some(cfg_path) = config else {
        anyhow::bail!(
            "smsg db migrate requires --config <path>, --sqlite-path <path>, --postgres-url <url>, or SMSG_POSTGRES_URL"
        );
    };

    let app_cfg = AppConfig::load_for_db_migrate(&cfg_path)?;
    for warning in &app_cfg.deprecation_warnings {
        eprintln!("WARNING: {warning}");
    }

    if app_cfg.mode == "cluster" {
        let cluster = app_cfg
            .cluster
            .as_ref()
            .context("mode = \"cluster\" requires [cluster] configuration")?;
        let redacted = redact_db_url(&cluster.postgres_url);
        run_postgres_migrations_url(&cluster.postgres_url)
            .await
            .map_err(|err| {
                anyhow::anyhow!(
                    "failed to run PostgreSQL migrations on '{redacted}': {}",
                    redact_db_url(&err.to_string())
                )
            })?;
        Ok(DbMigrateSummary {
            mode: "cluster",
            target: redacted,
        })
    } else {
        std::fs::create_dir_all(&app_cfg.data_dir).with_context(|| {
            format!("failed to create data_dir '{}'", app_cfg.data_dir.display())
        })?;
        let path = app_cfg.data_dir.join("config.db");
        run_sqlite_migrations_at_path(&path)
            .await
            .with_context(|| format!("failed to run SQLite migrations on '{}'", path.display()))?;
        Ok(DbMigrateSummary {
            mode: "standalone",
            target: path.display().to_string(),
        })
    }
}

async fn cmd_db_migrate(
    config: Option<PathBuf>,
    sqlite_path: Option<PathBuf>,
    postgres_url: Option<String>,
) -> Result<()> {
    let summary = run_db_migrate(config, sqlite_path, postgres_url).await?;
    println!(
        "OK: database migrations completed (mode={}, target={})",
        summary.mode, summary.target
    );
    Ok(())
}

async fn open_standalone_engine(
    app_cfg: &AppConfig,
    engine_cfg: EngineConfig,
) -> Result<Arc<GatewayEngine>> {
    let dir = &app_cfg.data_dir;
    std::fs::create_dir_all(dir)
        .with_context(|| format!("failed to create data_dir '{}'", dir.display()))?;

    let sqlite_path = dir.join("config.db");
    let store_cfg = app_cfg.to_standalone_store_config();
    let pool = open_sqlite_pool_with_config(&sqlite_path, &store_cfg)
        .await
        .with_context(|| format!("failed to open SQLite store '{}'", sqlite_path.display()))?;

    let config_store = Arc::new(
        StandaloneConfigStore::from_pool(pool.clone())
            .await
            .context("failed to initialize StandaloneConfigStore")?,
    );
    let cdr_store = if engine_cfg.cdr.enabled && engine_cfg.cdr.store_enabled {
        let store = StandaloneCdrStore::from_pool(pool.clone())
            .await
            .context("failed to initialize StandaloneCdrStore")?;
        Some(AnyCdrStore::standalone(Arc::new(store)))
    } else {
        None
    };
    let ledger = Arc::new(
        StandaloneLedger::from_pool(pool)
            .await
            .context("failed to initialize StandaloneLedger")?,
    );

    let wal_path = dir.join("wal");
    let wal_cfg = app_cfg.to_wal_config()?;
    let watermarks = ledger.user_checkpoint_watermarks();
    let (message_log, recovery) = StandaloneMessageLog::open_with_watermarks(
        &wal_path,
        wal_cfg,
        ledger.checkpoint_wal_seq(),
        &watermarks,
    )
    .context("failed to open standalone WAL")?;
    let message_log = Arc::new(message_log);

    if !recovery.uncheckpointed_early_charges.is_empty() {
        let early_replayed = ledger
            .replay_early_charges(&recovery.uncheckpointed_early_charges)
            .await
            .context("failed to replay uncheckpointed WAL early charges")?;
        info!(early_replayed, "replayed uncheckpointed WAL early charges");
    }

    if !recovery.uncheckpointed_billing.is_empty() {
        let replayed = ledger
            .replay_billing_events(&recovery.uncheckpointed_billing)
            .await
            .context("failed to replay uncheckpointed WAL billing events")?;
        info!(replayed, "replayed uncheckpointed WAL billing events");
    }

    let dlr_path = dir.join("dlr");
    let dlr_cfg = app_cfg.to_dlr_config();
    let dlr_store = Arc::new(
        StandaloneDlrStore::open(&dlr_path, dlr_cfg)
            .context("failed to open standalone DLR store")?,
    );

    let cdr = Arc::new(CdrPipeline::new(engine_cfg.cdr.clone(), cdr_store, None));
    let engine = GatewayEngine::new_with_backends_and_cdr(
        engine_cfg,
        AnyMessageLog::standalone(message_log),
        AnyDlrStore::standalone(dlr_store),
        AnyLedger::standalone(ledger),
        AnyConfigStore::standalone(config_store),
        cdr,
    );
    engine
        .reload_snapshot()
        .await
        .context("failed to load initial gateway snapshot")?;
    Ok(engine)
}

async fn cmd_run(config_path: PathBuf) -> Result<()> {
    let app_cfg = AppConfig::load(&config_path)?;
    let telemetry_guard = init_tracing(
        &app_cfg.logging.level,
        app_cfg.logging.json,
        Some(&app_cfg.telemetry),
    );
    for warning in &app_cfg.deprecation_warnings {
        warn!("{warning}");
    }

    let engine_cfg = app_cfg.to_engine_config()?;
    let engine = if app_cfg.mode == "cluster" {
        let cluster_section = app_cfg
            .cluster
            .as_ref()
            .context("mode = \"cluster\" requires [cluster] configuration")?;
        let cluster_cfg = cluster_section.to_store_config();
        let nats_cfg = cluster_section.to_nats_client_config();
        let redacted_nats_urls: Vec<String> = cluster_cfg
            .nats_urls
            .iter()
            .map(|u| redact_nats_url(u))
            .collect();
        info!(
            node_id = %cluster_cfg.node_id,
            nats_urls = ?redacted_nats_urls,
            nats_tls = nats_cfg.tls_enabled || nats_cfg.tls_ca_cert.is_some(),
            stream_replicas = cluster_cfg.stream_replicas,
            "starting GatewayEngine in cluster mode"
        );
        GatewayEngine::open_cluster_with_nats(cluster_cfg, &nats_cfg, engine_cfg)
            .await
            .context("failed to initialize GatewayEngine in cluster mode")?
    } else {
        open_standalone_engine(&app_cfg, engine_cfg)
            .await
            .context("failed to initialize GatewayEngine")?
    };

    app_cfg.apply_bootstrap(&engine).await?;

    let cancel = derive_listener_cancel_token(&engine);
    let trusted_proxies = app_cfg.parsed_trusted_proxies()?;
    let tls_registry = Arc::new(TlsReloadRegistry::new());
    let base_http_opts = app_cfg.http.to_server_options(trusted_proxies.clone());

    // 1. Legacy HTTP (:1401)
    let legacy_listener = bind_reuseport_listener(app_cfg.http.legacy_bind)
        .with_context(|| format!("failed to bind legacy HTTP {}", app_cfg.http.legacy_bind))?;
    let legacy_opts = base_http_opts.clone();
    let legacy_app = build_legacy_router_with_options(engine.clone(), legacy_opts);
    let legacy_tls = match app_cfg.http.legacy_tls_config()? {
        Some(ref cfg) => {
            let reloadable = ReloadableHttpTls::from_config(cfg)
                .context("failed to load Legacy HTTP TLS certificate/private key")?;
            tls_registry.register_http("legacy_http", cfg, reloadable.clone());
            Some(reloadable)
        }
        None => None,
    };
    let legacy_cancel = cancel.clone();
    let legacy_addr = legacy_listener.local_addr()?;
    info!(
        %legacy_addr,
        tls = legacy_tls.is_some(),
        expose_metrics = app_cfg.http.expose_metrics,
        "Legacy HTTP API listening"
    );
    let legacy_task = tokio::spawn(async move {
        if let Err(err) =
            serve_http_reloadable(legacy_listener, legacy_app, legacy_tls, async move {
                legacy_cancel.cancelled().await
            })
            .await
        {
            error!(error = %err, "Legacy HTTP server error");
        }
    });

    // 2. REST + v2 HTTP (:1402)
    let rest_listener = bind_reuseport_listener(app_cfg.http.rest_bind)
        .with_context(|| format!("failed to bind REST/v2 HTTP {}", app_cfg.http.rest_bind))?;
    let rest_opts = base_http_opts.clone();
    let rest_app = build_rest_router_with_options(engine.clone(), rest_opts);
    let rest_tls = match app_cfg.http.rest_tls_config()? {
        Some(ref cfg) => {
            let reloadable = ReloadableHttpTls::from_config(cfg)
                .context("failed to load REST/v2 HTTP TLS certificate/private key")?;
            tls_registry.register_http("rest_http", cfg, reloadable.clone());
            Some(reloadable)
        }
        None => None,
    };
    let rest_cancel = cancel.clone();
    let rest_addr = rest_listener.local_addr()?;
    info!(%rest_addr, tls = rest_tls.is_some(), "REST + v2 HTTP API listening");
    let rest_task = tokio::spawn(async move {
        if let Err(err) = serve_http_reloadable(rest_listener, rest_app, rest_tls, async move {
            rest_cancel.cancelled().await
        })
        .await
        {
            error!(error = %err, "REST/v2 HTTP server error");
        }
    });

    // 3. Admin REST API (127.0.0.1:8991)
    let admin_listener = bind_reuseport_listener(app_cfg.admin.bind)
        .with_context(|| format!("failed to bind Admin HTTP {}", app_cfg.admin.bind))?;
    let mut admin_opts = base_http_opts;
    admin_opts.cors_allowed_origins = app_cfg.admin.cors_allowed_origins.clone();
    admin_opts.tls_reload_registry = Some(tls_registry.clone());
    let admin_app = build_admin_router_with_options(
        engine.clone(),
        app_cfg.effective_admin_token(),
        app_cfg.admin.insecure_dev_admin,
        admin_opts,
    );
    let admin_tls = match app_cfg.admin.tls_config()? {
        Some(ref cfg) => {
            let reloadable = ReloadableHttpTls::from_config(cfg)
                .context("failed to load Admin HTTP TLS certificate/private key")?;
            tls_registry.register_http("admin_http", cfg, reloadable.clone());
            Some(reloadable)
        }
        None => None,
    };
    let admin_cancel = cancel.clone();
    let admin_addr = admin_listener.local_addr()?;
    info!(
        %admin_addr,
        tls = admin_tls.is_some(),
        insecure_dev_admin = app_cfg.admin.insecure_dev_admin,
        "Admin REST API listening"
    );
    let admin_task = tokio::spawn(async move {
        if let Err(err) = serve_http_reloadable(admin_listener, admin_app, admin_tls, async move {
            admin_cancel.cancelled().await
        })
        .await
        {
            error!(error = %err, "Admin HTTP server error");
        }
    });

    // 3b. Optional dedicated Metrics HTTP server
    let metrics_task = if let Some(metrics_bind) = app_cfg.http.parsed_metrics_bind()? {
        let metrics_listener = bind_reuseport_listener(metrics_bind)
            .with_context(|| format!("failed to bind Metrics HTTP {metrics_bind}"))?;
        let metrics_app = build_metrics_router(engine.clone());
        let metrics_cancel = cancel.clone();
        let metrics_addr = metrics_listener.local_addr()?;
        info!(%metrics_addr, "Dedicated Metrics HTTP endpoint listening");
        Some(tokio::spawn(async move {
            if let Err(err) = serve_http(metrics_listener, metrics_app, None, async move {
                metrics_cancel.cancelled().await
            })
            .await
            {
                error!(error = %err, "Metrics HTTP server error");
            }
        }))
    } else {
        None
    };

    // 4. SMPP Server (:2775)
    let smpp_cfg = app_cfg.to_smpp_server_config();
    let smpp_server = SmppServer::new(
        smpp_cfg.clone(),
        engine.smpp_handler(),
        engine.smpp_registry.clone(),
        engine.smpp_stats.clone(),
        None,
    );
    let smpp_bind = app_cfg.smpp_server.bind;
    let smpp_cancel = cancel.clone();
    let smpp_task = tokio::spawn(async move {
        if let Err(err) = smpp_server.listen(smpp_bind, smpp_cancel).await {
            error!(error = %err, "SMPP server error");
        }
    });

    // 5. Optional SMPP TLS Server
    let smpp_tls_task = if let Some(tls_bind) = app_cfg.smpp_server.tls_bind {
        let (cert_path, key_path) = app_cfg
            .smpp_server
            .tls_pair()?
            .context("[smpp_server].tls_bind requires both tls_cert_path and tls_key_path")?;
        let tls = ReloadableServerTls::from_files(&cert_path, &key_path)
            .context("failed to load SMPP server TLS certificates")?;
        let tls_for_reload = tls.clone();
        tls_registry.register("smpp_tls", cert_path, key_path, move |cert, key| {
            tls_for_reload
                .reload_from_files(cert, key)
                .map_err(|e| e.to_string())
        });
        let tls_server = SmppServer::new(
            smpp_cfg,
            engine.smpp_handler(),
            engine.smpp_registry.clone(),
            engine.smpp_stats.clone(),
            Some(tls),
        );
        let tls_cancel = cancel.clone();
        Some(tokio::spawn(async move {
            if let Err(err) = tls_server.listen(tls_bind, tls_cancel).await {
                error!(error = %err, "SMPP TLS server error");
            }
        }))
    } else {
        None
    };

    // 6. Optional gRPC v2 Server
    let grpc_task = if let Some(ref raw_addr) = app_cfg.grpc.bind {
        let grpc_addr: SocketAddr = raw_addr
            .parse()
            .with_context(|| format!("invalid [grpc].bind '{raw_addr}'"))?;
        let grpc_listener = bind_grpc_reuseport_listener(grpc_addr)
            .with_context(|| format!("failed to bind gRPC v2 {grpc_addr}"))?;
        let grpc_tls = app_cfg.grpc.tls_config()?;
        let grpc_reloadable_tls = match grpc_tls {
            Some(ref cfg) => {
                let reloadable = ReloadableGrpcTls::from_config(cfg)
                    .context("failed to load gRPC v2 TLS certificate/private key")?;
                let tls_for_reload = reloadable.clone();
                tls_registry.register(
                    "grpc",
                    cfg.cert_pem_path.clone(),
                    cfg.key_pem_path.clone(),
                    move |cert, key| {
                        tls_for_reload
                            .reload_from_files(cert, key)
                            .map_err(|e| e.to_string())
                    },
                );
                Some(reloadable)
            }
            None => None,
        };
        let grpc_cfg = app_cfg
            .grpc
            .to_server_config(trusted_proxies, grpc_reloadable_tls);
        let grpc_engine = engine.clone();
        let grpc_cancel = cancel.clone();
        let local_grpc_addr = grpc_listener.local_addr()?;
        info!(
            grpc_addr = %local_grpc_addr,
            tls = grpc_cfg.reloadable_tls.is_some(),
            "gRPC v2 API listening"
        );
        Some(tokio::spawn(async move {
            if let Err(err) =
                serve_grpc_listener_with_config(grpc_listener, grpc_engine, grpc_cfg, grpc_cancel)
                    .await
            {
                error!(error = %err, "gRPC v2 server error");
            }
        }))
    } else {
        None
    };

    // 7. TLS certificate hot-reload: Unix SIGHUP handler + periodic file watcher (30s)
    #[cfg(unix)]
    let sighup_task = {
        let reg = tls_registry.clone();
        let sig_cancel = cancel.clone();
        Some(tokio::spawn(async move {
            let Ok(mut sig) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
            else {
                warn!("failed to install SIGHUP handler for TLS certificate reload");
                return;
            };
            loop {
                tokio::select! {
                    _ = sig_cancel.cancelled() => break,
                    maybe = sig.recv() => {
                        if maybe.is_none() {
                            break;
                        }
                        if reg.is_empty() {
                            info!("SIGHUP received: no TLS listeners configured");
                            continue;
                        }
                        let reg_clone = reg.clone();
                        match tokio::task::spawn_blocking(move || reg_clone.reload_all()).await {
                            Ok(summary) if summary.failed == 0 => {
                                info!(
                                    total = summary.total,
                                    reloaded = summary.reloaded,
                                    "SIGHUP TLS certificate hot-reload succeeded"
                                );
                            }
                            Ok(summary) => {
                                warn!(
                                    total = summary.total,
                                    reloaded = summary.reloaded,
                                    failed = summary.failed,
                                    listeners = ?summary.listeners,
                                    "SIGHUP TLS certificate hot-reload completed with errors; previous certs kept active for failed listeners"
                                );
                            }
                            Err(err) => {
                                warn!(error = %err, "SIGHUP TLS reload task join error");
                            }
                        }
                    }
                }
            }
        }))
    };
    #[cfg(not(unix))]
    let sighup_task: Option<tokio::task::JoinHandle<()>> = None;

    let tls_watcher_task = if !tls_registry.is_empty() {
        info!(
            listeners = tls_registry.len(),
            interval_secs = DEFAULT_TLS_WATCH_INTERVAL.as_secs(),
            "TLS certificate hot-reload watcher enabled"
        );
        Some(tls_registry.spawn_watcher(DEFAULT_TLS_WATCH_INTERVAL, cancel.clone()))
    } else {
        None
    };

    wait_for_shutdown_signal().await;
    info!("shutdown signal received; draining servers and engine");
    trigger_graceful_shutdown(&engine, &cancel);

    let mut tasks = vec![
        ("legacy", legacy_task),
        ("rest", rest_task),
        ("admin", admin_task),
        ("smpp", smpp_task),
    ];
    for (name, task) in [
        ("sighup", sighup_task),
        ("tls_watcher", tls_watcher_task),
        ("metrics", metrics_task),
        ("smpp_tls", smpp_tls_task),
        ("grpc", grpc_task),
    ] {
        if let Some(task) = task {
            tasks.push((name, task));
        }
    }
    let stragglers = drain_tasks_bounded(tasks, DEFAULT_SHUTDOWN_DRAIN_TIMEOUT).await;
    if !stragglers.is_empty() {
        warn!(
            ?stragglers,
            timeout_secs = DEFAULT_SHUTDOWN_DRAIN_TIMEOUT.as_secs(),
            "listener drain timed out; aborted straggler tasks"
        );
    }

    // Always reached: WAL flush, ledger checkpoint and HA lease release must run before SIGKILL.
    engine.shutdown().await;
    info!("smsg shutdown complete");
    telemetry_guard.shutdown();
    Ok(())
}

/// Derives the listener shutdown token from `engine.cancel` so listener drain, `/readyz`,
/// `/secure/sendbatch`, and gRPC `StreamSubmit` share one shutdown signal.
fn derive_listener_cancel_token(engine: &GatewayEngine) -> CancellationToken {
    engine.cancel.child_token()
}

/// Cancels both `engine.cancel` and `listener_cancel` at the start of graceful listener drain
/// so `/readyz` flips to `503` and in-flight batch/stream tasks exit immediately.
fn trigger_graceful_shutdown(engine: &GatewayEngine, listener_cancel: &CancellationToken) {
    engine.cancel.cancel();
    listener_cancel.cancel();
}

/// Upper bound on how long `smsg` waits for listener tasks to drain after a shutdown signal
/// before aborting them and running `engine.shutdown()`.
const DEFAULT_SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(15);

/// Awaits all `tasks` against one shared deadline (`timeout` from now), so total wait is the
/// slowest task's completion time capped at `timeout`, not the sum. Tasks still running at the
/// deadline are aborted; their names are returned.
async fn drain_tasks_bounded<T>(
    tasks: Vec<(&'static str, tokio::task::JoinHandle<T>)>,
    timeout: Duration,
) -> Vec<&'static str> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut stragglers = Vec::new();
    for (name, mut task) in tasks {
        if tokio::time::timeout_at(deadline, &mut task).await.is_err() {
            task.abort();
            stragglers.push(name);
        }
    }
    stragglers
}

async fn cmd_sim(sim: SimCommands) -> Result<()> {
    let _telemetry_guard = init_tracing("info", false, None);
    match sim {
        SimCommands::Smsc {
            bind,
            latency_ms,
            window,
            dlr,
            dlr_before_resp_prob,
        } => {
            let smsc = SmscSimulator::start(SmscSimConfig {
                bind_addr: bind,
                latency: Duration::from_millis(latency_ms),
                window,
                dlr_enabled: dlr,
                dlr_before_resp_prob,
                ..Default::default()
            })
            .await?;
            info!(addr = %smsc.local_addr(), dlr, latency_ms, "SMSC simulator running (Ctrl+C to stop)");
            wait_for_shutdown_signal().await;
            let stats = smsc.stats().snapshot();
            println!("{}", serde_json::to_string_pretty(&stats)?);
            smsc.shutdown();
            Ok(())
        }
        SimCommands::Esme(args) => {
            let resolved = tokio::net::lookup_host(&args.target)
                .await
                .with_context(|| format!("failed to resolve target '{}'", args.target))?
                .next()
                .with_context(|| format!("target '{}' resolved to no addresses", args.target))?;

            let interface_version = match args.version.trim() {
                "3.4" | "34" | "0x34" => 0x34u8,
                "5.0" | "5" | "50" | "0x50" => 0x50u8,
                other => anyhow::bail!("unsupported SMPP version '{other}' (expected 3.4 or 5.0)"),
            };
            let bind_mode = match args.bind_mode.trim().to_ascii_lowercase().as_str() {
                "transceiver" | "trx" => EsmeBindMode::Transceiver,
                "transmitter" | "tx" => EsmeBindMode::Transmitter,
                other => anyhow::bail!(
                    "unsupported --bind-mode '{other}' (expected transceiver or transmitter)"
                ),
            };
            let max_messages = args.count.filter(|&n| n > 0);
            if args.duration_secs == 0 && max_messages.is_none() {
                anyhow::bail!("either --duration-secs > 0 or --count > 0 is required");
            }

            let tls_server_name = args.tls_server_name.or_else(|| {
                args.target
                    .rsplit_once(':')
                    .map(|(h, _)| h.trim_matches(|c| c == '[' || c == ']').to_owned())
            });

            let cancel = CancellationToken::new();
            let sig_cancel = cancel.clone();
            tokio::spawn(async move {
                wait_for_shutdown_signal().await;
                sig_cancel.cancel();
            });

            let (obs_tx, obs_task) = if args.live {
                let (tx, mut rx) = tokio::sync::mpsc::channel::<EsmeStreamEvent>(256);
                let task = tokio::spawn(async move {
                    while let Some(ev) = rx.recv().await {
                        if let EsmeStreamEvent::Tick(t) = ev {
                            eprintln!(
                                "[{:>5.1}s] binds={}/{} tps={:.1} ok_tps={:.1} sent={} ok={} err={} dlrs={} p50={:.2}ms p95={:.2}ms p99={:.2}ms",
                                t.elapsed_secs,
                                t.active_binds,
                                t.target_binds,
                                t.submit_tps,
                                t.ok_tps,
                                t.total_sent,
                                t.total_ok,
                                t.total_err,
                                t.dlrs_received,
                                t.latency_p50_ms,
                                t.latency_p95_ms,
                                t.latency_p99_ms,
                            );
                        }
                    }
                });
                (Some(tx), Some(task))
            } else {
                (None, None)
            };

            let report = run_esme_load_with_observer(
                EsmeLoadConfig {
                    target: resolved,
                    system_id: args.system_id,
                    password: args.password,
                    system_type: args.system_type,
                    interface_version,
                    bind_mode,
                    binds: args.binds,
                    window: args.window,
                    rate: args.rate,
                    duration: Duration::from_secs(args.duration_secs),
                    max_messages,
                    request_dlr: args.dlr,
                    registered_delivery: args.registered_delivery,
                    source_addr: args.source_addr,
                    source_addr_ton: args.source_ton,
                    source_addr_npi: args.source_npi,
                    source_addr_range: args.source_range.max(1),
                    dest_addr: args.dest_addr,
                    dest_addr_ton: args.dest_ton,
                    dest_addr_npi: args.dest_npi,
                    dest_addr_range: args.dest_range.max(1),
                    service_type: args.service_type,
                    esm_class: args.esm_class,
                    protocol_id: args.protocol_id,
                    priority_flag: args.priority_flag,
                    data_coding: args.data_coding,
                    schedule_delivery_time: args.schedule_delivery_time,
                    validity_period: args.validity_period,
                    message: args.message,
                    tls: args.tls,
                    tls_server_name,
                    tls_ca_path: args.tls_ca_path,
                    tls_insecure_skip_verify: args.tls_insecure_skip_verify,
                    tick_interval: Duration::from_secs(1),
                    dlr_drain_timeout: Duration::from_secs(args.dlr_drain_secs),
                },
                cancel,
                obs_tx,
            )
            .await?;
            if let Some(t) = obs_task {
                let _ = t.await;
            }
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
        SimCommands::Web {
            bind,
            host,
            port,
            system_id,
            password,
        } => {
            let web = LoadTestWebServer::start(LoadTestWebConfig {
                bind,
                default_host: host,
                default_port: port,
                default_system_id: system_id,
                default_password: password,
            })
            .await?;
            info!(
                url = %web.base_url(),
                "SMPP Load Test Web UI running (Ctrl+C to stop)"
            );
            wait_for_shutdown_signal().await;
            web.shutdown().await;
            Ok(())
        }
        SimCommands::Http {
            url,
            concurrency,
            duration_secs,
        } => {
            let report = run_http_load(HttpLoadConfig {
                url,
                concurrency,
                duration: Duration::from_secs(duration_secs),
            })
            .await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
        SimCommands::Grpc {
            target,
            username,
            password,
            streams,
            in_flight,
            duration_secs,
            to,
            content,
        } => {
            let report = run_grpc_load(GrpcLoadConfig {
                target,
                username,
                password,
                streams,
                in_flight_per_stream: in_flight,
                duration: Duration::from_secs(duration_secs),
                to,
                content,
            })
            .await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
        SimCommands::Sink { bind } => {
            let sink = WebhookSink::start(bind).await?;
            info!(url = %sink.base_url(), "Webhook sink running (Ctrl+C to stop)");
            wait_for_shutdown_signal().await;
            let stats = sink.stats();
            println!(
                "{}",
                serde_json::json!({
                    "total_dlr": stats.total_dlr,
                    "unique_dlr_keys": stats.unique_dlr_keys,
                    "duplicate_dlr": stats.duplicate_dlr,
                    "total_mo": stats.total_mo,
                })
            );
            sink.shutdown();
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal loopback OTLP/HTTP collector: accepts one request, records its
    /// request line, and replies `200 OK`.
    fn spawn_loopback_otlp_collector() -> (String, std::sync::mpsc::Receiver<String>) {
        use std::io::{BufRead, BufReader, Read, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let Ok((stream, _)) = listener.accept() else {
                return;
            };
            let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
            let mut request_line = String::new();
            if reader.read_line(&mut request_line).is_err() {
                return;
            }
            let mut content_length = 0usize;
            loop {
                let mut header = String::new();
                if reader.read_line(&mut header).is_err() || header.trim().is_empty() {
                    break;
                }
                if let Some((name, value)) = header.split_once(':')
                    && name.eq_ignore_ascii_case("content-length")
                {
                    content_length = value.trim().parse().unwrap_or(0);
                }
            }
            let mut body = vec![0u8; content_length];
            let _ = reader.read_exact(&mut body);
            let mut stream = stream;
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            let _ = tx.send(format!("{} body={}", request_line.trim_end(), body.len()));
        });
        (format!("http://{addr}/v1/traces"), rx)
    }

    #[tokio::test]
    async fn otlp_tracing_exports_span_to_loopback_inside_tokio_without_panic() {
        use opentelemetry::trace::{Tracer as _, TracerProvider as _};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let panics = Arc::new(AtomicUsize::new(0));
        let hook_panics = Arc::clone(&panics);
        let previous_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            hook_panics.fetch_add(1, Ordering::SeqCst);
            previous_hook(info);
        }));

        let (endpoint, received) = spawn_loopback_otlp_collector();
        let tel = config::TelemetryConfig {
            otlp_endpoint: Some(endpoint.clone()),
            service_name: "smsg-otlp-test".to_owned(),
            sample_ratio: 1.0,
        };
        let provider = build_otlp_tracer_provider(&endpoint, &tel).expect("build OTLP provider");
        provider
            .tracer("smsg-rs")
            .in_span("otlp-loopback-span", |_cx| {});

        let guard = TelemetryGuard {
            tracer_provider: Some(provider),
        };
        guard.shutdown();

        let request = received
            .recv_timeout(Duration::from_secs(5))
            .expect("loopback collector must receive an OTLP export request");
        assert!(
            request.starts_with("POST /v1/traces "),
            "unexpected request: {request}"
        );
        assert!(
            !request.ends_with("body=0"),
            "export body must not be empty"
        );
        assert_eq!(panics.load(Ordering::SeqCst), 0, "no panics allowed");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn otlp_telemetry_guard_drop_flushes_spans_inside_multi_thread_runtime() {
        use opentelemetry::trace::{Tracer as _, TracerProvider as _};

        let (endpoint, received) = spawn_loopback_otlp_collector();
        let tel = config::TelemetryConfig::default();
        let provider = build_otlp_tracer_provider(&endpoint, &tel).expect("build OTLP provider");
        provider
            .tracer("smsg-rs")
            .in_span("otlp-drop-span", |_cx| {});

        drop(TelemetryGuard {
            tracer_provider: Some(provider),
        });

        let request = received
            .recv_timeout(Duration::from_secs(5))
            .expect("dropping the guard must flush spans to the collector");
        assert!(
            request.starts_with("POST /v1/traces "),
            "unexpected request: {request}"
        );
    }

    #[test]
    fn shutdown_drain_timeout_default_is_15s() {
        assert_eq!(DEFAULT_SHUTDOWN_DRAIN_TIMEOUT, Duration::from_secs(15));
    }

    #[tokio::test]
    async fn drain_tasks_bounded_waits_concurrently_and_aborts_stragglers() {
        let quick_a = tokio::spawn(async {
            tokio::time::sleep(Duration::from_millis(150)).await;
        });
        let quick_b = tokio::spawn(async {
            tokio::time::sleep(Duration::from_millis(150)).await;
        });
        let stuck = tokio::spawn(std::future::pending::<()>());
        let stuck_abort = stuck.abort_handle();

        let started = tokio::time::Instant::now();
        let stragglers = drain_tasks_bounded(
            vec![("quick_a", quick_a), ("stuck", stuck), ("quick_b", quick_b)],
            Duration::from_millis(400),
        )
        .await;
        let elapsed = started.elapsed();

        assert_eq!(stragglers, vec!["stuck"]);
        assert!(
            elapsed >= Duration::from_millis(400) && elapsed < Duration::from_secs(2),
            "drain must be capped at the shared timeout, took {elapsed:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(stuck_abort.is_finished(), "straggler task must be aborted");
    }

    #[tokio::test]
    async fn drain_tasks_bounded_returns_immediately_when_all_tasks_finish() {
        let tasks: Vec<_> = (0..4)
            .map(|_| {
                (
                    "listener",
                    tokio::spawn(async {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }),
                )
            })
            .collect();
        let started = tokio::time::Instant::now();
        let stragglers = drain_tasks_bounded(tasks, Duration::from_secs(5)).await;
        let elapsed = started.elapsed();
        assert!(stragglers.is_empty());
        assert!(
            elapsed < Duration::from_millis(350),
            "tasks must be drained concurrently, took {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn graceful_shutdown_cancels_engine_and_listener_tokens_together() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let engine = GatewayEngine::open(dir.path(), EngineConfig::default())
            .await
            .expect("open engine");
        let listener_cancel = derive_listener_cancel_token(&engine);

        assert!(engine.readiness_check().await.is_ok());
        assert!(!engine.cancel.is_cancelled());
        assert!(!listener_cancel.is_cancelled());

        trigger_graceful_shutdown(&engine, &listener_cancel);

        assert!(engine.cancel.is_cancelled());
        assert!(listener_cancel.is_cancelled());
        assert!(
            engine.readiness_check().await.is_err(),
            "/readyz must fail immediately when graceful shutdown begins"
        );

        engine.shutdown().await;
    }

    #[test]
    fn config_rejects_empty_admin_token_when_not_insecure_dev() {
        let tmp = std::env::temp_dir().join("smsg-test-empty-token.toml");
        std::fs::write(
            &tmp,
            r#"
mode = "standalone"
data_dir = "/tmp/smsg-test-data"
[admin]
bind = "127.0.0.1:8991"
insecure_dev_admin = false
"#,
        )
        .unwrap();
        let res = AppConfig::load(&tmp);
        let _ = std::fs::remove_file(&tmp);
        assert!(res.is_err());
    }

    #[test]
    fn bench_and_example_configs_parse_cleanly() {
        let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        let bench = workspace_root.join("bench/smsg.bench.toml");
        if bench.exists() {
            let cfg = AppConfig::load(&bench).expect("bench/smsg.bench.toml should parse");
            assert!(cfg.admin.insecure_dev_admin);
            assert!(cfg.security.allow_private_webhooks);
            assert_eq!(cfg.grpc.bind.as_deref(), Some("127.0.0.1:50051"));
            assert_eq!(cfg.bootstrap.users.len(), 1);
            assert_eq!(cfg.bootstrap.smpp_connectors.len(), 1);
            assert_eq!(cfg.bootstrap.mt_routes.len(), 1);
        }
        let example = workspace_root.join("config/smsg.example.toml");
        if example.exists() {
            // Without SMSG_ADMIN_TOKEN, the placeholder token in smsg.example.toml must be rejected.
            assert!(
                AppConfig::load_with_env(&example, |_| None).is_err(),
                "config/smsg.example.toml placeholder token must be rejected without env override"
            );
            let cfg = AppConfig::load_with_env(&example, |k| {
                (k == "SMSG_ADMIN_TOKEN").then(|| "prod-strong-token-example-0123456789".to_owned())
            })
            .expect("config/smsg.example.toml should parse with strong SMSG_ADMIN_TOKEN");
            assert_eq!(cfg.schema_version, 1);
            assert!(
                cfg.deprecation_warnings.is_empty(),
                "config/smsg.example.toml must not use deprecated TLS keys: {:?}",
                cfg.deprecation_warnings
            );
            assert_eq!(cfg.mode, "standalone");
            assert_eq!(cfg.grpc.bind.as_deref(), Some("127.0.0.1:50051"));
            assert!(cfg.compat.refund_on_permanent_failure);
        }
        let cluster_example = workspace_root.join("deploy/config/smsg-cluster.toml");
        if cluster_example.exists() {
            // Without SMSG_ADMIN_TOKEN, missing admin token must be rejected.
            assert!(
                AppConfig::load_with_env(&cluster_example, |_| None).is_err(),
                "deploy/config/smsg-cluster.toml without SMSG_ADMIN_TOKEN must be rejected"
            );
            let cfg = AppConfig::load_with_env(&cluster_example, |k| match k {
                "SMSG_ADMIN_TOKEN" => Some("prod-strong-cluster-token-0123456789".to_owned()),
                "SMSG_NATS_TOKEN" => Some("nats-secret-token".to_owned()),
                _ => None,
            })
            .expect("deploy/config/smsg-cluster.toml should parse with SMSG_ADMIN_TOKEN");
            assert_eq!(cfg.mode, "cluster");
            assert_eq!(cfg.grpc.bind.as_deref(), Some("0.0.0.0:50051"));
            assert!(cfg.compat.refund_on_permanent_failure);
            let cluster_section = cfg.cluster.as_ref().expect("cluster section present");
            let store_cfg = cluster_section.to_store_config();
            assert_eq!(store_cfg.nats_urls.len(), 3);
            assert_eq!(store_cfg.stream_replicas, 3);
            assert_eq!(store_cfg.lease_ttl_secs, 15);
            assert_eq!(store_cfg.credit_lease_chunk.micros(), 100_000_000);
            let nats_cfg = cluster_section.to_nats_client_config();
            assert_eq!(nats_cfg.token.as_deref(), Some("nats-secret-token"));
        }
    }

    #[test]
    fn cluster_mode_validation_requires_cluster_section_and_urls() {
        let tmp = std::env::temp_dir().join("smsg-test-cluster-missing.toml");
        std::fs::write(
            &tmp,
            r#"
mode = "cluster"
[admin]
insecure_dev_admin = true
"#,
        )
        .unwrap();
        let res = AppConfig::load(&tmp);
        let _ = std::fs::remove_file(&tmp);
        assert!(res.is_err());

        let tmp2 = std::env::temp_dir().join("smsg-test-cluster-empty-nats.toml");
        std::fs::write(
            &tmp2,
            r#"
mode = "cluster"
[admin]
insecure_dev_admin = true
[cluster]
nats_urls = []
postgres_url = "postgres://smsg:smsg@127.0.0.1:5432/smsg"
"#,
        )
        .unwrap();
        let res2 = AppConfig::load(&tmp2);
        let _ = std::fs::remove_file(&tmp2);
        assert!(res2.is_err());
    }

    #[test]
    fn cli_parses_sim_grpc_defaults() {
        let cli = Cli::try_parse_from(["smsg", "sim", "grpc"]).expect("parse sim grpc");
        match cli.command {
            Commands::Sim {
                sim:
                    SimCommands::Grpc {
                        target,
                        username,
                        password,
                        streams,
                        in_flight,
                        duration_secs,
                        to,
                        content,
                    },
            } => {
                assert_eq!(target, "http://127.0.0.1:50051");
                assert_eq!(username, "bench");
                assert_eq!(password, "benchpw");
                assert_eq!(streams, 8);
                assert_eq!(in_flight, 64);
                assert_eq!(duration_secs, 10);
                assert_eq!(to, "628123456789");
                assert_eq!(content, "hello");
            }
            _ => panic!("expected SimCommands::Grpc"),
        }
    }

    #[test]
    fn cli_parses_migrate_and_config_subcommands() {
        let cli = Cli::try_parse_from([
            "smsg", "migrate", "jasmin", "--input", "dump.txt", "--output", "out.toml", "--format",
            "toml",
        ])
        .expect("parse migrate jasmin");
        assert!(matches!(
            cli.command,
            Commands::Migrate {
                migrate: MigrateCommands::Jasmin { .. }
            }
        ));

        let cli_exp = Cli::try_parse_from([
            "smsg",
            "config",
            "export",
            "-c",
            "smsg.toml",
            "-o",
            "snap.json",
        ])
        .expect("parse config export");
        assert!(matches!(
            cli_exp.command,
            Commands::Config {
                cfg: ConfigCommands::Export { .. }
            }
        ));

        let cli_app = Cli::try_parse_from([
            "smsg",
            "config",
            "apply",
            "-c",
            "smsg.toml",
            "-f",
            "snap.json",
            "--dry-run",
        ])
        .expect("parse config apply");
        match cli_app.command {
            Commands::Config {
                cfg: ConfigCommands::Apply { dry_run, .. },
            } => assert!(dry_run),
            _ => panic!("expected ConfigCommands::Apply"),
        }
    }

    #[test]
    fn cli_parses_ctl_subcommand() {
        let cli = Cli::try_parse_from([
            "smsg",
            "ctl",
            "--url",
            "http://127.0.0.1:8991",
            "--token",
            "tok",
            "--json",
            "routes",
            "test",
            "--direction",
            "mt",
            "--to",
            "628123456789",
        ])
        .expect("parse smsg ctl routes test");
        match cli.command {
            Commands::Ctl(args) => {
                assert_eq!(args.url, "http://127.0.0.1:8991");
                assert_eq!(args.token.as_deref(), Some("tok"));
                assert!(args.json);
                assert!(matches!(
                    args.command,
                    smsg::ctl::CtlCommand::Routes {
                        cmd: smsg::ctl::RoutesCommand::Test { .. }
                    }
                ));
            }
            _ => panic!("expected Commands::Ctl"),
        }
    }

    #[test]
    fn telemetry_security_and_audit_config_parses_and_validates() {
        let tmp = std::env::temp_dir().join("smsg-test-telemetry-valid.toml");
        std::fs::write(
            &tmp,
            r#"
mode = "standalone"
data_dir = "/tmp/smsg-test-data"
[admin]
insecure_dev_admin = true
[security]
webhook_signing_secret = "whsec-test-123"
[logging]
audit_log_path = "/tmp/smsg-test-audit.jsonl"
[telemetry]
otlp_endpoint = "http://127.0.0.1:4318/v1/traces"
service_name = "smsg-test"
sample_ratio = 0.25
"#,
        )
        .unwrap();
        let cfg = AppConfig::load(&tmp).expect("valid telemetry config");
        let _ = std::fs::remove_file(&tmp);

        assert_eq!(
            cfg.telemetry.otlp_endpoint.as_deref(),
            Some("http://127.0.0.1:4318/v1/traces")
        );
        assert_eq!(cfg.telemetry.service_name, "smsg-test");
        assert!((cfg.telemetry.sample_ratio - 0.25).abs() < f64::EPSILON);

        let eng_cfg = cfg.to_engine_config().expect("to_engine_config");
        assert_eq!(
            eng_cfg.webhook_signing_secret.as_deref(),
            Some("whsec-test-123")
        );
        assert_eq!(
            eng_cfg.audit_log_path.as_deref(),
            Some(std::path::Path::new("/tmp/smsg-test-audit.jsonl"))
        );

        // Invalid sample_ratio > 1.0 must be rejected.
        let tmp_bad = std::env::temp_dir().join("smsg-test-telemetry-bad-ratio.toml");
        std::fs::write(
            &tmp_bad,
            r#"
mode = "standalone"
[admin]
insecure_dev_admin = true
[telemetry]
sample_ratio = 1.5
"#,
        )
        .unwrap();
        let bad_res = AppConfig::load(&tmp_bad);
        let _ = std::fs::remove_file(&tmp_bad);
        assert!(bad_res.is_err());
    }

    #[test]
    fn config_rejects_known_placeholder_admin_tokens() {
        let dir = tempfile::tempdir().unwrap();
        for placeholder in config::KNOWN_PLACEHOLDER_ADMIN_TOKENS {
            let path = dir.path().join("placeholder.toml");
            std::fs::write(
                &path,
                format!(
                    r#"
mode = "standalone"
[admin]
token = "{placeholder}"
insecure_dev_admin = false
"#
                ),
            )
            .unwrap();
            let err = AppConfig::load_with_env(&path, |_| None)
                .expect_err("placeholder token must be rejected");
            assert!(
                err.to_string().contains("placeholder"),
                "expected placeholder rejection message, got: {err}"
            );

            // Overriding with a strong SMSG_ADMIN_TOKEN succeeds.
            let ok = AppConfig::load_with_env(&path, |k| {
                (k == "SMSG_ADMIN_TOKEN").then(|| "strong-random-token-987654321".to_owned())
            })
            .expect("env override should bypass placeholder");
            assert_eq!(
                ok.effective_admin_token().as_deref(),
                Some("strong-random-token-987654321")
            );
        }
    }

    #[test]
    fn config_parses_trusted_proxies_tls_metrics_nats_and_refund_policy() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("full.toml");
        std::fs::write(
            &path,
            r#"
mode = "cluster"
trusted_proxies = ["192.168.10.5"]

[http]
legacy_bind = "0.0.0.0:1401"
rest_bind = "0.0.0.0:1402"
tls_cert_path = "/etc/smsg/http.crt"
tls_key_path = "/etc/smsg/http.key"
rest_tls_cert_path = "/etc/smsg/rest.crt"
rest_tls_key_path = "/etc/smsg/rest.key"
expose_metrics = false
metrics_bind = "127.0.0.1:9100"

[grpc]
bind = "0.0.0.0:50051"
cert_path = "/etc/smsg/grpc.crt"
key_path = "/etc/smsg/grpc.key"

[admin]
bind = "127.0.0.1:8991"
token = "very-strong-admin-secret"
tls_cert_path = "/etc/smsg/admin.crt"
tls_key_path = "/etc/smsg/admin.key"

[cluster]
nats_urls = ["nats://nats-1:4222"]
nats_token = "toml-token"
nats_creds_path = "/etc/smsg/nats.creds"
nats_tls_enabled = true
nats_tls_ca_cert = "/etc/smsg/nats-ca.crt"
postgres_url = "postgres://smsg@pg:5432/smsg"

[security]
trusted_proxies = ["10.0.0.0/8", "172.16.0.0/12"]

[compat]
refund_on_permanent_failure = false
"#,
        )
        .unwrap();

        let cfg = AppConfig::load_with_env(&path, |k| {
            (k == "SMSG_NATS_TOKEN").then(|| "env-nats-token".to_owned())
        })
        .expect("full config should parse");

        assert!(!cfg.http.expose_metrics);
        assert_eq!(
            cfg.http.parsed_metrics_bind().unwrap(),
            Some("127.0.0.1:9100".parse().unwrap())
        );
        let legacy_tls = cfg.http.legacy_tls_config().unwrap().unwrap();
        assert_eq!(legacy_tls.cert_path, PathBuf::from("/etc/smsg/http.crt"));
        assert_eq!(legacy_tls.key_path, PathBuf::from("/etc/smsg/http.key"));
        let rest_tls = cfg.http.rest_tls_config().unwrap().unwrap();
        assert_eq!(rest_tls.cert_path, PathBuf::from("/etc/smsg/rest.crt"));
        assert_eq!(rest_tls.key_path, PathBuf::from("/etc/smsg/rest.key"));
        let admin_tls = cfg.admin.tls_config().unwrap().unwrap();
        assert_eq!(admin_tls.cert_path, PathBuf::from("/etc/smsg/admin.crt"));
        let grpc_tls = cfg.grpc.tls_config().unwrap().unwrap();
        assert_eq!(grpc_tls.cert_pem_path, PathBuf::from("/etc/smsg/grpc.crt"));

        let proxies = cfg.parsed_trusted_proxies().unwrap();
        assert_eq!(proxies.len(), 3);
        assert!(proxies.contains(&"10.0.0.0/8".parse().unwrap()));
        assert!(proxies.contains(&"172.16.0.0/12".parse().unwrap()));
        assert!(proxies.contains(&"192.168.10.5/32".parse().unwrap()));

        let nats_cfg = cfg.cluster.as_ref().unwrap().to_nats_client_config();
        assert_eq!(nats_cfg.token.as_deref(), Some("env-nats-token"));
        assert_eq!(
            nats_cfg.creds_path.as_deref(),
            Some(std::path::Path::new("/etc/smsg/nats.creds"))
        );
        assert!(nats_cfg.tls_enabled);
        assert_eq!(
            nats_cfg.tls_ca_cert.as_deref(),
            Some(std::path::Path::new("/etc/smsg/nats-ca.crt"))
        );

        let eng_cfg = cfg.to_engine_config().unwrap();
        assert!(!eng_cfg.refund_on_permanent_failure);

        // Half-configured TLS (cert without key) must fail validation.
        let bad_tls = dir.path().join("bad-tls.toml");
        std::fs::write(
            &bad_tls,
            r#"
mode = "standalone"
[admin]
insecure_dev_admin = true
tls_cert_path = "/etc/smsg/admin.crt"
"#,
        )
        .unwrap();
        assert!(AppConfig::load_with_env(&bad_tls, |_| None).is_err());

        // Invalid trusted proxy CIDR must fail validation.
        let bad_proxy = dir.path().join("bad-proxy.toml");
        std::fs::write(
            &bad_proxy,
            r#"
mode = "standalone"
[admin]
insecure_dev_admin = true
[security]
trusted_proxies = ["not-a-cidr"]
"#,
        )
        .unwrap();
        assert!(AppConfig::load_with_env(&bad_proxy, |_| None).is_err());
    }

    #[test]
    fn nats_url_redaction_strips_embedded_credentials() {
        assert_eq!(
            redact_nats_url("nats://user:s3cr3t@nats-1.internal:4222"),
            "nats://***@nats-1.internal:4222"
        );
        assert_eq!(
            redact_nats_url("tls://my-bearer-token@nats-1:4222"),
            "tls://***@nats-1:4222"
        );
        assert_eq!(
            redact_nats_url("nats://user:p@ssword@nats-1:4222/path"),
            "nats://***@nats-1:4222/path"
        );
        assert_eq!(redact_nats_url("user:pass@nats-1:4222"), "***@nats-1:4222");
        assert_eq!(redact_nats_url("nats://nats-1:4222"), "nats://nats-1:4222");
    }

    #[test]
    fn cli_hash_password_supports_stdin_and_positional() {
        let cli_stdin = Cli::try_parse_from(["smsg", "user", "hash-password", "--stdin"])
            .expect("parse hash-password --stdin");
        match cli_stdin.command {
            Commands::User {
                user: UserCommands::HashPassword { plain, stdin },
            } => {
                assert!(plain.is_none());
                assert!(stdin);
            }
            _ => panic!("expected UserCommands::HashPassword"),
        }

        let cli_pos = Cli::try_parse_from(["smsg", "user", "hash-password", "my-secret"])
            .expect("parse hash-password positional");
        match cli_pos.command {
            Commands::User {
                user: UserCommands::HashPassword { plain, stdin },
            } => {
                assert_eq!(plain.as_deref(), Some("my-secret"));
                assert!(!stdin);
            }
            _ => panic!("expected UserCommands::HashPassword"),
        }

        // Neither positional nor --stdin must fail.
        assert!(Cli::try_parse_from(["smsg", "user", "hash-password"]).is_err());
        // Both positional and --stdin must fail.
        assert!(Cli::try_parse_from(["smsg", "user", "hash-password", "--stdin", "pw"]).is_err());

        // Reader helper trims trailing CR/LF and rejects empty input.
        assert_eq!(
            read_password_from_reader(std::io::Cursor::new(b"s3cr3t pass \r\n")).unwrap(),
            "s3cr3t pass "
        );
        assert!(read_password_from_reader(std::io::Cursor::new(b"\n")).is_err());
    }

    #[test]
    fn cli_parses_sim_esme_extended_and_sim_web() {
        let cli_esme = Cli::try_parse_from([
            "smsg",
            "sim",
            "esme",
            "--target",
            "smsc.internal:2776",
            "--system-id",
            "user1",
            "--password",
            "secret",
            "--version",
            "5.0",
            "--bind-mode",
            "transmitter",
            "--binds",
            "8",
            "--window",
            "128",
            "--rate",
            "5000",
            "--count",
            "100000",
            "--duration-secs",
            "0",
            "--source-addr",
            "447000000000",
            "--source-range",
            "10",
            "--dest-addr",
            "628120000000",
            "--dest-range",
            "1000",
            "--tls",
            "--live",
        ])
        .expect("parse extended sim esme");
        match cli_esme.command {
            Commands::Sim {
                sim: SimCommands::Esme(args),
            } => {
                assert_eq!(args.target, "smsc.internal:2776");
                assert_eq!(args.version, "5.0");
                assert_eq!(args.bind_mode, "transmitter");
                assert_eq!(args.count, Some(100_000));
                assert_eq!(args.source_range, 10);
                assert_eq!(args.dest_range, 1000);
                assert!(args.tls);
                assert!(args.live);
            }
            _ => panic!("expected SimCommands::Esme"),
        }

        let cli_web = Cli::try_parse_from([
            "smsg",
            "sim",
            "web",
            "--bind",
            "127.0.0.1:9099",
            "--host",
            "10.0.1.20",
            "--port",
            "2775",
            "--system-id",
            "bench",
        ])
        .expect("parse sim web");
        match cli_web.command {
            Commands::Sim {
                sim:
                    SimCommands::Web {
                        bind,
                        host,
                        port,
                        system_id,
                        ..
                    },
            } => {
                assert_eq!(bind, "127.0.0.1:9099".parse::<SocketAddr>().unwrap());
                assert_eq!(host, "10.0.1.20");
                assert_eq!(port, 2775);
                assert_eq!(system_id, "bench");
            }
            _ => panic!("expected SimCommands::Web"),
        }
    }

    #[test]
    fn schema_version_validation_accepts_v1_and_rejects_unknown_versions() {
        let dir = tempfile::tempdir().unwrap();

        // Omitted schema_version defaults to 1.
        let omitted = dir.path().join("omitted.toml");
        std::fs::write(
            &omitted,
            r#"
mode = "standalone"
[admin]
insecure_dev_admin = true
"#,
        )
        .unwrap();
        let cfg = AppConfig::load_with_env(&omitted, |_| None).expect("default schema_version");
        assert_eq!(cfg.schema_version, 1);

        // Explicit schema_version = 1 succeeds.
        let v1 = dir.path().join("v1.toml");
        std::fs::write(
            &v1,
            r#"
schema_version = 1
mode = "standalone"
[admin]
insecure_dev_admin = true
"#,
        )
        .unwrap();
        let cfg_v1 = AppConfig::load_with_env(&v1, |_| None).expect("explicit schema_version = 1");
        assert_eq!(cfg_v1.schema_version, 1);

        // Future schema_version = 99 and invalid 0 are rejected with a clear message.
        for bad in [0u32, 2, 99] {
            let path = dir.path().join(format!("v{bad}.toml"));
            std::fs::write(
                &path,
                format!(
                    r#"
schema_version = {bad}
mode = "standalone"
[admin]
insecure_dev_admin = true
"#
                ),
            )
            .unwrap();
            let err = AppConfig::load_with_env(&path, |_| None)
                .expect_err("unknown schema_version must be rejected");
            let msg = err.to_string();
            assert!(
                msg.contains("schema_version") && msg.contains(&bad.to_string()),
                "expected clear schema_version error for {bad}, got: {msg}"
            );
        }
    }

    #[test]
    fn deny_unknown_fields_rejects_misspelled_top_level_and_nested_keys() {
        let dir = tempfile::tempdir().unwrap();
        let cases: &[(&str, &str)] = &[
            (
                "top_level",
                r#"
schema_version = 1
mod_typo = "standalone"
[admin]
insecure_dev_admin = true
"#,
            ),
            (
                "compat_refund_typo",
                r#"
mode = "standalone"
[admin]
insecure_dev_admin = true
[compat]
refund_on_perm_failure = false
"#,
            ),
            (
                "http_typo",
                r#"
mode = "standalone"
[admin]
insecure_dev_admin = true
[http]
max_body_bytez = 1024
"#,
            ),
            (
                "smpp_typo",
                r#"
mode = "standalone"
[admin]
insecure_dev_admin = true
[smpp_server]
system_ids = "smsg"
"#,
            ),
            (
                "grpc_typo",
                r#"
mode = "standalone"
[admin]
insecure_dev_admin = true
[grpc]
max_batch_sizes = 500
"#,
            ),
            (
                "admin_typo",
                r#"
mode = "standalone"
[admin]
insecure_dev_admin = true
tokens = "abc"
"#,
            ),
            (
                "cluster_typo",
                r#"
mode = "cluster"
[admin]
insecure_dev_admin = true
[cluster]
nats_urls = ["nats://127.0.0.1:4222"]
postgres_url = "postgres://smsg@127.0.0.1:5432/smsg"
pg_max_conns = 16
"#,
            ),
            (
                "security_typo",
                r#"
mode = "standalone"
[admin]
insecure_dev_admin = true
[security]
allow_priv_webhooks = true
"#,
            ),
            (
                "logging_typo",
                r#"
mode = "standalone"
[admin]
insecure_dev_admin = true
[logging]
levels = "debug"
"#,
            ),
            (
                "cdr_typo",
                r#"
mode = "standalone"
[admin]
insecure_dev_admin = true
[cdr]
store_enable = true
"#,
            ),
            (
                "telemetry_typo",
                r#"
mode = "standalone"
[admin]
insecure_dev_admin = true
[telemetry]
sample_rate = 0.5
"#,
            ),
            (
                "storage_typo",
                r#"
mode = "standalone"
[admin]
insecure_dev_admin = true
[storage]
sqlite_max_conns = 16
"#,
            ),
            (
                "wal_typo",
                r#"
mode = "standalone"
[admin]
insecure_dev_admin = true
[wal]
sync_modes = "sync_data"
"#,
            ),
            (
                "dlr_typo",
                r#"
mode = "standalone"
[admin]
insecure_dev_admin = true
[dlr]
retention_hrs = 24
"#,
            ),
            (
                "engine_typo",
                r#"
mode = "standalone"
[admin]
insecure_dev_admin = true
[engine]
dlr_max_retry = 5
"#,
            ),
            (
                "bootstrap_user_typo",
                r#"
mode = "standalone"
[admin]
insecure_dev_admin = true
[[bootstrap.users]]
uid = "u1"
gid = "g1"
username = "demo"
password = "pw"
balnce = 10.0
"#,
            ),
            (
                "bootstrap_connector_typo",
                r#"
mode = "standalone"
[admin]
insecure_dev_admin = true
[[bootstrap.smpp_connectors]]
cid = "c1"
host = "127.0.0.1"
port = 2776
max_windo = 128
"#,
            ),
        ];

        for (name, content) in cases {
            let path = dir.path().join(format!("{name}.toml"));
            std::fs::write(&path, content).unwrap();
            let err = AppConfig::load_with_env(&path, |_| None)
                .expect_err(&format!("misspelled key case '{name}' must fail parse"));
            let msg = format!("{err:#}");
            assert!(
                msg.contains("unknown field"),
                "expected 'unknown field' error for '{name}', got: {msg}"
            );
        }
    }

    #[test]
    fn smpp_server_supports_canonical_tls_keys_and_deprecated_aliases() {
        let dir = tempfile::tempdir().unwrap();

        // Canonical tls_cert_path / tls_key_path -> no deprecation warnings.
        let canonical = dir.path().join("canonical.toml");
        std::fs::write(
            &canonical,
            r#"
schema_version = 1
mode = "standalone"
[admin]
insecure_dev_admin = true
[smpp_server]
bind = "0.0.0.0:2775"
tls_bind = "0.0.0.0:2776"
tls_cert_path = "/etc/smsg/tls/server.crt"
tls_key_path = "/etc/smsg/tls/server.key"
"#,
        )
        .unwrap();
        let cfg = AppConfig::load_with_env(&canonical, |_| None).expect("canonical SMPP TLS");
        assert!(cfg.deprecation_warnings.is_empty());
        let (cert, key) = cfg.smpp_server.tls_pair().unwrap().unwrap();
        assert_eq!(cert, PathBuf::from("/etc/smsg/tls/server.crt"));
        assert_eq!(key, PathBuf::from("/etc/smsg/tls/server.key"));

        // Deprecated cert_path / key_path aliases still parse and surface warnings.
        let legacy = dir.path().join("legacy.toml");
        std::fs::write(
            &legacy,
            r#"
schema_version = 1
mode = "standalone"
[admin]
insecure_dev_admin = true
[smpp_server]
bind = "0.0.0.0:2775"
tls_bind = "0.0.0.0:2776"
cert_path = "/etc/smsg/tls/legacy.crt"
key_path = "/etc/smsg/tls/legacy.key"
"#,
        )
        .unwrap();
        let cfg_legacy = AppConfig::load_with_env(&legacy, |_| None).expect("legacy SMPP TLS");
        let (l_cert, l_key) = cfg_legacy.smpp_server.tls_pair().unwrap().unwrap();
        assert_eq!(l_cert, PathBuf::from("/etc/smsg/tls/legacy.crt"));
        assert_eq!(l_key, PathBuf::from("/etc/smsg/tls/legacy.key"));
        assert!(
            cfg_legacy
                .deprecation_warnings
                .iter()
                .any(|w| w.contains("[smpp_server].cert_path")),
            "expected deprecation warning for cert_path, got: {:?}",
            cfg_legacy.deprecation_warnings
        );
        assert!(
            cfg_legacy
                .deprecation_warnings
                .iter()
                .any(|w| w.contains("[smpp_server].key_path")),
            "expected deprecation warning for key_path, got: {:?}",
            cfg_legacy.deprecation_warnings
        );

        // tls_bind without cert/key must fail validation.
        let missing_tls = dir.path().join("missing-smpp-tls.toml");
        std::fs::write(
            &missing_tls,
            r#"
mode = "standalone"
[admin]
insecure_dev_admin = true
[smpp_server]
tls_bind = "0.0.0.0:2776"
"#,
        )
        .unwrap();
        assert!(AppConfig::load_with_env(&missing_tls, |_| None).is_err());
    }

    #[test]
    fn all_tuning_knobs_parse_and_map_accurately() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tuned.toml");
        std::fs::write(
            &path,
            r#"
schema_version = 1
mode = "cluster"
data_dir = "/tmp/smsg-tuned"

[storage]
sqlite_max_connections = 16

[wal]
cache_size_bytes = 536870912
segment_max_bytes = 134217728
segment_max_entries = 100000
group_commit_max_msgs = 8192
channel_capacity = 32768
max_queue_depth = 2000000
sync_mode = "sync_all"

[dlr]
cache_size_bytes = 268435456
moka_max_capacity = 3000000
pending_msg_capacity = 750000
retention_hours = 96

[engine]
dlr_http_timeout_secs = 15
dlr_retry_delay_secs = 20
dlr_max_retries = 5
mo_http_timeout_secs = 12
mo_retry_delay_secs = 25
mo_max_retries = 4
submit_not_ready_retry_secs = 10
submit_not_ready_max_age_secs = 600
idempotency_ttl_secs = 3600
idempotency_max_entries = 50000

[http]
legacy_bind = "127.0.0.1:1401"
rest_bind = "127.0.0.1:1402"
request_timeout_secs = 45
max_body_bytes = 4194304
max_batch_recipients = 25000
max_v2_batch_items = 5000
max_concurrent_batches = 128
max_schedule_horizon_secs = 86400
admin_auth_max_failures_per_min = 20

[grpc]
bind = "127.0.0.1:50051"
max_batch_size = 2000
concurrency_limit_per_connection = 512
request_timeout_secs = 60
max_decoding_message_size = 33554432
stream_max_in_flight = 1024

[admin]
insecure_dev_admin = true

[cluster]
node_id = "node-tuned"
nats_urls = ["nats://nats-1:4222"]
postgres_url = "postgres://smsg:pw@pg:5432/smsg"
stream_replicas = 3
lease_ttl_secs = 20
lease_renew_secs = 6
self_fence_secs = 12.5
credit_lease_chunk = 250.0
credit_lease_ttl_secs = 90
mt_stream_max_bytes = 8589934592
mt_stream_max_msgs = 20000000
mt_stream_max_age_secs = 1209600
dlq_stream_max_bytes = 4294967296
dlq_stream_max_msgs = 10000000
dlq_stream_max_age_secs = 5184000
dlr_ttl_hours = 120
dlr_pending_ttl_hours = 48
pg_max_connections = 64
"#,
        )
        .unwrap();

        let cfg = AppConfig::load_with_env(&path, |_| None).expect("tuned config should parse");

        // StandaloneStoreConfig
        let store_cfg = cfg.to_standalone_store_config();
        assert_eq!(store_cfg.sqlite_max_connections, 16);

        // WalConfig
        let wal_cfg = cfg.to_wal_config().unwrap();
        assert_eq!(wal_cfg.cache_size_bytes, 536_870_912);
        assert_eq!(wal_cfg.segment_max_bytes, 134_217_728);
        assert_eq!(wal_cfg.segment_max_entries, 100_000);
        assert_eq!(wal_cfg.group_commit_max_msgs, 8_192);
        assert_eq!(wal_cfg.channel_capacity, 32_768);
        assert_eq!(wal_cfg.max_queue_depth, 2_000_000);
        assert_eq!(wal_cfg.sync_mode, fjall::PersistMode::SyncAll);

        // Test sync_mode = "buffered" and "sync_data" and invalid rejection
        let mut wal_toml = cfg.wal.clone();
        wal_toml.sync_mode = "buffered".to_owned();
        assert_eq!(
            wal_toml.to_wal_config().unwrap().sync_mode,
            fjall::PersistMode::Buffer
        );
        wal_toml.sync_mode = "sync_data".to_owned();
        assert_eq!(
            wal_toml.to_wal_config().unwrap().sync_mode,
            fjall::PersistMode::SyncData
        );
        wal_toml.sync_mode = "bogus".to_owned();
        assert!(wal_toml.to_wal_config().is_err());

        // DlrConfig
        let dlr_cfg = cfg.to_dlr_config();
        assert_eq!(dlr_cfg.cache_size_bytes, 268_435_456);
        assert_eq!(dlr_cfg.moka_max_capacity, 3_000_000);
        assert_eq!(dlr_cfg.pending_msg_capacity, 750_000);
        assert_eq!(dlr_cfg.retention_hours, 96);

        // EngineConfig
        let eng_cfg = cfg.to_engine_config().unwrap();
        assert_eq!(eng_cfg.dlr_http_timeout_secs, 15);
        assert_eq!(eng_cfg.dlr_retry_delay_secs, 20);
        assert_eq!(eng_cfg.dlr_max_retries, 5);
        assert_eq!(eng_cfg.mo_http_timeout_secs, 12);
        assert_eq!(eng_cfg.mo_retry_delay_secs, 25);
        assert_eq!(eng_cfg.mo_max_retries, 4);
        assert_eq!(eng_cfg.submit_not_ready_retry_secs, 10);
        assert_eq!(eng_cfg.submit_not_ready_max_age_secs, 600);
        assert_eq!(eng_cfg.idempotency_ttl_secs, 3_600);
        assert_eq!(eng_cfg.idempotency_max_entries, 50_000);

        // HttpServerOptions
        let http_opts = cfg.http.to_server_options(Vec::new());
        assert_eq!(http_opts.request_timeout, Some(Duration::from_secs(45)));
        assert_eq!(http_opts.max_body_bytes, 4_194_304);
        assert_eq!(http_opts.max_batch_recipients, 25_000);
        assert_eq!(http_opts.max_v2_batch_items, 5_000);
        assert_eq!(http_opts.max_concurrent_batches, 128);
        assert_eq!(http_opts.max_schedule_horizon, Duration::from_secs(86_400));
        assert_eq!(http_opts.admin_auth_max_failures_per_min, 20);

        // GrpcServerConfig
        let grpc_cfg = cfg.grpc.to_server_config(Vec::new(), None);
        assert_eq!(grpc_cfg.max_batch_size, 2_000);
        assert_eq!(grpc_cfg.concurrency_limit_per_connection, 512);
        assert_eq!(grpc_cfg.request_timeout, Some(Duration::from_secs(60)));
        assert_eq!(grpc_cfg.max_decoding_message_size, 33_554_432);
        assert_eq!(grpc_cfg.stream_max_in_flight, 1_024);

        // ClusterStoreConfig
        let cluster_cfg = cfg.cluster.as_ref().unwrap().to_store_config();
        assert_eq!(cluster_cfg.mt_stream_max_bytes, 8_589_934_592);
        assert_eq!(cluster_cfg.mt_stream_max_msgs, 20_000_000);
        assert_eq!(cluster_cfg.mt_stream_max_age_secs, 1_209_600);
        assert_eq!(cluster_cfg.dlq_stream_max_bytes, 4_294_967_296);
        assert_eq!(cluster_cfg.dlq_stream_max_msgs, 10_000_000);
        assert_eq!(cluster_cfg.dlq_stream_max_age_secs, 5_184_000);
        assert_eq!(cluster_cfg.dlr_ttl_hours, 120);
        assert_eq!(cluster_cfg.dlr_pending_ttl_hours, 48);
        assert_eq!(cluster_cfg.pg_max_connections, 64);

        // request_timeout_secs = 0 disables timeout (None) for both HTTP and gRPC.
        let mut http_zero = cfg.http.clone();
        http_zero.request_timeout_secs = 0;
        assert_eq!(
            http_zero.to_server_options(Vec::new()).request_timeout,
            None
        );
        let mut grpc_zero = cfg.grpc.clone();
        grpc_zero.request_timeout_secs = 0;
        assert_eq!(
            grpc_zero.to_server_config(Vec::new(), None).request_timeout,
            None
        );
    }

    #[test]
    fn db_url_redaction_strips_all_password_forms() {
        assert_eq!(
            redact_db_url("postgres://smsg:s3cr3t@pg.internal:5432/smsg"),
            "postgres://***@pg.internal:5432/smsg"
        );
        assert_eq!(
            redact_db_url("postgresql://smsg:p@ss!word@pg.internal:5432/smsg?sslmode=require"),
            "postgresql://***@pg.internal:5432/smsg?sslmode=require"
        );
        assert_eq!(
            redact_db_url("postgres://smsg@pg:5432/smsg?password=topsecret&sslmode=verify-full"),
            "postgres://***@pg:5432/smsg?password=***&sslmode=verify-full"
        );
        assert_eq!(
            redact_db_url(
                "host=pg.internal port=5432 user=smsg password='my secret pass' dbname=smsg"
            ),
            "host=pg.internal port=5432 user=smsg password=*** dbname=smsg"
        );
        assert_eq!(
            redact_db_url("host=pg user=smsg password=plainpass dbname=smsg"),
            "host=pg user=smsg password=*** dbname=smsg"
        );
        assert_eq!(
            redact_db_url("postgres://pg.internal:5432/smsg"),
            "postgres://pg.internal:5432/smsg"
        );
    }

    #[test]
    fn cli_parses_db_migrate_subcommands() {
        let by_cfg = Cli::try_parse_from(["smsg", "db", "migrate", "--config", "smsg.toml"])
            .expect("parse db migrate --config");
        match by_cfg.command {
            Commands::Db(DbArgs {
                command:
                    DbCommands::Migrate {
                        config,
                        sqlite_path,
                        postgres_url,
                    },
            }) => {
                assert_eq!(config, Some(PathBuf::from("smsg.toml")));
                assert!(sqlite_path.is_none());
                assert!(postgres_url.is_none());
            }
            _ => panic!("expected Commands::Db"),
        }

        let by_sqlite =
            Cli::try_parse_from(["smsg", "db", "migrate", "--sqlite-path", "/tmp/a.db"])
                .expect("parse db migrate --sqlite-path");
        match by_sqlite.command {
            Commands::Db(DbArgs {
                command:
                    DbCommands::Migrate {
                        sqlite_path,
                        postgres_url,
                        ..
                    },
            }) => {
                assert_eq!(sqlite_path, Some(PathBuf::from("/tmp/a.db")));
                assert!(postgres_url.is_none());
            }
            _ => panic!("expected Commands::Db"),
        }

        let by_pg = Cli::try_parse_from([
            "smsg",
            "db",
            "migrate",
            "--postgres-url",
            "postgres://smsg:secret@127.0.0.1:5432/smsg",
        ])
        .expect("parse db migrate --postgres-url");
        assert!(matches!(
            by_pg.command,
            Commands::Db(DbArgs {
                command: DbCommands::Migrate {
                    postgres_url: Some(_),
                    ..
                }
            })
        ));

        // --sqlite-path and --postgres-url are mutually exclusive.
        assert!(
            Cli::try_parse_from([
                "smsg",
                "db",
                "migrate",
                "--sqlite-path",
                "/tmp/a.db",
                "--postgres-url",
                "postgres://pg/smsg",
            ])
            .is_err()
        );
    }

    #[tokio::test]
    async fn db_migrate_runs_on_fresh_and_legacy_v053_sqlite_databases() {
        use sqlx::Row;
        use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

        let dir = tempfile::tempdir().unwrap();

        // 1. Fresh SQLite database via --sqlite-path override.
        let fresh_db = dir.path().join("fresh/config.db");
        let summary = run_db_migrate(None, Some(fresh_db.clone()), None)
            .await
            .expect("fresh sqlite migration");
        assert_eq!(summary.mode, "standalone");
        assert_eq!(summary.target, fresh_db.display().to_string());

        let fresh_pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(SqliteConnectOptions::new().filename(&fresh_db))
            .await
            .unwrap();
        let api_keys_exists: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'api_keys'",
        )
        .fetch_one(&fresh_pool)
        .await
        .unwrap();
        assert_eq!(api_keys_exists, 1);
        fresh_pool.close().await;

        // 2. Fresh SQLite database via --config (without SMSG_ADMIN_TOKEN, as in K8s init containers).
        let cfg_data_dir = dir.path().join("from-config-data");
        let cfg_path = dir.path().join("migrate-standalone.toml");
        std::fs::write(
            &cfg_path,
            format!(
                r#"
schema_version = 1
mode = "standalone"
data_dir = "{}"
[admin]
insecure_dev_admin = false
"#,
                cfg_data_dir.display()
            ),
        )
        .unwrap();
        let cfg_summary = run_db_migrate(Some(cfg_path), None, None)
            .await
            .expect("config-driven standalone sqlite migration");
        assert_eq!(cfg_summary.mode, "standalone");
        assert!(cfg_data_dir.join("config.db").exists());

        // 3. Legacy pre-v0.6.0 / v0.5.3 SQLite database (no _sqlx_migrations, no tenant_id, no api_keys,
        //    no lease_seq on user_quotas, lowercase status in submit_log).
        let legacy_db = dir.path().join("legacy-v053.db");
        let legacy_pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(&legacy_db)
                    .create_if_missing(true),
            )
            .await
            .unwrap();
        sqlx::raw_sql(
            r#"
CREATE TABLE groups (
    gid TEXT PRIMARY KEY NOT NULL,
    enabled INTEGER NOT NULL
);
CREATE TABLE users (
    uid TEXT PRIMARY KEY NOT NULL,
    gid TEXT NOT NULL,
    username TEXT NOT NULL UNIQUE,
    payload_json TEXT NOT NULL
);
CREATE TABLE user_quotas (
    uid TEXT PRIMARY KEY NOT NULL,
    balance_micros INTEGER,
    sms_count INTEGER,
    early_percent INTEGER,
    http_throughput REAL,
    smpps_throughput REAL,
    wal_seq INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE submit_log (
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
);
INSERT INTO groups (gid, enabled) VALUES ('g1', 1);
INSERT INTO users (uid, gid, username, payload_json) VALUES ('u1', 'g1', 'alice', '{}');
INSERT INTO user_quotas (uid, balance_micros, wal_seq) VALUES ('u1', 5000000, 42);
INSERT INTO submit_log (msg_id, source_connector, source_addr, destination_addr, status, created_at, updated_at)
VALUES ('m1', 'http', 'SMSG', '62812345', 'delivrd', '2026-01-01T00:00:00Z', '2026-01-01T00:00:01Z');
"#,
        )
        .execute(&legacy_pool)
        .await
        .unwrap();
        legacy_pool.close().await;

        // Run migration twice to prove idempotency.
        run_db_migrate(None, Some(legacy_db.clone()), None)
            .await
            .expect("legacy v0.5.3 migration pass 1");
        run_db_migrate(None, Some(legacy_db.clone()), None)
            .await
            .expect("legacy v0.5.3 migration pass 2 (idempotent)");

        let verify_pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(SqliteConnectOptions::new().filename(&legacy_db))
            .await
            .unwrap();
        let row = sqlx::query(
            "SELECT tenant_id, status, buy_rate_micros, margin_micros FROM submit_log WHERE msg_id = 'm1'",
        )
        .fetch_one(&verify_pool)
        .await
        .unwrap();
        assert_eq!(row.get::<String, _>("tenant_id"), "default");
        assert_eq!(row.get::<String, _>("status"), "DELIVRD");
        assert!(row.get::<Option<i64>, _>("buy_rate_micros").is_none());
        assert!(row.get::<Option<i64>, _>("margin_micros").is_none());

        let lease_seq: i64 =
            sqlx::query_scalar("SELECT lease_seq FROM user_quotas WHERE uid = 'u1'")
                .fetch_one(&verify_pool)
                .await
                .unwrap();
        assert_eq!(lease_seq, 0);

        let api_keys_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM api_keys")
            .fetch_one(&verify_pool)
            .await
            .unwrap();
        assert_eq!(api_keys_count, 0);
        verify_pool.close().await;

        // 4. Missing all arguments must fail cleanly.
        assert!(run_db_migrate(None, None, None).await.is_err());
    }

    #[tokio::test]
    async fn open_standalone_engine_respects_toml_tuning_knobs() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("engine-data");
        let cfg_path = dir.path().join("engine.toml");
        std::fs::write(
            &cfg_path,
            format!(
                r#"
schema_version = 1
mode = "standalone"
data_dir = "{}"

[storage]
sqlite_max_connections = 4

[wal]
cache_size_bytes = 16777216
segment_max_bytes = 4194304
segment_max_entries = 1000
max_queue_depth = 10000
sync_mode = "buffered"

[dlr]
cache_size_bytes = 16777216
moka_max_capacity = 10000
retention_hours = 24

[engine]
dlr_http_timeout_secs = 15
idempotency_ttl_secs = 600
idempotency_max_entries = 2048

[admin]
insecure_dev_admin = true
"#,
                data_dir.display()
            ),
        )
        .unwrap();

        let app_cfg = AppConfig::load_with_env(&cfg_path, |_| None).unwrap();
        let engine_cfg = app_cfg.to_engine_config().unwrap();
        assert_eq!(engine_cfg.dlr_http_timeout_secs, 15);
        assert_eq!(engine_cfg.idempotency_ttl_secs, 600);
        assert_eq!(engine_cfg.idempotency_max_entries, 2048);

        let engine = open_standalone_engine(&app_cfg, engine_cfg)
            .await
            .expect("open standalone engine with custom tuning");
        engine.shutdown().await;
    }
}
