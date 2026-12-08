mod config;
mod migrate;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use config::{AppConfig, redact_nats_url};
use opentelemetry::trace::TracerProvider as _;
use opentelemetry_otlp::WithExportConfig;
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::propagation::TraceContextPropagator;
use opentelemetry_sdk::trace::{Sampler, SdkTracerProvider};
use smsg_core::PasswordHash;
use smsg_engine::GatewayEngine;
use smsg_grpc::{
    GrpcServerConfig, ReloadableGrpcTls, bind_reuseport_listener as bind_grpc_reuseport_listener,
    serve_grpc_listener_with_config,
};
use smsg_http::{
    DEFAULT_TLS_WATCH_INTERVAL, HttpServerOptions, ReloadableHttpTls, TlsReloadRegistry,
    bind_reuseport_listener, build_admin_router_with_options, build_legacy_router_with_options,
    build_metrics_router, build_rest_router_with_options, serve_http, serve_http_reloadable,
};
use smsg_sim::{
    EsmeBindMode, EsmeLoadConfig, EsmeStreamEvent, GrpcLoadConfig, HttpLoadConfig,
    LoadTestWebConfig, LoadTestWebServer, SmscSimConfig, SmscSimulator, WebhookSink,
    run_esme_load_with_observer, run_grpc_load, run_http_load,
};
use smsg_smpp::{ReloadableServerTls, SmppServer};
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
                println!(
                    "OK: mode={}, data_dir={}, legacy={}, rest={}, smpp={}, admin={}",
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

impl TelemetryGuard {
    fn shutdown(mut self) {
        if let Some(provider) = self.tracer_provider.take()
            && let Err(err) = provider.shutdown()
        {
            eprintln!("warning: failed to shut down OpenTelemetry tracer provider: {err}");
        }
    }
}

impl Drop for TelemetryGuard {
    fn drop(&mut self) {
        if let Some(provider) = self.tracer_provider.take() {
            let _ = provider.shutdown();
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

    let exporter = match opentelemetry_otlp::SpanExporter::builder()
        .with_http()
        .with_endpoint(endpoint)
        .build()
    {
        Ok(exp) => exp,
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

    let resource = Resource::builder()
        .with_service_name(tel.service_name.clone())
        .build();
    let provider = SdkTracerProvider::builder()
        .with_batch_exporter(exporter)
        .with_sampler(Sampler::TraceIdRatioBased(tel.sample_ratio))
        .with_resource(resource)
        .build();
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

async fn cmd_run(config_path: PathBuf) -> Result<()> {
    let app_cfg = AppConfig::load(&config_path)?;
    let telemetry_guard = init_tracing(
        &app_cfg.logging.level,
        app_cfg.logging.json,
        Some(&app_cfg.telemetry),
    );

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
        GatewayEngine::open(&app_cfg.data_dir, engine_cfg)
            .await
            .context("failed to initialize GatewayEngine")?
    };

    app_cfg.apply_bootstrap(&engine).await?;

    let cancel = CancellationToken::new();
    let trusted_proxies = app_cfg.parsed_trusted_proxies()?;
    let tls_registry = Arc::new(TlsReloadRegistry::new());

    // 1. Legacy HTTP (:1401)
    let legacy_listener = bind_reuseport_listener(app_cfg.http.legacy_bind)
        .with_context(|| format!("failed to bind legacy HTTP {}", app_cfg.http.legacy_bind))?;
    let legacy_opts = HttpServerOptions {
        trusted_proxies: trusted_proxies.clone(),
        expose_metrics: app_cfg.http.expose_metrics,
        ..HttpServerOptions::default()
    };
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
    let rest_opts = HttpServerOptions {
        trusted_proxies: trusted_proxies.clone(),
        ..HttpServerOptions::default()
    };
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
    let admin_opts = HttpServerOptions {
        trusted_proxies: trusted_proxies.clone(),
        cors_allowed_origins: app_cfg.admin.cors_allowed_origins.clone(),
        tls_reload_registry: Some(tls_registry.clone()),
        ..HttpServerOptions::default()
    };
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
        let cert_path = app_cfg
            .smpp_server
            .cert_path
            .as_ref()
            .context("tls_bind requires cert_path")?;
        let key_path = app_cfg
            .smpp_server
            .key_path
            .as_ref()
            .context("tls_bind requires key_path")?;
        let tls = ReloadableServerTls::from_files(cert_path, key_path)
            .context("failed to load SMPP server TLS certificates")?;
        let tls_for_reload = tls.clone();
        tls_registry.register(
            "smpp_tls",
            cert_path.clone(),
            key_path.clone(),
            move |cert, key| {
                tls_for_reload
                    .reload_from_files(cert, key)
                    .map_err(|e| e.to_string())
            },
        );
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
        let grpc_cfg = GrpcServerConfig {
            tls: None,
            reloadable_tls: grpc_reloadable_tls,
            trusted_proxies,
            ..GrpcServerConfig::default()
        };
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
    cancel.cancel();

    if let Some(t) = sighup_task {
        let _ = t.await;
    }
    if let Some(t) = tls_watcher_task {
        let _ = t.await;
    }

    let _ = legacy_task.await;
    let _ = rest_task.await;
    let _ = admin_task.await;
    if let Some(t) = metrics_task {
        let _ = t.await;
    }
    let _ = smpp_task.await;
    if let Some(t) = smpp_tls_task {
        let _ = t.await;
    }
    if let Some(t) = grpc_task {
        let _ = t.await;
    }

    engine.shutdown().await;
    info!("smsg shutdown complete");
    telemetry_guard.shutdown();
    Ok(())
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
}
