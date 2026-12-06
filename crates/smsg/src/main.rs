mod config;
mod migrate;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use config::AppConfig;
use opentelemetry::trace::TracerProvider as _;
use opentelemetry_otlp::WithExportConfig;
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::propagation::TraceContextPropagator;
use opentelemetry_sdk::trace::{Sampler, SdkTracerProvider};
use smsg_core::PasswordHash;
use smsg_engine::GatewayEngine;
use smsg_http::{admin_router_with_cors, bind_reuseport_listener, legacy_router, rest_router};
use smsg_sim::{
    EsmeLoadConfig, GrpcLoadConfig, HttpLoadConfig, SmscSimConfig, SmscSimulator, WebhookSink,
    run_esme_load, run_grpc_load, run_http_load,
};
use smsg_smpp::{ReloadableServerTls, SmppServer};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use tracing::{error, info};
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
    Esme {
        #[arg(long, default_value = "127.0.0.1:2775")]
        target: SocketAddr,
        #[arg(long = "system-id", default_value = "bench")]
        system_id: String,
        #[arg(long, default_value = "benchpw")]
        password: String,
        #[arg(long, default_value_t = 4)]
        binds: usize,
        #[arg(long, default_value_t = 512)]
        window: usize,
        #[arg(long, default_value_t = 0)]
        rate: u64,
        #[arg(long = "duration-secs", default_value_t = 10)]
        duration_secs: u64,
        #[arg(long, default_value_t = false)]
        dlr: bool,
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
    HashPassword { plain: String },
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
            UserCommands::HashPassword { plain } => {
                let hash = PasswordHash::hash_argon2(&plain)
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
        let cluster_cfg = app_cfg
            .cluster
            .as_ref()
            .context("mode = \"cluster\" requires [cluster] configuration")?
            .to_store_config();
        info!(
            node_id = %cluster_cfg.node_id,
            nats_urls = ?cluster_cfg.nats_urls,
            stream_replicas = cluster_cfg.stream_replicas,
            "starting GatewayEngine in cluster mode"
        );
        GatewayEngine::open_cluster(cluster_cfg, engine_cfg)
            .await
            .context("failed to initialize GatewayEngine in cluster mode")?
    } else {
        GatewayEngine::open(&app_cfg.data_dir, engine_cfg)
            .await
            .context("failed to initialize GatewayEngine")?
    };

    app_cfg.apply_bootstrap(&engine).await?;

    let cancel = CancellationToken::new();

    // 1. Legacy HTTP (:1401)
    let legacy_listener = bind_reuseport_listener(app_cfg.http.legacy_bind)
        .with_context(|| format!("failed to bind legacy HTTP {}", app_cfg.http.legacy_bind))?;
    let legacy_app = legacy_router(engine.clone());
    let legacy_cancel = cancel.clone();
    let legacy_addr = legacy_listener.local_addr()?;
    info!(%legacy_addr, "Legacy HTTP API listening");
    let legacy_task = tokio::spawn(async move {
        if let Err(err) = axum::serve(
            legacy_listener,
            legacy_app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move { legacy_cancel.cancelled().await })
        .await
        {
            error!(error = %err, "Legacy HTTP server error");
        }
    });

    // 2. REST + v2 HTTP (:1402)
    let rest_listener = bind_reuseport_listener(app_cfg.http.rest_bind)
        .with_context(|| format!("failed to bind REST/v2 HTTP {}", app_cfg.http.rest_bind))?;
    let rest_app = rest_router(engine.clone());
    let rest_cancel = cancel.clone();
    let rest_addr = rest_listener.local_addr()?;
    info!(%rest_addr, "REST + v2 HTTP API listening");
    let rest_task = tokio::spawn(async move {
        if let Err(err) = axum::serve(
            rest_listener,
            rest_app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move { rest_cancel.cancelled().await })
        .await
        {
            error!(error = %err, "REST/v2 HTTP server error");
        }
    });

    // 3. Admin REST API (127.0.0.1:8991)
    let admin_listener = bind_reuseport_listener(app_cfg.admin.bind)
        .with_context(|| format!("failed to bind Admin HTTP {}", app_cfg.admin.bind))?;
    let admin_app = admin_router_with_cors(
        engine.clone(),
        app_cfg.effective_admin_token(),
        app_cfg.admin.insecure_dev_admin,
        &app_cfg.admin.cors_allowed_origins,
    );
    let admin_cancel = cancel.clone();
    let admin_addr = admin_listener.local_addr()?;
    info!(
        %admin_addr,
        insecure_dev_admin = app_cfg.admin.insecure_dev_admin,
        "Admin REST API listening"
    );
    let admin_task = tokio::spawn(async move {
        if let Err(err) = axum::serve(admin_listener, admin_app)
            .with_graceful_shutdown(async move { admin_cancel.cancelled().await })
            .await
        {
            error!(error = %err, "Admin HTTP server error");
        }
    });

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
        let grpc_engine = engine.clone();
        let grpc_cancel = cancel.clone();
        info!(%grpc_addr, "gRPC v2 API listening");
        Some(tokio::spawn(async move {
            if let Err(err) = smsg_grpc::serve_grpc(grpc_addr, grpc_engine, grpc_cancel).await {
                error!(error = %err, "gRPC v2 server error");
            }
        }))
    } else {
        None
    };

    wait_for_shutdown_signal().await;
    info!("shutdown signal received; draining servers and engine");
    cancel.cancel();

    let _ = legacy_task.await;
    let _ = rest_task.await;
    let _ = admin_task.await;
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
        SimCommands::Esme {
            target,
            system_id,
            password,
            binds,
            window,
            rate,
            duration_secs,
            dlr,
        } => {
            let report = run_esme_load(EsmeLoadConfig {
                target,
                system_id,
                password,
                binds,
                window,
                rate,
                duration: Duration::from_secs(duration_secs),
                request_dlr: dlr,
                ..Default::default()
            })
            .await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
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
            let cfg = AppConfig::load(&example).expect("config/smsg.example.toml should parse");
            assert_eq!(cfg.mode, "standalone");
            assert_eq!(cfg.grpc.bind.as_deref(), Some("127.0.0.1:50051"));
        }
        let cluster_example = workspace_root.join("deploy/config/smsg-cluster.toml");
        if cluster_example.exists() {
            let cfg = AppConfig::load(&cluster_example)
                .expect("deploy/config/smsg-cluster.toml should parse");
            assert_eq!(cfg.mode, "cluster");
            assert_eq!(cfg.grpc.bind.as_deref(), Some("0.0.0.0:50051"));
            let store_cfg = cfg
                .cluster
                .as_ref()
                .expect("cluster section present")
                .to_store_config();
            assert_eq!(store_cfg.nats_urls.len(), 3);
            assert_eq!(store_cfg.stream_replicas, 3);
            assert_eq!(store_cfg.lease_ttl_secs, 15);
            assert_eq!(store_cfg.credit_lease_chunk.micros(), 100_000_000);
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
}
