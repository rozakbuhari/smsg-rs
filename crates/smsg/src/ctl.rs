use anyhow::{Context, Result, anyhow, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use compact_str::CompactString;
use reqwest::{Client, Method, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use smsg_core::{
    Cid, Gid, Group, HttpConnector, MoConnectorRef, Money, MtCredential, MtQuotas,
    RedactedSmppClientConfig, RedactedUser, Uid,
};
use smsg_router::{
    FilterDef, MoRoute, MoRouteKind, MtRoute, MtRouteKind, WeightedTarget, weight_share_percent,
};
use smsg_store::QuotaOp;
use std::collections::BTreeMap;
use std::fmt::Write as FmtWrite;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::time::Duration;
use url::Url;

/// Standalone `smsgctl` CLI entrypoint.
#[derive(Debug, Parser)]
#[command(
    name = "smsgctl",
    version,
    about = "Remote Admin CLI for managing a running smsg SMS gateway"
)]
pub struct SmsgctlCli {
    #[command(flatten)]
    pub args: CtlArgs,
}

/// Shared remote admin CLI arguments used by both `smsgctl` and `smsg ctl`.
#[derive(Debug, Args)]
pub struct CtlArgs {
    /// Admin REST API base URL.
    #[arg(
        long,
        env = "SMSG_ADMIN_URL",
        default_value = "http://127.0.0.1:8991",
        global = true
    )]
    pub url: String,

    /// Bearer token for Admin API authentication (prefer `SMSG_ADMIN_TOKEN` env var or `--token-file`
    /// to avoid leaking credentials in process argv/shell history).
    #[arg(long, env = "SMSG_ADMIN_TOKEN", global = true)]
    pub token: Option<String>,

    /// Path to a file containing the Admin API Bearer token (trims surrounding whitespace).
    #[arg(long = "token-file", value_name = "PATH", global = true)]
    pub token_file: Option<PathBuf>,

    /// Output raw pretty-printed JSON instead of formatted ASCII tables.
    #[arg(long, default_value_t = false, global = true)]
    pub json: bool,

    /// HTTP request timeout in seconds.
    #[arg(long = "timeout-secs", default_value_t = 15, global = true)]
    pub timeout_secs: u64,

    #[command(subcommand)]
    pub command: CtlCommand,
}

#[derive(Debug, Subcommand)]
pub enum CtlCommand {
    /// Show gateway runtime overview (HTTP, SMPP server, snapshot version, active connectors)
    /// or per-user SMPP statistics (`stats users [uid]`).
    Stats {
        #[command(subcommand)]
        cmd: Option<StatsCommand>,
    },
    /// Show cluster mode, node ID, snapshot version, and owned bind slots.
    Cluster,
    /// Manage user groups.
    Groups {
        #[command(subcommand)]
        cmd: GroupsCommand,
    },
    /// Manage gateway users, sessions, and billing quotas.
    Users {
        #[command(subcommand)]
        cmd: UsersCommand,
    },
    /// Manage upstream SMPP and HTTP connectors.
    Connectors {
        #[command(subcommand)]
        cmd: ConnectorsCommand,
    },
    /// Inspect and dry-run MT/MO routing tables.
    Routes {
        #[command(subcommand)]
        cmd: RoutesCommand,
    },
    /// Inspect, replay, or purge Dead-Letter Queue (DLQ) messages.
    Dlq {
        #[command(subcommand)]
        cmd: DlqCommand,
    },
    /// Show recent structured security and control-plane audit events.
    Audit {
        /// Maximum number of recent audit events to fetch.
        #[arg(long)]
        limit: Option<usize>,
    },
    /// Start an interactive jcli-style admin shell.
    Shell,
}

#[derive(Debug, Subcommand)]
pub enum StatsCommand {
    /// Show per-user live SMPP statistics and quotas (optionally for a single user ID).
    Users {
        /// Optional user ID (`uid`) to inspect a single user.
        uid: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum GroupsCommand {
    /// List all groups.
    List,
    /// Create or update a group.
    Create {
        gid: String,
        /// Create the group in disabled state.
        #[arg(long, default_value_t = false)]
        disabled: bool,
    },
    /// Enable a group.
    Enable { gid: String },
    /// Disable a group.
    Disable { gid: String },
    /// Delete a group.
    Delete { gid: String },
}

#[derive(Debug, Subcommand)]
pub enum UsersCommand {
    /// List all users.
    List,
    /// Fetch detailed information and live quotas for a single user.
    Get { uid: String },
    /// Create or update a user.
    Create {
        #[arg(long)]
        uid: String,
        #[arg(long)]
        gid: String,
        #[arg(long)]
        username: String,
        #[arg(long)]
        password: String,
        /// Initial balance (currency units, e.g. 25.50). Omit for unlimited.
        #[arg(long, allow_hyphen_values = true)]
        balance: Option<f64>,
        /// Initial SMS count quota. Omit for unlimited.
        #[arg(long = "sms-count")]
        sms_count: Option<u64>,
        /// Create the user in disabled state.
        #[arg(long, default_value_t = false)]
        disabled: bool,
    },
    /// Enable a user and clear any active SMPP ban.
    Enable { uid: String },
    /// Disable a user.
    Disable { uid: String },
    /// Disconnect all active SMPP sessions for a user without banning.
    Unbind { uid: String },
    /// Disconnect active SMPP sessions, ban, and disable a user.
    Ban { uid: String },
    /// Delete a user.
    Delete { uid: String },
    /// Adjust (top up or deduct) a user's balance.
    Topup {
        uid: String,
        /// Delta amount to add to balance (negative deducts).
        #[arg(long, allow_hyphen_values = true)]
        amount: f64,
    },
    /// Set a user's exact balance (or clear limit with --unlimited).
    SetBalance {
        uid: String,
        /// New balance in currency units.
        #[arg(
            long,
            allow_hyphen_values = true,
            required_unless_present = "unlimited",
            conflicts_with = "unlimited"
        )]
        balance: Option<f64>,
        /// Remove balance limit (set to unlimited).
        #[arg(long, default_value_t = false)]
        unlimited: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum ConnectorsCommand {
    /// List all configured SMPP and HTTP connectors.
    List,
    /// Start (enable) an SMPP connector.
    Start { cid: String },
    /// Stop (disable) an SMPP connector.
    Stop { cid: String },
    /// Delete an SMPP (default) or HTTP (`--http`) connector.
    Delete {
        cid: String,
        /// Delete an HTTP connector instead of an SMPP connector.
        #[arg(long, default_value_t = false)]
        http: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RouteDirection {
    Mt,
    Mo,
}

impl std::fmt::Display for RouteDirection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Mt => f.write_str("mt"),
            Self::Mo => f.write_str("mo"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum RouteKindArg {
    Default,
    Static,
    #[value(alias = "random-roundrobin", alias = "random_roundrobin")]
    Roundrobin,
    Failover,
    Weighted,
}

#[derive(Debug, Subcommand)]
pub enum RoutesCommand {
    /// List all Mobile-Terminated (MT) routes.
    ListMt,
    /// List all Mobile-Originated (MO) routes.
    ListMo,
    /// Create or update an MT route.
    AddMt {
        /// Route order (`0` is reserved for `default`; `> 0` for all other route kinds).
        #[arg(long)]
        order: u32,
        /// Routing strategy (`default`, `static`, `roundrobin`, `failover`, `weighted`).
        #[arg(long, value_enum)]
        kind: RouteKindArg,
        /// Connector ID(s) for default, static, roundrobin, or failover routes (repeatable).
        #[arg(long = "connector", alias = "cid")]
        connectors: Vec<String>,
        /// Weighted targets in `cid=weight` format for weighted routes (repeatable, e.g. carrier_a=70).
        #[arg(long = "target")]
        targets: Vec<String>,
        /// Unit rate in currency units (e.g. 0.01).
        #[arg(long, default_value_t = 0.0)]
        rate: f64,
        /// Filter spec (repeatable): `dst:<regex>`, `src:<regex>`, `msg:<regex>`, `user:<uid>`,
        /// `group:<gid>`, `tag:<tag>`, `prefix:<p1,p2>`, `transparent`, or raw FilterDef JSON.
        #[arg(long = "filter")]
        filters: Vec<String>,
    },
    /// Create or update an MO route.
    AddMo {
        /// Route order (`0` is reserved for `default`; `> 0` for all other route kinds).
        #[arg(long)]
        order: u32,
        /// Routing strategy (`default`, `static`, `roundrobin`, `failover`, `weighted`).
        #[arg(long, value_enum)]
        kind: RouteKindArg,
        /// Connector spec(s) (`http:<cid>` or `smpps:<user>`) for non-weighted routes (repeatable).
        #[arg(long = "connector")]
        connectors: Vec<String>,
        /// Weighted targets (`http:<cid>=<weight>` or `smpps:<user>=<weight>`) for weighted routes (repeatable).
        #[arg(long = "target")]
        targets: Vec<String>,
        /// Filter spec (repeatable): `cid:<cid>`, `dst:<regex>`, `src:<regex>`, `msg:<regex>`,
        /// `tag:<tag>`, `prefix:<p1,p2>`, `transparent`, or raw FilterDef JSON.
        #[arg(long = "filter")]
        filters: Vec<String>,
    },
    /// Delete an MT route by order.
    DeleteMt { order: u32 },
    /// Delete an MO route by order.
    DeleteMo { order: u32 },
    /// Flush (delete) all MT routes (requires --yes).
    FlushMt {
        /// Confirm permanent deletion of all MT routes.
        #[arg(long, default_value_t = false)]
        yes: bool,
    },
    /// Flush (delete) all MO routes (requires --yes).
    FlushMo {
        /// Confirm permanent deletion of all MO routes.
        #[arg(long, default_value_t = false)]
        yes: bool,
    },
    /// Dry-run route matching against the live compiled routing table.
    Test {
        #[arg(long, value_enum, default_value_t = RouteDirection::Mt)]
        direction: RouteDirection,
        #[arg(long)]
        username: Option<String>,
        #[arg(long)]
        uid: Option<String>,
        #[arg(long)]
        gid: Option<String>,
        #[arg(long)]
        cid: Option<String>,
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        to: Option<String>,
        #[arg(long)]
        content: Option<String>,
        #[arg(long)]
        coding: Option<u8>,
        #[arg(long = "tag")]
        tags: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum DlqCommand {
    /// List dead-lettered messages.
    List {
        #[arg(long)]
        cid: Option<String>,
        #[arg(long)]
        limit: Option<usize>,
    },
    /// Replay a dead-lettered message back to its connector queue.
    Replay {
        id: String,
        /// Replay without re-charging balance or SMS count quota (strips billing metadata).
        #[arg(long, default_value_t = false)]
        complimentary: bool,
    },
    /// Permanently purge dead-lettered messages (requires --yes).
    Purge {
        #[arg(long)]
        cid: Option<String>,
        /// Confirm permanent purge of DLQ entries.
        #[arg(long, default_value_t = false)]
        yes: bool,
    },
}

#[derive(Debug, Parser)]
#[command(name = "smsgctl", no_binary_name = false)]
struct ShellLineCli {
    #[arg(long, default_value_t = false, global = true)]
    json: bool,

    #[command(subcommand)]
    command: CtlCommand,
}

// ── Admin API Wire DTOs ──────────────────────────────────────────────────────

#[derive(Debug, Default, Deserialize)]
struct StatsResponse {
    #[serde(default)]
    snapshot_version: u64,
    #[serde(default)]
    http: HttpStatsDto,
    #[serde(default)]
    smpps: SmppServerStatsDto,
    #[serde(default)]
    smpp_connectors: BTreeMap<String, SmppConnectorStatsDto>,
}

#[derive(Debug, Default, Deserialize)]
struct HttpStatsDto {
    #[serde(default)]
    request_count: u64,
    #[serde(default)]
    send_count: u64,
    #[serde(default)]
    send_success_count: u64,
    #[serde(default)]
    send_error_count: u64,
    #[serde(default)]
    rate_count: u64,
    #[serde(default)]
    balance_count: u64,
    #[serde(default)]
    auth_error_count: u64,
    #[serde(default)]
    throughput_error_count: u64,
    #[serde(default)]
    route_error_count: u64,
    #[serde(default)]
    server_error_count: u64,
}

#[derive(Debug, Default, Deserialize)]
struct SmppServerStatsDto {
    #[serde(default)]
    bound_connections_count: u64,
    #[serde(default)]
    bound_tx_count: u64,
    #[serde(default)]
    bound_rx_count: u64,
    #[serde(default)]
    bound_trx_count: u64,
    #[serde(default)]
    submit_sm_request_count: u64,
    #[serde(default)]
    submit_sm_count: u64,
    #[serde(default)]
    submit_sm_error_count: u64,
    #[serde(default)]
    deliver_sm_count: u64,
    #[serde(default)]
    throttled_error_count: u64,
}

#[derive(Debug, Default, Deserialize)]
struct SmppConnectorStatsDto {
    #[serde(default)]
    is_bound: bool,
    #[serde(default)]
    binds: usize,
    #[serde(default)]
    bound_count: u64,
    #[serde(default)]
    disconnected_count: u64,
    #[serde(default)]
    submit_sm_request_count: u64,
    #[serde(default)]
    submit_sm_count: u64,
    #[serde(default)]
    submit_sm_error_count: u64,
    #[serde(default)]
    deliver_sm_count: u64,
    #[serde(default)]
    in_flight: u64,
}

#[derive(Debug, Default, Deserialize)]
struct UserStatsDto {
    #[serde(default)]
    uid: String,
    #[serde(default)]
    gid: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    quotas: MtQuotas,
    #[serde(default)]
    system_id: String,
    #[serde(default)]
    bound_tx: u64,
    #[serde(default)]
    bound_rx: u64,
    #[serde(default)]
    bound_trx: u64,
    #[serde(default)]
    bound_total: u64,
    #[serde(default)]
    submit_sm_request_count: u64,
    #[serde(default)]
    submit_sm_count: u64,
    #[serde(default)]
    submit_sm_error_count: u64,
    #[serde(default)]
    deliver_sm_request_count: u64,
    #[serde(default)]
    deliver_sm_count: u64,
    #[serde(default)]
    deliver_sm_error_count: u64,
    #[serde(default)]
    throttled_error_count: u64,
    #[serde(default)]
    last_activity_unix: u64,
}

#[derive(Debug, Deserialize)]
struct FlushRoutesResponse {
    flushed: usize,
}

#[derive(Debug, Deserialize)]
struct ClusterResponse {
    mode: String,
    node_id: String,
    snapshot_version: u64,
    #[serde(default)]
    owned_slots: Vec<OwnedSlotDto>,
}

#[derive(Debug, Deserialize)]
struct OwnedSlotDto {
    cid: String,
    slot: u16,
}

#[derive(Debug, Serialize)]
struct RouteTestRequest {
    direction: RouteDirection,
    #[serde(skip_serializing_if = "Option::is_none")]
    username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    uid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    gid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_addr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    destination_addr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    content: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    data_coding: Option<u8>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    tags: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct RouteTestWeightDto {
    connector: String,
    weight: u32,
    configured_percent: f64,
    available: bool,
    effective_percent: f64,
}

#[derive(Debug, Deserialize)]
struct RouteTestResponse {
    direction: String,
    matched: bool,
    #[serde(default)]
    order: Option<u32>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    connector: Option<String>,
    #[serde(default)]
    connectors: Vec<String>,
    #[serde(default)]
    weights: Vec<RouteTestWeightDto>,
    #[serde(default)]
    rate_micros: Option<i64>,
    #[serde(default)]
    rate: Option<f64>,
    #[serde(default)]
    filters: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct DlqEntryDto {
    id: String,
    cid: String,
    #[serde(default)]
    parent_msg_id: String,
    #[serde(default)]
    part_no: u8,
    #[serde(default)]
    total_parts: u8,
    #[serde(default)]
    uid: String,
    #[serde(default)]
    source_addr: String,
    #[serde(default)]
    destination_addr: String,
    #[serde(default)]
    priority: u8,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    dead_lettered_at: String,
}

#[derive(Debug, Deserialize)]
struct DlqReplayResponse {
    replayed: bool,
    id: String,
    #[serde(default)]
    complimentary: bool,
}

#[derive(Debug, Deserialize)]
struct DlqPurgeResponse {
    purged: u64,
    #[serde(default)]
    cid: Option<String>,
}

#[derive(Debug, Deserialize)]
struct UnbindResponse {
    uid: String,
    unbound_sessions: usize,
}

#[derive(Debug, Deserialize)]
struct BanResponse {
    uid: String,
    banned: bool,
    unbound_sessions: usize,
}

#[derive(Debug, Deserialize)]
struct AuditEventDto {
    #[serde(default)]
    ts: String,
    #[serde(default)]
    event: String,
    #[serde(default)]
    actor: String,
    #[serde(default)]
    resource_type: String,
    #[serde(default)]
    resource_id: String,
    #[serde(default)]
    resource: Option<String>,
    #[serde(default)]
    outcome: String,
    #[serde(default)]
    detail: Option<String>,
}

impl AuditEventDto {
    fn resource_display(&self) -> String {
        if let Some(ref r) = self.resource
            && !r.is_empty()
        {
            return r.clone();
        }
        match (self.resource_type.is_empty(), self.resource_id.is_empty()) {
            (false, false) => format!("{}:{}", self.resource_type, self.resource_id),
            (false, true) => self.resource_type.clone(),
            (true, false) => self.resource_id.clone(),
            (true, true) => "-".to_owned(),
        }
    }
}

// ── HTTP Client ──────────────────────────────────────────────────────────────

/// HTTP client for the `smsg` Admin REST API.
#[derive(Clone)]
pub struct AdminClient {
    base_url: Url,
    token: Option<String>,
    http: Client,
}

impl AdminClient {
    pub fn new(base_url: &str, token: Option<String>, timeout: Duration) -> Result<Self> {
        let mut parsed = Url::parse(base_url).with_context(|| {
            format!("invalid --url '{base_url}' (expected http:// or https://)")
        })?;
        if parsed.scheme() != "http" && parsed.scheme() != "https" {
            bail!(
                "unsupported URL scheme '{}' in '{base_url}'",
                parsed.scheme()
            );
        }
        // Normalize trailing slash so path_segments_mut appends predictably.
        if !parsed.path().ends_with('/') {
            let mut path = parsed.path().to_owned();
            path.push('/');
            parsed.set_path(&path);
        }

        let http = Client::builder()
            .timeout(timeout)
            .build()
            .context("failed to build HTTP client")?;

        let token = token.and_then(|t| {
            let trimmed = t.trim().to_owned();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        });

        Ok(Self {
            base_url: parsed,
            token,
            http,
        })
    }

    fn endpoint_url(&self, segments: &[&str], query: &[(&str, String)]) -> Result<Url> {
        let mut url = self.base_url.clone();
        {
            let mut path = url
                .path_segments_mut()
                .map_err(|_| anyhow!("admin URL '{}' cannot be a base URL", self.base_url))?;
            path.pop_if_empty();
            for seg in segments {
                path.push(seg);
            }
        }
        if !query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in query {
                pairs.append_pair(k, v);
            }
        }
        Ok(url)
    }

    async fn request_json<B: Serialize + ?Sized>(
        &self,
        method: Method,
        segments: &[&str],
        query: &[(&str, String)],
        body: Option<&B>,
    ) -> Result<Value> {
        let url = self.endpoint_url(segments, query)?;
        let mut req = self.http.request(method.clone(), url.clone());
        if let Some(ref tok) = self.token {
            req = req.bearer_auth(tok);
        }
        if let Some(payload) = body {
            req = req.json(payload);
        }

        let resp = req
            .send()
            .await
            .with_context(|| format!("request failed: {method} {url}"))?;
        let status = resp.status();
        let text = resp
            .text()
            .await
            .with_context(|| format!("failed to read response body from {method} {url}"))?;

        if !status.is_success() {
            let server_msg = extract_server_error(&text);
            return Err(format_http_error(status, &server_msg));
        }

        if text.trim().is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&text)
            .with_context(|| format!("invalid JSON response from {method} {url}: {text}"))
    }

    async fn get(&self, segments: &[&str], query: &[(&str, String)]) -> Result<Value> {
        self.request_json::<()>(Method::GET, segments, query, None)
            .await
    }

    async fn post_empty(&self, segments: &[&str]) -> Result<Value> {
        self.request_json::<()>(Method::POST, segments, &[], None)
            .await
    }

    async fn post_empty_with_query(
        &self,
        segments: &[&str],
        query: &[(&str, String)],
    ) -> Result<Value> {
        self.request_json::<()>(Method::POST, segments, query, None)
            .await
    }

    async fn post_json<B: Serialize + ?Sized>(&self, segments: &[&str], body: &B) -> Result<Value> {
        self.request_json(Method::POST, segments, &[], Some(body))
            .await
    }

    async fn delete(&self, segments: &[&str], query: &[(&str, String)]) -> Result<Value> {
        self.request_json::<()>(Method::DELETE, segments, query, None)
            .await
    }
}

fn extract_server_error(body: &str) -> String {
    if let Ok(val) = serde_json::from_str::<Value>(body)
        && let Some(msg) = val.get("error").and_then(|v| v.as_str())
    {
        return msg.to_owned();
    }
    let trimmed = body.trim();
    if trimmed.is_empty() {
        "empty error response".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn format_http_error(status: StatusCode, msg: &str) -> anyhow::Error {
    match status {
        StatusCode::UNAUTHORIZED => {
            anyhow!(
                "HTTP 401 Unauthorized: {msg} (pass --token-file, set SMSG_ADMIN_TOKEN, or pass --token)"
            )
        }
        StatusCode::FORBIDDEN => anyhow!("HTTP 403 Forbidden: {msg}"),
        StatusCode::NOT_FOUND => anyhow!("HTTP 404 Not Found: {msg}"),
        _ => anyhow!("HTTP {status}: {msg}"),
    }
}

impl CtlArgs {
    /// Resolves the Admin API Bearer token from `--token-file` (when provided) or `--token` / `SMSG_ADMIN_TOKEN`.
    pub fn resolve_token(&self) -> Result<Option<String>> {
        if let Some(ref path) = self.token_file {
            let raw = std::fs::read_to_string(path)
                .with_context(|| format!("failed to read admin token file '{}'", path.display()))?;
            let trimmed = raw.trim().to_owned();
            if trimmed.is_empty() {
                bail!("admin token file '{}' is empty", path.display());
            }
            return Ok(Some(trimmed));
        }
        Ok(self.token.clone())
    }
}

// ── Entry Points ─────────────────────────────────────────────────────────────

/// Executes a parsed `CtlArgs` command and writes output to stdout.
pub async fn run_ctl(args: CtlArgs) -> Result<()> {
    let token = args.resolve_token()?;
    let client = AdminClient::new(&args.url, token, Duration::from_secs(args.timeout_secs))?;

    if matches!(args.command, CtlCommand::Shell) {
        let stdin = io::stdin();
        let mut stdout = io::stdout();
        let mut stderr = io::stderr();
        return run_shell_with_io(&client, args.json, stdin.lock(), &mut stdout, &mut stderr).await;
    }

    let output = execute_command(&client, &args.command, args.json).await?;
    println!("{output}");
    Ok(())
}

/// Runs a single non-interactive `CtlCommand` and returns its rendered output string.
pub async fn execute_command(client: &AdminClient, cmd: &CtlCommand, json: bool) -> Result<String> {
    match cmd {
        CtlCommand::Stats { cmd } => execute_stats(client, cmd.as_ref(), json).await,

        CtlCommand::Cluster => {
            let val = client.get(&["admin", "cluster"], &[]).await?;
            if json {
                return pretty_json(&val);
            }
            let cluster: ClusterResponse =
                serde_json::from_value(val).context("failed to decode /admin/cluster response")?;
            Ok(format_cluster(&cluster))
        }

        CtlCommand::Groups { cmd } => execute_groups(client, cmd, json).await,
        CtlCommand::Users { cmd } => execute_users(client, cmd, json).await,
        CtlCommand::Connectors { cmd } => execute_connectors(client, cmd, json).await,
        CtlCommand::Routes { cmd } => execute_routes(client, cmd, json).await,
        CtlCommand::Dlq { cmd } => execute_dlq(client, cmd, json).await,
        CtlCommand::Audit { limit } => execute_audit(client, *limit, json).await,
        CtlCommand::Shell => bail!("interactive shell must be started via run_ctl"),
    }
}

async fn execute_stats(
    client: &AdminClient,
    cmd: Option<&StatsCommand>,
    json: bool,
) -> Result<String> {
    match cmd {
        None => {
            let val = client.get(&["admin", "stats"], &[]).await?;
            if json {
                return pretty_json(&val);
            }
            let stats: StatsResponse =
                serde_json::from_value(val).context("failed to decode /admin/stats response")?;
            Ok(format_stats(&stats))
        }
        Some(StatsCommand::Users { uid: None }) => {
            let val = client.get(&["admin", "stats", "users"], &[]).await?;
            if json {
                return pretty_json(&val);
            }
            let users: Vec<UserStatsDto> = serde_json::from_value(val)
                .context("failed to decode /admin/stats/users response")?;
            Ok(format_users_stats(&users))
        }
        Some(StatsCommand::Users { uid: Some(uid) }) => {
            let val = client.get(&["admin", "stats", "users", uid], &[]).await?;
            if json {
                return pretty_json(&val);
            }
            let user: UserStatsDto = serde_json::from_value(val)
                .context("failed to decode /admin/stats/users/{uid} response")?;
            Ok(format_user_stats_detail(&user))
        }
    }
}

async fn execute_groups(client: &AdminClient, cmd: &GroupsCommand, json: bool) -> Result<String> {
    match cmd {
        GroupsCommand::List => {
            let val = client.get(&["admin", "groups"], &[]).await?;
            if json {
                return pretty_json(&val);
            }
            let groups: Vec<Group> =
                serde_json::from_value(val).context("failed to decode groups list")?;
            let mut table = AsciiTable::new(["GID", "ENABLED"]);
            for g in &groups {
                table.add_row([g.gid.as_str(), yes_no(g.enabled)]);
            }
            Ok(table.render_with_empty("No groups configured."))
        }
        GroupsCommand::Create { gid, disabled } => {
            let payload = serde_json::json!({
                "gid": gid,
                "enabled": !disabled,
            });
            let val = client.post_json(&["admin", "groups"], &payload).await?;
            if json {
                return pretty_json(&val);
            }
            let g: Group = serde_json::from_value(val).context("failed to decode group")?;
            Ok(format!(
                "Group '{}' saved (enabled: {}).",
                g.gid,
                yes_no(g.enabled)
            ))
        }
        GroupsCommand::Enable { gid } => {
            let val = client
                .post_empty(&["admin", "groups", gid, "enable"])
                .await?;
            if json {
                return pretty_json(&val);
            }
            Ok(format!("Group '{gid}' enabled."))
        }
        GroupsCommand::Disable { gid } => {
            let val = client
                .post_empty(&["admin", "groups", gid, "disable"])
                .await?;
            if json {
                return pretty_json(&val);
            }
            Ok(format!("Group '{gid}' disabled."))
        }
        GroupsCommand::Delete { gid } => {
            let val = client.delete(&["admin", "groups", gid], &[]).await?;
            if json {
                return pretty_json(&val);
            }
            Ok(format!("Group '{gid}' deleted."))
        }
    }
}

async fn execute_users(client: &AdminClient, cmd: &UsersCommand, json: bool) -> Result<String> {
    match cmd {
        UsersCommand::List => {
            let val = client.get(&["admin", "users"], &[]).await?;
            if json {
                return pretty_json(&val);
            }
            let users: Vec<RedactedUser> =
                serde_json::from_value(val).context("failed to decode users list")?;
            let mut table = AsciiTable::new([
                "UID",
                "GID",
                "USERNAME",
                "ENABLED",
                "BALANCE",
                "SMS_COUNT",
                "HTTP_TPS",
                "SMPPS_TPS",
            ]);
            for u in &users {
                table.add_row([
                    u.uid.to_string(),
                    u.gid.to_string(),
                    u.username.to_string(),
                    yes_no(u.enabled).to_owned(),
                    fmt_opt_money(u.mt.quotas.balance),
                    fmt_opt_u64(u.mt.quotas.submit_sm_count),
                    fmt_opt_f64(u.mt.quotas.http_throughput),
                    fmt_opt_f64(u.mt.quotas.smpps_throughput),
                ]);
            }
            Ok(table.render_with_empty("No users configured."))
        }
        UsersCommand::Get { uid } => {
            let val = client.get(&["admin", "users", uid], &[]).await?;
            if json {
                return pretty_json(&val);
            }
            let user: RedactedUser =
                serde_json::from_value(val).context("failed to decode user")?;
            Ok(format_user_detail(&user))
        }
        UsersCommand::Create {
            uid,
            gid,
            username,
            password,
            balance,
            sms_count,
            disabled,
        } => {
            let mut mt = MtCredential::default();
            mt.quotas.balance = balance.map(Money::from_f64_rounded);
            mt.quotas.submit_sm_count = *sms_count;

            let payload = serde_json::json!({
                "uid": uid,
                "gid": gid,
                "username": username,
                "password": password,
                "enabled": !disabled,
                "mt": mt,
            });
            let val = client.post_json(&["admin", "users"], &payload).await?;
            if json {
                return pretty_json(&val);
            }
            let user: RedactedUser =
                serde_json::from_value(val).context("failed to decode user")?;
            Ok(format!(
                "User '{}' (username='{}', gid='{}', enabled={}, balance={}, sms_count={}) saved.",
                user.uid,
                user.username,
                user.gid,
                yes_no(user.enabled),
                fmt_opt_money(user.mt.quotas.balance),
                fmt_opt_u64(user.mt.quotas.submit_sm_count),
            ))
        }
        UsersCommand::Enable { uid } => {
            let val = client
                .post_empty(&["admin", "users", uid, "enable"])
                .await?;
            if json {
                return pretty_json(&val);
            }
            Ok(format!("User '{uid}' enabled."))
        }
        UsersCommand::Disable { uid } => {
            let val = client
                .post_empty(&["admin", "users", uid, "disable"])
                .await?;
            if json {
                return pretty_json(&val);
            }
            Ok(format!("User '{uid}' disabled."))
        }
        UsersCommand::Unbind { uid } => {
            let val = client
                .post_empty(&["admin", "users", uid, "unbind"])
                .await?;
            if json {
                return pretty_json(&val);
            }
            let resp: UnbindResponse =
                serde_json::from_value(val).context("failed to decode unbind response")?;
            Ok(format!(
                "Unbound {} active SMPP session(s) for user '{}'.",
                resp.unbound_sessions, resp.uid
            ))
        }
        UsersCommand::Ban { uid } => {
            let val = client.post_empty(&["admin", "users", uid, "ban"]).await?;
            if json {
                return pretty_json(&val);
            }
            let resp: BanResponse =
                serde_json::from_value(val).context("failed to decode ban response")?;
            Ok(format!(
                "User '{}' banned={} (unbound {} session(s)).",
                resp.uid, resp.banned, resp.unbound_sessions
            ))
        }
        UsersCommand::Delete { uid } => {
            let val = client.delete(&["admin", "users", uid], &[]).await?;
            if json {
                return pretty_json(&val);
            }
            Ok(format!("User '{uid}' deleted."))
        }
        UsersCommand::Topup { uid, amount } => {
            let op = QuotaOp::AdjustBalance(Money::from_f64_rounded(*amount));
            let val = client
                .post_json(&["admin", "users", uid, "quotas"], &op)
                .await?;
            if json {
                return pretty_json(&val);
            }
            let quotas: MtQuotas =
                serde_json::from_value(val).context("failed to decode quotas response")?;
            Ok(format!(
                "Adjusted balance for '{}' by {:+.5}. New balance: {}",
                uid,
                amount,
                fmt_opt_money(quotas.balance)
            ))
        }
        UsersCommand::SetBalance {
            uid,
            balance,
            unlimited,
        } => {
            let target = if *unlimited {
                None
            } else {
                balance.map(Money::from_f64_rounded)
            };
            let op = QuotaOp::SetBalance(target);
            let val = client
                .post_json(&["admin", "users", uid, "quotas"], &op)
                .await?;
            if json {
                return pretty_json(&val);
            }
            let quotas: MtQuotas =
                serde_json::from_value(val).context("failed to decode quotas response")?;
            Ok(format!(
                "Updated balance for '{}'. New balance: {}",
                uid,
                fmt_opt_money(quotas.balance)
            ))
        }
    }
}

async fn execute_connectors(
    client: &AdminClient,
    cmd: &ConnectorsCommand,
    json: bool,
) -> Result<String> {
    match cmd {
        ConnectorsCommand::List => {
            let (smpp_val, http_val) = tokio::try_join!(
                client.get(&["admin", "connectors", "smpp"], &[]),
                client.get(&["admin", "connectors", "http"], &[]),
            )?;
            if json {
                let combined = serde_json::json!({
                    "smpp": smpp_val,
                    "http": http_val,
                });
                return pretty_json(&combined);
            }
            let smpp: Vec<RedactedSmppClientConfig> =
                serde_json::from_value(smpp_val).context("failed to decode SMPP connectors")?;
            let http: Vec<HttpConnector> =
                serde_json::from_value(http_val).context("failed to decode HTTP connectors")?;

            let mut out = String::new();
            writeln!(out, "SMPP Connectors ({}):", smpp.len())?;
            let mut smpp_table =
                AsciiTable::new(["CID", "HOST:PORT", "BINDS", "MODE", "TPS", "TLS", "ENABLED"]);
            for c in &smpp {
                let tps = if c.submit_throughput <= 0.0 {
                    "unlimited".to_owned()
                } else {
                    format!("{:.1}", c.submit_throughput)
                };
                smpp_table.add_row([
                    c.cid.to_string(),
                    format!("{}:{}", c.host, c.port),
                    c.binds.to_string(),
                    format!("{:?}", c.bind_mode),
                    tps,
                    yes_no(c.tls.enabled).to_owned(),
                    yes_no(c.enabled).to_owned(),
                ]);
            }
            writeln!(
                out,
                "{}",
                smpp_table.render_with_empty("No SMPP connectors configured.")
            )?;

            writeln!(out, "\nHTTP Connectors ({}):", http.len())?;
            let mut http_table = AsciiTable::new(["CID", "METHOD", "BASE_URL"]);
            for c in &http {
                http_table.add_row([
                    c.cid.to_string(),
                    format!("{:?}", c.method).to_uppercase(),
                    c.base_url.clone(),
                ]);
            }
            write!(
                out,
                "{}",
                http_table.render_with_empty("No HTTP connectors configured.")
            )?;
            Ok(out)
        }
        ConnectorsCommand::Start { cid } => {
            let val = client
                .post_empty(&["admin", "connectors", "smpp", cid, "start"])
                .await?;
            if json {
                return pretty_json(&val);
            }
            Ok(format!("SMPP connector '{cid}' started."))
        }
        ConnectorsCommand::Stop { cid } => {
            let val = client
                .post_empty(&["admin", "connectors", "smpp", cid, "stop"])
                .await?;
            if json {
                return pretty_json(&val);
            }
            Ok(format!("SMPP connector '{cid}' stopped."))
        }
        ConnectorsCommand::Delete { cid, http } => {
            let kind = if *http { "http" } else { "smpp" };
            let val = client
                .delete(&["admin", "connectors", kind, cid], &[])
                .await?;
            if json {
                return pretty_json(&val);
            }
            Ok(format!(
                "{} connector '{cid}' deleted.",
                kind.to_uppercase()
            ))
        }
    }
}

async fn execute_routes(client: &AdminClient, cmd: &RoutesCommand, json: bool) -> Result<String> {
    match cmd {
        RoutesCommand::ListMt => {
            let val = client.get(&["admin", "routes", "mt"], &[]).await?;
            if json {
                return pretty_json(&val);
            }
            let routes: Vec<MtRoute> =
                serde_json::from_value(val).context("failed to decode MT routes")?;
            let mut table = AsciiTable::new(["ORDER", "KIND", "CONNECTORS", "RATE", "FILTERS"]);
            for r in &routes {
                let (kind, connectors) = format_mt_route_kind(&r.kind);
                table.add_row([
                    r.order.to_string(),
                    kind.to_owned(),
                    connectors,
                    format!("{:.5}", r.rate.to_f64()),
                    format_filters(&r.filters),
                ]);
            }
            Ok(table.render_with_empty("No MT routes configured."))
        }
        RoutesCommand::ListMo => {
            let val = client.get(&["admin", "routes", "mo"], &[]).await?;
            if json {
                return pretty_json(&val);
            }
            let routes: Vec<MoRoute> =
                serde_json::from_value(val).context("failed to decode MO routes")?;
            let mut table = AsciiTable::new(["ORDER", "KIND", "CONNECTORS", "FILTERS"]);
            for r in &routes {
                let (kind, connectors) = format_mo_route_kind(&r.kind);
                table.add_row([
                    r.order.to_string(),
                    kind.to_owned(),
                    connectors,
                    format_filters(&r.filters),
                ]);
            }
            Ok(table.render_with_empty("No MO routes configured."))
        }
        RoutesCommand::AddMt {
            order,
            kind,
            connectors,
            targets,
            rate,
            filters,
        } => {
            let route = build_cli_mt_route(*order, *kind, connectors, targets, *rate, filters)?;
            let val = client.post_json(&["admin", "routes", "mt"], &route).await?;
            if json {
                return pretty_json(&val);
            }
            let (kind_str, summary) = format_mt_route_kind(&route.kind);
            Ok(format!(
                "MT route {} ({kind_str}) saved: {summary} (rate {:.5}).",
                route.order,
                route.rate.to_f64()
            ))
        }
        RoutesCommand::AddMo {
            order,
            kind,
            connectors,
            targets,
            filters,
        } => {
            let route = build_cli_mo_route(*order, *kind, connectors, targets, filters)?;
            let val = client.post_json(&["admin", "routes", "mo"], &route).await?;
            if json {
                return pretty_json(&val);
            }
            let (kind_str, summary) = format_mo_route_kind(&route.kind);
            Ok(format!(
                "MO route {} ({kind_str}) saved: {summary}.",
                route.order
            ))
        }
        RoutesCommand::DeleteMt { order } => {
            let order_s = order.to_string();
            let val = client
                .delete(&["admin", "routes", "mt", &order_s], &[])
                .await?;
            if json {
                return pretty_json(&val);
            }
            Ok(format!("MT route {order} deleted."))
        }
        RoutesCommand::DeleteMo { order } => {
            let order_s = order.to_string();
            let val = client
                .delete(&["admin", "routes", "mo", &order_s], &[])
                .await?;
            if json {
                return pretty_json(&val);
            }
            Ok(format!("MO route {order} deleted."))
        }
        RoutesCommand::FlushMt { yes } => {
            if !yes {
                bail!(
                    "refusing to flush all MT routes without confirmation; re-run with --yes to proceed"
                );
            }
            let val = client.delete(&["admin", "routes", "mt"], &[]).await?;
            if json {
                return pretty_json(&val);
            }
            let resp: FlushRoutesResponse =
                serde_json::from_value(val).context("failed to decode flush MT routes response")?;
            Ok(format!("Flushed {} MT route(s).", resp.flushed))
        }
        RoutesCommand::FlushMo { yes } => {
            if !yes {
                bail!(
                    "refusing to flush all MO routes without confirmation; re-run with --yes to proceed"
                );
            }
            let val = client.delete(&["admin", "routes", "mo"], &[]).await?;
            if json {
                return pretty_json(&val);
            }
            let resp: FlushRoutesResponse =
                serde_json::from_value(val).context("failed to decode flush MO routes response")?;
            Ok(format!("Flushed {} MO route(s).", resp.flushed))
        }
        RoutesCommand::Test {
            direction,
            username,
            uid,
            gid,
            cid,
            from,
            to,
            content,
            coding,
            tags,
        } => {
            let req = RouteTestRequest {
                direction: *direction,
                username: username.clone(),
                uid: uid.clone(),
                gid: gid.clone(),
                cid: cid.clone(),
                source_addr: from.clone(),
                destination_addr: to.clone(),
                content: content.clone(),
                data_coding: *coding,
                tags: tags.clone(),
            };
            let val = client.post_json(&["admin", "routes", "test"], &req).await?;
            if json {
                return pretty_json(&val);
            }
            let resp: RouteTestResponse =
                serde_json::from_value(val).context("failed to decode route test response")?;
            Ok(format_route_test(&resp))
        }
    }
}

async fn execute_dlq(client: &AdminClient, cmd: &DlqCommand, json: bool) -> Result<String> {
    match cmd {
        DlqCommand::List { cid, limit } => {
            let mut query = Vec::new();
            if let Some(c) = cid {
                query.push(("cid", c.clone()));
            }
            if let Some(n) = limit {
                query.push(("limit", n.to_string()));
            }
            let val = client.get(&["admin", "dlq"], &query).await?;
            if json {
                return pretty_json(&val);
            }
            let entries: Vec<DlqEntryDto> =
                serde_json::from_value(val).context("failed to decode DLQ list")?;
            let mut table = AsciiTable::new([
                "ID",
                "CID",
                "PARENT_MSG_ID",
                "UID",
                "FROM",
                "TO",
                "PART",
                "PRI",
                "REASON",
                "DEAD_LETTERED_AT",
            ]);
            for e in &entries {
                table.add_row([
                    e.id.clone(),
                    e.cid.clone(),
                    e.parent_msg_id.clone(),
                    e.uid.clone(),
                    e.source_addr.clone(),
                    e.destination_addr.clone(),
                    format!("{}/{}", e.part_no, e.total_parts),
                    e.priority.to_string(),
                    e.reason.clone(),
                    e.dead_lettered_at.clone(),
                ]);
            }
            Ok(table.render_with_empty("Dead-Letter Queue is empty."))
        }
        DlqCommand::Replay { id, complimentary } => {
            let query = if *complimentary {
                vec![("complimentary", "true".to_owned())]
            } else {
                Vec::new()
            };
            let val = client
                .post_empty_with_query(&["admin", "dlq", id, "replay"], &query)
                .await?;
            if json {
                return pretty_json(&val);
            }
            let resp: DlqReplayResponse =
                serde_json::from_value(val).context("failed to decode DLQ replay response")?;
            if resp.complimentary {
                Ok(format!(
                    "DLQ message '{}' replayed={} (complimentary).",
                    resp.id, resp.replayed
                ))
            } else {
                Ok(format!(
                    "DLQ message '{}' replayed={}.",
                    resp.id, resp.replayed
                ))
            }
        }
        DlqCommand::Purge { cid, yes } => {
            if !yes {
                let scope = cid
                    .as_deref()
                    .map(|c| format!("for connector '{c}'"))
                    .unwrap_or_else(|| "across ALL connectors".to_owned());
                bail!(
                    "refusing to purge DLQ {scope} without confirmation; re-run with --yes to proceed"
                );
            }
            let mut query = Vec::new();
            if let Some(c) = cid {
                query.push(("cid", c.clone()));
            }
            let val = client.delete(&["admin", "dlq"], &query).await?;
            if json {
                return pretty_json(&val);
            }
            let resp: DlqPurgeResponse =
                serde_json::from_value(val).context("failed to decode DLQ purge response")?;
            match resp.cid {
                Some(c) => Ok(format!(
                    "Purged {} DLQ message(s) for connector '{c}'.",
                    resp.purged
                )),
                None => Ok(format!("Purged {} DLQ message(s).", resp.purged)),
            }
        }
    }
}

async fn execute_audit(client: &AdminClient, limit: Option<usize>, json: bool) -> Result<String> {
    let mut query = Vec::new();
    if let Some(n) = limit {
        query.push(("limit", n.to_string()));
    }
    let val = client.get(&["admin", "audit"], &query).await?;
    if json {
        return pretty_json(&val);
    }
    let events_val = match &val {
        Value::Array(_) => val,
        Value::Object(map) => map
            .get("events")
            .or_else(|| map.get("entries"))
            .cloned()
            .unwrap_or(Value::Array(Vec::new())),
        _ => Value::Array(Vec::new()),
    };
    let events: Vec<AuditEventDto> =
        serde_json::from_value(events_val).context("failed to decode audit events list")?;
    let mut table = AsciiTable::new(["TS", "EVENT", "ACTOR", "RESOURCE", "OUTCOME", "DETAIL"]);
    for e in &events {
        table.add_row([
            e.ts.clone(),
            e.event.clone(),
            e.actor.clone(),
            e.resource_display(),
            e.outcome.clone(),
            e.detail
                .as_deref()
                .filter(|d| !d.is_empty())
                .unwrap_or("-")
                .to_owned(),
        ]);
    }
    Ok(table.render_with_empty("No audit events recorded."))
}

// ── Interactive Shell (jcli-style REPL) ──────────────────────────────────────

const SHELL_HELP: &str = "\
Available commands:
  stats [users [uid]]                    Show gateway runtime statistics (or per-user stats)
  cluster                                Show cluster mode, node ID, and leased slots
  groups list|create|enable|disable|delete ...
  users list|get|create|enable|disable|unbind|ban|delete|topup|set-balance ...
  connectors list|start|stop|delete ...
  routes list-mt|list-mo|add-mt|add-mo|delete-mt|delete-mo|flush-mt|flush-mo|test ...
  dlq list|replay|purge ...
  audit [--limit <n>]                    Show recent security and control-plane audit events
  <cmd> --help                           Show detailed flags for a command
  help                                   Show this message
  exit | quit                            Exit the shell";

pub async fn run_shell_with_io<R, W, E>(
    client: &AdminClient,
    default_json: bool,
    mut reader: R,
    out: &mut W,
    err: &mut E,
) -> Result<()>
where
    R: BufRead,
    W: Write,
    E: Write,
{
    writeln!(
        out,
        "smsgctl interactive shell connected to {} (type 'help' or 'exit')",
        client.base_url
    )?;
    let mut line = String::new();
    loop {
        write!(out, "smsgctl> ")?;
        out.flush()?;
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            writeln!(out)?;
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        match trimmed {
            "exit" | "quit" => break,
            "help" | "?" => {
                writeln!(out, "{SHELL_HELP}")?;
                continue;
            }
            _ => {}
        }

        let words = match split_shell_words(trimmed) {
            Ok(w) => w,
            Err(e) => {
                writeln!(err, "parse error: {e}")?;
                continue;
            }
        };
        if words.is_empty() {
            continue;
        }

        let mut argv = Vec::with_capacity(words.len() + 1);
        argv.push("smsgctl".to_owned());
        argv.extend(words);

        match ShellLineCli::try_parse_from(&argv) {
            Ok(parsed) => {
                if matches!(parsed.command, CtlCommand::Shell) {
                    writeln!(err, "Already inside interactive shell.")?;
                    continue;
                }
                match execute_command(client, &parsed.command, default_json || parsed.json).await {
                    Ok(rendered) => writeln!(out, "{rendered}")?,
                    Err(e) => writeln!(err, "error: {e}")?,
                }
            }
            Err(e) => {
                // clap formats --help and usage errors cleanly.
                write!(err, "{e}")?;
            }
        }
    }
    Ok(())
}

fn split_shell_words(input: &str) -> Result<Vec<String>> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut has_token = false;

    for ch in input.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            has_token = true;
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push(ch);
            }
            continue;
        }
        if in_double {
            match ch {
                '"' => in_double = false,
                '\\' => escaped = true,
                _ => current.push(ch),
            }
            continue;
        }
        match ch {
            '\\' => {
                escaped = true;
                has_token = true;
            }
            '\'' => {
                in_single = true;
                has_token = true;
            }
            '"' => {
                in_double = true;
                has_token = true;
            }
            c if c.is_whitespace() => {
                if has_token {
                    words.push(std::mem::take(&mut current));
                    has_token = false;
                }
            }
            _ => {
                current.push(ch);
                has_token = true;
            }
        }
    }

    if escaped {
        bail!("dangling trailing backslash");
    }
    if in_single || in_double {
        bail!("unterminated quote");
    }
    if has_token {
        words.push(current);
    }
    Ok(words)
}

// ── Formatting Helpers & ASCII Table ─────────────────────────────────────────

fn pretty_json(val: &Value) -> Result<String> {
    serde_json::to_string_pretty(val).context("failed to serialize JSON")
}

fn yes_no(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}

fn fmt_opt_money(m: Option<Money>) -> String {
    match m {
        Some(v) => format!("{:.5}", v.to_f64()),
        None => "unlimited".to_owned(),
    }
}

fn fmt_opt_u64(v: Option<u64>) -> String {
    match v {
        Some(n) => n.to_string(),
        None => "unlimited".to_owned(),
    }
}

fn fmt_opt_f64(v: Option<f64>) -> String {
    match v {
        Some(n) => format!("{n:.1}"),
        None => "unlimited".to_owned(),
    }
}

fn format_mo_connector(c: &MoConnectorRef) -> String {
    match c {
        MoConnectorRef::Http(cid) => format!("http:{cid}"),
        MoConnectorRef::Smpps(uid) => format!("smpps:{uid}"),
    }
}

fn format_filters(filters: &[FilterDef]) -> String {
    if filters.is_empty() {
        return "-".to_owned();
    }
    filters
        .iter()
        .map(format_single_filter)
        .collect::<Vec<_>>()
        .join(", ")
}

fn format_single_filter(f: &FilterDef) -> String {
    match f {
        FilterDef::Transparent => "Transparent".to_owned(),
        FilterDef::Connector(c) => format!("Connector({c})"),
        FilterDef::User(u) => format!("User({u})"),
        FilterDef::Group(g) => format!("Group({g})"),
        FilterDef::SourceAddr(s) => format!("Src({s})"),
        FilterDef::DestinationAddr(d) => format!("Dst({d})"),
        FilterDef::ShortMessage(m) => format!("Msg({m})"),
        FilterDef::DateInterval { start, end } => format!("Date({start}..{end})"),
        FilterDef::TimeInterval { start, end } => format!("Time({start}..{end})"),
        FilterDef::Tag(t) => format!("Tag({t})"),
        FilterDef::Not(inner) => format!("Not({})", format_single_filter(inner)),
        FilterDef::Any(items) => {
            let joined = items
                .iter()
                .map(format_single_filter)
                .collect::<Vec<_>>()
                .join("|");
            format!("Any({joined})")
        }
        FilterDef::PrefixList(ps) => format!("PrefixList({})", ps.len()),
        FilterDef::Length { min, max } => format!("Len({min:?}..{max:?})"),
        FilterDef::DataCoding(dcs) => format!("DCS({dcs:?})"),
        FilterDef::Tlv { tag, .. } => format!("TLV(0x{tag:04x})"),
        FilterDef::QuotaThreshold {
            submit_sm_count_lte,
            balance_micros_lte,
        } => {
            let mut parts = Vec::new();
            if let Some(c) = submit_sm_count_lte {
                parts.push(format!("sms<={c}"));
            }
            if let Some(b) = balance_micros_lte {
                parts.push(format!("bal<={}", Money::from_micros(*b)));
            }
            format!("Quota({})", parts.join(","))
        }
    }
}

fn format_stats(stats: &StatsResponse) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Snapshot Version : {}", stats.snapshot_version);
    let _ = writeln!(
        out,
        "HTTP API         : requests={} sends={} ok={} err={} auth_err={} route_err={} throttle_err={} server_err={} rate={} balance={}",
        stats.http.request_count,
        stats.http.send_count,
        stats.http.send_success_count,
        stats.http.send_error_count,
        stats.http.auth_error_count,
        stats.http.route_error_count,
        stats.http.throughput_error_count,
        stats.http.server_error_count,
        stats.http.rate_count,
        stats.http.balance_count,
    );
    let _ = writeln!(
        out,
        "SMPP Server      : bound={} (tx={} rx={} trx={}) submit_req={} submit_ok={} submit_err={} deliver={} throttled={}",
        stats.smpps.bound_connections_count,
        stats.smpps.bound_tx_count,
        stats.smpps.bound_rx_count,
        stats.smpps.bound_trx_count,
        stats.smpps.submit_sm_request_count,
        stats.smpps.submit_sm_count,
        stats.smpps.submit_sm_error_count,
        stats.smpps.deliver_sm_count,
        stats.smpps.throttled_error_count,
    );
    let _ = writeln!(out, "\nSMPP Connectors ({}):", stats.smpp_connectors.len());
    let mut table = AsciiTable::new([
        "CID",
        "BOUND",
        "BINDS",
        "BOUND_CNT",
        "DISC_CNT",
        "IN_FLIGHT",
        "SUBMIT_REQ",
        "SUBMIT_OK",
        "SUBMIT_ERR",
        "DELIVER_SM",
    ]);
    for (cid, st) in &stats.smpp_connectors {
        table.add_row([
            cid.clone(),
            yes_no(st.is_bound).to_owned(),
            st.binds.to_string(),
            st.bound_count.to_string(),
            st.disconnected_count.to_string(),
            st.in_flight.to_string(),
            st.submit_sm_request_count.to_string(),
            st.submit_sm_count.to_string(),
            st.submit_sm_error_count.to_string(),
            st.deliver_sm_count.to_string(),
        ]);
    }
    let _ = write!(
        out,
        "{}",
        table.render_with_empty("No active SMPP connectors.")
    );
    out
}

fn format_users_stats(users: &[UserStatsDto]) -> String {
    let mut table = AsciiTable::new([
        "UID",
        "GID",
        "USERNAME",
        "ENABLED",
        "BOUND(TX/RX/TRX)",
        "SUBMIT_OK",
        "SUBMIT_ERR",
        "DELIVER",
        "THROTTLED",
        "BALANCE",
        "SMS_COUNT",
    ]);
    for u in users {
        table.add_row([
            u.uid.clone(),
            u.gid.clone(),
            u.username.clone(),
            yes_no(u.enabled).to_owned(),
            format!(
                "{} ({}/{}/{})",
                u.bound_total, u.bound_tx, u.bound_rx, u.bound_trx
            ),
            u.submit_sm_count.to_string(),
            u.submit_sm_error_count.to_string(),
            u.deliver_sm_count.to_string(),
            u.throttled_error_count.to_string(),
            fmt_opt_money(u.quotas.balance),
            fmt_opt_u64(u.quotas.submit_sm_count),
        ]);
    }
    table.render_with_empty("No users configured.")
}

fn format_user_stats_detail(u: &UserStatsDto) -> String {
    let mut table = AsciiTable::new(["FIELD", "VALUE"]);
    table.add_row(["uid", u.uid.as_str()]);
    table.add_row(["gid", u.gid.as_str()]);
    table.add_row(["username", u.username.as_str()]);
    table.add_row(["system_id", u.system_id.as_str()]);
    table.add_row(["enabled", yes_no(u.enabled)]);
    table.add_row(["bound_total", &u.bound_total.to_string()]);
    table.add_row(["bound_tx", &u.bound_tx.to_string()]);
    table.add_row(["bound_rx", &u.bound_rx.to_string()]);
    table.add_row(["bound_trx", &u.bound_trx.to_string()]);
    table.add_row([
        "submit_sm_request_count",
        &u.submit_sm_request_count.to_string(),
    ]);
    table.add_row(["submit_sm_count", &u.submit_sm_count.to_string()]);
    table.add_row([
        "submit_sm_error_count",
        &u.submit_sm_error_count.to_string(),
    ]);
    table.add_row([
        "deliver_sm_request_count",
        &u.deliver_sm_request_count.to_string(),
    ]);
    table.add_row(["deliver_sm_count", &u.deliver_sm_count.to_string()]);
    table.add_row([
        "deliver_sm_error_count",
        &u.deliver_sm_error_count.to_string(),
    ]);
    table.add_row([
        "throttled_error_count",
        &u.throttled_error_count.to_string(),
    ]);
    table.add_row(["last_activity_unix", &u.last_activity_unix.to_string()]);
    table.add_row(["balance", &fmt_opt_money(u.quotas.balance)]);
    table.add_row(["sms_count", &fmt_opt_u64(u.quotas.submit_sm_count)]);
    table.add_row(["http_tps", &fmt_opt_f64(u.quotas.http_throughput)]);
    table.add_row(["smpps_tps", &fmt_opt_f64(u.quotas.smpps_throughput)]);
    table.render()
}

fn format_cluster(c: &ClusterResponse) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Mode             : {}", c.mode);
    let _ = writeln!(out, "Node ID          : {}", c.node_id);
    let _ = writeln!(out, "Snapshot Version : {}", c.snapshot_version);
    let _ = writeln!(out, "\nOwned Bind Slots ({}):", c.owned_slots.len());
    let mut table = AsciiTable::new(["CID", "SLOT"]);
    for s in &c.owned_slots {
        table.add_row([s.cid.clone(), s.slot.to_string()]);
    }
    let _ = write!(out, "{}", table.render_with_empty("No leased bind slots."));
    out
}

fn format_user_detail(u: &RedactedUser) -> String {
    let mut table = AsciiTable::new(["FIELD", "VALUE"]);
    table.add_row(["uid", u.uid.as_str()]);
    table.add_row(["gid", u.gid.as_str()]);
    table.add_row(["username", u.username.as_str()]);
    table.add_row(["enabled", yes_no(u.enabled)]);
    table.add_row(["auth_epoch", &u.auth_epoch.to_string()]);
    table.add_row(["balance", &fmt_opt_money(u.mt.quotas.balance)]);
    table.add_row(["sms_count", &fmt_opt_u64(u.mt.quotas.submit_sm_count)]);
    table.add_row([
        "early_decrement_%",
        &u.mt
            .quotas
            .early_decrement_percent
            .map(|p| format!("{p}%"))
            .unwrap_or_else(|| "100%".to_owned()),
    ]);
    table.add_row(["http_tps", &fmt_opt_f64(u.mt.quotas.http_throughput)]);
    table.add_row(["smpps_tps", &fmt_opt_f64(u.mt.quotas.smpps_throughput)]);
    table.add_row(["smpps_bind", yes_no(u.smpps.bind)]);
    table.add_row([
        "smpps_max_bindings",
        &u.smpps
            .max_bindings
            .map(|n| n.to_string())
            .unwrap_or_else(|| "unlimited".to_owned()),
    ]);
    let allowlist = u
        .smpps
        .ip_allowlist
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    table.add_row(["smpps_ip_allowlist", &allowlist]);
    table.render()
}

fn format_mt_route_kind(kind: &MtRouteKind) -> (&'static str, String) {
    match kind {
        MtRouteKind::Default(c) => ("Default", c.to_string()),
        MtRouteKind::Static(c) => ("Static", c.to_string()),
        MtRouteKind::RandomRoundrobin(cs) => (
            "RandomRoundrobin",
            cs.iter().map(|c| c.as_str()).collect::<Vec<_>>().join(", "),
        ),
        MtRouteKind::Failover(cs) => (
            "Failover",
            cs.iter().map(|c| c.as_str()).collect::<Vec<_>>().join(", "),
        ),
        MtRouteKind::Weighted(targets) => (
            "Weighted",
            format_weighted_targets(targets, |c| c.to_string()),
        ),
    }
}

fn format_mo_route_kind(kind: &MoRouteKind) -> (&'static str, String) {
    match kind {
        MoRouteKind::Default(c) => ("Default", format_mo_connector(c)),
        MoRouteKind::Static(c) => ("Static", format_mo_connector(c)),
        MoRouteKind::RandomRoundrobin(cs) => (
            "RandomRoundrobin",
            cs.iter()
                .map(format_mo_connector)
                .collect::<Vec<_>>()
                .join(", "),
        ),
        MoRouteKind::Failover(cs) => (
            "Failover",
            cs.iter()
                .map(format_mo_connector)
                .collect::<Vec<_>>()
                .join(", "),
        ),
        MoRouteKind::Weighted(targets) => (
            "Weighted",
            format_weighted_targets(targets, format_mo_connector),
        ),
    }
}

fn parse_cli_filter(raw: &str) -> Result<FilterDef> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("filter specification cannot be empty");
    }
    if trimmed.starts_with('{') || trimmed.starts_with('"') {
        return serde_json::from_str(trimmed)
            .with_context(|| format!("invalid FilterDef JSON '{trimmed}'"));
    }
    if trimmed.eq_ignore_ascii_case("transparent") {
        return Ok(FilterDef::Transparent);
    }
    let Some((prefix, value)) = trimmed.split_once(':') else {
        bail!(
            "invalid filter '{trimmed}': expected '<kind>:<value>' (e.g. dst:^628, tag:otp, user:u1, prefix:62811,62812), 'transparent', or raw FilterDef JSON"
        );
    };
    let val = value.trim();
    match prefix.trim().to_ascii_lowercase().as_str() {
        "dst" | "destination" | "destination_addr" => {
            Ok(FilterDef::DestinationAddr(val.to_owned()))
        }
        "src" | "source" | "source_addr" => Ok(FilterDef::SourceAddr(val.to_owned())),
        "msg" | "message" | "short_message" => Ok(FilterDef::ShortMessage(val.to_owned())),
        "user" | "uid" => Ok(FilterDef::User(Uid::new(val)?)),
        "group" | "gid" => Ok(FilterDef::Group(Gid::new(val)?)),
        "cid" | "connector" => Ok(FilterDef::Connector(Cid::new(val)?)),
        "tag" => Ok(FilterDef::Tag(CompactString::new(val))),
        "prefix" | "prefix_list" => {
            let prefixes: Vec<CompactString> = val
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(CompactString::new)
                .collect();
            if prefixes.is_empty() {
                bail!("prefix filter requires at least one prefix");
            }
            Ok(FilterDef::PrefixList(prefixes))
        }
        "quota_sms_lte" => {
            let n: u64 = val.parse().with_context(|| {
                format!("invalid quota_sms_lte value '{val}' (expected unsigned integer)")
            })?;
            Ok(FilterDef::QuotaThreshold {
                submit_sm_count_lte: Some(n),
                balance_micros_lte: None,
            })
        }
        "quota_balance_lte" => {
            let amount: f64 = val.parse().with_context(|| {
                format!("invalid quota_balance_lte value '{val}' (expected decimal amount)")
            })?;
            if !amount.is_finite() {
                bail!("invalid quota_balance_lte value '{val}' (must be finite)");
            }
            Ok(FilterDef::QuotaThreshold {
                submit_sm_count_lte: None,
                balance_micros_lte: Some(Money::from_f64_rounded(amount).micros()),
            })
        }
        other => bail!(
            "unknown filter kind '{other}' (supported: dst, src, msg, user, group, cid, tag, prefix, quota_sms_lte, quota_balance_lte, transparent, or JSON)"
        ),
    }
}

fn parse_weighted_target_arg(raw: &str) -> Result<(&str, u32)> {
    let trimmed = raw.trim();
    let Some((conn, weight_str)) = trimmed.rsplit_once('=') else {
        bail!(
            "invalid weighted target '{trimmed}': expected '<connector>=<weight>' (e.g. carrier_a=70)"
        );
    };
    let conn = conn.trim();
    if conn.is_empty() {
        bail!("invalid weighted target '{trimmed}': missing connector name");
    }
    let weight: u32 = weight_str.trim().parse().with_context(|| {
        format!("invalid weight in target '{trimmed}' (expected unsigned integer)")
    })?;
    Ok((conn, weight))
}

fn parse_mo_connector_arg(raw: &str) -> Result<MoConnectorRef> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed
        .strip_prefix("http:")
        .or_else(|| trimmed.strip_prefix("HTTP:"))
    {
        return Ok(MoConnectorRef::Http(Cid::new(rest.trim())?));
    }
    if let Some(rest) = trimmed
        .strip_prefix("smpps:")
        .or_else(|| trimmed.strip_prefix("SMPPS:"))
    {
        let user = rest.trim();
        if user.is_empty() {
            bail!("invalid MO connector '{trimmed}': missing SMPPS username");
        }
        return Ok(MoConnectorRef::Smpps(CompactString::new(user)));
    }
    Ok(MoConnectorRef::Http(Cid::new(trimmed)?))
}

fn build_cli_mt_route(
    order: u32,
    kind: RouteKindArg,
    connectors: &[String],
    targets: &[String],
    rate: f64,
    filters: &[String],
) -> Result<MtRoute> {
    if !rate.is_finite() || rate < 0.0 {
        bail!("invalid rate '{rate}': must be a finite non-negative number");
    }
    let parsed_filters: Vec<FilterDef> = filters
        .iter()
        .map(|f| parse_cli_filter(f))
        .collect::<Result<_>>()?;
    let route_kind = match kind {
        RouteKindArg::Default => {
            if connectors.len() != 1 || !targets.is_empty() {
                bail!("--kind default requires exactly one --connector");
            }
            MtRouteKind::Default(Cid::new(&connectors[0])?)
        }
        RouteKindArg::Static => {
            if connectors.len() != 1 || !targets.is_empty() {
                bail!("--kind static requires exactly one --connector");
            }
            MtRouteKind::Static(Cid::new(&connectors[0])?)
        }
        RouteKindArg::Roundrobin => {
            if connectors.is_empty() || !targets.is_empty() {
                bail!("--kind roundrobin requires one or more --connector flags");
            }
            let cids: Vec<Cid> = connectors.iter().map(Cid::new).collect::<Result<_, _>>()?;
            MtRouteKind::RandomRoundrobin(cids)
        }
        RouteKindArg::Failover => {
            if connectors.is_empty() || !targets.is_empty() {
                bail!("--kind failover requires one or more --connector flags");
            }
            let cids: Vec<Cid> = connectors.iter().map(Cid::new).collect::<Result<_, _>>()?;
            MtRouteKind::Failover(cids)
        }
        RouteKindArg::Weighted => {
            if targets.is_empty() || !connectors.is_empty() {
                bail!(
                    "--kind weighted requires one or more --target <cid>=<weight> flags (do not pass --connector)"
                );
            }
            let mut weighted = Vec::with_capacity(targets.len());
            for raw in targets {
                let (cid_str, weight) = parse_weighted_target_arg(raw)?;
                weighted.push(WeightedTarget::new(Cid::new(cid_str)?, weight));
            }
            MtRouteKind::Weighted(weighted)
        }
    };
    let route = MtRoute {
        order,
        filters: parsed_filters,
        kind: route_kind,
        rate: Money::from_f64_rounded(rate),
    };
    route.validate()?;
    Ok(route)
}

fn build_cli_mo_route(
    order: u32,
    kind: RouteKindArg,
    connectors: &[String],
    targets: &[String],
    filters: &[String],
) -> Result<MoRoute> {
    let parsed_filters: Vec<FilterDef> = filters
        .iter()
        .map(|f| parse_cli_filter(f))
        .collect::<Result<_>>()?;
    let route_kind = match kind {
        RouteKindArg::Default => {
            if connectors.len() != 1 || !targets.is_empty() {
                bail!("--kind default requires exactly one --connector");
            }
            MoRouteKind::Default(parse_mo_connector_arg(&connectors[0])?)
        }
        RouteKindArg::Static => {
            if connectors.len() != 1 || !targets.is_empty() {
                bail!("--kind static requires exactly one --connector");
            }
            MoRouteKind::Static(parse_mo_connector_arg(&connectors[0])?)
        }
        RouteKindArg::Roundrobin => {
            if connectors.is_empty() || !targets.is_empty() {
                bail!("--kind roundrobin requires one or more --connector flags");
            }
            let refs: Vec<MoConnectorRef> = connectors
                .iter()
                .map(|c| parse_mo_connector_arg(c))
                .collect::<Result<_>>()?;
            MoRouteKind::RandomRoundrobin(refs)
        }
        RouteKindArg::Failover => {
            if connectors.is_empty() || !targets.is_empty() {
                bail!("--kind failover requires one or more --connector flags");
            }
            let refs: Vec<MoConnectorRef> = connectors
                .iter()
                .map(|c| parse_mo_connector_arg(c))
                .collect::<Result<_>>()?;
            MoRouteKind::Failover(refs)
        }
        RouteKindArg::Weighted => {
            if targets.is_empty() || !connectors.is_empty() {
                bail!(
                    "--kind weighted requires one or more --target <http:cid|smpps:user>=<weight> flags"
                );
            }
            let mut weighted = Vec::with_capacity(targets.len());
            for raw in targets {
                let (conn_str, weight) = parse_weighted_target_arg(raw)?;
                weighted.push(WeightedTarget::new(
                    parse_mo_connector_arg(conn_str)?,
                    weight,
                ));
            }
            MoRouteKind::Weighted(weighted)
        }
    };
    let route = MoRoute {
        order,
        filters: parsed_filters,
        kind: route_kind,
    };
    route.validate()?;
    Ok(route)
}

fn format_weighted_targets<T>(
    targets: &[WeightedTarget<T>],
    format_connector: impl Fn(&T) -> String,
) -> String {
    let total: u64 = targets.iter().map(|t| u64::from(t.weight)).sum();
    targets
        .iter()
        .map(|t| {
            let pct = weight_share_percent(t.weight, total);
            format!(
                "{}:{} ({pct:.1}%)",
                format_connector(&t.connector),
                t.weight
            )
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn format_route_test(resp: &RouteTestResponse) -> String {
    let mut table = AsciiTable::new(["FIELD", "VALUE"]);
    table.add_row(["direction", resp.direction.as_str()]);
    table.add_row(["matched", yes_no(resp.matched)]);
    if resp.matched {
        if let Some(order) = resp.order {
            table.add_row(["order", &order.to_string()]);
        }
        if let Some(ref kind) = resp.kind {
            table.add_row(["kind", kind.as_str()]);
        }
        if let Some(ref conn) = resp.connector {
            table.add_row(["connector", conn.as_str()]);
        }
        if !resp.connectors.is_empty() {
            table.add_row(["connectors", &resp.connectors.join(", ")]);
        }
        if !resp.weights.is_empty() {
            let formatted = resp
                .weights
                .iter()
                .map(|w| {
                    let state = if w.available { "up" } else { "down" };
                    format!(
                        "{}: w={} ({:.1}% cfg, {:.1}% live, {state})",
                        w.connector, w.weight, w.configured_percent, w.effective_percent
                    )
                })
                .collect::<Vec<_>>()
                .join(", ");
            table.add_row(["weights", &formatted]);
        }
        if let Some(rate) = resp.rate {
            let micros = resp
                .rate_micros
                .map(|m| format!(" ({m} micros)"))
                .unwrap_or_default();
            table.add_row(["rate", &format!("{rate:.5}{micros}")]);
        }
        if !resp.filters.is_empty() {
            table.add_row(["filters", &resp.filters.join(", ")]);
        }
    }
    table.render()
}

struct AsciiTable {
    headers: Vec<String>,
    rows: Vec<Vec<String>>,
}

impl AsciiTable {
    fn new<I, S>(headers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            headers: headers.into_iter().map(Into::into).collect(),
            rows: Vec::new(),
        }
    }

    fn add_row<I, S>(&mut self, row: I)
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.rows.push(row.into_iter().map(Into::into).collect());
    }

    fn render_with_empty(&self, empty_msg: &str) -> String {
        if self.rows.is_empty() {
            empty_msg.to_owned()
        } else {
            self.render()
        }
    }

    fn render(&self) -> String {
        let cols = self.headers.len();
        let mut widths: Vec<usize> = self.headers.iter().map(|h| h.chars().count()).collect();
        for row in &self.rows {
            for (idx, cell) in row.iter().take(cols).enumerate() {
                widths[idx] = widths[idx].max(cell.chars().count());
            }
        }

        let mut sep = String::from("+");
        for &w in &widths {
            for _ in 0..(w + 2) {
                sep.push('-');
            }
            sep.push('+');
        }

        let mut out = String::new();
        let _ = writeln!(out, "{sep}");
        write_table_row(&mut out, &self.headers, &widths);
        let _ = writeln!(out, "{sep}");
        for row in &self.rows {
            write_table_row(&mut out, row, &widths);
        }
        let _ = write!(out, "{sep}");
        out
    }
}

fn write_table_row(out: &mut String, cells: &[String], widths: &[usize]) {
    out.push('|');
    for (idx, &w) in widths.iter().enumerate() {
        let cell = cells.get(idx).map(String::as_str).unwrap_or("");
        let pad = w.saturating_sub(cell.chars().count());
        let _ = write!(out, " {cell}{} |", " ".repeat(pad));
    }
    out.push('\n');
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::extract::{Path, Query, State};
    use axum::http::{HeaderMap, StatusCode as AxumStatus};
    use axum::response::{IntoResponse, Json, Response};
    use axum::routing::{delete, get, post};
    use smsg_core::{Cid, Gid, HttpMethod, PasswordHash, SmppClientConfig, Uid, User};
    use std::collections::HashMap;
    use std::io::Cursor;
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    struct EnvGuard {
        key: &'static str,
        prev: Option<String>,
    }

    impl EnvGuard {
        fn set(key: &'static str, val: &str) -> Self {
            let prev = std::env::var(key).ok();
            // SAFETY: Tests using EnvGuard hold ENV_LOCK for the entire lifetime.
            unsafe { std::env::set_var(key, val) };
            Self { key, prev }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            // SAFETY: Restores previous value while ENV_LOCK is still held.
            unsafe {
                match &self.prev {
                    Some(v) => std::env::set_var(self.key, v),
                    None => std::env::remove_var(self.key),
                }
            }
        }
    }

    // ── CLI Parsing & Env Var Tests ──────────────────────────────────────────

    #[test]
    fn cli_parses_defaults_and_env_vars() {
        let _lock = ENV_LOCK.lock().unwrap();
        let _g1 = EnvGuard::set("SMSG_ADMIN_URL", "http://10.0.0.5:9999");
        let _g2 = EnvGuard::set("SMSG_ADMIN_TOKEN", "env-secret-token");

        let cli = SmsgctlCli::try_parse_from(["smsgctl", "stats"]).expect("parse with env");
        assert_eq!(cli.args.url, "http://10.0.0.5:9999");
        assert_eq!(cli.args.token.as_deref(), Some("env-secret-token"));
        assert!(!cli.args.json);
        assert_eq!(cli.args.timeout_secs, 15);
        assert!(matches!(cli.args.command, CtlCommand::Stats { cmd: None }));

        // Explicit CLI flags override env vars and work after the subcommand (global = true).
        let cli2 = SmsgctlCli::try_parse_from([
            "smsgctl",
            "cluster",
            "--url",
            "http://127.0.0.1:8991",
            "--token",
            "cli-token",
            "--json",
            "--timeout-secs",
            "30",
        ])
        .expect("parse with explicit flags");
        assert_eq!(cli2.args.url, "http://127.0.0.1:8991");
        assert_eq!(cli2.args.token.as_deref(), Some("cli-token"));
        assert!(cli2.args.json);
        assert_eq!(cli2.args.timeout_secs, 30);
        assert!(matches!(cli2.args.command, CtlCommand::Cluster));
    }

    #[test]
    fn cli_parses_all_subcommands() {
        let cases: &[&[&str]] = &[
            &["smsgctl", "stats"],
            &["smsgctl", "stats", "users"],
            &["smsgctl", "stats", "users", "u1"],
            &["smsgctl", "cluster"],
            &["smsgctl", "groups", "list"],
            &["smsgctl", "groups", "create", "g1", "--disabled"],
            &["smsgctl", "groups", "enable", "g1"],
            &["smsgctl", "groups", "disable", "g1"],
            &["smsgctl", "groups", "delete", "g1"],
            &["smsgctl", "users", "list"],
            &["smsgctl", "users", "get", "u1"],
            &[
                "smsgctl",
                "users",
                "create",
                "--uid",
                "u1",
                "--gid",
                "g1",
                "--username",
                "alice",
                "--password",
                "s3cr3t",
                "--balance",
                "12.5",
                "--sms-count",
                "100",
            ],
            &["smsgctl", "users", "enable", "u1"],
            &["smsgctl", "users", "disable", "u1"],
            &["smsgctl", "users", "unbind", "u1"],
            &["smsgctl", "users", "ban", "u1"],
            &["smsgctl", "users", "delete", "u1"],
            &["smsgctl", "users", "topup", "u1", "--amount", "-2.5"],
            &["smsgctl", "users", "set-balance", "u1", "--balance", "50.0"],
            &["smsgctl", "users", "set-balance", "u1", "--unlimited"],
            &["smsgctl", "connectors", "list"],
            &["smsgctl", "connectors", "start", "smsc1"],
            &["smsgctl", "connectors", "stop", "smsc1"],
            &["smsgctl", "connectors", "delete", "smsc1"],
            &["smsgctl", "connectors", "delete", "hook1", "--http"],
            &["smsgctl", "routes", "list-mt"],
            &["smsgctl", "routes", "list-mo"],
            &["smsgctl", "routes", "delete-mt", "10"],
            &["smsgctl", "routes", "delete-mo", "20"],
            &["smsgctl", "routes", "flush-mt", "--yes"],
            &["smsgctl", "routes", "flush-mo", "--yes"],
            &[
                "smsgctl",
                "routes",
                "test",
                "--direction",
                "mt",
                "--username",
                "alice",
                "--uid",
                "u1",
                "--gid",
                "g1",
                "--from",
                "INFO",
                "--to",
                "628123456789",
                "--content",
                "hello world",
                "--coding",
                "0",
                "--tag",
                "otp",
                "--tag",
                "vip",
            ],
            &["smsgctl", "dlq", "list", "--cid", "smsc1", "--limit", "50"],
            &["smsgctl", "dlq", "replay", "dlq-1"],
            &["smsgctl", "dlq", "replay", "dlq-1", "--complimentary"],
            &["smsgctl", "dlq", "purge", "--cid", "smsc1", "--yes"],
            &["smsgctl", "shell"],
        ];

        for argv in cases {
            SmsgctlCli::try_parse_from(*argv)
                .unwrap_or_else(|e| panic!("failed to parse {argv:?}: {e}"));
        }
    }

    #[test]
    fn shell_word_splitter_handles_quotes_and_escapes() {
        let words =
            split_shell_words(r#"routes test --content "hello world" --tag 'vip 1' --from INFO\!"#)
                .expect("split ok");
        assert_eq!(
            words,
            vec![
                "routes",
                "test",
                "--content",
                "hello world",
                "--tag",
                "vip 1",
                "--from",
                "INFO!"
            ]
        );
        assert!(split_shell_words(r#"routes test --content "unterminated"#).is_err());
    }

    #[test]
    fn ascii_table_aligns_columns() {
        let mut t = AsciiTable::new(["GID", "ENABLED"]);
        t.add_row(["default", "yes"]);
        t.add_row(["vip", "no"]);
        let rendered = t.render();
        let expected = "\
+---------+---------+
| GID     | ENABLED |
+---------+---------+
| default | yes     |
| vip     | no      |
+---------+---------+";
        assert_eq!(rendered, expected);
    }

    // ── End-to-End Mock Admin Server Tests ───────────────────────────────────

    #[derive(Clone, Default)]
    struct MockState {
        expected_token: String,
        last_quota_op: Arc<Mutex<Option<Value>>>,
        last_route_test: Arc<Mutex<Option<Value>>>,
        last_dlq_purge_cid: Arc<Mutex<Option<Option<String>>>>,
        connector_started: Arc<Mutex<Vec<(String, bool)>>>,
        banned_users: Arc<Mutex<Vec<String>>>,
        replayed_ids: Arc<Mutex<Vec<String>>>,
        replayed_complimentary: Arc<Mutex<Vec<(String, bool)>>>,
        created_groups: Arc<Mutex<Vec<(String, bool)>>>,
        created_users: Arc<Mutex<Vec<Value>>>,
        flushed_mt: Arc<Mutex<usize>>,
        flushed_mo: Arc<Mutex<usize>>,
    }

    fn check_auth(headers: &HeaderMap, expected: &str) -> Result<(), Response> {
        let provided = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "));
        if provided == Some(expected) {
            Ok(())
        } else {
            Err((
                AxumStatus::UNAUTHORIZED,
                Json(serde_json::json!({ "error": "Unauthorized" })),
            )
                .into_response())
        }
    }

    async fn spawn_mock_admin(token: &str) -> (String, MockState) {
        let state = MockState {
            expected_token: token.to_owned(),
            ..Default::default()
        };

        let app =
            Router::new()
                .route(
                    "/admin/stats",
                    get(
                        |State(st): State<MockState>, headers: HeaderMap| async move {
                            if let Err(r) = check_auth(&headers, &st.expected_token) {
                                return r;
                            }
                            Json(serde_json::json!({
                                "snapshot_version": 7,
                                "http": {
                                    "request_count": 42,
                                    "send_count": 40,
                                    "send_success_count": 39,
                                    "send_error_count": 1,
                                    "rate_count": 1,
                                    "balance_count": 1,
                                    "auth_error_count": 0,
                                    "throughput_error_count": 0,
                                    "route_error_count": 1,
                                    "server_error_count": 0
                                },
                                "smpps": {
                                    "bound_connections_count": 2,
                                    "bound_tx_count": 1,
                                    "bound_rx_count": 0,
                                    "bound_trx_count": 1,
                                    "submit_sm_request_count": 100,
                                    "submit_sm_count": 98,
                                    "submit_sm_error_count": 2,
                                    "deliver_sm_count": 50,
                                    "throttled_error_count": 0
                                },
                                "smpp_connectors": {
                                    "smsc1": {
                                        "is_bound": true,
                                        "binds": 2,
                                        "bound_count": 2,
                                        "disconnected_count": 0,
                                        "submit_sm_request_count": 100,
                                        "submit_sm_count": 98,
                                        "submit_sm_error_count": 2,
                                        "deliver_sm_count": 50,
                                        "in_flight": 3
                                    }
                                }
                            }))
                            .into_response()
                        },
                    ),
                )
                .route(
                    "/admin/stats/users",
                    get(
                        |State(st): State<MockState>, headers: HeaderMap| async move {
                            if let Err(r) = check_auth(&headers, &st.expected_token) {
                                return r;
                            }
                            Json(serde_json::json!([{
                                "uid": "u1",
                                "gid": "grp1",
                                "username": "alice",
                                "enabled": true,
                                "quotas": {
                                    "balance": 25_000_000,
                                    "submit_sm_count": 500,
                                    "http_throughput": 50.0,
                                    "smpps_throughput": 100.0
                                },
                                "system_id": "alice",
                                "bound_tx": 1,
                                "bound_rx": 0,
                                "bound_trx": 2,
                                "bound_total": 3,
                                "submit_sm_request_count": 120,
                                "submit_sm_count": 118,
                                "submit_sm_error_count": 2,
                                "deliver_sm_request_count": 40,
                                "deliver_sm_count": 40,
                                "deliver_sm_error_count": 0,
                                "throttled_error_count": 1,
                                "last_activity_unix": 1700000123
                            }]))
                            .into_response()
                        },
                    ),
                )
                .route(
                    "/admin/stats/users/{uid}",
                    get(
                        |State(st): State<MockState>,
                         headers: HeaderMap,
                         Path(uid): Path<String>| async move {
                            if let Err(r) = check_auth(&headers, &st.expected_token) {
                                return r;
                            }
                            if uid == "ghost" {
                                return (
                                    AxumStatus::NOT_FOUND,
                                    Json(serde_json::json!({ "error": "User 'ghost' not found" })),
                                )
                                    .into_response();
                            }
                            Json(serde_json::json!({
                                "uid": uid,
                                "gid": "grp1",
                                "username": "alice",
                                "enabled": true,
                                "quotas": {
                                    "balance": 25_000_000,
                                    "submit_sm_count": 500
                                },
                                "system_id": "alice",
                                "bound_tx": 1,
                                "bound_rx": 0,
                                "bound_trx": 2,
                                "bound_total": 3,
                                "submit_sm_request_count": 120,
                                "submit_sm_count": 118,
                                "submit_sm_error_count": 2,
                                "deliver_sm_request_count": 40,
                                "deliver_sm_count": 40,
                                "deliver_sm_error_count": 0,
                                "throttled_error_count": 1,
                                "last_activity_unix": 1700000123
                            }))
                            .into_response()
                        },
                    ),
                )
                .route(
                    "/admin/cluster",
                    get(
                        |State(st): State<MockState>, headers: HeaderMap| async move {
                            if let Err(r) = check_auth(&headers, &st.expected_token) {
                                return r;
                            }
                            Json(serde_json::json!({
                                "mode": "cluster",
                                "node_id": "node-a",
                                "snapshot_version": 7,
                                "owned_slots": [
                                    { "cid": "smsc1", "slot": 0 },
                                    { "cid": "smsc1", "slot": 1 }
                                ]
                            }))
                            .into_response()
                        },
                    ),
                )
                .route(
                    "/admin/groups",
                    get(
                        |State(st): State<MockState>, headers: HeaderMap| async move {
                            if let Err(r) = check_auth(&headers, &st.expected_token) {
                                return r;
                            }
                            let groups = vec![Group {
                                gid: Gid::new("grp1").unwrap(),
                                enabled: true,
                            }];
                            Json(groups).into_response()
                        },
                    )
                    .post(
                        |State(st): State<MockState>,
                         headers: HeaderMap,
                         Json(body): Json<Value>| async move {
                            if let Err(r) = check_auth(&headers, &st.expected_token) {
                                return r;
                            }
                            let gid = body["gid"].as_str().unwrap().to_owned();
                            let enabled = body["enabled"].as_bool().unwrap_or(true);
                            st.created_groups
                                .lock()
                                .unwrap()
                                .push((gid.clone(), enabled));
                            Json(serde_json::json!({ "gid": gid, "enabled": enabled }))
                                .into_response()
                        },
                    ),
                )
                .route(
                    "/admin/groups/{gid}/enable",
                    post(
                        |State(st): State<MockState>,
                         headers: HeaderMap,
                         Path(gid): Path<String>| async move {
                            if let Err(r) = check_auth(&headers, &st.expected_token) {
                                return r;
                            }
                            Json(serde_json::json!({ "gid": gid, "enabled": true })).into_response()
                        },
                    ),
                )
                .route(
                    "/admin/groups/{gid}/disable",
                    post(
                        |State(st): State<MockState>,
                         headers: HeaderMap,
                         Path(gid): Path<String>| async move {
                            if let Err(r) = check_auth(&headers, &st.expected_token) {
                                return r;
                            }
                            Json(serde_json::json!({ "gid": gid, "enabled": false }))
                                .into_response()
                        },
                    ),
                )
                .route(
                    "/admin/groups/{gid}",
                    delete(
                        |State(st): State<MockState>,
                         headers: HeaderMap,
                         Path(gid): Path<String>| async move {
                            if let Err(r) = check_auth(&headers, &st.expected_token) {
                                return r;
                            }
                            if gid == "missing" {
                                return (
                                    AxumStatus::NOT_FOUND,
                                    Json(
                                        serde_json::json!({ "error": "Group 'missing' not found" }),
                                    ),
                                )
                                    .into_response();
                            }
                            Json(serde_json::json!({ "deleted": true, "gid": gid })).into_response()
                        },
                    ),
                )
                .route(
                    "/admin/users",
                    get(
                        |State(st): State<MockState>, headers: HeaderMap| async move {
                            if let Err(r) = check_auth(&headers, &st.expected_token) {
                                return r;
                            }
                            let mut u = User::new(
                                Uid::new("u1").unwrap(),
                                Gid::new("grp1").unwrap(),
                                "alice",
                                PasswordHash::from_legacy_md5_plain("pw"),
                            );
                            u.mt.quotas.balance = Some(Money::from_f64_rounded(25.0));
                            Json(vec![u.redacted()]).into_response()
                        },
                    )
                    .post(
                        |State(st): State<MockState>,
                         headers: HeaderMap,
                         Json(body): Json<Value>| async move {
                            if let Err(r) = check_auth(&headers, &st.expected_token) {
                                return r;
                            }
                            st.created_users.lock().unwrap().push(body.clone());
                            let mut u = User::new(
                                Uid::new(body["uid"].as_str().unwrap()).unwrap(),
                                Gid::new(body["gid"].as_str().unwrap()).unwrap(),
                                body["username"].as_str().unwrap(),
                                PasswordHash::from_legacy_md5_plain("pw"),
                            );
                            u.enabled = body["enabled"].as_bool().unwrap_or(true);
                            if let Ok(mt) =
                                serde_json::from_value::<MtCredential>(body["mt"].clone())
                            {
                                u.mt = mt;
                            }
                            Json(u.redacted()).into_response()
                        },
                    ),
                )
                .route(
                    "/admin/users/{uid}",
                    get(
                        |State(st): State<MockState>,
                         headers: HeaderMap,
                         Path(uid): Path<String>| async move {
                            if let Err(r) = check_auth(&headers, &st.expected_token) {
                                return r;
                            }
                            if uid == "ghost" {
                                return (
                                    AxumStatus::NOT_FOUND,
                                    Json(serde_json::json!({ "error": "User 'ghost' not found" })),
                                )
                                    .into_response();
                            }
                            let mut u = User::new(
                                Uid::new(uid).unwrap(),
                                Gid::new("grp1").unwrap(),
                                "alice",
                                PasswordHash::from_legacy_md5_plain("pw"),
                            );
                            u.mt.quotas.balance = Some(Money::from_f64_rounded(12.345));
                            Json(u.redacted()).into_response()
                        },
                    ),
                )
                .route(
                    "/admin/users/{uid}/ban",
                    post(
                        |State(st): State<MockState>,
                         headers: HeaderMap,
                         Path(uid): Path<String>| async move {
                            if let Err(r) = check_auth(&headers, &st.expected_token) {
                                return r;
                            }
                            st.banned_users.lock().unwrap().push(uid.clone());
                            Json(serde_json::json!({
                                "uid": uid,
                                "banned": true,
                                "unbound_sessions": 2
                            }))
                            .into_response()
                        },
                    ),
                )
                .route(
                    "/admin/users/{uid}/quotas",
                    post(
                        |State(st): State<MockState>,
                         headers: HeaderMap,
                         Path(_uid): Path<String>,
                         Json(body): Json<Value>| async move {
                            if let Err(r) = check_auth(&headers, &st.expected_token) {
                                return r;
                            }
                            *st.last_quota_op.lock().unwrap() = Some(body.clone());
                            let op: QuotaOp = serde_json::from_value(body).expect("valid QuotaOp");
                            let mut q = MtQuotas::default();
                            match op {
                                QuotaOp::AdjustBalance(delta) => {
                                    q.balance = Some(Money::from_f64_rounded(10.0) + delta);
                                }
                                QuotaOp::SetBalance(bal) => {
                                    q.balance = bal;
                                }
                                _ => {}
                            }
                            Json(q).into_response()
                        },
                    ),
                )
                .route(
                    "/admin/connectors/smpp",
                    get(
                        |State(st): State<MockState>, headers: HeaderMap| async move {
                            if let Err(r) = check_auth(&headers, &st.expected_token) {
                                return r;
                            }
                            let c =
                                SmppClientConfig::new(Cid::new("smsc1").unwrap(), "10.0.0.2", 2775);
                            Json(vec![c.redacted()]).into_response()
                        },
                    ),
                )
                .route(
                    "/admin/connectors/http",
                    get(
                        |State(st): State<MockState>, headers: HeaderMap| async move {
                            if let Err(r) = check_auth(&headers, &st.expected_token) {
                                return r;
                            }
                            let c = HttpConnector {
                                cid: Cid::new("hook1").unwrap(),
                                base_url: "https://example.com/mo".to_owned(),
                                method: HttpMethod::Post,
                            };
                            Json(vec![c]).into_response()
                        },
                    ),
                )
                .route(
                    "/admin/connectors/smpp/{cid}/start",
                    post(
                        |State(st): State<MockState>,
                         headers: HeaderMap,
                         Path(cid): Path<String>| async move {
                            if let Err(r) = check_auth(&headers, &st.expected_token) {
                                return r;
                            }
                            st.connector_started
                                .lock()
                                .unwrap()
                                .push((cid.clone(), true));
                            Json(serde_json::json!({ "cid": cid, "enabled": true })).into_response()
                        },
                    ),
                )
                .route(
                    "/admin/connectors/smpp/{cid}/stop",
                    post(
                        |State(st): State<MockState>,
                         headers: HeaderMap,
                         Path(cid): Path<String>| async move {
                            if let Err(r) = check_auth(&headers, &st.expected_token) {
                                return r;
                            }
                            st.connector_started
                                .lock()
                                .unwrap()
                                .push((cid.clone(), false));
                            Json(serde_json::json!({ "cid": cid, "enabled": false }))
                                .into_response()
                        },
                    ),
                )
                .route(
                    "/admin/routes/mt",
                    get(
                        |State(st): State<MockState>, headers: HeaderMap| async move {
                            if let Err(r) = check_auth(&headers, &st.expected_token) {
                                return r;
                            }
                            let routes = vec![MtRoute {
                                order: 0,
                                filters: vec![FilterDef::Transparent],
                                kind: MtRouteKind::Default(Cid::new("smsc1").unwrap()),
                                rate: Money::from_f64_rounded(0.01),
                            }];
                            Json(routes).into_response()
                        },
                    )
                    .post(
                        |State(st): State<MockState>,
                         headers: HeaderMap,
                         Json(route): Json<MtRoute>| async move {
                            if let Err(r) = check_auth(&headers, &st.expected_token) {
                                return r;
                            }
                            Json(route).into_response()
                        },
                    )
                    .delete(
                        |State(st): State<MockState>, headers: HeaderMap| async move {
                            if let Err(r) = check_auth(&headers, &st.expected_token) {
                                return r;
                            }
                            *st.flushed_mt.lock().unwrap() += 1;
                            Json(serde_json::json!({ "flushed": 3 })).into_response()
                        },
                    ),
                )
                .route(
                    "/admin/routes/mo",
                    post(
                        |State(st): State<MockState>,
                         headers: HeaderMap,
                         Json(route): Json<MoRoute>| async move {
                            if let Err(r) = check_auth(&headers, &st.expected_token) {
                                return r;
                            }
                            Json(route).into_response()
                        },
                    )
                    .delete(
                        |State(st): State<MockState>, headers: HeaderMap| async move {
                            if let Err(r) = check_auth(&headers, &st.expected_token) {
                                return r;
                            }
                            *st.flushed_mo.lock().unwrap() += 1;
                            Json(serde_json::json!({ "flushed": 2 })).into_response()
                        },
                    ),
                )
                .route(
                    "/admin/routes/test",
                    post(
                        |State(st): State<MockState>,
                         headers: HeaderMap,
                         Json(body): Json<Value>| async move {
                            if let Err(r) = check_auth(&headers, &st.expected_token) {
                                return r;
                            }
                            *st.last_route_test.lock().unwrap() = Some(body);
                            Json(serde_json::json!({
                                "direction": "mt",
                                "matched": true,
                                "order": 10,
                                "kind": "Static",
                                "connector": "smsc1",
                                "connectors": ["smsc1"],
                                "rate_micros": 10000,
                                "rate": 0.01,
                                "filters": ["f1"]
                            }))
                            .into_response()
                        },
                    ),
                )
                .route(
                    "/admin/dlq",
                    get(
                        |State(st): State<MockState>,
                         headers: HeaderMap,
                         Query(q): Query<HashMap<String, String>>| async move {
                            if let Err(r) = check_auth(&headers, &st.expected_token) {
                                return r;
                            }
                            let cid = q.get("cid").cloned().unwrap_or_else(|| "smsc1".to_owned());
                            Json(serde_json::json!([{
                                "id": "dlq-001",
                                "cid": cid,
                                "parent_msg_id": "01950000-0000-7000-8000-000000000001",
                                "part_no": 1,
                                "total_parts": 2,
                                "uid": "u1",
                                "source_addr": "INFO",
                                "destination_addr": "628123456789",
                                "priority": 1,
                                "reason": "max_retries_exceeded",
                                "dead_lettered_at": "2026-12-05T10:00:00Z"
                            }]))
                            .into_response()
                        },
                    )
                    .delete(
                        |State(st): State<MockState>,
                         headers: HeaderMap,
                         Query(q): Query<HashMap<String, String>>| async move {
                            if let Err(r) = check_auth(&headers, &st.expected_token) {
                                return r;
                            }
                            let cid = q.get("cid").cloned();
                            *st.last_dlq_purge_cid.lock().unwrap() = Some(cid.clone());
                            Json(serde_json::json!({ "purged": 5, "cid": cid })).into_response()
                        },
                    ),
                )
                .route(
                    "/admin/dlq/{id}/replay",
                    post(
                        |State(st): State<MockState>,
                         headers: HeaderMap,
                         Path(id): Path<String>,
                         Query(q): Query<HashMap<String, String>>| async move {
                            if let Err(r) = check_auth(&headers, &st.expected_token) {
                                return r;
                            }
                            let complimentary = q
                                .get("complimentary")
                                .is_some_and(|v| v.eq_ignore_ascii_case("true"));
                            st.replayed_ids.lock().unwrap().push(id.clone());
                            st.replayed_complimentary
                                .lock()
                                .unwrap()
                                .push((id.clone(), complimentary));
                            Json(serde_json::json!({
                                "replayed": true,
                                "id": id,
                                "complimentary": complimentary,
                            }))
                            .into_response()
                        },
                    ),
                )
                .route(
                    "/admin/audit",
                    get(
                        |State(st): State<MockState>,
                         headers: HeaderMap,
                         Query(q): Query<HashMap<String, String>>| async move {
                            if let Err(r) = check_auth(&headers, &st.expected_token) {
                                return r;
                            }
                            let limit: usize =
                                q.get("limit").and_then(|v| v.parse().ok()).unwrap_or(50);
                            let mut events = vec![
                                serde_json::json!({
                                    "ts": "2026-12-05T14:00:00Z",
                                    "event": "user.ban",
                                    "actor": "admin_token",
                                    "resource_type": "user",
                                    "resource_id": "u1",
                                    "outcome": "ok",
                                    "detail": "unbound_sessions=2"
                                }),
                                serde_json::json!({
                                    "ts": "2026-12-05T13:55:00Z",
                                    "event": "admin.auth_failed",
                                    "actor": "anonymous",
                                    "resource_type": "admin_api",
                                    "resource_id": "/admin/users",
                                    "outcome": "denied",
                                    "detail": null
                                }),
                            ];
                            events.truncate(limit);
                            Json(events).into_response()
                        },
                    ),
                )
                .with_state(state.clone());

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        (format!("http://{addr}"), state)
    }

    #[tokio::test]
    async fn e2e_stats_cluster_groups_users_connectors_routes_dlq() {
        let (base_url, state) = spawn_mock_admin("super-secret").await;
        let client = AdminClient::new(
            &base_url,
            Some("super-secret".to_owned()),
            Duration::from_secs(5),
        )
        .unwrap();

        // 1. stats (table + json)
        let stats_out = execute_command(&client, &CtlCommand::Stats { cmd: None }, false)
            .await
            .expect("stats table");
        assert!(stats_out.contains("Snapshot Version : 7"));
        assert!(stats_out.contains("smsc1"));
        assert!(stats_out.contains("requests=42"));

        let stats_json = execute_command(&client, &CtlCommand::Stats { cmd: None }, true)
            .await
            .expect("stats json");
        let parsed: Value = serde_json::from_str(&stats_json).expect("valid json");
        assert_eq!(parsed["snapshot_version"], 7);

        // 2. cluster
        let cluster_out = execute_command(&client, &CtlCommand::Cluster, false)
            .await
            .expect("cluster");
        assert!(cluster_out.contains("Mode             : cluster"));
        assert!(cluster_out.contains("Node ID          : node-a"));
        assert!(cluster_out.contains("smsc1"));

        // 3. groups
        let grp_create = execute_command(
            &client,
            &CtlCommand::Groups {
                cmd: GroupsCommand::Create {
                    gid: "vip".to_owned(),
                    disabled: true,
                },
            },
            false,
        )
        .await
        .expect("groups create");
        assert!(grp_create.contains("vip"));
        assert_eq!(
            state.created_groups.lock().unwrap().as_slice(),
            &[("vip".to_owned(), false)]
        );

        let grp_list = execute_command(
            &client,
            &CtlCommand::Groups {
                cmd: GroupsCommand::List,
            },
            false,
        )
        .await
        .expect("groups list");
        assert!(grp_list.contains("grp1"));

        // 4. users: create, topup, set-balance, ban, get
        let user_create = execute_command(
            &client,
            &CtlCommand::Users {
                cmd: UsersCommand::Create {
                    uid: "u2".to_owned(),
                    gid: "grp1".to_owned(),
                    username: "bob".to_owned(),
                    password: "secret".to_owned(),
                    balance: Some(15.5),
                    sms_count: Some(250),
                    disabled: false,
                },
            },
            false,
        )
        .await
        .expect("users create");
        assert!(user_create.contains("u2"));
        assert!(user_create.contains("15.50000"));
        assert!(user_create.contains("250"));

        let topup_out = execute_command(
            &client,
            &CtlCommand::Users {
                cmd: UsersCommand::Topup {
                    uid: "u1".to_owned(),
                    amount: 5.25,
                },
            },
            false,
        )
        .await
        .expect("users topup");
        assert!(topup_out.contains("15.25000"));
        assert_eq!(
            *state.last_quota_op.lock().unwrap(),
            Some(serde_json::json!({ "AdjustBalance": 5_250_000 }))
        );

        let set_bal_out = execute_command(
            &client,
            &CtlCommand::Users {
                cmd: UsersCommand::SetBalance {
                    uid: "u1".to_owned(),
                    balance: Some(99.0),
                    unlimited: false,
                },
            },
            false,
        )
        .await
        .expect("users set-balance");
        assert!(set_bal_out.contains("99.00000"));
        assert_eq!(
            *state.last_quota_op.lock().unwrap(),
            Some(serde_json::json!({ "SetBalance": 99_000_000 }))
        );

        let ban_out = execute_command(
            &client,
            &CtlCommand::Users {
                cmd: UsersCommand::Ban {
                    uid: "u1".to_owned(),
                },
            },
            false,
        )
        .await
        .expect("users ban");
        assert!(ban_out.contains("banned=true"));
        assert!(ban_out.contains("unbound 2 session(s)"));
        assert_eq!(
            state.banned_users.lock().unwrap().as_slice(),
            &["u1".to_owned()]
        );

        // 5. connectors: list, start, stop
        let conn_list = execute_command(
            &client,
            &CtlCommand::Connectors {
                cmd: ConnectorsCommand::List,
            },
            false,
        )
        .await
        .expect("connectors list");
        assert!(conn_list.contains("smsc1"));
        assert!(conn_list.contains("10.0.0.2:2775"));
        assert!(conn_list.contains("hook1"));
        assert!(conn_list.contains("https://example.com/mo"));

        let conn_list_json = execute_command(
            &client,
            &CtlCommand::Connectors {
                cmd: ConnectorsCommand::List,
            },
            true,
        )
        .await
        .expect("connectors list json");
        let conn_val: Value = serde_json::from_str(&conn_list_json).unwrap();
        assert_eq!(conn_val["smpp"][0]["cid"], "smsc1");
        assert_eq!(conn_val["http"][0]["cid"], "hook1");

        execute_command(
            &client,
            &CtlCommand::Connectors {
                cmd: ConnectorsCommand::Start {
                    cid: "smsc1".to_owned(),
                },
            },
            false,
        )
        .await
        .expect("connector start");
        execute_command(
            &client,
            &CtlCommand::Connectors {
                cmd: ConnectorsCommand::Stop {
                    cid: "smsc1".to_owned(),
                },
            },
            false,
        )
        .await
        .expect("connector stop");
        assert_eq!(
            state.connector_started.lock().unwrap().as_slice(),
            &[("smsc1".to_owned(), true), ("smsc1".to_owned(), false)]
        );

        // 6. routes: list-mt, test
        let mt_out = execute_command(
            &client,
            &CtlCommand::Routes {
                cmd: RoutesCommand::ListMt,
            },
            false,
        )
        .await
        .expect("routes list-mt");
        assert!(mt_out.contains("Default"));
        assert!(mt_out.contains("0.01000"));

        let test_out = execute_command(
            &client,
            &CtlCommand::Routes {
                cmd: RoutesCommand::Test {
                    direction: RouteDirection::Mt,
                    username: Some("alice".to_owned()),
                    uid: Some("u1".to_owned()),
                    gid: Some("grp1".to_owned()),
                    cid: None,
                    from: Some("INFO".to_owned()),
                    to: Some("628123456789".to_owned()),
                    content: Some("OTP 1234".to_owned()),
                    coding: Some(0),
                    tags: vec!["otp".to_owned()],
                },
            },
            false,
        )
        .await
        .expect("routes test");
        assert!(test_out.contains("matched"));
        assert!(test_out.contains("smsc1"));
        assert!(test_out.contains("0.01000"));
        let sent_req = state.last_route_test.lock().unwrap().clone().unwrap();
        assert_eq!(sent_req["direction"], "mt");
        assert_eq!(sent_req["source_addr"], "INFO");
        assert_eq!(sent_req["destination_addr"], "628123456789");
        assert_eq!(sent_req["data_coding"], 0);
        assert_eq!(sent_req["tags"][0], "otp");

        // 7. dlq: list, replay, purge safety check, purge --yes
        let dlq_list = execute_command(
            &client,
            &CtlCommand::Dlq {
                cmd: DlqCommand::List {
                    cid: Some("smsc1".to_owned()),
                    limit: Some(10),
                },
            },
            false,
        )
        .await
        .expect("dlq list");
        assert!(dlq_list.contains("dlq-001"));
        assert!(dlq_list.contains("1/2"));
        assert!(dlq_list.contains("max_retries_exceeded"));

        let dlq_replay = execute_command(
            &client,
            &CtlCommand::Dlq {
                cmd: DlqCommand::Replay {
                    id: "dlq-001".to_owned(),
                    complimentary: false,
                },
            },
            false,
        )
        .await
        .expect("dlq replay");
        assert!(dlq_replay.contains("replayed=true"));
        assert!(!dlq_replay.contains("complimentary"));
        assert_eq!(
            state.replayed_ids.lock().unwrap().as_slice(),
            &["dlq-001".to_owned()]
        );

        let dlq_replay_free = execute_command(
            &client,
            &CtlCommand::Dlq {
                cmd: DlqCommand::Replay {
                    id: "dlq-002".to_owned(),
                    complimentary: true,
                },
            },
            false,
        )
        .await
        .expect("dlq replay --complimentary");
        assert!(dlq_replay_free.contains("replayed=true"));
        assert!(dlq_replay_free.contains("(complimentary)"));
        assert_eq!(
            state.replayed_complimentary.lock().unwrap().as_slice(),
            &[("dlq-001".to_owned(), false), ("dlq-002".to_owned(), true)]
        );

        // Purge without --yes must fail before hitting the server.
        let purge_refused = execute_command(
            &client,
            &CtlCommand::Dlq {
                cmd: DlqCommand::Purge {
                    cid: None,
                    yes: false,
                },
            },
            false,
        )
        .await;
        assert!(purge_refused.is_err());
        assert!(purge_refused.unwrap_err().to_string().contains("--yes"));
        assert!(state.last_dlq_purge_cid.lock().unwrap().is_none());

        // Purge with --yes succeeds.
        let purge_ok = execute_command(
            &client,
            &CtlCommand::Dlq {
                cmd: DlqCommand::Purge {
                    cid: Some("smsc1".to_owned()),
                    yes: true,
                },
            },
            false,
        )
        .await
        .expect("dlq purge --yes");
        assert!(purge_ok.contains("Purged 5 DLQ message(s)"));
        assert_eq!(
            *state.last_dlq_purge_cid.lock().unwrap(),
            Some(Some("smsc1".to_owned()))
        );
    }

    #[tokio::test]
    async fn e2e_reports_401_and_404_errors_clearly() {
        let (base_url, _state) = spawn_mock_admin("right-token").await;

        // Wrong token -> 401 with server error + hint
        let bad_client = AdminClient::new(
            &base_url,
            Some("wrong-token".to_owned()),
            Duration::from_secs(5),
        )
        .unwrap();
        let err_401 = execute_command(&bad_client, &CtlCommand::Stats { cmd: None }, false)
            .await
            .expect_err("should fail 401");
        let msg_401 = err_401.to_string();
        assert!(msg_401.contains("401 Unauthorized"), "got: {msg_401}");
        assert!(msg_401.contains("Unauthorized"), "got: {msg_401}");
        assert!(msg_401.contains("SMSG_ADMIN_TOKEN"), "got: {msg_401}");

        // Valid token, missing resource -> 404 with server error message
        let ok_client = AdminClient::new(
            &base_url,
            Some("right-token".to_owned()),
            Duration::from_secs(5),
        )
        .unwrap();
        let err_404 = execute_command(
            &ok_client,
            &CtlCommand::Users {
                cmd: UsersCommand::Get {
                    uid: "ghost".to_owned(),
                },
            },
            false,
        )
        .await
        .expect_err("should fail 404");
        let msg_404 = err_404.to_string();
        assert!(msg_404.contains("404 Not Found"), "got: {msg_404}");
        assert!(msg_404.contains("User 'ghost' not found"), "got: {msg_404}");
    }

    #[tokio::test]
    async fn e2e_interactive_shell_executes_commands_and_recovers_from_errors() {
        let (base_url, _state) = spawn_mock_admin("shell-token").await;
        let client = AdminClient::new(
            &base_url,
            Some("shell-token".to_owned()),
            Duration::from_secs(5),
        )
        .unwrap();

        let script = "\
# comment line
help
stats
cluster --json
users get ghost
shell
exit
";
        let mut out = Vec::new();
        let mut err = Vec::new();
        run_shell_with_io(&client, false, Cursor::new(script), &mut out, &mut err)
            .await
            .expect("shell should exit cleanly");

        let stdout = String::from_utf8(out).unwrap();
        let stderr = String::from_utf8(err).unwrap();
        assert!(stdout.contains("Available commands:"));
        assert!(stdout.contains("Snapshot Version : 7"));
        assert!(stdout.contains("\"node_id\": \"node-a\""));
        assert!(stderr.contains("User 'ghost' not found"));
        assert!(stderr.contains("Already inside interactive shell."));
    }

    #[tokio::test]
    async fn e2e_audit_table_and_json_output() {
        let parsed = SmsgctlCli::try_parse_from(["smsgctl", "audit", "--limit", "10"])
            .expect("parse smsgctl audit");
        assert!(matches!(
            parsed.args.command,
            CtlCommand::Audit { limit: Some(10) }
        ));

        let (base_url, _state) = spawn_mock_admin("audit-token").await;
        let client = AdminClient::new(
            &base_url,
            Some("audit-token".to_owned()),
            Duration::from_secs(5),
        )
        .unwrap();

        let table = execute_command(&client, &CtlCommand::Audit { limit: Some(10) }, false)
            .await
            .expect("audit table");
        for expected in [
            "TS",
            "EVENT",
            "ACTOR",
            "RESOURCE",
            "OUTCOME",
            "DETAIL",
            "2026-12-05T14:00:00Z",
            "user.ban",
            "admin_token",
            "user:u1",
            "ok",
            "unbound_sessions=2",
            "admin.auth_failed",
            "admin_api:/admin/users",
            "denied",
        ] {
            assert!(
                table.contains(expected),
                "expected '{expected}' in audit table:\n{table}"
            );
        }

        // Respects --limit query param and --json mode
        let json_out = execute_command(&client, &CtlCommand::Audit { limit: Some(1) }, true)
            .await
            .expect("audit json");
        let arr: Vec<Value> = serde_json::from_str(&json_out).expect("valid json array");
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["event"], "user.ban");
    }

    #[test]
    fn weighted_route_table_and_test_formatting() {
        let targets = vec![
            WeightedTarget::new(smsg_core::Cid::new("carrier_a").unwrap(), 2),
            WeightedTarget::new(smsg_core::Cid::new("carrier_b").unwrap(), 1),
        ];
        let rendered = format_weighted_targets(&targets, |c| c.to_string());
        assert_eq!(rendered, "carrier_a:2 (66.7%), carrier_b:1 (33.3%)");

        let resp = RouteTestResponse {
            direction: "mt".to_owned(),
            matched: true,
            order: Some(20),
            kind: Some("Weighted".to_owned()),
            connector: Some("carrier_a".to_owned()),
            connectors: vec!["carrier_a".to_owned(), "carrier_b".to_owned()],
            weights: vec![
                RouteTestWeightDto {
                    connector: "carrier_a".to_owned(),
                    weight: 70,
                    configured_percent: 70.0,
                    available: true,
                    effective_percent: 100.0,
                },
                RouteTestWeightDto {
                    connector: "carrier_b".to_owned(),
                    weight: 30,
                    configured_percent: 30.0,
                    available: false,
                    effective_percent: 0.0,
                },
            ],
            rate_micros: Some(10_000),
            rate: Some(0.01),
            filters: vec![],
        };
        let out = format_route_test(&resp);
        assert!(out.contains("Weighted"));
        assert!(out.contains("carrier_a: w=70 (70.0% cfg, 100.0% live, up)"));
        assert!(out.contains("carrier_b: w=30 (30.0% cfg, 0.0% live, down)"));
    }

    #[tokio::test]
    async fn e2e_routes_add_mt_and_add_mo_cli_and_weighted_targets() {
        let parsed_mt = SmsgctlCli::try_parse_from([
            "smsgctl",
            "routes",
            "add-mt",
            "--order",
            "20",
            "--kind",
            "weighted",
            "--target",
            "carrier_a=70",
            "--target",
            "carrier_b=30",
            "--rate",
            "0.015",
            "--filter",
            "dst:^628",
            "--filter",
            "tag:otp",
        ])
        .expect("parse routes add-mt");

        let parsed_mo = SmsgctlCli::try_parse_from([
            "smsgctl",
            "routes",
            "add-mo",
            "--order",
            "15",
            "--kind",
            "weighted",
            "--target",
            "http:hook_v1=90",
            "--target",
            "smpps:esme1=10",
            "--filter",
            "cid:carrier_a",
        ])
        .expect("parse routes add-mo");

        let (base_url, _state) = spawn_mock_admin("route-token").await;
        let client = AdminClient::new(
            &base_url,
            Some("route-token".to_owned()),
            Duration::from_secs(5),
        )
        .unwrap();

        let mt_out = execute_command(&client, &parsed_mt.args.command, false)
            .await
            .expect("execute add-mt");
        assert!(mt_out.contains("MT route 20 (Weighted) saved"));
        assert!(mt_out.contains("carrier_a:70 (70.0%), carrier_b:30 (30.0%)"));

        let mt_json_out = execute_command(&client, &parsed_mt.args.command, true)
            .await
            .expect("execute add-mt --json");
        let mt_decoded: MtRoute = serde_json::from_str(&mt_json_out).expect("valid MtRoute json");
        assert_eq!(mt_decoded.order, 20);
        assert_eq!(mt_decoded.filters.len(), 2);
        assert_eq!(
            mt_decoded.kind,
            MtRouteKind::Weighted(vec![
                WeightedTarget::new(Cid::new("carrier_a").unwrap(), 70),
                WeightedTarget::new(Cid::new("carrier_b").unwrap(), 30),
            ])
        );

        let mo_out = execute_command(&client, &parsed_mo.args.command, false)
            .await
            .expect("execute add-mo");
        assert!(mo_out.contains("MO route 15 (Weighted) saved"));
        assert!(mo_out.contains("http:hook_v1:90 (90.0%), smpps:esme1:10 (10.0%)"));

        // Invalid filter or missing weighted target returns descriptive error before HTTP call.
        assert!(parse_cli_filter("unknown:abc").is_err());
        assert_eq!(
            parse_cli_filter("quota_sms_lte:25").unwrap(),
            FilterDef::QuotaThreshold {
                submit_sm_count_lte: Some(25),
                balance_micros_lte: None,
            }
        );
        assert_eq!(
            parse_cli_filter("quota_balance_lte:12.5").unwrap(),
            FilterDef::QuotaThreshold {
                submit_sm_count_lte: None,
                balance_micros_lte: Some(12_500_000),
            }
        );
        assert!(parse_cli_filter("quota_sms_lte:notanumber").is_err());
        assert!(parse_cli_filter("quota_balance_lte:NaN").is_err());
        assert!(
            build_cli_mt_route(
                20,
                RouteKindArg::Weighted,
                &[],
                &["carrier_a=0".to_owned()],
                0.01,
                &[]
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn e2e_stats_users_and_routes_flush_commands() {
        let (base_url, state) = spawn_mock_admin("ops-token").await;
        let client = AdminClient::new(
            &base_url,
            Some("ops-token".to_owned()),
            Duration::from_secs(5),
        )
        .unwrap();

        // 1. smsgctl stats users (table + json)
        let parsed_all =
            SmsgctlCli::try_parse_from(["smsgctl", "stats", "users"]).expect("parse stats users");
        let table = execute_command(&client, &parsed_all.args.command, false)
            .await
            .expect("stats users table");
        assert!(table.contains("alice"));
        assert!(table.contains("3 (1/0/2)"));
        assert!(table.contains("118"));
        assert!(table.contains("25.00000"));

        let json_out = execute_command(&client, &parsed_all.args.command, true)
            .await
            .expect("stats users json");
        let arr: Vec<Value> = serde_json::from_str(&json_out).expect("valid json");
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["uid"], "u1");
        assert_eq!(arr[0]["bound_total"], 3);

        // 2. smsgctl stats users <uid>
        let parsed_one = SmsgctlCli::try_parse_from(["smsgctl", "stats", "users", "u1"])
            .expect("parse stats users u1");
        let detail = execute_command(&client, &parsed_one.args.command, false)
            .await
            .expect("stats users u1");
        assert!(detail.contains("system_id"));
        assert!(detail.contains("bound_trx"));
        assert!(detail.contains("1700000123"));

        // 3. smsgctl routes flush-mt requires --yes
        let flush_mt_no_yes =
            SmsgctlCli::try_parse_from(["smsgctl", "routes", "flush-mt"]).expect("parse flush-mt");
        let err = execute_command(&client, &flush_mt_no_yes.args.command, false)
            .await
            .expect_err("flush-mt without --yes must fail");
        assert!(err.to_string().contains("--yes"));
        assert_eq!(*state.flushed_mt.lock().unwrap(), 0);

        let flush_mt_yes = SmsgctlCli::try_parse_from(["smsgctl", "routes", "flush-mt", "--yes"])
            .expect("parse flush-mt --yes");
        let out = execute_command(&client, &flush_mt_yes.args.command, false)
            .await
            .expect("flush-mt --yes");
        assert_eq!(out, "Flushed 3 MT route(s).");
        assert_eq!(*state.flushed_mt.lock().unwrap(), 1);

        // 4. smsgctl routes flush-mo requires --yes
        let flush_mo_no_yes =
            SmsgctlCli::try_parse_from(["smsgctl", "routes", "flush-mo"]).expect("parse flush-mo");
        assert!(
            execute_command(&client, &flush_mo_no_yes.args.command, false)
                .await
                .is_err()
        );
        assert_eq!(*state.flushed_mo.lock().unwrap(), 0);

        let flush_mo_yes = SmsgctlCli::try_parse_from(["smsgctl", "routes", "flush-mo", "--yes"])
            .expect("parse flush-mo --yes");
        let out_mo = execute_command(&client, &flush_mo_yes.args.command, false)
            .await
            .expect("flush-mo --yes");
        assert_eq!(out_mo, "Flushed 2 MO route(s).");
        assert_eq!(*state.flushed_mo.lock().unwrap(), 1);
    }

    #[test]
    fn cli_token_file_resolves_trimmed_secret_and_rejects_empty_or_missing() {
        let dir = tempfile::tempdir().unwrap();
        let tok_path = dir.path().join("admin.token");
        std::fs::write(&tok_path, "  file-secret-token-123  \n").unwrap();

        let parsed = SmsgctlCli::try_parse_from([
            "smsgctl",
            "--token-file",
            tok_path.to_str().unwrap(),
            "stats",
        ])
        .expect("parse --token-file");
        assert_eq!(
            parsed.args.resolve_token().unwrap().as_deref(),
            Some("file-secret-token-123")
        );

        // Empty token file must return an error.
        let empty_path = dir.path().join("empty.token");
        std::fs::write(&empty_path, "   \n\t").unwrap();
        let parsed_empty = SmsgctlCli::try_parse_from([
            "smsgctl",
            "--token-file",
            empty_path.to_str().unwrap(),
            "stats",
        ])
        .expect("parse empty --token-file");
        assert!(parsed_empty.args.resolve_token().is_err());

        // Missing token file must return an error.
        let missing_path = dir.path().join("missing.token");
        let parsed_missing = SmsgctlCli::try_parse_from([
            "smsgctl",
            "--token-file",
            missing_path.to_str().unwrap(),
            "stats",
        ])
        .expect("parse missing --token-file");
        assert!(parsed_missing.args.resolve_token().is_err());

        // Backward-compatible --token flag still works.
        let parsed_flag = SmsgctlCli::try_parse_from(["smsgctl", "--token", "inline-tok", "stats"])
            .expect("parse --token");
        assert_eq!(
            parsed_flag.args.resolve_token().unwrap().as_deref(),
            Some("inline-tok")
        );
    }
}
