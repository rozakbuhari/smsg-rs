use crate::config::{
    AppConfig, BootstrapConfig, BootstrapFilter, BootstrapGroup, BootstrapHttpConnector,
    BootstrapMoRoute, BootstrapMoWeightedTarget, BootstrapMtRoute, BootstrapMtWeightedTarget,
    BootstrapSmppConnector, BootstrapUser, CURRENT_SCHEMA_VERSION,
};
use anyhow::{Context, Result, bail};
use chrono::{NaiveDate, NaiveTime};
use compact_str::CompactString;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use smsg_core::{
    BindMode, Cid, DlrMsgIdBase, Fid, Gid, Group, HttpConnector, HttpMethod, MoConnectorRef, Money,
    MtAuthorizations, MtCredential, MtDefaults, MtValueFilters, PasswordHash, SmppClientConfig,
    SmppTlsConfig, SmppsCredential, TlvRule, Uid, User, validate_username,
};
use smsg_router::{
    CompiledTable, FilterDef, InterceptorRule, MoRoute, MoRouteKind, MtRoute, MtRouteKind,
    WeightedTarget,
};
use smsg_store::{
    AnyConfigStore, ConfigStore, FilterRecord, InterceptorDirection, InterceptorRecord,
    MoRouteRecord, MtRouteRecord, StandaloneConfigStore, connect_cluster_stores_with_nats,
    open_sqlite_pool_with_config,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;

pub const CONFIG_SNAPSHOT_SCHEMA_VERSION: u32 = 1;

const JCLI_SAFE_EXPORT_HELP: &str = "\
Export your Jasmin configuration safely as plain text or JSON from jcli instead:
  jcli -s                     # or connect to jcli (port 8990) and capture:
    group -l
    user -l
    user -s <uid>             # exports quotas/authorizations (NOTE: jcli hides passwords; reset users or use a trusted-host JSON export with password_md5)
    smppccm -l
    smppccm -s <cid>
    httpccm -l
    httpccm -s <cid>
    filter -l
    mtrouter -l
    morouter -l
Then run:
  smsg migrate jasmin --input jasmin-dump.txt --output smsg-migrated.json --format json";

/// Output format for `smsg migrate jasmin`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Toml,
    Json,
}

impl OutputFormat {
    pub fn resolve(explicit: Option<&str>, output_path: &Path) -> Result<Self> {
        if let Some(fmt) = explicit {
            return match fmt.to_ascii_lowercase().as_str() {
                "toml" => Ok(Self::Toml),
                "json" => Ok(Self::Json),
                other => bail!("unsupported --format '{other}': expected 'toml' or 'json'"),
            };
        }
        match output_path
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("json") => Ok(Self::Json),
            _ => Ok(Self::Toml),
        }
    }
}

/// Named filter record stored inside a declarative [`ConfigSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamedFilter {
    pub fid: Fid,
    pub filter: FilterDef,
}

/// Deterministic, versioned declarative configuration snapshot used by
/// `smsg config export`, `smsg config apply`, and `smsg migrate jasmin --format json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConfigSnapshot {
    pub schema_version: u32,
    #[serde(default)]
    pub groups: Vec<Group>,
    #[serde(default)]
    pub users: Vec<User>,
    #[serde(default)]
    pub smpp_connectors: Vec<SmppClientConfig>,
    #[serde(default)]
    pub http_connectors: Vec<HttpConnector>,
    #[serde(default)]
    pub filters: Vec<NamedFilter>,
    #[serde(default)]
    pub mt_routes: Vec<MtRoute>,
    #[serde(default)]
    pub mo_routes: Vec<MoRoute>,
    #[serde(default)]
    pub mt_interceptors: Vec<InterceptorRule>,
    #[serde(default)]
    pub mo_interceptors: Vec<InterceptorRule>,
}

impl Default for ConfigSnapshot {
    fn default() -> Self {
        Self {
            schema_version: CONFIG_SNAPSHOT_SCHEMA_VERSION,
            groups: Vec::new(),
            users: Vec::new(),
            smpp_connectors: Vec::new(),
            http_connectors: Vec::new(),
            filters: Vec::new(),
            mt_routes: Vec::new(),
            mo_routes: Vec::new(),
            mt_interceptors: Vec::new(),
            mo_interceptors: Vec::new(),
        }
    }
}

impl ConfigSnapshot {
    /// Sorts all entity lists canonically for deterministic diffs and git storage.
    pub fn sort_deterministic(&mut self) {
        self.groups.sort_by(|a, b| a.gid.cmp(&b.gid));
        self.users.sort_by(|a, b| a.uid.cmp(&b.uid));
        self.smpp_connectors.sort_by(|a, b| a.cid.cmp(&b.cid));
        self.http_connectors.sort_by(|a, b| a.cid.cmp(&b.cid));
        self.filters.sort_by(|a, b| a.fid.cmp(&b.fid));
        self.mt_routes.sort_by_key(|r| r.order);
        self.mo_routes.sort_by_key(|r| r.order);
        self.mt_interceptors.sort_by_key(|r| r.order);
        self.mo_interceptors.sort_by_key(|r| r.order);
    }

    /// Validates all IDs, regexes, routing tables, and foreign-key invariants.
    pub fn validate(&self, existing_groups: &HashSet<Gid>) -> Result<()> {
        if self.schema_version != CONFIG_SNAPSHOT_SCHEMA_VERSION {
            bail!(
                "unsupported snapshot schema_version {}: expected {}",
                self.schema_version,
                CONFIG_SNAPSHOT_SCHEMA_VERSION
            );
        }

        let mut known_groups = existing_groups.clone();
        for g in &self.groups {
            Gid::new(g.gid.as_str())?;
            known_groups.insert(g.gid.clone());
        }

        let mut seen_usernames = HashSet::new();
        for u in &self.users {
            Uid::new(u.uid.as_str())?;
            Gid::new(u.gid.as_str())?;
            validate_username(u.username.as_str())?;
            if !known_groups.contains(&u.gid) {
                bail!(
                    "user '{}' references group '{}' which is neither in this snapshot nor in the store",
                    u.uid,
                    u.gid
                );
            }
            if !seen_usernames.insert(u.username.clone()) {
                bail!("duplicate username '{}' in snapshot", u.username);
            }
            u.mt.value_filters
                .compile()
                .with_context(|| format!("invalid mt.value_filters regex for user '{}'", u.uid))?;
        }

        for c in &self.smpp_connectors {
            Cid::new(c.cid.as_str())?;
            if c.host.trim().is_empty() {
                bail!("SMPP connector '{}' has empty host", c.cid);
            }
            if c.port == 0 {
                bail!("SMPP connector '{}' has invalid port 0", c.cid);
            }
        }

        for h in &self.http_connectors {
            Cid::new(h.cid.as_str())?;
            if h.base_url.trim().is_empty() {
                bail!("HTTP connector '{}' has empty base_url", h.cid);
            }
        }

        for f in &self.filters {
            Fid::new(f.fid.as_str())?;
        }

        CompiledTable::compile(self.mt_routes.clone())
            .context("invalid MT routing table in snapshot")?;
        CompiledTable::compile(self.mo_routes.clone())
            .context("invalid MO routing table in snapshot")?;
        CompiledTable::compile(self.mt_interceptors.clone())
            .context("invalid MT interceptors in snapshot")?;
        CompiledTable::compile(self.mo_interceptors.clone())
            .context("invalid MO interceptors in snapshot")?;

        Ok(())
    }

    /// Converts this snapshot into a `[bootstrap]` TOML section and returns explicit warnings
    /// for any fine-grained user, SMPP connector, or interceptor fields that `[bootstrap]` TOML
    /// cannot represent (directing operators to `--format json` + `smsg config apply`).
    pub fn to_bootstrap_config(&self) -> (BootstrapConfig, Vec<String>) {
        let mut warnings = Vec::new();
        let default_authz = MtAuthorizations::default();
        let default_vf = MtValueFilters::default();
        let default_mt_defaults = MtDefaults::default();
        let default_smpps = SmppsCredential::default();

        let groups = self
            .groups
            .iter()
            .map(|g| BootstrapGroup {
                gid: g.gid.to_string(),
                enabled: g.enabled,
            })
            .collect();

        let users = self
            .users
            .iter()
            .map(|u| {
                let mut omitted = Vec::new();
                if u.mt.authorizations != default_authz {
                    omitted.push("mt.authorizations");
                }
                if u.mt.value_filters != default_vf {
                    omitted.push("mt.value_filters");
                }
                if u.mt.defaults != default_mt_defaults {
                    omitted.push("mt.defaults");
                }
                if u.smpps.bind != default_smpps.bind {
                    omitted.push("smpps.bind");
                }
                if u.smpps.ip_allowlist != default_smpps.ip_allowlist {
                    omitted.push("smpps.ip_allowlist");
                }
                if !omitted.is_empty() {
                    warnings.push(format!(
                        "TOML [bootstrap] omits {} for user '{}'; use `--format json` + `smsg config apply` to preserve all user credentials and restrictions.",
                        omitted.join(", "),
                        u.uid
                    ));
                }

                let password = match &u.password {
                    PasswordHash::Argon2id(phc) => phc.clone(),
                    PasswordHash::LegacyMd5(bytes) => format!("md5:{}", hex::encode(bytes)),
                };
                BootstrapUser {
                    uid: u.uid.to_string(),
                    gid: u.gid.to_string(),
                    username: u.username.to_string(),
                    password,
                    enabled: u.enabled,
                    balance: u.mt.quotas.balance.map(Money::to_f64),
                    early_decrement_percent: u.mt.quotas.early_decrement_percent,
                    sms_count: u.mt.quotas.submit_sm_count,
                    http_throughput: u.mt.quotas.http_throughput,
                    smpps_throughput: u.mt.quotas.smpps_throughput,
                    max_bindings: u.smpps.max_bindings,
                    http_bulk: u.mt.authorizations.http_bulk.then_some(true),
                }
            })
            .collect();

        let smpp_connectors = self
            .smpp_connectors
            .iter()
            .map(|c| {
                let def = SmppClientConfig::new(c.cid.clone(), c.host.clone(), c.port);
                let mut omitted = Vec::new();
                if c.bind_ton != def.bind_ton
                    || c.bind_npi != def.bind_npi
                    || c.source_addr_ton != def.source_addr_ton
                    || c.source_addr_npi != def.source_addr_npi
                    || c.dest_addr_ton != def.dest_addr_ton
                    || c.dest_addr_npi != def.dest_addr_npi
                {
                    omitted.push("TON/NPI");
                }
                if c.source_addr != def.source_addr
                    || c.system_type != def.system_type
                    || c.addr_range != def.addr_range
                    || c.service_type != def.service_type
                    || c.esm_class != def.esm_class
                    || c.protocol_id != def.protocol_id
                    || c.priority_flag != def.priority_flag
                    || c.validity_period != def.validity_period
                    || c.replace_if_present_flag != def.replace_if_present_flag
                    || c.sm_default_msg_id != def.sm_default_msg_id
                    || c.data_coding != def.data_coding
                {
                    omitted.push("SMPP PDU/addressing fields");
                }
                if c.bind_timeout_secs != def.bind_timeout_secs
                    || c.enquire_link_interval_secs != def.enquire_link_interval_secs
                    || c.inactivity_timeout_secs != def.inactivity_timeout_secs
                    || c.response_timeout_secs != def.response_timeout_secs
                    || c.pdu_read_timeout_secs != def.pdu_read_timeout_secs
                    || c.reconnect_on_loss != def.reconnect_on_loss
                    || c.reconnect_on_loss_delay_secs != def.reconnect_on_loss_delay_secs
                    || c.reconnect_on_failure != def.reconnect_on_failure
                    || c.reconnect_on_failure_delay_secs != def.reconnect_on_failure_delay_secs
                    || c.requeue_delay_secs != def.requeue_delay_secs
                    || c.dlr_expiry_secs != def.dlr_expiry_secs
                {
                    omitted.push("timers/reconnect");
                }
                if c.tls != def.tls {
                    omitted.push("tls");
                }
                if c.log_privacy != def.log_privacy {
                    omitted.push("log_privacy");
                }
                if !c.custom_tlvs.is_empty() {
                    omitted.push("custom_tlvs");
                }
                if !omitted.is_empty() {
                    warnings.push(format!(
                        "TOML [bootstrap] omits non-default SMPP connector {} for '{}'; use `--format json` + `smsg config apply` to preserve all connector settings.",
                        omitted.join(", "),
                        c.cid
                    ));
                }

                BootstrapSmppConnector {
                    cid: c.cid.to_string(),
                    host: c.host.clone(),
                    port: c.port,
                    binds: c.binds,
                    max_window: c.max_window,
                    username: c.username.to_string(),
                    password: c.password.to_string(),
                    bind_mode: c.bind_mode,
                    submit_throughput: c.submit_throughput,
                    dlr_msgid_base: c.dlr_msgid_base as u8,
                    auto_detect_ton_npi: c.auto_detect_ton_npi,
                    send_more_messages_to_send: c.send_more_messages_to_send,
                    apply_ton_npi_on_unknown: c.apply_ton_npi_on_unknown,
                    interface_version: c.interface_version,
                    enabled: c.enabled,
                }
            })
            .collect();

        if !self.mt_interceptors.is_empty() || !self.mo_interceptors.is_empty() {
            warnings.push(
                "TOML [bootstrap] omits MT/MO interceptors; use `--format json` + `smsg config apply` to preserve interceptors."
                    .to_owned(),
            );
        }

        let http_connectors = self
            .http_connectors
            .iter()
            .map(|h| BootstrapHttpConnector {
                cid: h.cid.to_string(),
                base_url: h.base_url.clone(),
                method: h.method,
            })
            .collect();

        let filters = self
            .filters
            .iter()
            .map(|f| BootstrapFilter {
                fid: f.fid.to_string(),
                filter: f.filter.clone(),
            })
            .collect();

        let mt_routes = self
            .mt_routes
            .iter()
            .map(|r| {
                let (kind, cid, cids, targets) = match &r.kind {
                    MtRouteKind::Default(c) => {
                        ("default".to_owned(), Some(c.to_string()), vec![], vec![])
                    }
                    MtRouteKind::Static(c) => {
                        ("static".to_owned(), Some(c.to_string()), vec![], vec![])
                    }
                    MtRouteKind::RandomRoundrobin(list) => (
                        "roundrobin".to_owned(),
                        None,
                        list.iter().map(ToString::to_string).collect(),
                        vec![],
                    ),
                    MtRouteKind::Failover(list) => (
                        "failover".to_owned(),
                        None,
                        list.iter().map(ToString::to_string).collect(),
                        vec![],
                    ),
                    MtRouteKind::Weighted(list) => (
                        "weighted".to_owned(),
                        None,
                        vec![],
                        list.iter()
                            .map(|t| BootstrapMtWeightedTarget {
                                cid: t.connector.to_string(),
                                weight: t.weight,
                            })
                            .collect(),
                    ),
                };
                BootstrapMtRoute {
                    order: r.order,
                    kind,
                    cid,
                    cids,
                    targets,
                    rate: r.rate.to_f64(),
                    filters: r.filters.clone(),
                }
            })
            .collect();

        let mo_routes = self
            .mo_routes
            .iter()
            .map(|r| {
                let mut row = BootstrapMoRoute {
                    order: r.order,
                    kind: "default".to_owned(),
                    http_cid: None,
                    smpps_user: None,
                    http_cids: Vec::new(),
                    smpps_users: Vec::new(),
                    targets: Vec::new(),
                    filters: r.filters.clone(),
                };
                match &r.kind {
                    MoRouteKind::Default(MoConnectorRef::Http(c)) => {
                        row.kind = "default".to_owned();
                        row.http_cid = Some(c.to_string());
                    }
                    MoRouteKind::Default(MoConnectorRef::Smpps(u)) => {
                        row.kind = "default".to_owned();
                        row.smpps_user = Some(u.to_string());
                    }
                    MoRouteKind::Static(MoConnectorRef::Http(c)) => {
                        row.kind = "static".to_owned();
                        row.http_cid = Some(c.to_string());
                    }
                    MoRouteKind::Static(MoConnectorRef::Smpps(u)) => {
                        row.kind = "static".to_owned();
                        row.smpps_user = Some(u.to_string());
                    }
                    MoRouteKind::RandomRoundrobin(list) => {
                        row.kind = "roundrobin".to_owned();
                        for t in list {
                            match t {
                                MoConnectorRef::Http(c) => row.http_cids.push(c.to_string()),
                                MoConnectorRef::Smpps(u) => row.smpps_users.push(u.to_string()),
                            }
                        }
                    }
                    MoRouteKind::Failover(list) => {
                        row.kind = "failover".to_owned();
                        for t in list {
                            match t {
                                MoConnectorRef::Http(c) => row.http_cids.push(c.to_string()),
                                MoConnectorRef::Smpps(u) => row.smpps_users.push(u.to_string()),
                            }
                        }
                    }
                    MoRouteKind::Weighted(list) => {
                        row.kind = "weighted".to_owned();
                        for t in list {
                            match &t.connector {
                                MoConnectorRef::Http(c) => {
                                    row.targets.push(BootstrapMoWeightedTarget {
                                        http_cid: Some(c.to_string()),
                                        smpps_user: None,
                                        weight: t.weight,
                                    })
                                }
                                MoConnectorRef::Smpps(u) => {
                                    row.targets.push(BootstrapMoWeightedTarget {
                                        http_cid: None,
                                        smpps_user: Some(u.to_string()),
                                        weight: t.weight,
                                    })
                                }
                            }
                        }
                    }
                }
                row
            })
            .collect();

        (
            BootstrapConfig {
                groups,
                users,
                smpp_connectors,
                http_connectors,
                filters,
                mt_routes,
                mo_routes,
            },
            warnings,
        )
    }
}

/// Summary returned by [`parse_jasmin_export`].
#[derive(Debug, Clone)]
pub struct JasminMigrationReport {
    pub snapshot: ConfigSnapshot,
    pub warnings: Vec<String>,
}

/// Summary of a `smsg config apply` operation (or `--dry-run` plan).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ApplySummary {
    pub dry_run: bool,
    pub groups_upserted: usize,
    pub users_upserted: usize,
    pub smpp_connectors_upserted: usize,
    pub http_connectors_upserted: usize,
    pub filters_upserted: usize,
    pub mt_routes_upserted: usize,
    pub mo_routes_upserted: usize,
    pub mt_interceptors_upserted: usize,
    pub mo_interceptors_upserted: usize,
    pub created: usize,
    pub updated: usize,
}

// ── Security guard: never deserialize Python pickle ──────────────────────────

/// Refuses binary or ASCII Python `pickle` payloads before any parsing occurs.
pub fn reject_unsafe_pickle(raw: &[u8], path: Option<&Path>) -> Result<()> {
    let ext = path
        .and_then(|p| p.extension())
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);

    // 1. Binary pickle protocols 2..=5 start with 0x80 <proto>.
    if raw.len() >= 2 && raw[0] == 0x80 && (2..=5).contains(&raw[1]) {
        bail!(
            "SECURITY REFUSAL: input is a binary Python pickle file (protocol {}, magic 0x80 0x{:02x}).\n\
             smsg-rs NEVER executes or deserializes Python pickle files because pickle bytecode allows arbitrary code execution (CWE-502).\n\n\
             {JCLI_SAFE_EXPORT_HELP}",
            raw[1],
            raw[1]
        );
    }

    // 2. Any other 0x80 header, NUL byte, or invalid UTF-8 indicates a binary/pickle artifact.
    if raw.first() == Some(&0x80) || raw.contains(&0) || std::str::from_utf8(raw).is_err() {
        let hint = match ext.as_deref() {
            Some("jasmin" | "pkl" | "pickle") => format!(" (.{} binary store)", ext.unwrap()),
            _ => String::new(),
        };
        bail!(
            "SECURITY REFUSAL: input appears to be a binary or Python pickle file{hint} (non-UTF-8 or NUL bytes detected).\n\
             smsg-rs NEVER executes or deserializes Python pickle files because pickle bytecode allows arbitrary code execution (CWE-502).\n\n\
             {JCLI_SAFE_EXPORT_HELP}"
        );
    }

    // 3. Detect Python pickle protocol 0 / 1 ASCII streams (e.g. `cjasmin.`, `ccopy_reg`, `(dp0`, `(lp0`).
    let text = std::str::from_utf8(raw).expect("validated UTF-8 above");
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    let looks_like_ascii_pickle = trimmed.starts_with("cjasmin.")
        || trimmed.starts_with("ccopy_reg\n")
        || trimmed.starts_with("ccopy_reg\r\n")
        || trimmed.starts_with("(dp0\n")
        || trimmed.starts_with("(dp0\r\n")
        || trimmed.starts_with("(lp0\n")
        || trimmed.starts_with("(lp0\r\n")
        || trimmed.starts_with("(ijasmin.")
        || (matches!(ext.as_deref(), Some("pkl" | "pickle"))
            && trimmed.ends_with('.')
            && (trimmed.contains("\np0\n") || trimmed.contains("\nS'")));

    if looks_like_ascii_pickle {
        bail!(
            "SECURITY REFUSAL: input looks like an ASCII Python pickle stream (protocol 0/1).\n\
             smsg-rs NEVER executes or deserializes Python pickle files because pickle bytecode allows arbitrary code execution (CWE-502).\n\n\
             {JCLI_SAFE_EXPORT_HELP}"
        );
    }

    Ok(())
}

// ── Top-level Jasmin export parser ───────────────────────────────────────────

/// Parses a Jasmin `jcli` text dump or structured JSON export into a validated [`ConfigSnapshot`].
pub fn parse_jasmin_export(raw: &[u8], path: Option<&Path>) -> Result<JasminMigrationReport> {
    reject_unsafe_pickle(raw, path)?;

    let text = std::str::from_utf8(raw).context("input must be valid UTF-8")?;
    let trimmed = text.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        bail!("input file is empty");
    }

    let mut report = if trimmed.starts_with('{') {
        parse_jasmin_json(trimmed)?
    } else {
        parse_jcli_text(trimmed)?
    };

    // Ensure every user's referenced group exists (create enabled group if omitted from dump).
    let mut existing_gids: HashSet<Gid> = report
        .snapshot
        .groups
        .iter()
        .map(|g| g.gid.clone())
        .collect();
    for u in &report.snapshot.users {
        if existing_gids.insert(u.gid.clone()) {
            report.warnings.push(format!(
                "User '{}' referenced group '{}' which was not listed in groups; created enabled group '{}' automatically.",
                u.uid, u.gid, u.gid
            ));
            report.snapshot.groups.push(Group {
                gid: u.gid.clone(),
                enabled: true,
            });
        }
    }

    report.snapshot.sort_deterministic();
    report.snapshot.validate(&HashSet::new())?;
    Ok(report)
}

// ── Password helper ──────────────────────────────────────────────────────────

fn parse_jasmin_password(raw: &str, uid: &str) -> Result<PasswordHash> {
    let trimmed = raw.trim();
    if trimmed.starts_with("$argon2") {
        return Ok(PasswordHash::Argon2id(trimmed.to_owned()));
    }
    if let Some(hex_str) = trimmed
        .strip_prefix("md5:")
        .or_else(|| trimmed.strip_prefix("MD5:"))
    {
        return PasswordHash::from_legacy_md5_hex(hex_str.trim()).with_context(|| {
            format!("invalid md5 hex password for user '{uid}': expected 32 hex chars")
        });
    }
    if trimmed.len() == 32 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return PasswordHash::from_legacy_md5_hex(trimmed)
            .with_context(|| format!("invalid 32-char MD5 hex for user '{uid}'"));
    }
    PasswordHash::hash_argon2(trimmed)
        .map_err(|e| anyhow::anyhow!("failed to hash password for user '{uid}': {e}"))
}

fn evalpy_warning(fid: &str, detail: Option<&str>) -> String {
    let script_info = detail
        .filter(|s| !s.is_empty())
        .map(|s| format!(" ({s})"))
        .unwrap_or_default();
    format!(
        "Filter '{fid}' uses Jasmin EvalPyFilter{script_info}, which executes arbitrary Python and is not supported in smsg-rs. \
         Replace it with an HTTP webhook interceptor (POST /admin/interceptors/mt or /admin/interceptors/mo) returning `add_tags` paired with a `TagFilter`."
    )
}

fn parse_bool(s: &str) -> Option<bool> {
    match s.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" | "enabled" => Some(true),
        "false" | "0" | "no" | "off" | "disabled" => Some(false),
        _ => None,
    }
}

fn is_nd_or_none(s: &str) -> bool {
    let t = s.trim();
    t.is_empty()
        || t.eq_ignore_ascii_case("nd")
        || t.eq_ignore_ascii_case("none")
        || t.eq_ignore_ascii_case("null")
        || t == "-"
}

fn parse_bind_mode(s: &str) -> BindMode {
    match s.trim().to_ascii_lowercase().as_str() {
        "transmitter" | "tx" | "bind_transmitter" => BindMode::Transmitter,
        "receiver" | "rx" | "bind_receiver" => BindMode::Receiver,
        _ => BindMode::Transceiver,
    }
}

fn parse_http_method(s: &str) -> HttpMethod {
    if s.trim().eq_ignore_ascii_case("get") {
        HttpMethod::Get
    } else {
        HttpMethod::Post
    }
}

fn parse_date_interval(raw: &str) -> Result<FilterDef> {
    let cleaned = raw.trim().trim_matches(['(', ')', '[', ']']);
    let parts: Vec<&str> = cleaned
        .split([',', ';'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if parts.len() != 2 {
        bail!("invalid DateIntervalFilter value '{raw}': expected 'YYYY-MM-DD,YYYY-MM-DD'");
    }
    let start = NaiveDate::parse_from_str(parts[0], "%Y-%m-%d")
        .with_context(|| format!("invalid DateInterval start date '{}'", parts[0]))?;
    let end = NaiveDate::parse_from_str(parts[1], "%Y-%m-%d")
        .with_context(|| format!("invalid DateInterval end date '{}'", parts[1]))?;
    Ok(FilterDef::DateInterval { start, end })
}

fn parse_time_val(s: &str) -> Result<NaiveTime> {
    NaiveTime::parse_from_str(s, "%H:%M:%S")
        .or_else(|_| NaiveTime::parse_from_str(s, "%H:%M"))
        .with_context(|| format!("invalid TimeInterval time '{s}' (expected HH:MM:SS or HH:MM)"))
}

fn parse_time_interval(raw: &str) -> Result<FilterDef> {
    let cleaned = raw.trim().trim_matches(['(', ')', '[', ']']);
    let parts: Vec<&str> = cleaned
        .split([',', ';'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if parts.len() != 2 {
        bail!("invalid TimeIntervalFilter value '{raw}': expected 'HH:MM:SS,HH:MM:SS'");
    }
    let start = parse_time_val(parts[0])?;
    let end = parse_time_val(parts[1])?;
    Ok(FilterDef::TimeInterval { start, end })
}

/// Parses a Jasmin `<...>` filter description (as printed in `filter -l`, `mtrouter -l`, `morouter -l`).
/// Returns `Ok(None)` when the token is an `EvalPyFilter` (after pushing a warning).
fn parse_jcli_filter_desc(
    fid_hint: &str,
    filter_type_hint: Option<&str>,
    desc: &str,
    warnings: &mut Vec<String>,
) -> Result<Option<FilterDef>> {
    let inner = desc
        .trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .trim();

    if filter_type_hint.is_some_and(|t| t.eq_ignore_ascii_case("EvalPyFilter"))
        || inner.starts_with("Ev ")
        || inner.starts_with("Ev(")
        || inner == "Ev"
    {
        let script = extract_paren_arg(inner);
        warnings.push(evalpy_warning(fid_hint, script.as_deref()));
        return Ok(None);
    }

    if filter_type_hint.is_some_and(|t| t.eq_ignore_ascii_case("TransparentFilter"))
        || inner == "T"
        || inner.eq_ignore_ascii_case("TransparentFilter")
    {
        return Ok(Some(FilterDef::Transparent));
    }

    let (code, arg_opt) = match inner.find('(') {
        Some(idx) => {
            let code = inner[..idx].trim();
            let rest = inner[idx + 1..].trim().trim_end_matches(')').trim();
            (code, Some(rest))
        }
        None => (inner, None),
    };

    let arg = arg_opt.unwrap_or("");
    let kv_val = arg
        .split_once('=')
        .map(|(_, v)| v.trim())
        .unwrap_or(arg)
        .trim_matches(['"', '\'']);

    let effective_kind = filter_type_hint.unwrap_or(code);
    match effective_kind.to_ascii_lowercase().as_str() {
        "transparentfilter" | "transparent" | "t" => Ok(Some(FilterDef::Transparent)),
        "connectorfilter" | "connector" | "c" => Ok(Some(FilterDef::Connector(Cid::new(kv_val)?))),
        "userfilter" | "user" | "u" => Ok(Some(FilterDef::User(Uid::new(kv_val)?))),
        "groupfilter" | "group" | "g" => Ok(Some(FilterDef::Group(Gid::new(kv_val)?))),
        "sourceaddrfilter" | "source_addr" | "sa" => {
            Ok(Some(FilterDef::SourceAddr(kv_val.to_owned())))
        }
        "destinationaddrfilter" | "destination_addr" | "da" => {
            Ok(Some(FilterDef::DestinationAddr(kv_val.to_owned())))
        }
        "shortmessagefilter" | "short_message" | "sm" => {
            Ok(Some(FilterDef::ShortMessage(kv_val.to_owned())))
        }
        "dateintervalfilter" | "date_interval" | "di" => Ok(Some(parse_date_interval(kv_val)?)),
        "timeintervalfilter" | "time_interval" | "ti" => Ok(Some(parse_time_interval(kv_val)?)),
        "tagfilter" | "tag" | "tg" => Ok(Some(FilterDef::Tag(CompactString::new(kv_val)))),
        "evalpyfilter" | "ev" => {
            warnings.push(evalpy_warning(fid_hint, Some(kv_val)));
            Ok(None)
        }
        other => bail!("unsupported Jasmin filter type '{other}' (description '{desc}')"),
    }
}

fn extract_paren_arg(s: &str) -> Option<String> {
    let start = s.find('(')?;
    let end = s.rfind(')')?;
    if end > start {
        Some(s[start + 1..end].trim().to_owned())
    } else {
        None
    }
}

fn parse_jcli_filter_from_type_and_param(
    fid: &str,
    ftype: &str,
    param: &str,
    warnings: &mut Vec<String>,
) -> Result<Option<FilterDef>> {
    let val = param.trim().trim_matches(['"', '\'']);
    match ftype.trim().to_ascii_lowercase().as_str() {
        "transparentfilter" | "transparent" => Ok(Some(FilterDef::Transparent)),
        "connectorfilter" | "connector" => Ok(Some(FilterDef::Connector(Cid::new(val)?))),
        "userfilter" | "user" => Ok(Some(FilterDef::User(Uid::new(val)?))),
        "groupfilter" | "group" => Ok(Some(FilterDef::Group(Gid::new(val)?))),
        "sourceaddrfilter" | "source_addr" => Ok(Some(FilterDef::SourceAddr(val.to_owned()))),
        "destinationaddrfilter" | "destination_addr" => {
            Ok(Some(FilterDef::DestinationAddr(val.to_owned())))
        }
        "shortmessagefilter" | "short_message" => Ok(Some(FilterDef::ShortMessage(val.to_owned()))),
        "dateintervalfilter" | "date_interval" => Ok(Some(parse_date_interval(val)?)),
        "timeintervalfilter" | "time_interval" => Ok(Some(parse_time_interval(val)?)),
        "tagfilter" | "tag" => Ok(Some(FilterDef::Tag(CompactString::new(val)))),
        "evalpyfilter" => {
            warnings.push(evalpy_warning(fid, Some(val)));
            Ok(None)
        }
        other => bail!("unsupported Jasmin filter type '{other}' for filter '{fid}'"),
    }
}

// ── 1. Jasmin jcli Text Dump Parser ──────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TableSection {
    None,
    Groups,
    Users,
    SmppConnectors,
    HttpConnectors,
    Filters,
    MtRoutes,
    MoRoutes,
}

#[derive(Debug, Default)]
struct PartialUser {
    uid: Option<String>,
    gid: Option<String>,
    username: Option<String>,
    password: Option<String>,
    enabled: bool,
    mt: MtCredential,
    smpps: SmppsCredential,
}

#[derive(Debug, Default)]
struct PartialSmpp {
    cid: Option<String>,
    host: Option<String>,
    port: Option<u16>,
    username: Option<String>,
    password: Option<String>,
    bind_mode: Option<BindMode>,
    binds: Option<u16>,
    max_window: Option<u16>,
    submit_throughput: Option<f64>,
    system_type: Option<String>,
    addr_range: Option<String>,
    bind_ton: Option<u8>,
    bind_npi: Option<u8>,
    source_addr: Option<String>,
    source_addr_ton: Option<u8>,
    source_addr_npi: Option<u8>,
    dest_addr_ton: Option<u8>,
    dest_addr_npi: Option<u8>,
    service_type: Option<String>,
    esm_class: Option<u8>,
    protocol_id: Option<u8>,
    priority_flag: Option<u8>,
    validity_period: Option<String>,
    replace_if_present_flag: Option<u8>,
    sm_default_msg_id: Option<u8>,
    data_coding: Option<u8>,
    bind_timeout_secs: Option<u64>,
    enquire_link_interval_secs: Option<u64>,
    inactivity_timeout_secs: Option<u64>,
    response_timeout_secs: Option<u64>,
    pdu_read_timeout_secs: Option<u64>,
    reconnect_on_loss: Option<bool>,
    reconnect_on_loss_delay_secs: Option<u64>,
    reconnect_on_failure: Option<bool>,
    reconnect_on_failure_delay_secs: Option<u64>,
    requeue_delay_secs: Option<u64>,
    dlr_expiry_secs: Option<u64>,
    dlr_msgid_base: Option<DlrMsgIdBase>,
    log_privacy: Option<bool>,
    tls_enabled: Option<bool>,
    auto_detect_ton_npi: Option<bool>,
    send_more_messages_to_send: Option<bool>,
    apply_ton_npi_on_unknown: Option<bool>,
    custom_tlvs: Option<Vec<TlvRule>>,
    enabled: Option<bool>,
    unmapped_fields: Vec<(String, String)>,
}

#[derive(Debug, Default)]
struct PartialHttp {
    cid: Option<String>,
    base_url: Option<String>,
    method: Option<HttpMethod>,
}

#[derive(Debug, Default)]
struct PartialFilter {
    fid: Option<String>,
    ftype: Option<String>,
    param: Option<String>,
}

#[derive(Debug, Default)]
struct PartialRoute {
    is_mo: bool,
    order: Option<u32>,
    rtype: Option<String>,
    rate: Option<f64>,
    connectors: Vec<String>,
    weights: Vec<u32>,
    filters_raw: Vec<String>,
}

#[derive(Debug)]
enum KvBlock {
    User(PartialUser),
    Smpp(PartialSmpp),
    Http(PartialHttp),
    Filter(PartialFilter),
    Route(PartialRoute),
}

fn strip_jcli_prompt(line: &str) -> &str {
    let t = line.trim();
    if let Some(rest) = t.strip_prefix("jcli :") {
        rest.trim()
    } else if let Some(rest) = t.strip_prefix("jcli:") {
        rest.trim()
    } else if let Some(rest) = t.strip_prefix("> ") {
        rest.trim()
    } else {
        t
    }
}

fn parse_jcli_text(text: &str) -> Result<JasminMigrationReport> {
    let mut warnings = Vec::new();
    let mut groups: BTreeMap<Gid, Group> = BTreeMap::new();
    let mut users: BTreeMap<Uid, PartialUser> = BTreeMap::new();
    let mut smpps: BTreeMap<Cid, PartialSmpp> = BTreeMap::new();
    let mut https: BTreeMap<Cid, PartialHttp> = BTreeMap::new();
    let mut filters: BTreeMap<Fid, FilterDef> = BTreeMap::new();
    let mut skipped_evalpy_fids: HashSet<String> = HashSet::new();
    let mut mt_routes: BTreeMap<u32, MtRoute> = BTreeMap::new();
    let mut mo_routes: BTreeMap<u32, MoRoute> = BTreeMap::new();
    let mut pending_kv_routes: Vec<PartialRoute> = Vec::new();

    let mut section = TableSection::None;
    let mut active_kv: Option<KvBlock> = None;

    let flush_kv = |block: Option<KvBlock>,
                    users: &mut BTreeMap<Uid, PartialUser>,
                    smpps: &mut BTreeMap<Cid, PartialSmpp>,
                    https: &mut BTreeMap<Cid, PartialHttp>,
                    filters: &mut BTreeMap<Fid, FilterDef>,
                    skipped_evalpy: &mut HashSet<String>,
                    pending_routes: &mut Vec<PartialRoute>,
                    warnings: &mut Vec<String>|
     -> Result<()> {
        let Some(blk) = block else {
            return Ok(());
        };
        match blk {
            KvBlock::User(pu) => {
                if let Some(uid_str) = pu.uid.clone() {
                    let uid = Uid::new(&uid_str)?;
                    let entry = users.entry(uid).or_insert_with(|| PartialUser {
                        enabled: true,
                        ..Default::default()
                    });
                    merge_partial_user(entry, pu);
                }
            }
            KvBlock::Smpp(ps) => {
                if let Some(cid_str) = ps.cid.clone() {
                    let cid = Cid::new(&cid_str)?;
                    let entry = smpps.entry(cid).or_default();
                    merge_partial_smpp(entry, ps);
                }
            }
            KvBlock::Http(ph) => {
                if let Some(cid_str) = ph.cid.clone() {
                    let cid = Cid::new(&cid_str)?;
                    let entry = https.entry(cid).or_default();
                    if ph.base_url.is_some() {
                        entry.base_url = ph.base_url;
                    }
                    if ph.method.is_some() {
                        entry.method = ph.method;
                    }
                    entry.cid = Some(cid_str);
                }
            }
            KvBlock::Filter(pf) => {
                if let (Some(fid_str), Some(ftype)) = (pf.fid, pf.ftype) {
                    let param = pf.param.unwrap_or_default();
                    if let Some(def) =
                        parse_jcli_filter_from_type_and_param(&fid_str, &ftype, &param, warnings)?
                    {
                        filters.insert(Fid::new(&fid_str)?, def);
                    } else {
                        skipped_evalpy.insert(fid_str);
                    }
                }
            }
            KvBlock::Route(pr) => {
                if pr.order.is_some() && pr.rtype.is_some() {
                    pending_routes.push(pr);
                }
            }
        }
        Ok(())
    };

    for raw_line in text.lines() {
        let line = strip_jcli_prompt(raw_line);
        if line.is_empty() {
            flush_kv(
                active_kv.take(),
                &mut users,
                &mut smpps,
                &mut https,
                &mut filters,
                &mut skipped_evalpy_fids,
                &mut pending_kv_routes,
                &mut warnings,
            )?;
            continue;
        }

        // Skip jcli command echo lines and summary footers.
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("total ")
            || lower == "ok"
            || lower.starts_with("group -")
            || lower.starts_with("user -")
            || lower.starts_with("smppccm -")
            || lower.starts_with("httpccm -")
            || lower.starts_with("filter -")
            || lower.starts_with("mtrouter -")
            || lower.starts_with("morouter -")
            || lower.starts_with("persist")
            || lower.starts_with("quit")
            || lower.starts_with("session ")
        {
            flush_kv(
                active_kv.take(),
                &mut users,
                &mut smpps,
                &mut https,
                &mut filters,
                &mut skipped_evalpy_fids,
                &mut pending_kv_routes,
                &mut warnings,
            )?;
            if lower.starts_with("total ") {
                section = TableSection::None;
            }
            continue;
        }

        // Detect `jcli` table headers (lines starting with `#`).
        if let Some(after_hash) = line.strip_prefix('#') {
            let hdr = after_hash.trim();
            let hdr_lower = hdr.to_ascii_lowercase();

            if hdr_lower.starts_with("group id") {
                flush_kv(
                    active_kv.take(),
                    &mut users,
                    &mut smpps,
                    &mut https,
                    &mut filters,
                    &mut skipped_evalpy_fids,
                    &mut pending_kv_routes,
                    &mut warnings,
                )?;
                section = TableSection::Groups;
                continue;
            }
            if hdr_lower.starts_with("user id") && hdr_lower.contains("group id") {
                flush_kv(
                    active_kv.take(),
                    &mut users,
                    &mut smpps,
                    &mut https,
                    &mut filters,
                    &mut skipped_evalpy_fids,
                    &mut pending_kv_routes,
                    &mut warnings,
                )?;
                section = TableSection::Users;
                continue;
            }
            if hdr_lower.starts_with("connector id") && hdr_lower.contains("service") {
                flush_kv(
                    active_kv.take(),
                    &mut users,
                    &mut smpps,
                    &mut https,
                    &mut filters,
                    &mut skipped_evalpy_fids,
                    &mut pending_kv_routes,
                    &mut warnings,
                )?;
                section = TableSection::SmppConnectors;
                continue;
            }
            if hdr_lower.starts_with("connector id") && hdr_lower.contains("url") {
                flush_kv(
                    active_kv.take(),
                    &mut users,
                    &mut smpps,
                    &mut https,
                    &mut filters,
                    &mut skipped_evalpy_fids,
                    &mut pending_kv_routes,
                    &mut warnings,
                )?;
                section = TableSection::HttpConnectors;
                continue;
            }
            if hdr_lower.starts_with("filter id") && hdr_lower.contains("type") {
                flush_kv(
                    active_kv.take(),
                    &mut users,
                    &mut smpps,
                    &mut https,
                    &mut filters,
                    &mut skipped_evalpy_fids,
                    &mut pending_kv_routes,
                    &mut warnings,
                )?;
                section = TableSection::Filters;
                continue;
            }
            if hdr_lower.starts_with("order") && hdr_lower.contains("rate") {
                flush_kv(
                    active_kv.take(),
                    &mut users,
                    &mut smpps,
                    &mut https,
                    &mut filters,
                    &mut skipped_evalpy_fids,
                    &mut pending_kv_routes,
                    &mut warnings,
                )?;
                section = TableSection::MtRoutes;
                continue;
            }
            if hdr_lower.starts_with("order") && hdr_lower.contains("connector") {
                flush_kv(
                    active_kv.take(),
                    &mut users,
                    &mut smpps,
                    &mut https,
                    &mut filters,
                    &mut skipped_evalpy_fids,
                    &mut pending_kv_routes,
                    &mut warnings,
                )?;
                section = TableSection::MoRoutes;
                continue;
            }

            // Data row inside the current `#`-prefixed table section.
            match section {
                TableSection::Groups => {
                    if let Some(tok) = hdr.split_whitespace().next() {
                        let (enabled, raw_gid) = match tok.strip_prefix('!') {
                            Some(rest) => (false, rest),
                            None => (true, tok),
                        };
                        let gid = Gid::new(raw_gid)?;
                        groups.insert(gid.clone(), Group { gid, enabled });
                    }
                }
                TableSection::Users => {
                    let cols: Vec<&str> = hdr.split_whitespace().collect();
                    if cols.len() >= 3 {
                        let (enabled, raw_uid) = match cols[0].strip_prefix('!') {
                            Some(rest) => (false, rest),
                            None => (true, cols[0]),
                        };
                        let uid = Uid::new(raw_uid)?;
                        let entry = users.entry(uid).or_insert_with(|| PartialUser {
                            enabled,
                            ..Default::default()
                        });
                        entry.uid = Some(raw_uid.to_owned());
                        entry.gid = Some(cols[1].to_owned());
                        entry.username = Some(cols[2].to_owned());
                        entry.enabled = enabled;
                        if let Some(bal) = cols.get(3)
                            && !is_nd_or_none(bal)
                            && let Ok(v) = bal.parse::<f64>()
                        {
                            entry.mt.quotas.balance = Some(Money::from_f64_rounded(v));
                        }
                        if let Some(cnt) = cols.get(4)
                            && !is_nd_or_none(cnt)
                            && let Ok(v) = cnt.parse::<u64>()
                        {
                            entry.mt.quotas.submit_sm_count = Some(v);
                        }
                        if let Some(tput) = cols.get(5)
                            && let Some((http_s, smpps_s)) = tput.split_once('/')
                        {
                            if !is_nd_or_none(http_s)
                                && let Ok(v) = http_s.parse::<f64>()
                            {
                                entry.mt.quotas.http_throughput = Some(v);
                            }
                            if !is_nd_or_none(smpps_s)
                                && let Ok(v) = smpps_s.parse::<f64>()
                            {
                                entry.mt.quotas.smpps_throughput = Some(v);
                            }
                        }
                    }
                }
                TableSection::SmppConnectors => {
                    let cols: Vec<&str> = hdr.split_whitespace().collect();
                    if !cols.is_empty() {
                        let cid = Cid::new(cols[0])?;
                        let enabled = cols
                            .get(1)
                            .map(|s| !s.eq_ignore_ascii_case("stopped"))
                            .unwrap_or(true);
                        let entry = smpps.entry(cid).or_default();
                        entry.cid = Some(cols[0].to_owned());
                        if entry.enabled.is_none() {
                            entry.enabled = Some(enabled);
                        }
                    }
                }
                TableSection::HttpConnectors => {
                    let cols: Vec<&str> = hdr.split_whitespace().collect();
                    if cols.len() >= 4 {
                        let cid = Cid::new(cols[0])?;
                        let method = parse_http_method(cols[2]);
                        let url = cols[3..].join(" ");
                        let entry = https.entry(cid).or_default();
                        entry.cid = Some(cols[0].to_owned());
                        entry.method = Some(method);
                        entry.base_url = Some(url);
                    }
                }
                TableSection::Filters => {
                    if let Some((fid_str, ftype, desc)) = split_filter_table_row(hdr) {
                        if let Some(def) =
                            parse_jcli_filter_desc(fid_str, Some(ftype), desc, &mut warnings)?
                        {
                            filters.insert(Fid::new(fid_str)?, def);
                        } else {
                            skipped_evalpy_fids.insert(fid_str.to_owned());
                        }
                    }
                }
                TableSection::MtRoutes => {
                    if let Some(route) = parse_mt_route_table_row(
                        hdr,
                        &filters,
                        &skipped_evalpy_fids,
                        &mut warnings,
                    )? {
                        mt_routes.insert(route.order, route);
                    }
                }
                TableSection::MoRoutes => {
                    if let Some(route) = parse_mo_route_table_row(
                        hdr,
                        &filters,
                        &skipped_evalpy_fids,
                        &mut warnings,
                    )? {
                        mo_routes.insert(route.order, route);
                    }
                }
                TableSection::None => {
                    // Comment line outside a known table; ignore.
                }
            }
            continue;
        }

        // Not `#`-prefixed: parse `jcli -s` / show key-value blocks.
        section = TableSection::None;
        let Some((key, val)) = split_kv_line(line) else {
            continue;
        };
        let key_lower = key.to_ascii_lowercase();

        // Start a new KV block when we hit an entity anchor key.
        match key_lower.as_str() {
            "uid" => {
                flush_kv(
                    active_kv.take(),
                    &mut users,
                    &mut smpps,
                    &mut https,
                    &mut filters,
                    &mut skipped_evalpy_fids,
                    &mut pending_kv_routes,
                    &mut warnings,
                )?;
                active_kv = Some(KvBlock::User(PartialUser {
                    uid: Some(val.to_owned()),
                    enabled: true,
                    ..Default::default()
                }));
                continue;
            }
            "cid" => {
                flush_kv(
                    active_kv.take(),
                    &mut users,
                    &mut smpps,
                    &mut https,
                    &mut filters,
                    &mut skipped_evalpy_fids,
                    &mut pending_kv_routes,
                    &mut warnings,
                )?;
                // Tentatively start as SMPP; converts to HTTP if `type HttpConnector` or `baseurl` appears.
                active_kv = Some(KvBlock::Smpp(PartialSmpp {
                    cid: Some(val.to_owned()),
                    ..Default::default()
                }));
                continue;
            }
            "fid" => {
                flush_kv(
                    active_kv.take(),
                    &mut users,
                    &mut smpps,
                    &mut https,
                    &mut filters,
                    &mut skipped_evalpy_fids,
                    &mut pending_kv_routes,
                    &mut warnings,
                )?;
                active_kv = Some(KvBlock::Filter(PartialFilter {
                    fid: Some(val.to_owned()),
                    ..Default::default()
                }));
                continue;
            }
            "type" if active_kv.is_none() => {
                let lower_val = val.to_ascii_lowercase();
                if lower_val.contains("mtroute")
                    || lower_val.contains("moroute")
                    || lower_val == "defaultroute"
                {
                    let is_mo = lower_val.contains("moroute");
                    active_kv = Some(KvBlock::Route(PartialRoute {
                        is_mo,
                        rtype: Some(val.to_owned()),
                        ..Default::default()
                    }));
                    continue;
                }
            }
            "order" if active_kv.is_none() => {
                if let Ok(ord) = val.parse::<u32>() {
                    active_kv = Some(KvBlock::Route(PartialRoute {
                        order: Some(ord),
                        ..Default::default()
                    }));
                    continue;
                }
            }
            _ => {}
        }

        // Convert tentative Smpp block into Http block if HTTP keys are seen.
        if let Some(KvBlock::Smpp(ref ps)) = active_kv
            && ((key_lower == "type" && val.eq_ignore_ascii_case("httpconnector"))
                || key_lower == "baseurl"
                || key_lower == "base_url"
                || key_lower == "url"
                || key_lower == "method")
        {
            let cid = ps.cid.clone();
            let mut ph = PartialHttp {
                cid,
                ..Default::default()
            };
            if key_lower == "baseurl" || key_lower == "base_url" || key_lower == "url" {
                ph.base_url = Some(val.to_owned());
            } else if key_lower == "method" {
                ph.method = Some(parse_http_method(val));
            }
            active_kv = Some(KvBlock::Http(ph));
            continue;
        }

        match active_kv.as_mut() {
            Some(KvBlock::User(pu)) => apply_user_kv(pu, &key_lower, val)?,
            Some(KvBlock::Smpp(ps)) => apply_smpp_kv(ps, &key_lower, val),
            Some(KvBlock::Http(ph)) => apply_http_kv(ph, &key_lower, val),
            Some(KvBlock::Filter(pf)) => apply_filter_kv(pf, &key_lower, val),
            Some(KvBlock::Route(pr)) => apply_route_kv(pr, &key_lower, val),
            None => {}
        }
    }

    flush_kv(
        active_kv.take(),
        &mut users,
        &mut smpps,
        &mut https,
        &mut filters,
        &mut skipped_evalpy_fids,
        &mut pending_kv_routes,
        &mut warnings,
    )?;

    // Resolve any KV-parsed routes now that all filters are known.
    for pr in pending_kv_routes {
        let rtype = pr.rtype.as_deref().unwrap_or("DefaultRoute");
        let order = pr.order.unwrap_or(0);
        let inferred_mo = pr.is_mo
            || rtype.to_ascii_lowercase().contains("moroute")
            || pr.connectors.iter().any(|c| {
                let l = c.to_ascii_lowercase();
                l.starts_with("http(") || l.starts_with("smpps(")
            });

        let mut resolved_filters = Vec::new();
        for tok in &pr.filters_raw {
            if let Some(f) =
                resolve_route_filter_token(tok, &filters, &skipped_evalpy_fids, &mut warnings)?
            {
                resolved_filters.push(f);
            }
        }

        if inferred_mo {
            let route = build_mo_route(
                order,
                rtype,
                &pr.connectors,
                &pr.weights,
                resolved_filters,
                &mut warnings,
            )?;
            mo_routes.insert(route.order, route);
        } else {
            let rate = Money::from_f64_rounded(pr.rate.unwrap_or(0.0));
            let route = build_mt_route(
                order,
                rtype,
                rate,
                &pr.connectors,
                &pr.weights,
                resolved_filters,
                &mut warnings,
            )?;
            mt_routes.insert(route.order, route);
        }
    }

    // Materialize finalized entities into ConfigSnapshot.
    let mut snapshot = ConfigSnapshot {
        schema_version: CONFIG_SNAPSHOT_SCHEMA_VERSION,
        groups: groups.into_values().collect(),
        ..Default::default()
    };

    for (uid, pu) in users {
        let gid_str = pu.gid.as_deref().unwrap_or("default");
        let gid = Gid::new(gid_str)?;
        let uname_str = pu.username.as_deref().unwrap_or(uid.as_str());
        let username = validate_username(uname_str)?;
        let password = match pu.password.as_deref() {
            Some(p) if !p.trim().is_empty() => parse_jasmin_password(p, uid.as_str())?,
            _ => {
                warnings.push(format!(
                    "User '{uid}' had no password in dump (note: Jasmin `jcli user -s` intentionally hides passwords); generated a random locked Argon2id placeholder — reset password via `smsgctl`/Admin API or supply `password_md5` in a trusted-host JSON export before enabling."
                ));
                let placeholder = format!("reset-required-{uid}-{}", uuid::Uuid::now_v7());
                PasswordHash::hash_argon2(&placeholder)
                    .map_err(|e| anyhow::anyhow!("argon2 hash error: {e}"))?
            }
        };
        let mut user = User::new(uid, gid, username, password);
        user.enabled = pu.enabled;
        user.mt = pu.mt;
        user.smpps = pu.smpps;
        snapshot.users.push(user);
    }

    for (cid, ps) in smpps {
        let host = ps.host.unwrap_or_else(|| {
            warnings.push(format!(
                "SMPP connector '{cid}' had no host in dump (use `smppccm -s {cid}`); defaulted to 127.0.0.1:2775."
            ));
            "127.0.0.1".to_owned()
        });
        let port = ps.port.unwrap_or(2775);
        let mut cfg = SmppClientConfig::new(cid.clone(), host, port);
        if let Some(u) = ps.username {
            cfg.username = CompactString::new(u);
        }
        if let Some(p) = ps.password {
            cfg.password = CompactString::new(p);
        }
        if let Some(bm) = ps.bind_mode {
            cfg.bind_mode = bm;
        }
        if let Some(b) = ps.binds {
            cfg.binds = b.max(1);
        }
        if let Some(w) = ps.max_window {
            cfg.max_window = w.max(1);
        }
        if let Some(t) = ps.submit_throughput {
            cfg.submit_throughput = t;
        }
        if let Some(st) = ps.system_type {
            cfg.system_type = if is_nd_or_none(&st) {
                CompactString::default()
            } else {
                CompactString::new(st)
            };
        }
        if let Some(ar) = ps.addr_range {
            cfg.addr_range = (!is_nd_or_none(&ar)).then(|| CompactString::new(ar));
        }
        if let Some(v) = ps.bind_ton {
            cfg.bind_ton = v;
        }
        if let Some(v) = ps.bind_npi {
            cfg.bind_npi = v;
        }
        if let Some(sa) = ps.source_addr {
            cfg.source_addr = (!is_nd_or_none(&sa)).then(|| CompactString::new(sa));
        }
        if let Some(v) = ps.source_addr_ton {
            cfg.source_addr_ton = v;
        }
        if let Some(v) = ps.source_addr_npi {
            cfg.source_addr_npi = v;
        }
        if let Some(v) = ps.dest_addr_ton {
            cfg.dest_addr_ton = v;
        }
        if let Some(v) = ps.dest_addr_npi {
            cfg.dest_addr_npi = v;
        }
        if let Some(st) = ps.service_type {
            cfg.service_type = if is_nd_or_none(&st) {
                CompactString::default()
            } else {
                CompactString::new(st)
            };
        }
        if let Some(v) = ps.esm_class {
            cfg.esm_class = v;
        }
        if let Some(v) = ps.protocol_id {
            cfg.protocol_id = v;
        }
        if let Some(v) = ps.priority_flag {
            cfg.priority_flag = v;
        }
        if let Some(vp) = ps.validity_period {
            cfg.validity_period = (!is_nd_or_none(&vp)).then(|| CompactString::new(vp));
        }
        if let Some(v) = ps.replace_if_present_flag {
            cfg.replace_if_present_flag = v;
        }
        if let Some(v) = ps.sm_default_msg_id {
            cfg.sm_default_msg_id = v;
        }
        if let Some(v) = ps.data_coding {
            cfg.data_coding = v;
        }
        if let Some(v) = ps.dlr_msgid_base {
            cfg.dlr_msgid_base = v;
        }
        if let Some(v) = ps.requeue_delay_secs {
            cfg.requeue_delay_secs = v;
        }
        if let Some(v) = ps.dlr_expiry_secs {
            cfg.dlr_expiry_secs = v;
        }
        if let Some(v) = ps.enquire_link_interval_secs {
            cfg.enquire_link_interval_secs = v;
        }
        if let Some(v) = ps.bind_timeout_secs {
            cfg.bind_timeout_secs = v;
        }
        if let Some(v) = ps.inactivity_timeout_secs {
            cfg.inactivity_timeout_secs = v;
        }
        if let Some(v) = ps.response_timeout_secs {
            cfg.response_timeout_secs = v;
        }
        if let Some(v) = ps.pdu_read_timeout_secs {
            cfg.pdu_read_timeout_secs = v;
        }
        if let Some(v) = ps.reconnect_on_loss {
            cfg.reconnect_on_loss = v;
        }
        if let Some(v) = ps.reconnect_on_loss_delay_secs {
            cfg.reconnect_on_loss_delay_secs = v;
        }
        if let Some(v) = ps.reconnect_on_failure {
            cfg.reconnect_on_failure = v;
        }
        if let Some(v) = ps.reconnect_on_failure_delay_secs {
            cfg.reconnect_on_failure_delay_secs = v;
        }
        if let Some(v) = ps.log_privacy {
            cfg.log_privacy = v;
        }
        if let Some(v) = ps.tls_enabled {
            cfg.tls.enabled = v;
        }
        if let Some(v) = ps.auto_detect_ton_npi {
            cfg.auto_detect_ton_npi = v;
        }
        if let Some(v) = ps.send_more_messages_to_send {
            cfg.send_more_messages_to_send = v;
        }
        if let Some(v) = ps.apply_ton_npi_on_unknown {
            cfg.apply_ton_npi_on_unknown = v;
        }
        if let Some(tlvs) = ps.custom_tlvs {
            cfg.custom_tlvs = tlvs;
        }
        if let Some(en) = ps.enabled {
            cfg.enabled = en;
        }
        for (k, v) in ps.unmapped_fields {
            warnings.push(format!(
                "SMPP connector '{cid}': Jasmin-only or unrecognized setting '{k} = {v}' has no direct smsg-rs equivalent and was skipped."
            ));
        }
        snapshot.smpp_connectors.push(cfg);
    }

    for (cid, ph) in https {
        let base_url = ph.base_url.unwrap_or_else(|| {
            warnings.push(format!(
                "HTTP connector '{cid}' had no URL in dump; defaulted to http://127.0.0.1:8080/mo."
            ));
            "http://127.0.0.1:8080/mo".to_owned()
        });
        snapshot.http_connectors.push(HttpConnector {
            cid,
            base_url,
            method: ph.method.unwrap_or(HttpMethod::Post),
        });
    }

    snapshot.filters = filters
        .into_iter()
        .map(|(fid, filter)| NamedFilter { fid, filter })
        .collect();
    snapshot.mt_routes = mt_routes.into_values().collect();
    snapshot.mo_routes = mo_routes.into_values().collect();

    Ok(JasminMigrationReport { snapshot, warnings })
}

fn split_kv_line(line: &str) -> Option<(&str, &str)> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(idx) = trimmed.find(|c: char| c.is_whitespace() || c == ':' || c == '=') {
        let key = trimmed[..idx].trim();
        let rest = trimmed[idx..]
            .trim_start_matches([' ', '\t', ':', '='])
            .trim();
        if key.is_empty() {
            None
        } else {
            Some((key, rest))
        }
    } else {
        None
    }
}

fn merge_partial_user(dst: &mut PartialUser, src: PartialUser) {
    if src.uid.is_some() {
        dst.uid = src.uid;
    }
    if src.gid.is_some() {
        dst.gid = src.gid;
    }
    if src.username.is_some() {
        dst.username = src.username;
    }
    if src.password.is_some() {
        dst.password = src.password;
    }
    dst.enabled = dst.enabled && src.enabled;
    // Prefer detailed fields from `user -s` when non-default.
    if src.mt.quotas.balance.is_some() {
        dst.mt.quotas.balance = src.mt.quotas.balance;
    }
    if src.mt.quotas.early_decrement_percent.is_some() {
        dst.mt.quotas.early_decrement_percent = src.mt.quotas.early_decrement_percent;
    }
    if src.mt.quotas.submit_sm_count.is_some() {
        dst.mt.quotas.submit_sm_count = src.mt.quotas.submit_sm_count;
    }
    if src.mt.quotas.http_throughput.is_some() {
        dst.mt.quotas.http_throughput = src.mt.quotas.http_throughput;
    }
    if src.mt.quotas.smpps_throughput.is_some() {
        dst.mt.quotas.smpps_throughput = src.mt.quotas.smpps_throughput;
    }
    dst.mt.authorizations = src.mt.authorizations;
    dst.mt.value_filters = src.mt.value_filters;
    if src.mt.defaults.source_address.is_some() {
        dst.mt.defaults.source_address = src.mt.defaults.source_address;
    }
    dst.smpps = src.smpps;
}

fn merge_partial_smpp(dst: &mut PartialSmpp, src: PartialSmpp) {
    macro_rules! take_opt {
        ($field:ident) => {
            if src.$field.is_some() {
                dst.$field = src.$field;
            }
        };
    }
    take_opt!(cid);
    take_opt!(host);
    take_opt!(port);
    take_opt!(username);
    take_opt!(password);
    take_opt!(bind_mode);
    take_opt!(binds);
    take_opt!(max_window);
    take_opt!(submit_throughput);
    take_opt!(system_type);
    take_opt!(addr_range);
    take_opt!(bind_ton);
    take_opt!(bind_npi);
    take_opt!(source_addr);
    take_opt!(source_addr_ton);
    take_opt!(source_addr_npi);
    take_opt!(dest_addr_ton);
    take_opt!(dest_addr_npi);
    take_opt!(service_type);
    take_opt!(esm_class);
    take_opt!(protocol_id);
    take_opt!(priority_flag);
    take_opt!(validity_period);
    take_opt!(replace_if_present_flag);
    take_opt!(sm_default_msg_id);
    take_opt!(data_coding);
    take_opt!(dlr_msgid_base);
    take_opt!(requeue_delay_secs);
    take_opt!(dlr_expiry_secs);
    take_opt!(enquire_link_interval_secs);
    take_opt!(bind_timeout_secs);
    take_opt!(inactivity_timeout_secs);
    take_opt!(response_timeout_secs);
    take_opt!(pdu_read_timeout_secs);
    take_opt!(reconnect_on_loss);
    take_opt!(reconnect_on_loss_delay_secs);
    take_opt!(reconnect_on_failure);
    take_opt!(reconnect_on_failure_delay_secs);
    take_opt!(log_privacy);
    take_opt!(tls_enabled);
    take_opt!(auto_detect_ton_npi);
    take_opt!(send_more_messages_to_send);
    take_opt!(apply_ton_npi_on_unknown);
    take_opt!(custom_tlvs);
    take_opt!(enabled);
    dst.unmapped_fields.extend(src.unmapped_fields);
}

fn apply_user_kv(pu: &mut PartialUser, key: &str, val: &str) -> Result<()> {
    match key {
        "gid" => pu.gid = Some(val.to_owned()),
        "username" => pu.username = Some(val.to_owned()),
        "password" => pu.password = Some(val.to_owned()),
        "enabled" => {
            if let Some(b) = parse_bool(val) {
                pu.enabled = b;
            }
        }
        "mt_messaging_cred" => {
            let parts: Vec<&str> = val.splitn(3, char::is_whitespace).collect();
            if parts.len() == 3 {
                let category = parts[0].trim().to_ascii_lowercase();
                let name = parts[1].trim().to_ascii_lowercase();
                let v = parts[2].trim();
                match category.as_str() {
                    "authorization" => {
                        if let Some(b) = parse_bool(v) {
                            match name.as_str() {
                                "http_send" => pu.mt.authorizations.http_send = b,
                                "http_bulk" => pu.mt.authorizations.http_bulk = b,
                                "http_balance" => pu.mt.authorizations.http_balance = b,
                                "http_rate" => pu.mt.authorizations.http_rate = b,
                                "smpps_send" => pu.mt.authorizations.smpps_send = b,
                                "http_long_content" => pu.mt.authorizations.http_long_content = b,
                                "dlr_level" | "set_dlr_level" => {
                                    pu.mt.authorizations.set_dlr_level = b
                                }
                                "http_dlr_method" | "http_set_dlr_method" => {
                                    pu.mt.authorizations.http_set_dlr_method = b
                                }
                                "src_addr" | "set_source_address" => {
                                    pu.mt.authorizations.set_source_address = b
                                }
                                "priority" | "set_priority" => {
                                    pu.mt.authorizations.set_priority = b
                                }
                                "validity_period" | "set_validity_period" => {
                                    pu.mt.authorizations.set_validity_period = b
                                }
                                "hex_content" | "set_hex_content" => {
                                    pu.mt.authorizations.set_hex_content = b
                                }
                                "schedule_delivery_time" | "set_schedule_delivery_time" => {
                                    pu.mt.authorizations.set_schedule_delivery_time = b
                                }
                                _ => {}
                            }
                        }
                    }
                    "valuefilter" => match name.as_str() {
                        "dst_addr" | "destination_address" => {
                            pu.mt.value_filters.destination_address = v.to_owned();
                        }
                        "src_addr" | "source_address" => {
                            pu.mt.value_filters.source_address = v.to_owned();
                        }
                        "priority" => pu.mt.value_filters.priority = v.to_owned(),
                        "validity_period" => pu.mt.value_filters.validity_period = v.to_owned(),
                        "content" => pu.mt.value_filters.content = v.to_owned(),
                        _ => {}
                    },
                    "defaultvalue" => {
                        if (name == "src_addr" || name == "source_address") && !is_nd_or_none(v) {
                            pu.mt.defaults.source_address = Some(CompactString::new(v));
                        }
                    }
                    "quota" => match name.as_str() {
                        "balance" if !is_nd_or_none(v) => {
                            if let Ok(f) = v.parse::<f64>() {
                                pu.mt.quotas.balance = Some(Money::from_f64_rounded(f));
                            }
                        }
                        "sms_count" | "submit_sm_count" if !is_nd_or_none(v) => {
                            if let Ok(n) = v.parse::<u64>() {
                                pu.mt.quotas.submit_sm_count = Some(n);
                            }
                        }
                        "early_percent" | "early_decrement_percent" if !is_nd_or_none(v) => {
                            if let Ok(p) = v.parse::<u8>() {
                                pu.mt.quotas.early_decrement_percent = Some(p.min(100));
                            }
                        }
                        "http_throughput" if !is_nd_or_none(v) => {
                            if let Ok(f) = v.parse::<f64>() {
                                pu.mt.quotas.http_throughput = Some(f);
                            }
                        }
                        "smpps_throughput" if !is_nd_or_none(v) => {
                            if let Ok(f) = v.parse::<f64>() {
                                pu.mt.quotas.smpps_throughput = Some(f);
                            }
                        }
                        _ => {}
                    },
                    _ => {}
                }
            }
        }
        "smpps_cred" => {
            let parts: Vec<&str> = val.splitn(3, char::is_whitespace).collect();
            if parts.len() == 3 {
                let category = parts[0].trim().to_ascii_lowercase();
                let name = parts[1].trim().to_ascii_lowercase();
                let v = parts[2].trim();
                if category == "authorization" && name == "bind" {
                    if let Some(b) = parse_bool(v) {
                        pu.smpps.bind = b;
                    }
                } else if category == "quota" && name == "max_bindings" && !is_nd_or_none(v) {
                    if let Ok(n) = v.parse::<u32>() {
                        pu.smpps.max_bindings = Some(n);
                    }
                } else if name == "ip_allowlist" && !is_nd_or_none(v) {
                    let nets: Result<Vec<IpNet>, _> = v
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::parse)
                        .collect();
                    if let Ok(list) = nets
                        && !list.is_empty()
                    {
                        pu.smpps.ip_allowlist = list;
                    }
                }
            } else if parts.len() == 2 {
                let name = parts[0].trim().to_ascii_lowercase();
                let v = parts[1].trim();
                if name == "ip_allowlist" && !is_nd_or_none(v) {
                    let nets: Result<Vec<IpNet>, _> = v
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::parse)
                        .collect();
                    if let Ok(list) = nets
                        && !list.is_empty()
                    {
                        pu.smpps.ip_allowlist = list;
                    }
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn parse_smpp_ton(raw: &str) -> Option<u8> {
    let t = raw.trim();
    if let Ok(v) = t.parse::<u8>() {
        return Some(v);
    }
    match t.to_ascii_uppercase().as_str() {
        "UNKNOWN" => Some(0),
        "INTERNATIONAL" => Some(1),
        "NATIONAL" => Some(2),
        "NETWORK_SPECIFIC" => Some(3),
        "SUBSCRIBER_NUMBER" => Some(4),
        "ALPHANUMERIC" => Some(5),
        "ABBREVIATED" => Some(6),
        _ => None,
    }
}

fn parse_smpp_npi(raw: &str) -> Option<u8> {
    let t = raw.trim();
    if let Ok(v) = t.parse::<u8>() {
        return Some(v);
    }
    match t.to_ascii_uppercase().as_str() {
        "UNKNOWN" => Some(0),
        "ISDN" | "ISDN_E164" => Some(1),
        "DATA" | "DATA_X121" => Some(3),
        "TELEX" | "TELEX_F69" => Some(4),
        "LAND_MOBILE" | "LAND_MOBILE_E212" => Some(6),
        "NATIONAL" => Some(8),
        "PRIVATE" => Some(9),
        "ERMES" => Some(10),
        "INTERNET" | "INTERNET_IP" => Some(14),
        "WAP_CLIENT_ID" => Some(18),
        _ => None,
    }
}

fn parse_smpp_esm_class(raw: &str) -> Option<u8> {
    let t = raw.trim();
    if let Some(hex_str) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return u8::from_str_radix(hex_str, 16).ok();
    }
    if let Ok(v) = t.parse::<u8>() {
        return Some(v);
    }
    match t.to_ascii_uppercase().as_str() {
        "DEFAULT" => Some(0x00),
        "DATAGRAM" => Some(0x01),
        "TRANSACTION" => Some(0x02),
        "STORE_AND_FORWARD" => Some(0x03),
        _ => None,
    }
}

fn parse_smpp_coding(raw: &str) -> Option<u8> {
    let t = raw.trim();
    if let Ok(v) = t.parse::<u8>() {
        return Some(v);
    }
    match t.to_ascii_uppercase().as_str() {
        "DEFAULT" | "GSM0338" | "GSM_0338" => Some(0),
        "IA5" | "ASCII" => Some(1),
        "OCTET_UNSPECIFIED" => Some(2),
        "LATIN1" | "ISO_8859_1" => Some(3),
        "BINARY" | "OCTET_UNSPECIFIED_COMMON" => Some(4),
        "JIS" => Some(5),
        "CYRILLIC" | "ISO_8859_5" => Some(6),
        "HEBREW" | "ISO_8859_8" => Some(7),
        "UCS2" | "ISO_10646" => Some(8),
        "PICTOGRAM" => Some(9),
        _ => None,
    }
}

fn apply_smpp_kv(ps: &mut PartialSmpp, key: &str, val: &str) {
    match key {
        "host" => ps.host = Some(val.to_owned()),
        "port" => ps.port = val.parse().ok(),
        "username" => ps.username = Some(val.to_owned()),
        "password" => ps.password = Some(val.to_owned()),
        "bind" | "bind_mode" => ps.bind_mode = Some(parse_bind_mode(val)),
        "binds" => ps.binds = val.parse().ok(),
        "max_window" => ps.max_window = val.parse().ok(),
        "submit_throughput" => ps.submit_throughput = val.parse().ok(),
        "systype" | "system_type" => ps.system_type = Some(val.to_owned()),
        "addr_range" => ps.addr_range = Some(val.to_owned()),
        "bind_ton" => ps.bind_ton = parse_smpp_ton(val),
        "bind_npi" => ps.bind_npi = parse_smpp_npi(val),
        "src_addr" | "source_addr" => ps.source_addr = Some(val.to_owned()),
        "src_ton" | "source_addr_ton" => ps.source_addr_ton = parse_smpp_ton(val),
        "src_npi" | "source_addr_npi" => ps.source_addr_npi = parse_smpp_npi(val),
        "dst_ton" | "dest_addr_ton" => ps.dest_addr_ton = parse_smpp_ton(val),
        "dst_npi" | "dest_addr_npi" => ps.dest_addr_npi = parse_smpp_npi(val),
        "service_type" => ps.service_type = Some(val.to_owned()),
        "esm_class" => ps.esm_class = parse_smpp_esm_class(val),
        "proto_id" | "protocol_id" => ps.protocol_id = val.parse().ok(),
        "priority" | "priority_flag" => ps.priority_flag = val.parse().ok(),
        "validity" | "validity_period" => ps.validity_period = Some(val.to_owned()),
        "ripf" | "replace_if_present_flag" => ps.replace_if_present_flag = val.parse().ok(),
        "def_msg_id" | "sm_default_msg_id" => ps.sm_default_msg_id = val.parse().ok(),
        "coding" | "data_coding" => ps.data_coding = parse_smpp_coding(val),
        "dlr_msgid" | "dlr_msgid_base" => {
            if let Ok(v) = val.parse::<u8>() {
                ps.dlr_msgid_base = DlrMsgIdBase::from_u8(v);
            }
        }
        "requeue_delay" | "requeue_delay_secs" => ps.requeue_delay_secs = val.parse().ok(),
        "dlr_expiry" | "dlr_expiry_secs" => ps.dlr_expiry_secs = val.parse().ok(),
        "elink_interval" | "enquire_link_interval" | "enquire_link_interval_secs" => {
            ps.enquire_link_interval_secs = val.parse().ok();
        }
        "bind_to" | "bind_timeout" | "bind_timeout_secs" => {
            ps.bind_timeout_secs = val.parse().ok();
        }
        "trx_to" | "inactivity_to" | "inactivity_timeout" | "inactivity_timeout_secs" => {
            ps.inactivity_timeout_secs = val.parse().ok();
        }
        "res_to" | "response_timeout" | "response_timeout_secs" => {
            ps.response_timeout_secs = val.parse().ok();
        }
        "pdu_red_to" | "pdu_read_to" | "pdu_read_timeout" | "pdu_read_timeout_secs" => {
            ps.pdu_read_timeout_secs = val.parse().ok();
        }
        "con_loss_retry" | "reconn_l" | "reconnect_on_loss" => {
            ps.reconnect_on_loss = parse_bool(val);
        }
        "con_loss_delay" | "reconn_l_delay" | "reconnect_on_loss_delay_secs" => {
            ps.reconnect_on_loss_delay_secs = val.parse().ok();
        }
        "con_fail_retry" | "reconn_f" | "reconnect_on_failure" => {
            ps.reconnect_on_failure = parse_bool(val);
        }
        "con_fail_delay" | "reconn_f_delay" | "reconnect_on_failure_delay_secs" => {
            ps.reconnect_on_failure_delay_secs = val.parse().ok();
        }
        "logprivacy" | "log_privacy" => ps.log_privacy = parse_bool(val),
        "ssl" => ps.tls_enabled = parse_bool(val),
        "auto_detect_ton_npi" => ps.auto_detect_ton_npi = parse_bool(val),
        "send_more_messages_to_send" => ps.send_more_messages_to_send = parse_bool(val),
        "apply_ton_npi_on_unknown" => ps.apply_ton_npi_on_unknown = parse_bool(val),
        "custom_tlvs" => {
            if let Ok(tlvs) = serde_json::from_str::<Vec<TlvRule>>(val) {
                ps.custom_tlvs = Some(tlvs);
            } else {
                ps.unmapped_fields.push((key.to_owned(), val.to_owned()));
            }
        }
        "enabled" => ps.enabled = parse_bool(val),
        "type" if val.eq_ignore_ascii_case("smppclientconnector") => {}
        _ => {
            ps.unmapped_fields.push((key.to_owned(), val.to_owned()));
        }
    }
}

fn apply_http_kv(ph: &mut PartialHttp, key: &str, val: &str) {
    match key {
        "baseurl" | "base_url" | "url" => ph.base_url = Some(val.to_owned()),
        "method" => ph.method = Some(parse_http_method(val)),
        _ => {}
    }
}

fn apply_filter_kv(pf: &mut PartialFilter, key: &str, val: &str) {
    match key {
        "type" => pf.ftype = Some(val.to_owned()),
        "parameter" | "cid" | "uid" | "gid" | "src_addr" | "dst_addr" | "short_message"
        | "dateinterval" | "timeinterval" | "tag" | "pycode" => {
            pf.param = Some(val.to_owned());
        }
        _ => {}
    }
}

fn apply_route_kv(pr: &mut PartialRoute, key: &str, val: &str) {
    match key {
        "type" => {
            if val.to_ascii_lowercase().contains("moroute") {
                pr.is_mo = true;
            }
            pr.rtype = Some(val.to_owned());
        }
        "order" => pr.order = val.parse().ok(),
        "rate" => pr.rate = val.parse().ok(),
        "connector" | "connectors" => {
            for c in val
                .split([',', ';'])
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                pr.connectors.push(c.to_owned());
            }
        }
        "weights" | "weight" => {
            for w in val
                .split([',', ';'])
                .map(|s| s.trim().trim_end_matches('%'))
                .filter(|s| !s.is_empty())
            {
                if let Ok(parsed) = w.parse::<u32>() {
                    pr.weights.push(parsed);
                }
            }
        }
        "filters" | "filter" => {
            for f in split_filter_list(val) {
                pr.filters_raw.push(f);
            }
        }
        _ => {}
    }
}

fn split_filter_table_row(row: &str) -> Option<(&str, &str, &str)> {
    let mut iter = row.split_whitespace();
    let fid = iter.next()?;
    let ftype = iter.next()?;
    let desc_start = row.find('<');
    let desc = match desc_start {
        Some(idx) => row[idx..].trim(),
        None => {
            // Fallback: skip MO/MT route flags and take remainder.
            let rest: Vec<&str> = iter
                .skip_while(|t| t.eq_ignore_ascii_case("MO") || t.eq_ignore_ascii_case("MT"))
                .collect();
            if rest.is_empty() {
                "<T>"
            } else {
                return Some((fid, ftype, row[row.find(rest[0]).unwrap_or(0)..].trim()));
            }
        }
    };
    Some((fid, ftype, desc))
}

/// Splits a Jasmin route filter column like `<DA (dst_addr=^628)>, <U (uid=u1)>` or `f1;f2`
/// without breaking on commas inside `<DI (2026-01-01,2026-12-31)>`!
fn split_filter_list(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut buf = String::new();
    let mut angle_depth = 0usize;
    let mut paren_depth = 0usize;

    for ch in trimmed.chars() {
        match ch {
            '<' => {
                angle_depth += 1;
                buf.push(ch);
            }
            '>' => {
                angle_depth = angle_depth.saturating_sub(1);
                buf.push(ch);
            }
            '(' => {
                paren_depth += 1;
                buf.push(ch);
            }
            ')' => {
                paren_depth = paren_depth.saturating_sub(1);
                buf.push(ch);
            }
            ',' | ';' if angle_depth == 0 && paren_depth == 0 => {
                let item = buf.trim();
                if !item.is_empty() {
                    out.push(item.to_owned());
                }
                buf.clear();
            }
            _ => buf.push(ch),
        }
    }
    let item = buf.trim();
    if !item.is_empty() {
        out.push(item.to_owned());
    }
    out
}

fn resolve_route_filter_token(
    tok: &str,
    filters: &BTreeMap<Fid, FilterDef>,
    skipped_evalpy: &HashSet<String>,
    warnings: &mut Vec<String>,
) -> Result<Option<FilterDef>> {
    let t = tok.trim();
    if t.is_empty() {
        return Ok(None);
    }
    if t.starts_with('<') {
        return parse_jcli_filter_desc("inline", None, t, warnings);
    }
    if skipped_evalpy.contains(t) {
        warnings.push(format!(
            "Route referenced skipped EvalPyFilter '{t}'; omitted from route filters (replace with webhook interceptor + TagFilter)."
        ));
        return Ok(None);
    }
    if let Ok(fid) = Fid::new(t)
        && let Some(def) = filters.get(&fid)
    {
        return Ok(Some(def.clone()));
    }
    warnings.push(format!(
        "Route referenced unknown filter '{t}'; skipping unresolved filter reference."
    ));
    Ok(None)
}

fn split_connectors_and_filters(rest: &str) -> (Vec<String>, Vec<String>) {
    // Inline filters start with `<`; connectors look like `smppc(cid)`, `http(cid)`, `smpps(user)`.
    let (conn_part, filter_part) = match rest.find('<') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => {
            // Check for multi-space gap separating connectors and named filter IDs.
            let mut split_at = None;
            let bytes = rest.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] == b')' {
                    let mut j = i + 1;
                    while j < bytes.len() && bytes[j] == b' ' {
                        j += 1;
                    }
                    if j < bytes.len() && bytes[j] != b',' {
                        split_at = Some(j);
                    }
                }
                i += 1;
            }
            match split_at {
                Some(idx) => (&rest[..idx], &rest[idx..]),
                None => (rest, ""),
            }
        }
    };

    let connectors: Vec<String> = conn_part
        .split([',', ';'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    let filters = split_filter_list(filter_part);
    (connectors, filters)
}

fn strip_inline_weight(raw: &str) -> (&str, Option<u32>) {
    let trimmed = raw.trim();
    if let Some(open) = trimmed.rfind('[')
        && trimmed.ends_with(']')
    {
        let w_str = trimmed[open + 1..trimmed.len() - 1]
            .trim()
            .trim_end_matches('%');
        if let Ok(weight) = w_str.parse::<u32>() {
            return (trimmed[..open].trim(), Some(weight));
        }
    }
    (trimmed, None)
}

fn parse_mt_connector_ref_with_weight(raw: &str) -> Result<(Cid, Option<u32>)> {
    let trimmed = raw.trim();
    let inner = if let Some(rest) = trimmed
        .strip_prefix("smppc(")
        .or_else(|| trimmed.strip_prefix("SMPPC("))
    {
        rest.trim_end_matches(')').trim()
    } else {
        trimmed
    };
    let (cid_str, weight) = strip_inline_weight(inner);
    Ok((Cid::new(cid_str)?, weight))
}

fn parse_mo_connector_ref_with_weight(raw: &str) -> Result<(MoConnectorRef, Option<u32>)> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed
        .strip_prefix("http(")
        .or_else(|| trimmed.strip_prefix("HTTP("))
    {
        let inner = rest.trim_end_matches(')').trim();
        let (cid_str, weight) = strip_inline_weight(inner);
        return Ok((MoConnectorRef::Http(Cid::new(cid_str)?), weight));
    }
    if let Some(rest) = trimmed
        .strip_prefix("smpps(")
        .or_else(|| trimmed.strip_prefix("SMPPS("))
    {
        let inner = rest.trim_end_matches(')').trim();
        let (user_str, weight) = strip_inline_weight(inner);
        return Ok((MoConnectorRef::Smpps(CompactString::new(user_str)), weight));
    }
    let (cid_str, weight) = strip_inline_weight(trimmed);
    Ok((MoConnectorRef::Http(Cid::new(cid_str)?), weight))
}

fn resolve_route_weights(
    order: u32,
    rtype: &str,
    explicit_weights: &[u32],
    inline_weights: &[Option<u32>],
    warnings: &mut Vec<String>,
) -> Result<Vec<u32>> {
    let count = inline_weights.len();
    if !explicit_weights.is_empty() {
        if explicit_weights.len() != count {
            bail!(
                "weighted route order={order} ({rtype}) has {count} connectors but {} weights",
                explicit_weights.len()
            );
        }
        return Ok(explicit_weights.to_vec());
    }
    if inline_weights.iter().all(Option::is_some) {
        return Ok(inline_weights.iter().map(|w| w.unwrap()).collect());
    }
    warnings.push(format!(
        "Route order={order} ({rtype}) did not include weights; defaulted all {count} connectors to equal weight 1."
    ));
    Ok(vec![1; count])
}

fn build_mt_route(
    order: u32,
    rtype: &str,
    rate: Money,
    connectors: &[String],
    weights: &[u32],
    filters: Vec<FilterDef>,
    warnings: &mut Vec<String>,
) -> Result<MtRoute> {
    let parsed: Vec<(Cid, Option<u32>)> = connectors
        .iter()
        .map(|c| parse_mt_connector_ref_with_weight(c))
        .collect::<Result<_>>()?;
    if parsed.is_empty() {
        bail!("MT route order={order} ({rtype}) has no connectors");
    }
    let cids: Vec<Cid> = parsed.iter().map(|(c, _)| c.clone()).collect();
    let inline_weights: Vec<Option<u32>> = parsed.iter().map(|(_, w)| *w).collect();
    let kind = match rtype.trim().to_ascii_lowercase().as_str() {
        "defaultroute" | "default" => MtRouteKind::Default(cids[0].clone()),
        "staticmtroute" | "static" => MtRouteKind::Static(cids[0].clone()),
        "randomroundrobinmtroute" | "roundrobin" | "random_roundrobin" => {
            MtRouteKind::RandomRoundrobin(cids)
        }
        "failovermtroute" | "failover" => MtRouteKind::Failover(cids),
        "distributedmtroute" | "distributed" | "weightedmtroute" | "weighted"
        | "weighted_random" => {
            let resolved_weights =
                resolve_route_weights(order, rtype, weights, &inline_weights, warnings)?;
            let targets = cids
                .into_iter()
                .zip(resolved_weights)
                .map(|(cid, w)| WeightedTarget::new(cid, w))
                .collect();
            MtRouteKind::Weighted(targets)
        }
        other => bail!("unsupported MT route type '{other}'"),
    };
    let route = MtRoute {
        order,
        filters,
        kind,
        rate,
    };
    route.validate()?;
    Ok(route)
}

fn build_mo_route(
    order: u32,
    rtype: &str,
    connectors: &[String],
    weights: &[u32],
    filters: Vec<FilterDef>,
    warnings: &mut Vec<String>,
) -> Result<MoRoute> {
    let parsed: Vec<(MoConnectorRef, Option<u32>)> = connectors
        .iter()
        .map(|c| parse_mo_connector_ref_with_weight(c))
        .collect::<Result<_>>()?;
    if parsed.is_empty() {
        bail!("MO route order={order} ({rtype}) has no connectors");
    }
    let refs: Vec<MoConnectorRef> = parsed.iter().map(|(c, _)| c.clone()).collect();
    let inline_weights: Vec<Option<u32>> = parsed.iter().map(|(_, w)| *w).collect();
    let kind = match rtype.trim().to_ascii_lowercase().as_str() {
        "defaultroute" | "default" => MoRouteKind::Default(refs[0].clone()),
        "staticmoroute" | "static" => MoRouteKind::Static(refs[0].clone()),
        "randomroundrobinmoroute" | "roundrobin" | "random_roundrobin" => {
            MoRouteKind::RandomRoundrobin(refs)
        }
        "failovermoroute" | "failover" => MoRouteKind::Failover(refs),
        "distributedmoroute" | "distributed" | "weightedmoroute" | "weighted"
        | "weighted_random" => {
            let resolved_weights =
                resolve_route_weights(order, rtype, weights, &inline_weights, warnings)?;
            let targets = refs
                .into_iter()
                .zip(resolved_weights)
                .map(|(r, w)| WeightedTarget::new(r, w))
                .collect();
            MoRouteKind::Weighted(targets)
        }
        other => bail!("unsupported MO route type '{other}'"),
    };
    let route = MoRoute {
        order,
        filters,
        kind,
    };
    route.validate()?;
    Ok(route)
}

fn parse_mt_route_table_row(
    row: &str,
    filters: &BTreeMap<Fid, FilterDef>,
    skipped_evalpy: &HashSet<String>,
    warnings: &mut Vec<String>,
) -> Result<Option<MtRoute>> {
    let mut parts = row.splitn(4, char::is_whitespace);
    let Some(ord_str) = parts.next() else {
        return Ok(None);
    };
    let Ok(order) = ord_str.trim().parse::<u32>() else {
        return Ok(None);
    };
    let rest_after_ord = row[ord_str.len()..].trim_start();
    let Some((rtype, rest_after_type)) = split_first_token(rest_after_ord) else {
        return Ok(None);
    };
    let Some((rate_str, rest_after_rate)) = split_first_token(rest_after_type) else {
        return Ok(None);
    };
    let rate = rate_str
        .parse::<f64>()
        .with_context(|| format!("invalid MT route rate '{rate_str}' on order {order}"))?;
    let (connectors, filter_tokens) = split_connectors_and_filters(rest_after_rate);
    let mut resolved = Vec::new();
    for tok in filter_tokens {
        if let Some(f) = resolve_route_filter_token(&tok, filters, skipped_evalpy, warnings)? {
            resolved.push(f);
        }
    }
    let route = build_mt_route(
        order,
        rtype,
        Money::from_f64_rounded(rate),
        &connectors,
        &[],
        resolved,
        warnings,
    )?;
    Ok(Some(route))
}

fn parse_mo_route_table_row(
    row: &str,
    filters: &BTreeMap<Fid, FilterDef>,
    skipped_evalpy: &HashSet<String>,
    warnings: &mut Vec<String>,
) -> Result<Option<MoRoute>> {
    let Some((ord_str, rest_after_ord)) = split_first_token(row) else {
        return Ok(None);
    };
    let Ok(order) = ord_str.parse::<u32>() else {
        return Ok(None);
    };
    let Some((rtype, rest_after_type)) = split_first_token(rest_after_ord) else {
        return Ok(None);
    };
    let (connectors, filter_tokens) = split_connectors_and_filters(rest_after_type);
    let mut resolved = Vec::new();
    for tok in filter_tokens {
        if let Some(f) = resolve_route_filter_token(&tok, filters, skipped_evalpy, warnings)? {
            resolved.push(f);
        }
    }
    let route = build_mo_route(order, rtype, &connectors, &[], resolved, warnings)?;
    Ok(Some(route))
}

fn split_first_token(s: &str) -> Option<(&str, &str)> {
    let trimmed = s.trim_start();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.find(char::is_whitespace) {
        Some(idx) => Some((&trimmed[..idx], trimmed[idx..].trim_start())),
        None => Some((trimmed, "")),
    }
}

// ── 2. Jasmin Structured JSON Export Parser ──────────────────────────────────

#[derive(Debug, Deserialize)]
struct JasminJsonExport {
    #[serde(default)]
    groups: Vec<JsonGroupInput>,
    #[serde(default)]
    users: Vec<JsonUserInput>,
    #[serde(default, alias = "smppccm")]
    smpp_connectors: Vec<JsonSmppInput>,
    #[serde(default, alias = "httpccm")]
    http_connectors: Vec<JsonHttpInput>,
    #[serde(default)]
    filters: Vec<JsonFilterInput>,
    #[serde(default, alias = "mtrouter")]
    mt_routes: Vec<JsonMtRouteInput>,
    #[serde(default, alias = "morouter")]
    mo_routes: Vec<JsonMoRouteInput>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum JsonGroupInput {
    Name(String),
    Obj {
        gid: String,
        #[serde(default = "default_true")]
        enabled: bool,
    },
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
struct JsonUserInput {
    uid: String,
    gid: String,
    username: String,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    password_md5: Option<String>,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    balance: Option<f64>,
    #[serde(default, alias = "early_percent")]
    early_decrement_percent: Option<u8>,
    #[serde(default, alias = "submit_sm_count")]
    sms_count: Option<u64>,
    #[serde(default)]
    http_throughput: Option<f64>,
    #[serde(default)]
    smpps_throughput: Option<f64>,
    #[serde(default)]
    max_bindings: Option<u32>,
    #[serde(default)]
    mt: Option<MtCredential>,
    #[serde(default)]
    smpps: Option<SmppsCredential>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum JsonU8OrStr {
    Num(u8),
    Str(String),
}

impl JsonU8OrStr {
    fn parse_with(&self, f: impl FnOnce(&str) -> Option<u8>) -> Option<u8> {
        match self {
            Self::Num(n) => Some(*n),
            Self::Str(s) => f(s),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum JsonBoolOrStr {
    Bool(bool),
    Str(String),
}

impl JsonBoolOrStr {
    fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            Self::Str(s) => parse_bool(s),
        }
    }
}

#[derive(Debug, Deserialize)]
struct JsonSmppInput {
    cid: String,
    host: String,
    #[serde(default = "default_smpp_port")]
    port: u16,
    #[serde(default = "default_one_u16")]
    binds: u16,
    #[serde(default = "default_256_u16")]
    max_window: u16,
    #[serde(default)]
    tls: Option<SmppTlsConfig>,
    #[serde(default)]
    ssl: Option<JsonBoolOrStr>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default, alias = "bind")]
    bind_mode: Option<String>,
    #[serde(default)]
    submit_throughput: Option<f64>,
    #[serde(default, alias = "systype")]
    system_type: Option<String>,
    #[serde(default)]
    addr_range: Option<String>,
    #[serde(default)]
    bind_ton: Option<JsonU8OrStr>,
    #[serde(default)]
    bind_npi: Option<JsonU8OrStr>,
    #[serde(default, alias = "src_addr")]
    source_addr: Option<String>,
    #[serde(default, alias = "src_ton")]
    source_addr_ton: Option<JsonU8OrStr>,
    #[serde(default, alias = "src_npi")]
    source_addr_npi: Option<JsonU8OrStr>,
    #[serde(default, alias = "dst_ton")]
    dest_addr_ton: Option<JsonU8OrStr>,
    #[serde(default, alias = "dst_npi")]
    dest_addr_npi: Option<JsonU8OrStr>,
    #[serde(default)]
    service_type: Option<String>,
    #[serde(default)]
    esm_class: Option<JsonU8OrStr>,
    #[serde(default, alias = "proto_id")]
    protocol_id: Option<u8>,
    #[serde(default, alias = "priority")]
    priority_flag: Option<u8>,
    #[serde(default, alias = "validity")]
    validity_period: Option<String>,
    #[serde(default, alias = "ripf")]
    replace_if_present_flag: Option<u8>,
    #[serde(default, alias = "def_msg_id")]
    sm_default_msg_id: Option<u8>,
    #[serde(default, alias = "coding")]
    data_coding: Option<JsonU8OrStr>,
    #[serde(default, alias = "bind_to", alias = "bind_timeout")]
    bind_timeout_secs: Option<u64>,
    #[serde(default, alias = "elink_interval", alias = "enquire_link_interval")]
    enquire_link_interval_secs: Option<u64>,
    #[serde(
        default,
        alias = "trx_to",
        alias = "inactivity_to",
        alias = "inactivity_timeout"
    )]
    inactivity_timeout_secs: Option<u64>,
    #[serde(default, alias = "res_to", alias = "response_timeout")]
    response_timeout_secs: Option<u64>,
    #[serde(
        default,
        alias = "pdu_red_to",
        alias = "pdu_read_to",
        alias = "pdu_read_timeout"
    )]
    pdu_read_timeout_secs: Option<u64>,
    #[serde(default, alias = "con_loss_retry", alias = "reconn_l")]
    reconnect_on_loss: Option<JsonBoolOrStr>,
    #[serde(default, alias = "con_loss_delay", alias = "reconn_l_delay")]
    reconnect_on_loss_delay_secs: Option<u64>,
    #[serde(default, alias = "con_fail_retry", alias = "reconn_f")]
    reconnect_on_failure: Option<JsonBoolOrStr>,
    #[serde(default, alias = "con_fail_delay", alias = "reconn_f_delay")]
    reconnect_on_failure_delay_secs: Option<u64>,
    #[serde(default, alias = "requeue_delay")]
    requeue_delay_secs: Option<u64>,
    #[serde(default, alias = "dlr_expiry")]
    dlr_expiry_secs: Option<u64>,
    #[serde(default, alias = "dlr_msgid")]
    dlr_msgid_base: Option<u8>,
    #[serde(default, alias = "logprivacy")]
    log_privacy: Option<JsonBoolOrStr>,
    #[serde(default)]
    auto_detect_ton_npi: Option<bool>,
    #[serde(default)]
    send_more_messages_to_send: Option<bool>,
    #[serde(default)]
    apply_ton_npi_on_unknown: Option<bool>,
    #[serde(default)]
    custom_tlvs: Option<Vec<TlvRule>>,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(flatten)]
    extra: BTreeMap<String, serde_json::Value>,
}

fn default_smpp_port() -> u16 {
    2775
}
fn default_one_u16() -> u16 {
    1
}
fn default_256_u16() -> u16 {
    256
}

#[derive(Debug, Deserialize)]
struct JsonHttpInput {
    cid: String,
    #[serde(alias = "url", alias = "baseurl")]
    base_url: String,
    #[serde(default)]
    method: Option<String>,
}

#[derive(Debug, Deserialize)]
struct JsonFilterInput {
    fid: String,
    #[serde(rename = "type")]
    ftype: String,
    #[serde(default)]
    parameter: Option<String>,
    #[serde(default)]
    cid: Option<String>,
    #[serde(default)]
    uid: Option<String>,
    #[serde(default)]
    gid: Option<String>,
    #[serde(default, alias = "src_addr")]
    source_addr: Option<String>,
    #[serde(default, alias = "dst_addr")]
    destination_addr: Option<String>,
    #[serde(default)]
    short_message: Option<String>,
    #[serde(default, alias = "dateInterval")]
    date_interval: Option<String>,
    #[serde(default, alias = "timeInterval")]
    time_interval: Option<String>,
    #[serde(default)]
    start: Option<String>,
    #[serde(default)]
    end: Option<String>,
    #[serde(default)]
    tag: Option<serde_json::Value>,
    #[serde(default, alias = "pyCode")]
    py_code: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum JsonRouteFilterRef {
    Fid(String),
    Native(FilterDef),
    JasminObj(Box<JsonFilterInput>),
}

#[derive(Debug, Deserialize)]
struct JsonWeightedTargetInput {
    #[serde(default, alias = "cid")]
    connector: Option<String>,
    #[serde(default)]
    http_cid: Option<String>,
    #[serde(default)]
    smpps_user: Option<String>,
    weight: u32,
}

#[derive(Debug, Deserialize)]
struct JsonMtRouteInput {
    #[serde(default)]
    order: u32,
    #[serde(rename = "type", alias = "kind", default = "default_mt_route_type")]
    rtype: String,
    #[serde(default)]
    rate: f64,
    #[serde(default, alias = "cid")]
    connector: Option<String>,
    #[serde(default, alias = "cids")]
    connectors: Vec<String>,
    #[serde(default)]
    weights: Vec<u32>,
    #[serde(default)]
    targets: Vec<JsonWeightedTargetInput>,
    #[serde(default)]
    filters: Vec<JsonRouteFilterRef>,
}

fn default_mt_route_type() -> String {
    "DefaultRoute".to_owned()
}

#[derive(Debug, Deserialize)]
struct JsonMoRouteInput {
    #[serde(default)]
    order: u32,
    #[serde(rename = "type", alias = "kind", default = "default_mt_route_type")]
    rtype: String,
    #[serde(default)]
    connector: Option<String>,
    #[serde(default)]
    http_cid: Option<String>,
    #[serde(default)]
    smpps_user: Option<String>,
    #[serde(default)]
    connectors: Vec<String>,
    #[serde(default)]
    weights: Vec<u32>,
    #[serde(default)]
    targets: Vec<JsonWeightedTargetInput>,
    #[serde(default)]
    filters: Vec<JsonRouteFilterRef>,
}

fn parse_json_filter(f: &JsonFilterInput, warnings: &mut Vec<String>) -> Result<Option<FilterDef>> {
    let ftype_lower = f.ftype.trim().to_ascii_lowercase();
    if ftype_lower == "evalpyfilter" {
        warnings.push(evalpy_warning(
            &f.fid,
            f.py_code.as_deref().or(f.parameter.as_deref()),
        ));
        return Ok(None);
    }

    if ftype_lower == "dateintervalfilter" || ftype_lower == "date_interval" {
        if let (Some(s), Some(e)) = (f.start.as_deref(), f.end.as_deref()) {
            let start = NaiveDate::parse_from_str(s.trim(), "%Y-%m-%d")?;
            let end = NaiveDate::parse_from_str(e.trim(), "%Y-%m-%d")?;
            return Ok(Some(FilterDef::DateInterval { start, end }));
        }
        let raw = f
            .date_interval
            .as_deref()
            .or(f.parameter.as_deref())
            .context("DateIntervalFilter requires 'start'+'end' or 'date_interval'/'parameter'")?;
        return Ok(Some(parse_date_interval(raw)?));
    }

    if ftype_lower == "timeintervalfilter" || ftype_lower == "time_interval" {
        if let (Some(s), Some(e)) = (f.start.as_deref(), f.end.as_deref()) {
            let start = parse_time_val(s.trim())?;
            let end = parse_time_val(e.trim())?;
            return Ok(Some(FilterDef::TimeInterval { start, end }));
        }
        let raw = f
            .time_interval
            .as_deref()
            .or(f.parameter.as_deref())
            .context("TimeIntervalFilter requires 'start'+'end' or 'time_interval'/'parameter'")?;
        return Ok(Some(parse_time_interval(raw)?));
    }

    let tag_string = f.tag.as_ref().map(|v| match v {
        serde_json::Value::String(s) => s.clone(),
        other => other.to_string(),
    });

    let param = f
        .parameter
        .as_deref()
        .or(f.cid.as_deref())
        .or(f.uid.as_deref())
        .or(f.gid.as_deref())
        .or(f.source_addr.as_deref())
        .or(f.destination_addr.as_deref())
        .or(f.short_message.as_deref())
        .or(tag_string.as_deref())
        .unwrap_or("");

    parse_jcli_filter_from_type_and_param(&f.fid, &f.ftype, param, warnings)
}

fn parse_jasmin_json(text: &str) -> Result<JasminMigrationReport> {
    let parsed: JasminJsonExport =
        serde_json::from_str(text).context("failed to parse Jasmin JSON export")?;
    let mut warnings = Vec::new();
    let mut snapshot = ConfigSnapshot::default();

    for g in parsed.groups {
        match g {
            JsonGroupInput::Name(gid) => snapshot.groups.push(Group {
                gid: Gid::new(gid)?,
                enabled: true,
            }),
            JsonGroupInput::Obj { gid, enabled } => snapshot.groups.push(Group {
                gid: Gid::new(gid)?,
                enabled,
            }),
        }
    }

    for u in parsed.users {
        let uid = Uid::new(&u.uid)?;
        let gid = Gid::new(&u.gid)?;
        let username = validate_username(&u.username)?;
        let password = if let Some(md5_hex) = u.password_md5.as_deref() {
            PasswordHash::from_legacy_md5_hex(md5_hex.trim())
                .with_context(|| format!("invalid password_md5 for user '{uid}'"))?
        } else if let Some(pw) = u.password.as_deref() {
            parse_jasmin_password(pw, uid.as_str())?
        } else {
            warnings.push(format!(
                "User '{uid}' had no password or password_md5; generated a random Argon2id placeholder."
            ));
            let placeholder = format!("reset-required-{uid}-{}", uuid::Uuid::now_v7());
            PasswordHash::hash_argon2(&placeholder)
                .map_err(|e| anyhow::anyhow!("argon2 hash error: {e}"))?
        };
        let mut user = User::new(uid, gid, username, password);
        user.enabled = u.enabled;
        if let Some(mt) = u.mt {
            user.mt = mt;
        }
        if let Some(smpps) = u.smpps {
            user.smpps = smpps;
        }
        if let Some(bal) = u.balance {
            user.mt.quotas.balance = Some(Money::from_f64_rounded(bal));
        }
        if let Some(ep) = u.early_decrement_percent {
            user.mt.quotas.early_decrement_percent = Some(ep.min(100));
        }
        if let Some(cnt) = u.sms_count {
            user.mt.quotas.submit_sm_count = Some(cnt);
        }
        if let Some(ht) = u.http_throughput {
            user.mt.quotas.http_throughput = Some(ht);
        }
        if let Some(st) = u.smpps_throughput {
            user.mt.quotas.smpps_throughput = Some(st);
        }
        if let Some(mb) = u.max_bindings {
            user.smpps.max_bindings = Some(mb);
        }
        snapshot.users.push(user);
    }

    for c in parsed.smpp_connectors {
        let cid = Cid::new(&c.cid)?;
        let mut cfg = SmppClientConfig::new(cid.clone(), c.host, c.port);
        cfg.binds = c.binds.max(1);
        cfg.max_window = c.max_window.max(1);
        if let Some(tls) = c.tls {
            cfg.tls = tls;
        }
        if let Some(ssl) = c.ssl.and_then(|v| v.as_bool()) {
            cfg.tls.enabled = ssl;
        }
        if let Some(u) = c.username {
            cfg.username = CompactString::new(u);
        }
        if let Some(p) = c.password {
            cfg.password = CompactString::new(p);
        }
        if let Some(bm) = c.bind_mode {
            cfg.bind_mode = parse_bind_mode(&bm);
        }
        if let Some(t) = c.submit_throughput {
            cfg.submit_throughput = t;
        }
        if let Some(st) = c.system_type {
            cfg.system_type = if is_nd_or_none(&st) {
                CompactString::default()
            } else {
                CompactString::new(st)
            };
        }
        if let Some(ar) = c.addr_range {
            cfg.addr_range = (!is_nd_or_none(&ar)).then(|| CompactString::new(ar));
        }
        if let Some(v) = c.bind_ton.and_then(|v| v.parse_with(parse_smpp_ton)) {
            cfg.bind_ton = v;
        }
        if let Some(v) = c.bind_npi.and_then(|v| v.parse_with(parse_smpp_npi)) {
            cfg.bind_npi = v;
        }
        if let Some(sa) = c.source_addr {
            cfg.source_addr = (!is_nd_or_none(&sa)).then(|| CompactString::new(sa));
        }
        if let Some(v) = c.source_addr_ton.and_then(|v| v.parse_with(parse_smpp_ton)) {
            cfg.source_addr_ton = v;
        }
        if let Some(v) = c.source_addr_npi.and_then(|v| v.parse_with(parse_smpp_npi)) {
            cfg.source_addr_npi = v;
        }
        if let Some(v) = c.dest_addr_ton.and_then(|v| v.parse_with(parse_smpp_ton)) {
            cfg.dest_addr_ton = v;
        }
        if let Some(v) = c.dest_addr_npi.and_then(|v| v.parse_with(parse_smpp_npi)) {
            cfg.dest_addr_npi = v;
        }
        if let Some(st) = c.service_type {
            cfg.service_type = if is_nd_or_none(&st) {
                CompactString::default()
            } else {
                CompactString::new(st)
            };
        }
        if let Some(v) = c.esm_class.and_then(|v| v.parse_with(parse_smpp_esm_class)) {
            cfg.esm_class = v;
        }
        if let Some(v) = c.protocol_id {
            cfg.protocol_id = v;
        }
        if let Some(v) = c.priority_flag {
            cfg.priority_flag = v;
        }
        if let Some(vp) = c.validity_period {
            cfg.validity_period = (!is_nd_or_none(&vp)).then(|| CompactString::new(vp));
        }
        if let Some(v) = c.replace_if_present_flag {
            cfg.replace_if_present_flag = v;
        }
        if let Some(v) = c.sm_default_msg_id {
            cfg.sm_default_msg_id = v;
        }
        if let Some(v) = c.data_coding.and_then(|v| v.parse_with(parse_smpp_coding)) {
            cfg.data_coding = v;
        }
        if let Some(v) = c.bind_timeout_secs {
            cfg.bind_timeout_secs = v;
        }
        if let Some(v) = c.enquire_link_interval_secs {
            cfg.enquire_link_interval_secs = v;
        }
        if let Some(v) = c.inactivity_timeout_secs {
            cfg.inactivity_timeout_secs = v;
        }
        if let Some(v) = c.response_timeout_secs {
            cfg.response_timeout_secs = v;
        }
        if let Some(v) = c.pdu_read_timeout_secs {
            cfg.pdu_read_timeout_secs = v;
        }
        if let Some(v) = c.reconnect_on_loss.and_then(|v| v.as_bool()) {
            cfg.reconnect_on_loss = v;
        }
        if let Some(v) = c.reconnect_on_loss_delay_secs {
            cfg.reconnect_on_loss_delay_secs = v;
        }
        if let Some(v) = c.reconnect_on_failure.and_then(|v| v.as_bool()) {
            cfg.reconnect_on_failure = v;
        }
        if let Some(v) = c.reconnect_on_failure_delay_secs {
            cfg.reconnect_on_failure_delay_secs = v;
        }
        if let Some(v) = c.requeue_delay_secs {
            cfg.requeue_delay_secs = v;
        }
        if let Some(v) = c.dlr_expiry_secs {
            cfg.dlr_expiry_secs = v;
        }
        if let Some(base) = c.dlr_msgid_base {
            cfg.dlr_msgid_base = DlrMsgIdBase::from_u8(base).unwrap_or(DlrMsgIdBase::Same);
        }
        if let Some(v) = c.log_privacy.and_then(|v| v.as_bool()) {
            cfg.log_privacy = v;
        }
        if let Some(v) = c.auto_detect_ton_npi {
            cfg.auto_detect_ton_npi = v;
        }
        if let Some(v) = c.send_more_messages_to_send {
            cfg.send_more_messages_to_send = v;
        }
        if let Some(v) = c.apply_ton_npi_on_unknown {
            cfg.apply_ton_npi_on_unknown = v;
        }
        if let Some(tlvs) = c.custom_tlvs {
            cfg.custom_tlvs = tlvs;
        }
        cfg.enabled = c.enabled;
        for (k, v) in c.extra {
            if k.eq_ignore_ascii_case("type")
                && v.as_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case("smppclientconnector"))
            {
                continue;
            }
            warnings.push(format!(
                "SMPP connector '{cid}': Jasmin-only or unrecognized field '{k}' ({v}) has no direct smsg-rs equivalent and was skipped."
            ));
        }
        snapshot.smpp_connectors.push(cfg);
    }

    for h in parsed.http_connectors {
        let cid = Cid::new(&h.cid)?;
        snapshot.http_connectors.push(HttpConnector {
            cid,
            base_url: h.base_url,
            method: h
                .method
                .as_deref()
                .map(parse_http_method)
                .unwrap_or(HttpMethod::Post),
        });
    }

    let mut filter_map: BTreeMap<Fid, FilterDef> = BTreeMap::new();
    let mut skipped_evalpy: HashSet<String> = HashSet::new();
    for f in parsed.filters {
        if let Some(def) = parse_json_filter(&f, &mut warnings)? {
            let fid = Fid::new(&f.fid)?;
            filter_map.insert(fid.clone(), def.clone());
            snapshot.filters.push(NamedFilter { fid, filter: def });
        } else {
            skipped_evalpy.insert(f.fid);
        }
    }

    for r in parsed.mt_routes {
        let mut conns = r.connectors;
        let mut weights = r.weights;
        if !r.targets.is_empty() {
            conns.clear();
            weights.clear();
            for t in r.targets {
                let c = t
                    .connector
                    .context("MT weighted route target requires 'connector' (or 'cid') field")?;
                conns.push(c);
                weights.push(t.weight);
            }
        } else if let Some(c) = r.connector {
            conns.insert(0, c);
        }
        let mut resolved = Vec::new();
        for fref in r.filters {
            match fref {
                JsonRouteFilterRef::Fid(id) => {
                    if let Some(def) = resolve_route_filter_token(
                        &id,
                        &filter_map,
                        &skipped_evalpy,
                        &mut warnings,
                    )? {
                        resolved.push(def);
                    }
                }
                JsonRouteFilterRef::Native(def) => resolved.push(def),
                JsonRouteFilterRef::JasminObj(obj) => {
                    if let Some(def) = parse_json_filter(&obj, &mut warnings)? {
                        resolved.push(def);
                    }
                }
            }
        }
        snapshot.mt_routes.push(build_mt_route(
            r.order,
            &r.rtype,
            Money::from_f64_rounded(r.rate),
            &conns,
            &weights,
            resolved,
            &mut warnings,
        )?);
    }

    for r in parsed.mo_routes {
        let mut conns = r.connectors;
        let mut weights = r.weights;
        if !r.targets.is_empty() {
            conns.clear();
            weights.clear();
            for t in r.targets {
                let c = if let Some(c) = t.connector {
                    c
                } else if let Some(cid) = t.http_cid {
                    format!("http({cid})")
                } else if let Some(u) = t.smpps_user {
                    format!("smpps({u})")
                } else {
                    bail!(
                        "MO weighted route target requires 'connector', 'http_cid', or 'smpps_user'"
                    );
                };
                conns.push(c);
                weights.push(t.weight);
            }
        } else if let Some(c) = r.connector {
            conns.insert(0, c);
        } else if let Some(cid) = r.http_cid {
            conns.insert(0, format!("http({cid})"));
        } else if let Some(u) = r.smpps_user {
            conns.insert(0, format!("smpps({u})"));
        }
        let mut resolved = Vec::new();
        for fref in r.filters {
            match fref {
                JsonRouteFilterRef::Fid(id) => {
                    if let Some(def) = resolve_route_filter_token(
                        &id,
                        &filter_map,
                        &skipped_evalpy,
                        &mut warnings,
                    )? {
                        resolved.push(def);
                    }
                }
                JsonRouteFilterRef::Native(def) => resolved.push(def),
                JsonRouteFilterRef::JasminObj(obj) => {
                    if let Some(def) = parse_json_filter(&obj, &mut warnings)? {
                        resolved.push(def);
                    }
                }
            }
        }
        snapshot.mo_routes.push(build_mo_route(
            r.order,
            &r.rtype,
            &conns,
            &weights,
            resolved,
            &mut warnings,
        )?);
    }

    Ok(JasminMigrationReport { snapshot, warnings })
}

// ── Rendering & CLI entrypoints ──────────────────────────────────────────────

/// Writes a sensitive config or snapshot file with owner-only `0o600` permissions on Unix.
fn write_secret_file(path: &Path, contents: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true).mode(0o600);
        let mut file = opts
            .open(path)
            .with_context(|| format!("failed to open '{}' for writing", path.display()))?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("failed to set 0600 permissions on '{}'", path.display()))?;
        file.write_all(contents)
            .with_context(|| format!("failed to write '{}'", path.display()))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, contents)
            .with_context(|| format!("failed to write '{}'", path.display()))?;
        Ok(())
    }
}

/// Renders a migrated [`ConfigSnapshot`] as either TOML (`AppConfig` with `[bootstrap]`) or JSON.
pub fn render_migrated_output(
    report: &JasminMigrationReport,
    format: OutputFormat,
) -> Result<String> {
    match format {
        OutputFormat::Json => {
            let mut out = serde_json::to_string_pretty(&report.snapshot)?;
            out.push('\n');
            Ok(out)
        }
        OutputFormat::Toml => {
            let (bootstrap, toml_warnings) = report.snapshot.to_bootstrap_config();
            let app_cfg = AppConfig {
                schema_version: CURRENT_SCHEMA_VERSION,
                mode: "standalone".to_owned(),
                data_dir: std::path::PathBuf::from("/var/lib/smsg"),
                storage: Default::default(),
                wal: Default::default(),
                dlr: Default::default(),
                engine: Default::default(),
                http: Default::default(),
                smpp_server: Default::default(),
                grpc: Default::default(),
                admin: crate::config::AdminConfig {
                    token: Some("change-me-to-a-strong-random-token".to_owned()),
                    ..Default::default()
                },
                cluster: None,
                security: Default::default(),
                trusted_proxies: Vec::new(),
                compat: Default::default(),
                logging: Default::default(),
                cdr: Default::default(),
                telemetry: Default::default(),
                bootstrap,
                deprecation_warnings: Vec::new(),
            };
            let body = toml::to_string_pretty(&app_cfg)
                .context("failed to serialize migrated config to TOML")?;
            let mut header = String::from(
                "# Generated by `smsg migrate jasmin` — review secrets/admin token before production use.\n\
                 # Legacy MD5 passwords (`md5:...`) are preserved as PasswordHash::LegacyMd5 and auto-upgraded to Argon2id on first login.\n",
            );
            let mut seen_warnings = HashSet::new();
            for w in report.warnings.iter().chain(toml_warnings.iter()) {
                if seen_warnings.insert(w.as_str()) {
                    header.push_str("# WARNING: ");
                    header.push_str(&w.replace('\n', " "));
                    header.push('\n');
                }
            }
            header.push('\n');
            header.push_str(&body);
            Ok(header)
        }
    }
}

/// Executes `smsg migrate jasmin --input <in> --output <out> [--format toml|json]`.
pub fn cmd_migrate_jasmin(
    input: &Path,
    output: &Path,
    format: Option<&str>,
) -> Result<JasminMigrationReport> {
    let raw = std::fs::read(input)
        .with_context(|| format!("failed to read Jasmin export '{}'", input.display()))?;
    let out_fmt = OutputFormat::resolve(format, output)?;
    let mut report = parse_jasmin_export(&raw, Some(input))?;
    if out_fmt == OutputFormat::Toml {
        let (_, toml_warnings) = report.snapshot.to_bootstrap_config();
        report.warnings.extend(toml_warnings);
    }
    let rendered = render_migrated_output(&report, out_fmt)?;

    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    write_secret_file(output, rendered.as_bytes())
        .with_context(|| format!("failed to write migrated output '{}'", output.display()))?;

    let s = &report.snapshot;
    println!(
        "Migrated Jasmin export -> {} ({:?}):\n  groups: {}\n  users: {}\n  smpp_connectors: {}\n  http_connectors: {}\n  filters: {}\n  mt_routes: {}\n  mo_routes: {}\n  warnings: {}",
        output.display(),
        out_fmt,
        s.groups.len(),
        s.users.len(),
        s.smpp_connectors.len(),
        s.http_connectors.len(),
        s.filters.len(),
        s.mt_routes.len(),
        s.mo_routes.len(),
        report.warnings.len(),
    );
    for w in &report.warnings {
        eprintln!("WARNING: {w}");
    }
    Ok(report)
}

// ── ConfigStore open + `config export` / `config apply` ──────────────────────

/// Opens the configured `AnyConfigStore` directly (SQLite for standalone, PostgreSQL+NATS for cluster).
pub async fn open_config_store(app_cfg: &AppConfig) -> Result<Arc<AnyConfigStore>> {
    if app_cfg.mode == "cluster" {
        let cluster_section = app_cfg
            .cluster
            .as_ref()
            .context("mode = \"cluster\" requires [cluster] configuration")?;
        let cluster_cfg = cluster_section.to_store_config();
        let nats_cfg = cluster_section.to_nats_client_config();
        let stores = connect_cluster_stores_with_nats(&cluster_cfg, &nats_cfg)
            .await
            .context("failed to connect to cluster PostgreSQL/NATS config store")?;
        Ok(AnyConfigStore::cluster(stores.config_store))
    } else {
        std::fs::create_dir_all(&app_cfg.data_dir).with_context(|| {
            format!("failed to create data_dir '{}'", app_cfg.data_dir.display())
        })?;
        let sqlite_path = app_cfg.data_dir.join("config.db");
        let pool =
            open_sqlite_pool_with_config(&sqlite_path, &app_cfg.to_standalone_store_config())
                .await
                .with_context(|| {
                    format!("failed to open SQLite store '{}'", sqlite_path.display())
                })?;
        let store = Arc::new(
            StandaloneConfigStore::from_pool(pool)
                .await
                .context("failed to initialize StandaloneConfigStore")?,
        );
        Ok(AnyConfigStore::standalone(store))
    }
}

/// Dumps all gateway entities from `store` into a deterministic [`ConfigSnapshot`].
pub async fn export_snapshot(store: &AnyConfigStore) -> Result<ConfigSnapshot> {
    let groups = store.list_groups().await?;
    let users = store.list_users().await?;
    let smpp_connectors = store.list_smpp_connectors().await?;
    let http_connectors = store.list_http_connectors().await?;

    let filter_recs = store.list_filters().await?;
    let mut filters = Vec::with_capacity(filter_recs.len());
    for rec in filter_recs {
        let filter: FilterDef = serde_json::from_str(&rec.payload_json)
            .with_context(|| format!("invalid filter '{}' JSON in store", rec.fid))?;
        filters.push(NamedFilter {
            fid: rec.fid,
            filter,
        });
    }

    let mt_recs = store.list_mt_routes().await?;
    let mut mt_routes = Vec::with_capacity(mt_recs.len());
    for rec in mt_recs {
        let route: MtRoute = serde_json::from_str(&rec.payload_json)
            .with_context(|| format!("invalid mt_route {} JSON in store", rec.order))?;
        mt_routes.push(route);
    }

    let mo_recs = store.list_mo_routes().await?;
    let mut mo_routes = Vec::with_capacity(mo_recs.len());
    for rec in mo_recs {
        let route: MoRoute = serde_json::from_str(&rec.payload_json)
            .with_context(|| format!("invalid mo_route {} JSON in store", rec.order))?;
        mo_routes.push(route);
    }

    let mt_int_recs = store.list_interceptors(InterceptorDirection::Mt).await?;
    let mut mt_interceptors = Vec::with_capacity(mt_int_recs.len());
    for rec in mt_int_recs {
        let rule: InterceptorRule = serde_json::from_str(&rec.payload_json)
            .with_context(|| format!("invalid mt_interceptor {} JSON in store", rec.order))?;
        mt_interceptors.push(rule);
    }

    let mo_int_recs = store.list_interceptors(InterceptorDirection::Mo).await?;
    let mut mo_interceptors = Vec::with_capacity(mo_int_recs.len());
    for rec in mo_int_recs {
        let rule: InterceptorRule = serde_json::from_str(&rec.payload_json)
            .with_context(|| format!("invalid mo_interceptor {} JSON in store", rec.order))?;
        mo_interceptors.push(rule);
    }

    let mut snap = ConfigSnapshot {
        schema_version: CONFIG_SNAPSHOT_SCHEMA_VERSION,
        groups,
        users,
        smpp_connectors,
        http_connectors,
        filters,
        mt_routes,
        mo_routes,
        mt_interceptors,
        mo_interceptors,
    };
    snap.sort_deterministic();
    Ok(snap)
}

/// Validates and idempotently upserts all entities from `snapshot` into `store`.
/// When `dry_run` is `true`, no rows are written to `store`.
pub async fn apply_snapshot(
    store: &AnyConfigStore,
    snapshot: &ConfigSnapshot,
    dry_run: bool,
) -> Result<ApplySummary> {
    let existing_groups: HashSet<Gid> = store
        .list_groups()
        .await?
        .into_iter()
        .map(|g| g.gid)
        .collect();
    snapshot.validate(&existing_groups)?;

    let existing_users: HashMap<Uid, User> = store
        .list_users()
        .await?
        .into_iter()
        .map(|u| (u.uid.clone(), u))
        .collect();
    let existing_smpp: HashSet<Cid> = store
        .list_smpp_connectors()
        .await?
        .into_iter()
        .map(|c| c.cid)
        .collect();
    let existing_http: HashSet<Cid> = store
        .list_http_connectors()
        .await?
        .into_iter()
        .map(|c| c.cid)
        .collect();
    let existing_filters: HashSet<Fid> = store
        .list_filters()
        .await?
        .into_iter()
        .map(|f| f.fid)
        .collect();
    let existing_mt: HashSet<u32> = store
        .list_mt_routes()
        .await?
        .into_iter()
        .map(|r| r.order)
        .collect();
    let existing_mo: HashSet<u32> = store
        .list_mo_routes()
        .await?
        .into_iter()
        .map(|r| r.order)
        .collect();
    let existing_mt_int: HashSet<u32> = store
        .list_interceptors(InterceptorDirection::Mt)
        .await?
        .into_iter()
        .map(|r| r.order)
        .collect();
    let existing_mo_int: HashSet<u32> = store
        .list_interceptors(InterceptorDirection::Mo)
        .await?
        .into_iter()
        .map(|r| r.order)
        .collect();

    let mut summary = ApplySummary {
        dry_run,
        ..Default::default()
    };

    for g in &snapshot.groups {
        if existing_groups.contains(&g.gid) {
            summary.updated += 1;
        } else {
            summary.created += 1;
        }
        summary.groups_upserted += 1;
        if !dry_run {
            store.upsert_group(g).await?;
        }
    }

    for u in &snapshot.users {
        if existing_users.contains_key(&u.uid) {
            summary.updated += 1;
        } else {
            summary.created += 1;
        }
        summary.users_upserted += 1;
        if !dry_run {
            store.upsert_user(u).await?;
        }
    }

    for c in &snapshot.smpp_connectors {
        if existing_smpp.contains(&c.cid) {
            summary.updated += 1;
        } else {
            summary.created += 1;
        }
        summary.smpp_connectors_upserted += 1;
        if !dry_run {
            store.upsert_smpp_connector(c).await?;
        }
    }

    for h in &snapshot.http_connectors {
        if existing_http.contains(&h.cid) {
            summary.updated += 1;
        } else {
            summary.created += 1;
        }
        summary.http_connectors_upserted += 1;
        if !dry_run {
            store.upsert_http_connector(h).await?;
        }
    }

    for f in &snapshot.filters {
        if existing_filters.contains(&f.fid) {
            summary.updated += 1;
        } else {
            summary.created += 1;
        }
        summary.filters_upserted += 1;
        if !dry_run {
            store
                .upsert_filter(&FilterRecord {
                    fid: f.fid.clone(),
                    kind: CompactString::new("filter"),
                    payload_json: serde_json::to_string(&f.filter)?,
                })
                .await?;
        }
    }

    for r in &snapshot.mt_routes {
        if existing_mt.contains(&r.order) {
            summary.updated += 1;
        } else {
            summary.created += 1;
        }
        summary.mt_routes_upserted += 1;
        if !dry_run {
            store
                .upsert_mt_route(&MtRouteRecord {
                    order: r.order,
                    kind: CompactString::new("mt_route"),
                    payload_json: serde_json::to_string(r)?,
                })
                .await?;
        }
    }

    for r in &snapshot.mo_routes {
        if existing_mo.contains(&r.order) {
            summary.updated += 1;
        } else {
            summary.created += 1;
        }
        summary.mo_routes_upserted += 1;
        if !dry_run {
            store
                .upsert_mo_route(&MoRouteRecord {
                    order: r.order,
                    kind: CompactString::new("mo_route"),
                    payload_json: serde_json::to_string(r)?,
                })
                .await?;
        }
    }

    for r in &snapshot.mt_interceptors {
        if existing_mt_int.contains(&r.order) {
            summary.updated += 1;
        } else {
            summary.created += 1;
        }
        summary.mt_interceptors_upserted += 1;
        if !dry_run {
            store
                .upsert_interceptor(&InterceptorRecord {
                    order: r.order,
                    direction: InterceptorDirection::Mt,
                    kind: CompactString::new("webhook"),
                    payload_json: serde_json::to_string(r)?,
                })
                .await?;
        }
    }

    for r in &snapshot.mo_interceptors {
        if existing_mo_int.contains(&r.order) {
            summary.updated += 1;
        } else {
            summary.created += 1;
        }
        summary.mo_interceptors_upserted += 1;
        if !dry_run {
            store
                .upsert_interceptor(&InterceptorRecord {
                    order: r.order,
                    direction: InterceptorDirection::Mo,
                    kind: CompactString::new("webhook"),
                    payload_json: serde_json::to_string(r)?,
                })
                .await?;
        }
    }

    Ok(summary)
}

/// Executes `smsg config export -c <config.toml> -o <snapshot.json>`.
pub async fn cmd_config_export(config_path: &Path, output_path: &Path) -> Result<()> {
    let app_cfg = AppConfig::load(config_path)?;
    let store = open_config_store(&app_cfg).await?;
    let snapshot = export_snapshot(&store).await?;
    let mut json = serde_json::to_string_pretty(&snapshot)?;
    json.push('\n');

    if output_path == Path::new("-") {
        print!("{json}");
    } else {
        if let Some(parent) = output_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        write_secret_file(output_path, json.as_bytes())
            .with_context(|| format!("failed to write snapshot '{}'", output_path.display()))?;
        println!(
            "Exported {} groups, {} users, {} smpp_connectors, {} http_connectors, {} filters, {} mt_routes, {} mo_routes, {} mt_interceptors, {} mo_interceptors -> {}",
            snapshot.groups.len(),
            snapshot.users.len(),
            snapshot.smpp_connectors.len(),
            snapshot.http_connectors.len(),
            snapshot.filters.len(),
            snapshot.mt_routes.len(),
            snapshot.mo_routes.len(),
            snapshot.mt_interceptors.len(),
            snapshot.mo_interceptors.len(),
            output_path.display()
        );
    }
    Ok(())
}

/// Executes `smsg config apply -c <config.toml> -f <snapshot.json> [--dry-run]`.
pub async fn cmd_config_apply(config_path: &Path, file_path: &Path, dry_run: bool) -> Result<()> {
    let app_cfg = AppConfig::load(config_path)?;
    let raw = std::fs::read_to_string(file_path)
        .with_context(|| format!("failed to read snapshot '{}'", file_path.display()))?;
    let snapshot: ConfigSnapshot = serde_json::from_str(&raw)
        .with_context(|| format!("failed to parse snapshot JSON '{}'", file_path.display()))?;

    let store = open_config_store(&app_cfg).await?;
    let summary = apply_snapshot(&store, &snapshot, dry_run).await?;
    let verb = if dry_run {
        "DRY-RUN (no changes written)"
    } else {
        "APPLIED"
    };
    println!(
        "{verb}: {} created, {} updated (groups={}, users={}, smpp={}, http={}, filters={}, mt_routes={}, mo_routes={}, mt_interceptors={}, mo_interceptors={})",
        summary.created,
        summary.updated,
        summary.groups_upserted,
        summary.users_upserted,
        summary.smpp_connectors_upserted,
        summary.http_connectors_upserted,
        summary.filters_upserted,
        summary.mt_routes_upserted,
        summary.mo_routes_upserted,
        summary.mt_interceptors_upserted,
        summary.mo_interceptors_upserted,
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use smsg_store::open_sqlite_pool;

    #[test]
    fn rejects_binary_pickle_protocols_2_through_5() {
        for proto in 2u8..=5u8 {
            let payload = vec![0x80, proto, 0x7d, 0x71, 0x00, 0x2e];
            let err = parse_jasmin_export(&payload, Some(Path::new("users.jasmin")))
                .expect_err("pickle must be rejected");
            let msg = err.to_string();
            assert!(
                msg.contains("SECURITY REFUSAL") && msg.contains("pickle"),
                "expected clear security refusal for proto {proto}, got: {msg}"
            );
            assert!(
                msg.contains("group -l") && msg.contains("mtrouter -l"),
                "expected jcli export commands in error message, got: {msg}"
            );
        }

        // Also reject raw non-UTF-8 binary and protocol-0 ASCII pickle streams.
        let non_utf8 = vec![0xff, 0xfe, 0x00, 0x01];
        assert!(parse_jasmin_export(&non_utf8, Some(Path::new("store.pkl"))).is_err());

        let ascii_pickle = b"cjasmin.routing.jasminApi\nGroup\np0\n(dp1\n.";
        let err = parse_jasmin_export(ascii_pickle, Some(Path::new("groups.jasmin")))
            .expect_err("ASCII pickle must be rejected");
        assert!(err.to_string().contains("SECURITY REFUSAL"));
    }

    #[test]
    fn parses_full_jcli_dump_with_all_10_filters_evalpy_warning_and_md5() {
        // MD5("password") = 5f4dcc3b5aa765d61d8327deb882cf99
        let jcli_dump = r#"
jcli : group -l
#Group id
#default
#!suspended
Total Groups: 2

jcli : user -l
#User id          Group id         Username         Balance MT SMS Throughput
#u1               default          alice            100.0   500    25.0/50.0
#!u2              suspended        bob              ND      ND     ND/ND
Total Users: 2

jcli : user -s u1
uid u1
gid default
username alice
password 5f4dcc3b5aa765d61d8327deb882cf99
mt_messaging_cred authorization http_send True
mt_messaging_cred authorization http_bulk True
mt_messaging_cred valuefilter dst_addr ^628\d+$
mt_messaging_cred defaultvalue src_addr MYBRAND
mt_messaging_cred quota balance 100.0
mt_messaging_cred quota sms_count 500
mt_messaging_cred quota early_percent 25
mt_messaging_cred quota http_throughput 25.0
mt_messaging_cred quota smpps_throughput 50.0
smpps_cred authorization bind True
smpps_cred quota max_bindings 4

jcli : user -s u2
uid u2
gid suspended
username bob
password md5:098f6bcd4621d373cade4e832627b4f6

jcli : smppccm -l
#Connector id                        Service Session          Starts Stops
#carrier_a                           started BOUND_TRX        1      0
#carrier_b                           stopped None             0      1
Total connectors: 2

jcli : smppccm -s carrier_a
cid carrier_a
host 10.0.1.5
port 2776
username smpp_a
password secret_a
bind transceiver
submit_throughput 150.0
dlr_msgid 1

jcli : smppccm -s carrier_b
cid carrier_b
host 10.0.1.6
port 2777
username smpp_b
password secret_b
bind transmitter
submit_throughput 50.0

jcli : httpccm -l
#Connector id                        Type                   Method URL
#http_mo_1                           HttpConnector          POST   https://hooks.example.com/mo
#http_mo_2                           HttpConnector          GET    https://backup.example.com/mo
Total connectors: 2

jcli : filter -l
#Filter id        Type                   Routes Description
#f_trans          TransparentFilter      MO MT  <T>
#f_conn           ConnectorFilter        MO     <C (cid=carrier_a)>
#f_user           UserFilter             MT     <U (uid=u1)>
#f_grp            GroupFilter            MT     <G (gid=default)>
#f_src            SourceAddrFilter       MO MT  <SA (src_addr=^BANK)>
#f_dst            DestinationAddrFilter  MO MT  <DA (dst_addr=^628)>
#f_msg            ShortMessageFilter     MO MT  <SM (msg=^OTP)>
#f_date           DateIntervalFilter     MO MT  <DI (2026-01-01,2026-12-31)>
#f_time           TimeIntervalFilter     MO MT  <TI (08:00:00,18:30:00)>
#f_tag            TagFilter              MO MT  <TG (tag=vip)>
#f_eval           EvalPyFilter           MO MT  <Ev (/etc/jasmin/scripts/custom.py)>
Total Filters: 11

jcli : mtrouter -l
#Order Type                    Rate       Connector ID(s)                        Filter(s)
#100   StaticMTRoute           0.01500    smppc(carrier_a)                       <DA (dst_addr=^628)>, <U (uid=u1)>
#50    FailoverMTRoute         0.02000    smppc(carrier_a), smppc(carrier_b)     <TG (tag=vip)>
#20    RandomRoundrobinMTRoute 0.01000    smppc(carrier_a), smppc(carrier_b)     <DI (2026-01-01,2026-12-31)>
#0     DefaultRoute            0.05000    smppc(carrier_a)
Total MT Routes: 4

jcli : morouter -l
#Order Type                    Connector ID(s)                                  Filter(s)
#100   StaticMORoute           http(http_mo_1)                                  <C (cid=carrier_a)>
#50    StaticMORoute           smpps(alice)                                     <SA (src_addr=^628)>
#20    FailoverMORoute         http(http_mo_1), http(http_mo_2)                 <C (cid=carrier_b)>
#0     DefaultRoute            http(http_mo_1)
Total MO Routes: 4
"#;

        let report =
            parse_jasmin_export(jcli_dump.as_bytes(), Some(Path::new("dump.txt"))).unwrap();
        let snap = &report.snapshot;

        // Groups
        assert_eq!(snap.groups.len(), 2);
        assert!(
            snap.groups
                .iter()
                .any(|g| g.gid.as_str() == "default" && g.enabled)
        );
        assert!(
            snap.groups
                .iter()
                .any(|g| g.gid.as_str() == "suspended" && !g.enabled)
        );

        // Users & LegacyMd5 preservation
        assert_eq!(snap.users.len(), 2);
        let alice = snap.users.iter().find(|u| u.uid.as_str() == "u1").unwrap();
        assert!(alice.enabled);
        assert!(alice.password.is_legacy_md5());
        assert!(alice.password.verify("password"));
        assert!(!alice.password.verify("wrong"));
        assert!(alice.mt.authorizations.http_bulk);
        assert_eq!(alice.mt.value_filters.destination_address, r"^628\d+$");
        assert_eq!(alice.mt.defaults.source_address.as_deref(), Some("MYBRAND"));
        assert_eq!(
            alice.mt.quotas.balance,
            Some(Money::from_f64_rounded(100.0))
        );
        assert_eq!(alice.mt.quotas.early_decrement_percent, Some(25));
        assert_eq!(alice.mt.quotas.submit_sm_count, Some(500));
        assert_eq!(alice.mt.quotas.http_throughput, Some(25.0));
        assert_eq!(alice.mt.quotas.smpps_throughput, Some(50.0));
        assert_eq!(alice.smpps.max_bindings, Some(4));

        let bob = snap.users.iter().find(|u| u.uid.as_str() == "u2").unwrap();
        assert!(!bob.enabled);
        assert!(bob.password.is_legacy_md5());
        assert!(bob.password.verify("test"));

        // Connectors
        assert_eq!(snap.smpp_connectors.len(), 2);
        let ca = snap
            .smpp_connectors
            .iter()
            .find(|c| c.cid.as_str() == "carrier_a")
            .unwrap();
        assert_eq!(ca.host, "10.0.1.5");
        assert_eq!(ca.port, 2776);
        assert_eq!(ca.dlr_msgid_base, DlrMsgIdBase::RespHexDlrDec);
        assert!(ca.enabled);

        let cb = snap
            .smpp_connectors
            .iter()
            .find(|c| c.cid.as_str() == "carrier_b")
            .unwrap();
        assert_eq!(cb.bind_mode, BindMode::Transmitter);
        assert!(!cb.enabled);

        assert_eq!(snap.http_connectors.len(), 2);
        assert_eq!(snap.http_connectors[0].method, HttpMethod::Post);
        assert_eq!(snap.http_connectors[1].method, HttpMethod::Get);

        // All 10 standard filters parsed; EvalPyFilter skipped with explicit warning.
        assert_eq!(snap.filters.len(), 10);
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("EvalPyFilter") && w.contains("TagFilter")),
            "expected EvalPyFilter warning, got: {:?}",
            report.warnings
        );
        let by_fid: HashMap<_, _> = snap
            .filters
            .iter()
            .map(|f| (f.fid.as_str(), &f.filter))
            .collect();
        assert_eq!(by_fid["f_trans"], &FilterDef::Transparent);
        assert_eq!(
            by_fid["f_conn"],
            &FilterDef::Connector(Cid::new("carrier_a").unwrap())
        );
        assert_eq!(by_fid["f_user"], &FilterDef::User(Uid::new("u1").unwrap()));
        assert_eq!(
            by_fid["f_grp"],
            &FilterDef::Group(Gid::new("default").unwrap())
        );
        assert_eq!(by_fid["f_src"], &FilterDef::SourceAddr("^BANK".to_owned()));
        assert_eq!(
            by_fid["f_dst"],
            &FilterDef::DestinationAddr("^628".to_owned())
        );
        assert_eq!(by_fid["f_msg"], &FilterDef::ShortMessage("^OTP".to_owned()));
        assert_eq!(
            by_fid["f_date"],
            &FilterDef::DateInterval {
                start: NaiveDate::from_ymd_opt(2026, 1, 1).unwrap(),
                end: NaiveDate::from_ymd_opt(2026, 12, 31).unwrap(),
            }
        );
        assert_eq!(
            by_fid["f_time"],
            &FilterDef::TimeInterval {
                start: NaiveTime::from_hms_opt(8, 0, 0).unwrap(),
                end: NaiveTime::from_hms_opt(18, 30, 0).unwrap(),
            }
        );
        assert_eq!(by_fid["f_tag"], &FilterDef::Tag(CompactString::new("vip")));

        // MT & MO routes
        assert_eq!(snap.mt_routes.len(), 4);
        assert_eq!(snap.mo_routes.len(), 4);
        assert!(matches!(snap.mt_routes[0].kind, MtRouteKind::Default(_)));
        assert!(matches!(
            snap.mt_routes[1].kind,
            MtRouteKind::RandomRoundrobin(_)
        ));
        assert!(matches!(snap.mt_routes[2].kind, MtRouteKind::Failover(_)));
        assert!(matches!(snap.mt_routes[3].kind, MtRouteKind::Static(_)));
        assert!(matches!(snap.mo_routes[0].kind, MoRouteKind::Default(_)));
        assert!(matches!(snap.mo_routes[1].kind, MoRouteKind::Failover(_)));

        // Verify TOML rendering parses back cleanly as a valid AppConfig!
        let toml_text = render_migrated_output(&report, OutputFormat::Toml).unwrap();
        assert!(toml_text.contains("md5:5f4dcc3b5aa765d61d8327deb882cf99"));
        let parsed_cfg: AppConfig = toml::from_str(&toml_text).expect("emitted TOML must parse");
        assert_eq!(parsed_cfg.bootstrap.groups.len(), 2);
        assert_eq!(parsed_cfg.bootstrap.users.len(), 2);
        assert_eq!(parsed_cfg.bootstrap.filters.len(), 10);
        assert_eq!(parsed_cfg.bootstrap.mt_routes.len(), 4);
        assert_eq!(parsed_cfg.bootstrap.mo_routes.len(), 4);
    }

    #[test]
    fn parses_structured_jasmin_json_export() {
        let json_export = serde_json::json!({
            "groups": [{ "gid": "enterprise", "enabled": true }],
            "users": [{
                "uid": "u_ent",
                "gid": "enterprise",
                "username": "ent_api",
                "password_md5": "5f4dcc3b5aa765d61d8327deb882cf99",
                "balance": 250.5,
                "early_percent": 100,
                "http_throughput": 500.0
            }],
            "smpp_connectors": [{
                "cid": "tier1_smsc",
                "host": "smsc.carrier.net",
                "port": 2775,
                "binds": 4,
                "username": "gw",
                "password": "pw",
                "bind": "transceiver",
                "submit_throughput": 1000.0
            }],
            "http_connectors": [{
                "cid": "webhook_mo",
                "url": "https://api.example.com/sms/mo",
                "method": "POST"
            }],
            "filters": [
                { "fid": "f_id", "type": "DestinationAddrFilter", "dst_addr": "^62" },
                { "fid": "f_tag", "type": "TagFilter", "tag": "otp" },
                { "fid": "f_py", "type": "EvalPyFilter", "pyCode": "/srv/jasmin/otp.py" }
            ],
            "mt_routes": [
                { "order": 10, "type": "StaticMTRoute", "rate": 0.02, "cid": "tier1_smsc", "filters": ["f_id", "f_tag", "f_py"] },
                { "order": 0, "type": "DefaultRoute", "rate": 0.05, "cid": "tier1_smsc" }
            ],
            "mo_routes": [
                { "order": 0, "type": "DefaultRoute", "http_cid": "webhook_mo" }
            ]
        });

        let raw = serde_json::to_vec(&json_export).unwrap();
        let report = parse_jasmin_export(&raw, Some(Path::new("jasmin.json"))).unwrap();
        assert_eq!(report.snapshot.groups.len(), 1);
        assert_eq!(report.snapshot.users.len(), 1);
        assert!(report.snapshot.users[0].password.is_legacy_md5());
        assert!(report.snapshot.users[0].password.verify("password"));
        assert_eq!(report.snapshot.filters.len(), 2);
        assert_eq!(report.snapshot.mt_routes.len(), 2);
        assert_eq!(report.snapshot.mt_routes[1].filters.len(), 2);
        assert_eq!(report.snapshot.mo_routes.len(), 1);
        assert!(
            report.warnings.len() >= 2,
            "expected warnings for EvalPyFilter definition and route reference"
        );
    }

    #[tokio::test]
    async fn config_export_and_apply_roundtrip_on_sqlite() {
        let dir1 = tempfile::tempdir().unwrap();
        let pool1 = open_sqlite_pool(&dir1.path().join("config.db"))
            .await
            .unwrap();
        let store1 = AnyConfigStore::standalone(Arc::new(
            StandaloneConfigStore::from_pool(pool1).await.unwrap(),
        ));

        // Seed all 9 entity types into store1.
        let group = Group {
            gid: Gid::new("grp1").unwrap(),
            enabled: true,
        };
        store1.upsert_group(&group).await.unwrap();

        let mut user = User::new(
            Uid::new("u1").unwrap(),
            group.gid.clone(),
            "alice",
            PasswordHash::from_legacy_md5_plain("s3cr3t"),
        );
        user.mt.quotas.balance = Some(Money::from_f64_rounded(42.5));
        store1.upsert_user(&user).await.unwrap();

        let smpp = SmppClientConfig::new(Cid::new("smsc_main").unwrap(), "10.0.0.5", 2776);
        store1.upsert_smpp_connector(&smpp).await.unwrap();

        let http = HttpConnector {
            cid: Cid::new("http_main").unwrap(),
            base_url: "https://example.com/mo".to_owned(),
            method: HttpMethod::Post,
        };
        store1.upsert_http_connector(&http).await.unwrap();

        let filter_def = FilterDef::Tag(CompactString::new("vip"));
        store1
            .upsert_filter(&FilterRecord {
                fid: Fid::new("f_vip").unwrap(),
                kind: CompactString::new("filter"),
                payload_json: serde_json::to_string(&filter_def).unwrap(),
            })
            .await
            .unwrap();

        let mt_route = MtRoute {
            order: 0,
            filters: vec![],
            kind: MtRouteKind::Default(smpp.cid.clone()),
            rate: Money::from_f64_rounded(0.01),
        };
        store1
            .upsert_mt_route(&MtRouteRecord {
                order: 0,
                kind: CompactString::new("mt_route"),
                payload_json: serde_json::to_string(&mt_route).unwrap(),
            })
            .await
            .unwrap();

        let mo_route = MoRoute {
            order: 0,
            filters: vec![],
            kind: MoRouteKind::Default(MoConnectorRef::Http(http.cid.clone())),
        };
        store1
            .upsert_mo_route(&MoRouteRecord {
                order: 0,
                kind: CompactString::new("mo_route"),
                payload_json: serde_json::to_string(&mo_route).unwrap(),
            })
            .await
            .unwrap();

        let mt_int = InterceptorRule {
            order: 10,
            filters: vec![filter_def.clone()],
            url: "https://hook.example.com/mt".to_owned(),
            timeout_ms: 500,
            fail_open: false,
        };
        store1
            .upsert_interceptor(&InterceptorRecord {
                order: 10,
                direction: InterceptorDirection::Mt,
                kind: CompactString::new("webhook"),
                payload_json: serde_json::to_string(&mt_int).unwrap(),
            })
            .await
            .unwrap();

        let mo_int = InterceptorRule {
            order: 10,
            filters: vec![],
            url: "https://hook.example.com/mo".to_owned(),
            timeout_ms: 500,
            fail_open: true,
        };
        store1
            .upsert_interceptor(&InterceptorRecord {
                order: 10,
                direction: InterceptorDirection::Mo,
                kind: CompactString::new("webhook"),
                payload_json: serde_json::to_string(&mo_int).unwrap(),
            })
            .await
            .unwrap();

        // 1. Export from store1 -> JSON -> deserialize.
        let exported = export_snapshot(&store1).await.unwrap();
        let json = serde_json::to_string_pretty(&exported).unwrap();
        let decoded: ConfigSnapshot = serde_json::from_str(&json).unwrap();
        assert_eq!(exported, decoded);

        // 2. Apply to a fresh SQLite store2: first `--dry-run` (must write 0 rows).
        let dir2 = tempfile::tempdir().unwrap();
        let pool2 = open_sqlite_pool(&dir2.path().join("config.db"))
            .await
            .unwrap();
        let store2 = AnyConfigStore::standalone(Arc::new(
            StandaloneConfigStore::from_pool(pool2).await.unwrap(),
        ));

        let dry = apply_snapshot(&store2, &decoded, true).await.unwrap();
        assert!(dry.dry_run);
        assert_eq!(dry.created, 9);
        assert_eq!(dry.updated, 0);
        assert!(store2.list_groups().await.unwrap().is_empty());

        // 3. Apply for real, then re-apply idempotently.
        let applied = apply_snapshot(&store2, &decoded, false).await.unwrap();
        assert!(!applied.dry_run);
        assert_eq!(applied.created, 9);
        assert_eq!(applied.updated, 0);

        let reapplied = apply_snapshot(&store2, &decoded, false).await.unwrap();
        assert_eq!(reapplied.created, 0);
        assert_eq!(reapplied.updated, 9);

        // 4. Export from store2 and verify exact byte-for-byte equality with store1!
        let re_exported = export_snapshot(&store2).await.unwrap();
        assert_eq!(exported, re_exported);
        assert!(re_exported.users[0].password.is_legacy_md5());
        assert!(re_exported.users[0].password.verify("s3cr3t"));
    }

    #[test]
    fn migrate_jasmin_distributed_mt_route_table_kv_json_and_toml_roundtrip() {
        // 1. jcli table dump with inline [weight%] notation from smsgw/jasmin fork
        let jcli_table = r#"
#Order Type                    Rate       Connector ID(s)                                 Filter(s)
#30    DistributedMTRoute      0.01500    smppc(carrier_a[70%]), smppc(carrier_b[30%])    <DA (dst_addr=^628)>
#0     DefaultRoute            0.02000    smppc(carrier_a)
Total MT Routes: 2
"#;
        let report = parse_jasmin_export(jcli_table.as_bytes(), None).expect("parse jcli table");
        assert!(
            report.warnings.is_empty(),
            "warnings: {:?}",
            report.warnings
        );
        assert_eq!(report.snapshot.mt_routes.len(), 2);
        let weighted = report
            .snapshot
            .mt_routes
            .iter()
            .find(|r| r.order == 30)
            .expect("order 30 weighted route");
        assert_eq!(
            weighted.kind,
            MtRouteKind::Weighted(vec![
                WeightedTarget::new(Cid::new("carrier_a").unwrap(), 70),
                WeightedTarget::new(Cid::new("carrier_b").unwrap(), 30),
            ])
        );

        // Render to TOML and parse back via AppConfig!
        let toml_out = render_migrated_output(&report, OutputFormat::Toml).expect("render toml");
        let parsed_cfg: AppConfig = toml::from_str(&toml_out).expect("parse rendered toml");
        let toml_weighted = parsed_cfg
            .bootstrap
            .mt_routes
            .iter()
            .find(|r| r.order == 30)
            .expect("toml order 30");
        assert_eq!(toml_weighted.kind, "weighted");
        assert_eq!(toml_weighted.targets.len(), 2);
        assert_eq!(toml_weighted.targets[0].cid, "carrier_a");
        assert_eq!(toml_weighted.targets[0].weight, 70);
        assert_eq!(toml_weighted.targets[1].cid, "carrier_b");
        assert_eq!(toml_weighted.targets[1].weight, 30);

        // 2. jcli KV dump (`weights 70;30`)
        let jcli_kv = r#"
type DistributedMTRoute
order 40
rate 0.01
connectors smppc(carrier_a);smppc(carrier_b)
weights 70;30
"#;
        let kv_report = parse_jasmin_export(jcli_kv.as_bytes(), None).expect("parse jcli kv");
        assert_eq!(kv_report.snapshot.mt_routes.len(), 1);
        assert_eq!(
            kv_report.snapshot.mt_routes[0].kind,
            MtRouteKind::Weighted(vec![
                WeightedTarget::new(Cid::new("carrier_a").unwrap(), 70),
                WeightedTarget::new(Cid::new("carrier_b").unwrap(), 30),
            ])
        );

        // 3. Jasmin JSON export (both parallel `weights` and structured `targets`)
        let json_export = r#"{
            "mt_routes": [
                {
                    "order": 50,
                    "type": "DistributedMTRoute",
                    "rate": 0.01,
                    "connectors": ["carrier_a", "carrier_b"],
                    "weights": [80, 20]
                }
            ],
            "mo_routes": [
                {
                    "order": 10,
                    "type": "WeightedMORoute",
                    "targets": [
                        { "http_cid": "hook_v1", "weight": 90 },
                        { "smpps_user": "esme1", "weight": 10 }
                    ]
                }
            ]
        }"#;
        let json_report =
            parse_jasmin_export(json_export.as_bytes(), None).expect("parse json export");
        assert_eq!(
            json_report.snapshot.mt_routes[0].kind,
            MtRouteKind::Weighted(vec![
                WeightedTarget::new(Cid::new("carrier_a").unwrap(), 80),
                WeightedTarget::new(Cid::new("carrier_b").unwrap(), 20),
            ])
        );
        assert_eq!(
            json_report.snapshot.mo_routes[0].kind,
            MoRouteKind::Weighted(vec![
                WeightedTarget::new(MoConnectorRef::Http(Cid::new("hook_v1").unwrap()), 90),
                WeightedTarget::new(MoConnectorRef::Smpps("esme1".into()), 10),
            ])
        );
    }

    #[test]
    fn migrate_jasmin_preserves_all_smpp_fields_and_warns_on_jasmin_only_keys() {
        let jcli_dump = r#"
jcli : smppccm -s full_carrier
cid full_carrier
host 10.20.30.40
port 2779
username carrier_u
password carrier_p
bind transceiver
systype VMA
addr_range ^628
bind_ton 1
bind_npi 1
src_addr ACME
src_ton ALPHANUMERIC
src_npi UNKNOWN
dst_ton INTERNATIONAL
dst_npi ISDN
service_type CMT
esm_class STORE_AND_FORWARD
proto_id 12
priority 2
validity 000001000000000R
ripf 1
def_msg_id 3
coding UCS2
bind_to 45
elink_interval 25
trx_to 600
res_to 90
pdu_red_to 15
con_loss_retry yes
con_loss_delay 12
con_fail_retry no
con_fail_delay 30
requeue_delay 45
dlr_expiry 43200
dlr_msgid 2
logprivacy no
ssl yes
logfile /var/log/jasmin/full_carrier.log
logrotate midnight
"#;
        let report = parse_jasmin_export(jcli_dump.as_bytes(), None).expect("parse jcli smppccm");
        assert_eq!(report.snapshot.smpp_connectors.len(), 1);
        let c = &report.snapshot.smpp_connectors[0];
        assert_eq!(c.cid.as_str(), "full_carrier");
        assert_eq!(c.host, "10.20.30.40");
        assert_eq!(c.port, 2779);
        assert_eq!(c.system_type.as_str(), "VMA");
        assert_eq!(c.addr_range.as_deref(), Some("^628"));
        assert_eq!(c.bind_ton, 1);
        assert_eq!(c.bind_npi, 1);
        assert_eq!(c.source_addr.as_deref(), Some("ACME"));
        assert_eq!(c.source_addr_ton, 5);
        assert_eq!(c.source_addr_npi, 0);
        assert_eq!(c.dest_addr_ton, 1);
        assert_eq!(c.dest_addr_npi, 1);
        assert_eq!(c.service_type.as_str(), "CMT");
        assert_eq!(c.esm_class, 0x03);
        assert_eq!(c.protocol_id, 12);
        assert_eq!(c.priority_flag, 2);
        assert_eq!(c.validity_period.as_deref(), Some("000001000000000R"));
        assert_eq!(c.replace_if_present_flag, 1);
        assert_eq!(c.sm_default_msg_id, 3);
        assert_eq!(c.data_coding, 8);
        assert_eq!(c.bind_timeout_secs, 45);
        assert_eq!(c.enquire_link_interval_secs, 25);
        assert_eq!(c.inactivity_timeout_secs, 600);
        assert_eq!(c.response_timeout_secs, 90);
        assert_eq!(c.pdu_read_timeout_secs, 15);
        assert!(c.reconnect_on_loss);
        assert_eq!(c.reconnect_on_loss_delay_secs, 12);
        assert!(!c.reconnect_on_failure);
        assert_eq!(c.reconnect_on_failure_delay_secs, 30);
        assert_eq!(c.requeue_delay_secs, 45);
        assert_eq!(c.dlr_expiry_secs, 43_200);
        assert_eq!(c.dlr_msgid_base, DlrMsgIdBase::RespDecDlrHex);
        assert!(!c.log_privacy);
        assert!(c.tls.enabled);
        assert!(
            report.warnings.iter().any(|w| w.contains("logfile")),
            "expected warning for Jasmin-only logfile, got: {:?}",
            report.warnings
        );
        assert!(
            report.warnings.iter().any(|w| w.contains("logrotate")),
            "expected warning for Jasmin-only logrotate, got: {:?}",
            report.warnings
        );

        // Same fields via structured JSON export (including custom_tlvs and Jasmin-only key warning).
        let json_export = serde_json::json!({
            "smpp_connectors": [{
                "cid": "json_carrier",
                "host": "smsc.example.net",
                "port": 2776,
                "systype": "SMPP",
                "addr_range": "^1",
                "bind_ton": "INTERNATIONAL",
                "bind_npi": "ISDN",
                "src_addr": "BANK",
                "src_ton": 5,
                "src_npi": 0,
                "dst_ton": 1,
                "dst_npi": 1,
                "service_type": "OTP",
                "esm_class": 2,
                "proto_id": 7,
                "priority": 3,
                "validity": "000000020000000R",
                "ripf": 1,
                "def_msg_id": 4,
                "coding": 8,
                "bind_to": 40,
                "elink_interval": 20,
                "trx_to": 400,
                "res_to": 80,
                "pdu_red_to": 12,
                "con_loss_retry": "no",
                "con_loss_delay": 15,
                "con_fail_retry": true,
                "con_fail_delay": 25,
                "requeue_delay": 60,
                "dlr_expiry": 3600,
                "logprivacy": false,
                "custom_tlvs": [{
                    "tag": 5121,
                    "value_type": "OctetString",
                    "max_length": 32,
                    "required": false
                }],
                "loglevel": 20
            }]
        });
        let jreport = parse_jasmin_export(
            serde_json::to_vec(&json_export).unwrap().as_slice(),
            Some(Path::new("export.json")),
        )
        .expect("parse json smpp");
        let jc = &jreport.snapshot.smpp_connectors[0];
        assert_eq!(jc.system_type.as_str(), "SMPP");
        assert_eq!(jc.bind_ton, 1);
        assert_eq!(jc.bind_npi, 1);
        assert_eq!(jc.source_addr.as_deref(), Some("BANK"));
        assert_eq!(jc.source_addr_ton, 5);
        assert_eq!(jc.esm_class, 2);
        assert_eq!(jc.protocol_id, 7);
        assert_eq!(jc.priority_flag, 3);
        assert_eq!(jc.validity_period.as_deref(), Some("000000020000000R"));
        assert_eq!(jc.replace_if_present_flag, 1);
        assert_eq!(jc.sm_default_msg_id, 4);
        assert_eq!(jc.data_coding, 8);
        assert_eq!(jc.inactivity_timeout_secs, 400);
        assert_eq!(jc.pdu_read_timeout_secs, 12);
        assert!(!jc.reconnect_on_loss);
        assert_eq!(jc.reconnect_on_loss_delay_secs, 15);
        assert!(jc.reconnect_on_failure);
        assert_eq!(jc.reconnect_on_failure_delay_secs, 25);
        assert!(!jc.log_privacy);
        assert_eq!(jc.custom_tlvs.len(), 1);
        assert_eq!(jc.custom_tlvs[0].tag, 0x1401);
        assert!(
            jreport.warnings.iter().any(|w| w.contains("loglevel")),
            "expected Jasmin-only warning for loglevel, got: {:?}",
            jreport.warnings
        );
    }

    #[test]
    fn to_bootstrap_config_warns_about_omitted_fields_and_missing_password_notes_jcli_hides_passwords()
     {
        let dump = r#"
jcli : group -l
#Group id
#default
Total Groups: 1

jcli : user -s u_restricted
uid u_restricted
gid default
username restricted
mt_messaging_cred authorization http_bulk True
mt_messaging_cred valuefilter dst_addr ^628
mt_messaging_cred defaultvalue src_addr BRAND
smpps_cred authorization bind False
smpps_cred ip_allowlist 10.0.0.0/8

jcli : smppccm -s c_custom
cid c_custom
host 10.0.0.5
port 2775
src_ton 5
bind_to 45
"#;
        let report = parse_jasmin_export(dump.as_bytes(), None).expect("parse dump");

        // Missing password warning must accurately note that jcli hides passwords.
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("hides passwords") && !w.contains("use `user -s")),
            "expected accurate jcli password warning, got: {:?}",
            report.warnings
        );

        let (_, toml_warnings) = report.snapshot.to_bootstrap_config();
        assert!(
            toml_warnings.iter().any(|w| w.contains("u_restricted")
                && w.contains("mt.authorizations")
                && w.contains("mt.value_filters")
                && w.contains("mt.defaults")
                && w.contains("smpps.bind")
                && w.contains("smpps.ip_allowlist")
                && w.contains("--format json")),
            "expected user omission warning pointing to --format json, got: {:?}",
            toml_warnings
        );
        assert!(
            toml_warnings.iter().any(|w| w.contains("c_custom")
                && w.contains("TON/NPI")
                && w.contains("timers/reconnect")
                && w.contains("--format json")),
            "expected connector omission warning pointing to --format json, got: {:?}",
            toml_warnings
        );

        let rendered_toml = render_migrated_output(&report, OutputFormat::Toml).unwrap();
        assert!(rendered_toml.contains("# WARNING:"));
        assert!(rendered_toml.contains("--format json"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn exported_config_and_migrated_files_have_0600_permissions() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();

        // 1. `cmd_migrate_jasmin` writes output with mode 0o600.
        let dump_in = dir.path().join("jasmin.txt");
        std::fs::write(&dump_in, "#Group id\n#default\nTotal Groups: 1\n").unwrap();
        let migrated_out = dir.path().join("migrated.json");
        cmd_migrate_jasmin(&dump_in, &migrated_out, Some("json")).expect("migrate jasmin");
        let mode = std::fs::metadata(&migrated_out)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "migrated output must have 0600 permissions");

        // 2. `cmd_config_export` writes output with mode 0o600.
        let data_dir = dir.path().join("data");
        let cfg_path = dir.path().join("smsg.toml");
        std::fs::write(
            &cfg_path,
            format!(
                "mode = \"standalone\"\ndata_dir = {:?}\n[admin]\ninsecure_dev_admin = true\n",
                data_dir
            ),
        )
        .unwrap();
        let export_out = dir.path().join("snapshot.json");
        cmd_config_export(&cfg_path, &export_out)
            .await
            .expect("config export");
        let export_mode = std::fs::metadata(&export_out).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            export_mode, 0o600,
            "exported snapshot must have 0600 permissions"
        );
    }
}
