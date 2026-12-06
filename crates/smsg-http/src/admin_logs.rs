//! Admin REST API handlers for CDR message logs (`GET /admin/logs`) and analytics
//! (`GET /admin/analytics/summary`, `GET /admin/analytics/daily`).

use super::{AdminState, err_resp, ok_json};
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use chrono::{DateTime, NaiveDate, NaiveTime, Utc};
use serde::{Deserialize, Serialize};
use smsg_store::{CdrAnalyticsFilter, CdrStore, SubmitLogEntry, SubmitLogQuery};

fn non_empty(opt: Option<String>) -> Option<String> {
    opt.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

/// Parses either a full RFC3339 timestamp or a `YYYY-MM-DD` date string.
/// When `end_of_day` is `true`, a date-only input resolves to `23:59:59.999999Z`.
fn parse_time_param(
    raw: Option<String>,
    end_of_day: bool,
) -> Result<Option<DateTime<Utc>>, String> {
    let Some(s) = non_empty(raw) else {
        return Ok(None);
    };
    if let Ok(dt) = DateTime::parse_from_rfc3339(&s) {
        return Ok(Some(dt.with_timezone(&Utc)));
    }
    if let Ok(date) = NaiveDate::parse_from_str(&s, "%Y-%m-%d") {
        let time = if end_of_day {
            NaiveTime::from_hms_micro_opt(23, 59, 59, 999_999).expect("valid end-of-day time")
        } else {
            NaiveTime::MIN
        };
        return Ok(Some(date.and_time(time).and_utc()));
    }
    Err(format!(
        "invalid timestamp '{s}': expected RFC3339 (e.g. 2026-12-06T00:00:00Z) or YYYY-MM-DD"
    ))
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct LogsQueryParams {
    pub uid: Option<String>,
    pub gid: Option<String>,
    pub cid: Option<String>,
    pub status: Option<String>,
    pub destination_addr: Option<String>,
    pub client_ref: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}

#[derive(Serialize)]
struct LogsResponse {
    store_enabled: bool,
    total: u64,
    limit: usize,
    offset: usize,
    items: Vec<SubmitLogEntry>,
}

pub(super) async fn list_logs(
    State(state): State<AdminState>,
    Query(params): Query<LogsQueryParams>,
) -> Response {
    let from = match parse_time_param(params.from, false) {
        Ok(v) => v,
        Err(msg) => return err_resp(StatusCode::BAD_REQUEST, msg),
    };
    let to = match parse_time_param(params.to, true) {
        Ok(v) => v,
        Err(msg) => return err_resp(StatusCode::BAD_REQUEST, msg),
    };
    let limit = params.limit.unwrap_or(50).clamp(1, 500);
    let offset = params.offset.unwrap_or(0);

    let Some(store) = state.engine.cdr.store() else {
        return ok_json(LogsResponse {
            store_enabled: false,
            total: 0,
            limit,
            offset,
            items: Vec::new(),
        });
    };

    let query = SubmitLogQuery {
        uid: non_empty(params.uid),
        gid: non_empty(params.gid),
        cid: non_empty(params.cid),
        status: non_empty(params.status),
        destination_addr: non_empty(params.destination_addr),
        client_ref: non_empty(params.client_ref),
        from,
        to,
        limit,
        offset,
    };

    match store.query_submit_logs(&query).await {
        Ok(page) => ok_json(LogsResponse {
            store_enabled: true,
            total: page.total,
            limit: page.limit,
            offset: page.offset,
            items: page.items,
        }),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct AnalyticsSummaryParams {
    pub gid: Option<String>,
    pub uid: Option<String>,
    pub client_ref: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
}

#[derive(Serialize)]
struct AnalyticsSummaryResponse {
    store_enabled: bool,
    total_messages: u64,
    delivered: u64,
    sent: u64,
    failed: u64,
    total_charge_micros: i64,
    total_charge: f64,
}

pub(super) async fn analytics_summary(
    State(state): State<AdminState>,
    Query(params): Query<AnalyticsSummaryParams>,
) -> Response {
    let from = match parse_time_param(params.from, false) {
        Ok(v) => v,
        Err(msg) => return err_resp(StatusCode::BAD_REQUEST, msg),
    };
    let to = match parse_time_param(params.to, true) {
        Ok(v) => v,
        Err(msg) => return err_resp(StatusCode::BAD_REQUEST, msg),
    };

    let Some(store) = state.engine.cdr.store() else {
        return ok_json(AnalyticsSummaryResponse {
            store_enabled: false,
            total_messages: 0,
            delivered: 0,
            sent: 0,
            failed: 0,
            total_charge_micros: 0,
            total_charge: 0.0,
        });
    };

    let filter = CdrAnalyticsFilter {
        gid: non_empty(params.gid),
        uid: non_empty(params.uid),
        client_ref: non_empty(params.client_ref),
        from,
        to,
    };

    match store.analytics_summary(&filter).await {
        Ok(s) => ok_json(AnalyticsSummaryResponse {
            store_enabled: true,
            total_messages: s.total_messages,
            delivered: s.delivered,
            sent: s.sent,
            failed: s.failed,
            total_charge_micros: s.total_charge_micros,
            total_charge: (s.total_charge_micros as f64) / 1_000_000.0,
        }),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct AnalyticsDailyParams {
    pub gid: Option<String>,
    pub uid: Option<String>,
    pub client_ref: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
}

#[derive(Serialize)]
struct DailyStatsItem {
    date: String,
    total_messages: u64,
    delivered: u64,
    sent: u64,
    failed: u64,
    total_charge_micros: i64,
    total_charge: f64,
}

#[derive(Serialize)]
struct AnalyticsDailyResponse {
    store_enabled: bool,
    days: Vec<DailyStatsItem>,
}

pub(super) async fn analytics_daily(
    State(state): State<AdminState>,
    Query(params): Query<AnalyticsDailyParams>,
) -> Response {
    let from = match parse_time_param(params.from, false) {
        Ok(v) => v,
        Err(msg) => return err_resp(StatusCode::BAD_REQUEST, msg),
    };
    let to = match parse_time_param(params.to, true) {
        Ok(v) => v,
        Err(msg) => return err_resp(StatusCode::BAD_REQUEST, msg),
    };

    let Some(store) = state.engine.cdr.store() else {
        return ok_json(AnalyticsDailyResponse {
            store_enabled: false,
            days: Vec::new(),
        });
    };

    let filter = CdrAnalyticsFilter {
        gid: non_empty(params.gid),
        uid: non_empty(params.uid),
        client_ref: non_empty(params.client_ref),
        from,
        to,
    };

    match store.analytics_daily(&filter).await {
        Ok(days) => ok_json(AnalyticsDailyResponse {
            store_enabled: true,
            days: days
                .into_iter()
                .map(|d| DailyStatsItem {
                    date: d.date,
                    total_messages: d.total_messages,
                    delivered: d.delivered,
                    sent: d.sent,
                    failed: d.failed,
                    total_charge_micros: d.total_charge_micros,
                    total_charge: (d.total_charge_micros as f64) / 1_000_000.0,
                })
                .collect(),
        }),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}
