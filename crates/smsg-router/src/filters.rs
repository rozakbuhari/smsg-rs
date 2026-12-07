use chrono::{DateTime, NaiveDate, NaiveTime, Utc};
use compact_str::CompactString;
use regex::Regex;
use serde::{Deserialize, Serialize};
use smsg_core::{Cid, CustomTlv, Gid, MtQuotas, RoutableMo, RoutableMt, Uid};
use thiserror::Error;

/// Errors produced when validating or compiling filters and routing tables.
#[derive(Debug, Error)]
pub enum RouterError {
    #[error("invalid route order {order}: {reason}")]
    InvalidOrder { order: u32, reason: &'static str },

    #[error("failover MO route cannot mix HTTP and SMPPS connectors")]
    MixedFailoverConnectors,

    #[error("route connector list cannot be empty")]
    EmptyConnectorList,

    #[error("invalid route weights: {reason}")]
    InvalidWeights { reason: &'static str },

    #[error("duplicate connector '{connector}' in weighted route")]
    DuplicateConnector { connector: String },

    #[error("invalid regex pattern '{pattern}': {source}")]
    InvalidRegex {
        pattern: String,
        #[source]
        source: regex::Error,
    },

    #[error("invalid hex string in TLV filter: '{value}'")]
    InvalidHex { value: String },

    #[error(
        "quota threshold filter must specify at least one of submit_sm_count_lte or balance_micros_lte"
    )]
    EmptyQuotaThreshold,
}

/// Declarative filter definition supporting all 10 Jasmin filters and 7 modern native filters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FilterDef {
    // --- 10 Jasmin filters ---
    Transparent,
    Connector(Cid),
    User(Uid),
    Group(Gid),
    SourceAddr(String),
    DestinationAddr(String),
    ShortMessage(String),
    DateInterval {
        start: NaiveDate,
        end: NaiveDate,
    },
    TimeInterval {
        start: NaiveTime,
        end: NaiveTime,
    },
    Tag(CompactString),

    // --- 7 modern native filters ---
    Not(Box<FilterDef>),
    Any(Vec<FilterDef>),
    PrefixList(Vec<CompactString>),
    Length {
        min: Option<usize>,
        max: Option<usize>,
    },
    DataCoding(Vec<u8>),
    Tlv {
        tag: u16,
        value_hex: Option<String>,
    },
    /// Matches when the user's live quota satisfies all specified upper-bound thresholds
    /// (`submit_sm_count <= submit_sm_count_lte` and/or `balance_micros <= balance_micros_lte`).
    /// At least one threshold must be specified; unlimited (`None`) user quotas do not match.
    QuotaThreshold {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        submit_sm_count_lte: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        balance_micros_lte: Option<i64>,
    },
}

/// Borrowed evaluation context for both MT (`RoutableMt`) and MO (`RoutableMo`) messages.
#[derive(Debug, Clone)]
pub struct FilterContext<'a> {
    pub uid: Option<&'a Uid>,
    pub gid: Option<&'a Gid>,
    pub cid: Option<&'a Cid>,
    pub source_addr: &'a str,
    pub destination_addr: &'a str,
    pub short_message: &'a [u8],
    pub data_coding: u8,
    pub tags: &'a [CompactString],
    pub custom_tlvs: &'a [CustomTlv],
    pub datetime: DateTime<Utc>,
    pub user_balance_micros: Option<i64>,
    pub user_submit_sm_count: Option<u64>,
}

impl<'a> FilterContext<'a> {
    #[inline]
    pub fn from_mt(mt: &'a RoutableMt) -> Self {
        Self {
            uid: Some(&mt.uid),
            gid: Some(&mt.gid),
            cid: None,
            source_addr: mt.source_addr.as_str(),
            destination_addr: mt.destination_addr.as_str(),
            short_message: mt.short_message.as_ref(),
            data_coding: mt.data_coding,
            tags: mt.tags.as_slice(),
            custom_tlvs: mt.custom_tlvs.as_slice(),
            datetime: mt.datetime,
            user_balance_micros: None,
            user_submit_sm_count: None,
        }
    }

    #[inline]
    pub fn with_quotas(mut self, quotas: &MtQuotas) -> Self {
        self.user_balance_micros = quotas.balance.map(|m| m.micros());
        self.user_submit_sm_count = quotas.submit_sm_count;
        self
    }

    #[inline]
    pub fn from_mo(mo: &'a RoutableMo) -> Self {
        Self {
            uid: None,
            gid: None,
            cid: Some(&mo.cid),
            source_addr: mo.source_addr.as_str(),
            destination_addr: mo.destination_addr.as_str(),
            short_message: mo.short_message.as_ref(),
            data_coding: mo.data_coding,
            tags: mo.tags.as_slice(),
            custom_tlvs: mo.custom_tlvs.as_slice(),
            datetime: mo.datetime,
            user_balance_micros: None,
            user_submit_sm_count: None,
        }
    }
}

impl<'a> From<&'a RoutableMt> for FilterContext<'a> {
    #[inline]
    fn from(mt: &'a RoutableMt) -> Self {
        Self::from_mt(mt)
    }
}

impl<'a> From<&'a RoutableMo> for FilterContext<'a> {
    #[inline]
    fn from(mo: &'a RoutableMo) -> Self {
        Self::from_mo(mo)
    }
}

/// Anchors a Jasmin regex pattern to the start of the string (`re.match` semantics).
#[inline]
pub(crate) fn anchor_pattern(pattern: &str) -> String {
    format!("^(?:{pattern})")
}

/// Compiles a prefix-anchored regex using Jasmin `re.match` semantics.
pub(crate) fn compile_anchored_regex(pattern: &str) -> Result<Regex, RouterError> {
    let anchored = anchor_pattern(pattern);
    Regex::new(&anchored).map_err(|source| RouterError::InvalidRegex {
        pattern: pattern.to_owned(),
        source,
    })
}

/// Decodes a hexadecimal string (case-insensitive, optional whitespace not allowed) into bytes.
pub(crate) fn decode_hex(s: &str) -> Result<Vec<u8>, RouterError> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(RouterError::InvalidHex {
            value: s.to_owned(),
        });
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0]).ok_or_else(|| RouterError::InvalidHex {
            value: s.to_owned(),
        })?;
        let lo = hex_nibble(pair[1]).ok_or_else(|| RouterError::InvalidHex {
            value: s.to_owned(),
        })?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Pre-compiled filter representation used by `CompiledTable` for zero-allocation residual checks.
#[derive(Debug, Clone)]
pub(crate) enum CompiledFilter {
    Transparent,
    Connector(Cid),
    User(Uid),
    Group(Gid),
    SourceAddr(Regex),
    DestinationAddr(Regex),
    ShortMessage(Regex),
    DateInterval {
        start: NaiveDate,
        end: NaiveDate,
    },
    TimeInterval {
        start: NaiveTime,
        end: NaiveTime,
    },
    Tag(CompactString),
    Not(Box<CompiledFilter>),
    Any(Vec<CompiledFilter>),
    PrefixList(Vec<CompactString>),
    Length {
        min: Option<usize>,
        max: Option<usize>,
    },
    DataCoding(Vec<u8>),
    Tlv {
        tag: u16,
        value: Option<Vec<u8>>,
    },
    QuotaThreshold {
        submit_sm_count_lte: Option<u64>,
        balance_micros_lte: Option<i64>,
    },
}

impl CompiledFilter {
    pub(crate) fn compile(def: &FilterDef) -> Result<Self, RouterError> {
        Ok(match def {
            FilterDef::Transparent => Self::Transparent,
            FilterDef::Connector(cid) => Self::Connector(cid.clone()),
            FilterDef::User(uid) => Self::User(uid.clone()),
            FilterDef::Group(gid) => Self::Group(gid.clone()),
            FilterDef::SourceAddr(pat) => Self::SourceAddr(compile_anchored_regex(pat)?),
            FilterDef::DestinationAddr(pat) => Self::DestinationAddr(compile_anchored_regex(pat)?),
            FilterDef::ShortMessage(pat) => Self::ShortMessage(compile_anchored_regex(pat)?),
            FilterDef::DateInterval { start, end } => Self::DateInterval {
                start: *start,
                end: *end,
            },
            FilterDef::TimeInterval { start, end } => Self::TimeInterval {
                start: *start,
                end: *end,
            },
            FilterDef::Tag(tag) => Self::Tag(tag.clone()),
            FilterDef::Not(inner) => Self::Not(Box::new(Self::compile(inner)?)),
            FilterDef::Any(list) => {
                let mut compiled = Vec::with_capacity(list.len());
                for f in list {
                    compiled.push(Self::compile(f)?);
                }
                Self::Any(compiled)
            }
            FilterDef::PrefixList(prefixes) => Self::PrefixList(prefixes.clone()),
            FilterDef::Length { min, max } => Self::Length {
                min: *min,
                max: *max,
            },
            FilterDef::DataCoding(list) => Self::DataCoding(list.clone()),
            FilterDef::Tlv { tag, value_hex } => {
                let value = match value_hex {
                    Some(h) => Some(decode_hex(h)?),
                    None => None,
                };
                Self::Tlv { tag: *tag, value }
            }
            FilterDef::QuotaThreshold {
                submit_sm_count_lte,
                balance_micros_lte,
            } => {
                if submit_sm_count_lte.is_none() && balance_micros_lte.is_none() {
                    return Err(RouterError::EmptyQuotaThreshold);
                }
                Self::QuotaThreshold {
                    submit_sm_count_lte: *submit_sm_count_lte,
                    balance_micros_lte: *balance_micros_lte,
                }
            }
        })
    }

    #[inline]
    pub(crate) fn matches(&self, ctx: &FilterContext<'_>) -> bool {
        match self {
            Self::Transparent => true,
            Self::Connector(cid) => ctx.cid == Some(cid),
            Self::User(uid) => ctx.uid == Some(uid),
            Self::Group(gid) => ctx.gid == Some(gid),
            Self::SourceAddr(re) => re.is_match(ctx.source_addr),
            Self::DestinationAddr(re) => re.is_match(ctx.destination_addr),
            Self::ShortMessage(re) => {
                let decoded = decode_short_message_for_filter(ctx);
                re.is_match(&decoded)
            }
            Self::DateInterval { start, end } => {
                let d = ctx.datetime.date_naive();
                d >= *start && d <= *end
            }
            Self::TimeInterval { start, end } => {
                matches_time_interval(ctx.datetime.time(), *start, *end)
            }
            Self::Tag(tag) => ctx.tags.iter().any(|t| t == tag),
            Self::Not(inner) => !inner.matches(ctx),
            Self::Any(list) => list.iter().any(|f| f.matches(ctx)),
            Self::PrefixList(prefixes) => prefixes
                .iter()
                .any(|p| prefix_matches_dst(ctx.destination_addr, p.as_str())),
            Self::Length { min, max } => {
                let len = ctx.short_message.len();
                min.is_none_or(|m| len >= m) && max.is_none_or(|m| len <= m)
            }
            Self::DataCoding(list) => list.contains(&ctx.data_coding),
            Self::Tlv { tag, value } => ctx.custom_tlvs.iter().any(|tlv| {
                tlv.tag == *tag
                    && match value {
                        Some(expected) => tlv.value.as_ref() == expected.as_slice(),
                        None => true,
                    }
            }),
            Self::QuotaThreshold {
                submit_sm_count_lte,
                balance_micros_lte,
            } => matches_quota_threshold(*submit_sm_count_lte, *balance_micros_lte, ctx),
        }
    }
}

/// Decodes `ctx.short_message` according to `ctx.data_coding` so `ShortMessage` regexes
/// match UCS-2 / UTF-16BE (`coding=8`, e.g. Arabic/Persian) and GSM-7 special characters
/// (`@`, `$`, `_`, `€`) accurately (`jookies/jasmin#320`, `#1245`).
#[inline]
pub(crate) fn decode_short_message_for_filter(ctx: &FilterContext<'_>) -> String {
    smsg_sms::coding::decode_text(ctx.short_message, ctx.data_coding)
}

/// Evaluates an inclusive time-of-day interval, including midnight-wrapping intervals
/// where `start > end` (e.g. `22:00:00..=06:00:00`).
#[inline]
fn matches_time_interval(t: NaiveTime, start: NaiveTime, end: NaiveTime) -> bool {
    if start <= end {
        t >= start && t <= end
    } else {
        t >= start || t <= end
    }
}

/// Matches a `PrefixList` entry against `dst`, normalizing a single leading `'+'`
/// on `dst` when `prefix` is a non-empty ASCII digit prefix (consistent with `DigitTrie`).
#[inline]
pub(crate) fn prefix_matches_dst(dst: &str, prefix: &str) -> bool {
    if dst.starts_with(prefix) {
        return true;
    }
    if !prefix.is_empty()
        && prefix.bytes().all(|b| b.is_ascii_digit())
        && let Some(stripped) = dst.strip_prefix('+')
    {
        return stripped.starts_with(prefix);
    }
    false
}

#[inline]
fn matches_quota_threshold(
    submit_sm_count_lte: Option<u64>,
    balance_micros_lte: Option<i64>,
    ctx: &FilterContext<'_>,
) -> bool {
    if submit_sm_count_lte.is_none() && balance_micros_lte.is_none() {
        return false;
    }
    let sms_ok = submit_sm_count_lte
        .is_none_or(|limit| ctx.user_submit_sm_count.is_some_and(|c| c <= limit));
    let bal_ok =
        balance_micros_lte.is_none_or(|limit| ctx.user_balance_micros.is_some_and(|b| b <= limit));
    sms_ok && bal_ok
}

/// Naive reference evaluator for a single `FilterDef` against a `FilterContext`.
///
/// Implements exact Jasmin semantics (prefix-anchored regexes, `data_coding`-aware
/// `short_message` decoding, inclusive date/time intervals including midnight wrap)
/// and serves as the ground-truth oracle for `proptest` equivalence verification
/// against `CompiledTable`.
pub fn eval_filter(filter: &FilterDef, ctx: &FilterContext<'_>) -> bool {
    match filter {
        FilterDef::Transparent => true,
        FilterDef::Connector(cid) => ctx.cid == Some(cid),
        FilterDef::User(uid) => ctx.uid == Some(uid),
        FilterDef::Group(gid) => ctx.gid == Some(gid),
        FilterDef::SourceAddr(pat) => compile_anchored_regex(pat)
            .map(|re| re.is_match(ctx.source_addr))
            .unwrap_or(false),
        FilterDef::DestinationAddr(pat) => compile_anchored_regex(pat)
            .map(|re| re.is_match(ctx.destination_addr))
            .unwrap_or(false),
        FilterDef::ShortMessage(pat) => compile_anchored_regex(pat)
            .map(|re| {
                let decoded = decode_short_message_for_filter(ctx);
                re.is_match(&decoded)
            })
            .unwrap_or(false),
        FilterDef::DateInterval { start, end } => {
            let d = ctx.datetime.date_naive();
            d >= *start && d <= *end
        }
        FilterDef::TimeInterval { start, end } => {
            matches_time_interval(ctx.datetime.time(), *start, *end)
        }
        FilterDef::Tag(tag) => ctx.tags.iter().any(|t| t == tag),
        FilterDef::Not(inner) => !eval_filter(inner, ctx),
        FilterDef::Any(list) => list.iter().any(|f| eval_filter(f, ctx)),
        FilterDef::PrefixList(prefixes) => prefixes
            .iter()
            .any(|p| prefix_matches_dst(ctx.destination_addr, p.as_str())),
        FilterDef::Length { min, max } => {
            let len = ctx.short_message.len();
            min.is_none_or(|m| len >= m) && max.is_none_or(|m| len <= m)
        }
        FilterDef::DataCoding(list) => list.contains(&ctx.data_coding),
        FilterDef::Tlv { tag, value_hex } => {
            let expected = match value_hex {
                Some(h) => match decode_hex(h) {
                    Ok(bytes) => Some(bytes),
                    Err(_) => return false,
                },
                None => None,
            };
            ctx.custom_tlvs.iter().any(|tlv| {
                tlv.tag == *tag
                    && match &expected {
                        Some(exp) => tlv.value.as_ref() == exp.as_slice(),
                        None => true,
                    }
            })
        }
        FilterDef::QuotaThreshold {
            submit_sm_count_lte,
            balance_micros_lte,
        } => matches_quota_threshold(*submit_sm_count_lte, *balance_micros_lte, ctx),
    }
}

/// Evaluates a conjunction of filters (all filters must match; empty list matches everything).
pub fn eval_filters(filters: &[FilterDef], ctx: &FilterContext<'_>) -> bool {
    filters.iter().all(|f| eval_filter(f, ctx))
}
