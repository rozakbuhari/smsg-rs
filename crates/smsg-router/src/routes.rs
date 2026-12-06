use crate::filters::{FilterDef, RouterError};
use serde::{Deserialize, Serialize};
use smsg_core::{Cid, MoConnectorRef, Money};
use std::collections::HashSet;
use std::hash::Hash;

/// A connector paired with a relative traffic weight for `Weighted` routes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WeightedTarget<T> {
    #[serde(alias = "cid")]
    pub connector: T,
    pub weight: u32,
}

impl<T> WeightedTarget<T> {
    pub fn new(connector: T, weight: u32) -> Self {
        Self { connector, weight }
    }
}

/// Computes the percentage share (`0.0..=100.0`) of `weight` out of `total_weight`.
#[inline]
pub fn weight_share_percent(weight: u32, total_weight: u64) -> f64 {
    if total_weight == 0 {
        0.0
    } else {
        (f64::from(weight) * 100.0) / (total_weight as f64)
    }
}

fn validate_weighted_targets<T: Eq + Hash>(
    targets: &[WeightedTarget<T>],
    format_connector: impl Fn(&T) -> String,
) -> Result<(), RouterError> {
    if targets.is_empty() {
        return Err(RouterError::EmptyConnectorList);
    }
    let mut seen = HashSet::with_capacity(targets.len());
    let mut total_weight: u64 = 0;
    for target in targets {
        if !seen.insert(&target.connector) {
            return Err(RouterError::DuplicateConnector {
                connector: format_connector(&target.connector),
            });
        }
        total_weight = total_weight.saturating_add(u64::from(target.weight));
    }
    if total_weight == 0 {
        return Err(RouterError::InvalidWeights {
            reason: "total weight must be greater than zero",
        });
    }
    Ok(())
}

/// Connector dispatch strategy for Mobile-Terminated (MT) routes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MtRouteKind {
    Default(Cid),
    Static(Cid),
    RandomRoundrobin(Vec<Cid>),
    Failover(Vec<Cid>),
    Weighted(Vec<WeightedTarget<Cid>>),
}

impl MtRouteKind {
    pub fn is_default(&self) -> bool {
        matches!(self, Self::Default(_))
    }

    pub fn validate(&self) -> Result<(), RouterError> {
        match self {
            Self::Default(_) | Self::Static(_) => Ok(()),
            Self::RandomRoundrobin(cids) | Self::Failover(cids) => {
                if cids.is_empty() {
                    return Err(RouterError::EmptyConnectorList);
                }
                Ok(())
            }
            Self::Weighted(targets) => validate_weighted_targets(targets, ToString::to_string),
        }
    }
}

/// Connector dispatch strategy for Mobile-Originated (MO) routes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MoRouteKind {
    Default(MoConnectorRef),
    Static(MoConnectorRef),
    RandomRoundrobin(Vec<MoConnectorRef>),
    Failover(Vec<MoConnectorRef>),
    Weighted(Vec<WeightedTarget<MoConnectorRef>>),
}

impl MoRouteKind {
    pub fn is_default(&self) -> bool {
        matches!(self, Self::Default(_))
    }

    /// Validates MO route connector rules, including rejecting mixed `Http` + `Smpps`
    /// connectors in `Failover` routes (matching Jasmin's `FailoverMORoute`).
    pub fn validate(&self) -> Result<(), RouterError> {
        match self {
            Self::Default(_) | Self::Static(_) => Ok(()),
            Self::RandomRoundrobin(refs) => {
                if refs.is_empty() {
                    return Err(RouterError::EmptyConnectorList);
                }
                Ok(())
            }
            Self::Failover(refs) => {
                if refs.is_empty() {
                    return Err(RouterError::EmptyConnectorList);
                }
                let has_http = refs.iter().any(|r| matches!(r, MoConnectorRef::Http(_)));
                let has_smpps = refs.iter().any(|r| matches!(r, MoConnectorRef::Smpps(_)));
                if has_http && has_smpps {
                    return Err(RouterError::MixedFailoverConnectors);
                }
                Ok(())
            }
            Self::Weighted(targets) => validate_weighted_targets(targets, |r| match r {
                MoConnectorRef::Http(cid) => format!("http:{cid}"),
                MoConnectorRef::Smpps(user) => format!("smpps:{user}"),
            }),
        }
    }
}

/// Mobile-Terminated (MT) routing rule.
///
/// `order == 0` is strictly reserved for `MtRouteKind::Default`, and `order > 0`
/// is required for all non-default routes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MtRoute {
    pub order: u32,
    pub filters: Vec<FilterDef>,
    pub kind: MtRouteKind,
    pub rate: Money,
}

impl MtRoute {
    pub fn validate(&self) -> Result<(), RouterError> {
        self.kind.validate()?;
        match (self.order, self.kind.is_default()) {
            (0, true) => Ok(()),
            (0, false) => Err(RouterError::InvalidOrder {
                order: 0,
                reason: "order 0 is strictly reserved for Default routes",
            }),
            (order, true) => Err(RouterError::InvalidOrder {
                order,
                reason: "Default route must have order 0",
            }),
            (_, false) => Ok(()),
        }
    }
}

/// Mobile-Originated (MO) routing rule.
///
/// `order == 0` is strictly reserved for `MoRouteKind::Default`, and `order > 0`
/// is required for all non-default routes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoRoute {
    pub order: u32,
    pub filters: Vec<FilterDef>,
    pub kind: MoRouteKind,
}

impl MoRoute {
    pub fn validate(&self) -> Result<(), RouterError> {
        self.kind.validate()?;
        match (self.order, self.kind.is_default()) {
            (0, true) => Ok(()),
            (0, false) => Err(RouterError::InvalidOrder {
                order: 0,
                reason: "order 0 is strictly reserved for Default routes",
            }),
            (order, true) => Err(RouterError::InvalidOrder {
                order,
                reason: "Default route must have order 0",
            }),
            (_, false) => Ok(()),
        }
    }
}

/// MT or MO interception rule evaluated in descending `order` (`0` = default).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterceptorRule {
    pub order: u32,
    pub filters: Vec<FilterDef>,
    pub url: String,
    pub timeout_ms: u64,
    pub fail_open: bool,
}

impl InterceptorRule {
    pub fn validate(&self) -> Result<(), RouterError> {
        Ok(())
    }
}

/// Common interface for entries compiled into a `CompiledTable<R>`.
pub trait RouteEntry: Clone {
    fn order(&self) -> u32;
    fn filters(&self) -> &[FilterDef];
    fn validate(&self) -> Result<(), RouterError>;
}

impl RouteEntry for MtRoute {
    #[inline]
    fn order(&self) -> u32 {
        self.order
    }

    #[inline]
    fn filters(&self) -> &[FilterDef] {
        &self.filters
    }

    fn validate(&self) -> Result<(), RouterError> {
        MtRoute::validate(self)
    }
}

impl RouteEntry for MoRoute {
    #[inline]
    fn order(&self) -> u32 {
        self.order
    }

    #[inline]
    fn filters(&self) -> &[FilterDef] {
        &self.filters
    }

    fn validate(&self) -> Result<(), RouterError> {
        MoRoute::validate(self)
    }
}

impl RouteEntry for InterceptorRule {
    #[inline]
    fn order(&self) -> u32 {
        self.order
    }

    #[inline]
    fn filters(&self) -> &[FilterDef] {
        &self.filters
    }

    fn validate(&self) -> Result<(), RouterError> {
        InterceptorRule::validate(self)
    }
}
