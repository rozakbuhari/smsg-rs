use serde::{Deserialize, Serialize};
use smsg_core::{Money, MtQuotas};

/// Billing breakdown for a single `submit_sm` (possibly multi-part concatenated SMS).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitSmBill {
    pub early_per_part: Money,
    pub late_per_part: Money,
    pub parts: u64,
    pub decrement_sms_count: u64,
}

impl SubmitSmBill {
    /// Total balance required to accept this message: `(early_per_part + late_per_part) * parts`.
    ///
    /// Equal to [`Self::total_charge`].
    #[inline]
    pub fn total_required_balance(&self) -> Money {
        self.total_charge()
    }

    /// Total monetary charge across all parts: `(early_per_part + late_per_part) * parts`.
    #[inline]
    pub fn total_charge(&self) -> Money {
        let per_part = self.early_per_part + self.late_per_part;
        per_part
            .checked_mul_parts(self.parts)
            .unwrap_or(Money::from_micros(i64::MAX))
    }

    /// Amount charged upfront upon submission across all parts: `early_per_part * parts`.
    ///
    /// Equal to [`Self::early_charge`].
    #[inline]
    pub fn upfront_charge(&self) -> Money {
        self.early_charge()
    }

    /// Total early (upfront) monetary charge across all parts: `early_per_part * parts`.
    #[inline]
    pub fn early_charge(&self) -> Money {
        self.early_per_part
            .checked_mul_parts(self.parts)
            .unwrap_or(Money::from_micros(i64::MAX))
    }

    /// Total deferred (late) monetary charge across all parts: `late_per_part * parts`.
    ///
    /// Ledger implementations should escrow this amount alongside [`Self::early_charge`]
    /// at reservation time (`early_charge + late_charge == total_charge`) so concurrent
    /// submissions cannot overdraft under split billing (`early_decrement_percent < 100`).
    #[inline]
    pub fn late_charge(&self) -> Money {
        self.late_per_part
            .checked_mul_parts(self.parts)
            .unwrap_or(Money::from_micros(i64::MAX))
    }

    /// Per-part deferred amount settled upon final delivery / submit_sm_resp: `late_per_part`.
    #[inline]
    pub const fn settlement_per_part(&self) -> Money {
        self.late_per_part
    }
}

/// Calculates a `SubmitSmBill` following exact Jasmin billing semantics:
///
/// - If `billing_enabled && route_rate > Money::ZERO && quotas.balance.is_some()`,
///   splits `route_rate` via `route_rate.split_early_late(quotas.early_decrement_percent)`.
/// - If `billing_enabled && quotas.submit_sm_count.is_some()`,
///   sets `decrement_sms_count = parts` (even when `route_rate == Money::ZERO`).
#[inline]
pub fn calculate_bill(
    route_rate: Money,
    quotas: &MtQuotas,
    parts: u64,
    billing_enabled: bool,
) -> SubmitSmBill {
    if !billing_enabled {
        return SubmitSmBill {
            early_per_part: Money::ZERO,
            late_per_part: Money::ZERO,
            parts,
            decrement_sms_count: 0,
        };
    }

    let (early_per_part, late_per_part) = if route_rate > Money::ZERO && quotas.balance.is_some() {
        route_rate.split_early_late(quotas.early_decrement_percent)
    } else {
        (Money::ZERO, Money::ZERO)
    };

    let decrement_sms_count = if quotas.submit_sm_count.is_some() {
        parts
    } else {
        0
    };

    SubmitSmBill {
        early_per_part,
        late_per_part,
        parts,
        decrement_sms_count,
    }
}
