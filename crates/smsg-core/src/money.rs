use serde::{Deserialize, Serialize};
use std::fmt;
use std::ops::{Add, AddAssign, Sub, SubAssign};

/// Fixed-point currency in micro-units (1_000_000 = 1.000000).
/// Avoids floating-point rounding drift in billing ledgers.
#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct Money(pub i64);

impl Money {
    pub const ZERO: Self = Self(0);
    pub const SCALE: i64 = 1_000_000;

    #[inline]
    pub const fn from_micros(micros: i64) -> Self {
        Self(micros)
    }

    #[inline]
    pub const fn micros(self) -> i64 {
        self.0
    }

    #[inline]
    pub fn from_f64_rounded(value: f64) -> Self {
        Self((value * (Self::SCALE as f64)).round() as i64)
    }

    #[inline]
    pub fn to_f64(self) -> f64 {
        (self.0 as f64) / (Self::SCALE as f64)
    }

    #[inline]
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    #[inline]
    pub const fn is_negative(self) -> bool {
        self.0 < 0
    }

    #[inline]
    pub fn checked_mul_parts(self, parts: u64) -> Option<Self> {
        let p = i64::try_from(parts).ok()?;
        self.0.checked_mul(p).map(Self)
    }

    /// Splits a per-segment rate into `(early_amount, late_amount)` per Jasmin's
    /// `early_decrement_balance_percent` (1..=100). If `None`, 100% is charged upfront.
    #[inline]
    pub fn split_early_late(self, early_percent: Option<u8>) -> (Self, Self) {
        if self.0 <= 0 {
            return (Self::ZERO, Self::ZERO);
        }
        match early_percent {
            None | Some(100) => (self, Self::ZERO),
            Some(pct) => {
                let pct = pct.clamp(1, 100) as i128;
                let total = self.0 as i128;
                let early = ((total * pct) / 100) as i64;
                let late = self.0 - early;
                (Self(early), Self(late))
            }
        }
    }
}

impl Add for Money {
    type Output = Self;
    #[inline]
    fn add(self, rhs: Self) -> Self::Output {
        Self(self.0.saturating_add(rhs.0))
    }
}

impl AddAssign for Money {
    #[inline]
    fn add_assign(&mut self, rhs: Self) {
        self.0 = self.0.saturating_add(rhs.0);
    }
}

impl Sub for Money {
    type Output = Self;
    #[inline]
    fn sub(self, rhs: Self) -> Self::Output {
        Self(self.0.saturating_sub(rhs.0))
    }
}

impl SubAssign for Money {
    #[inline]
    fn sub_assign(&mut self, rhs: Self) {
        self.0 = self.0.saturating_sub(rhs.0);
    }
}

impl fmt::Display for Money {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:.5}", self.to_f64())
    }
}

/// Default value for [`BillingPolicy::refund_on_permanent_failure`]: `true`.
#[inline]
pub const fn default_refund_on_permanent_failure() -> bool {
    true
}

/// Gateway billing refund policy shared across configuration, engine, and CLI layers
/// (`jookies/jasmin#603`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BillingPolicy {
    /// Refund upfront charges and `submit_sm_count` when a message fails permanently
    /// (e.g. carrier rejection like `ESME_RINVDSTADR`, validity expiry, or dead-lettering).
    ///
    /// Defaults to `true`. Set to `false` to match legacy Jasmin no-refund behavior.
    #[serde(default = "default_refund_on_permanent_failure")]
    pub refund_on_permanent_failure: bool,
}

impl Default for BillingPolicy {
    fn default() -> Self {
        Self {
            refund_on_permanent_failure: default_refund_on_permanent_failure(),
        }
    }
}
