use core::fmt;

use crate::health::HealthFailure;

/// Initialisation errors, numerically identical to upstream `E*` codes
/// returned by `jent_entropy_init_ex` (jitterentropy-library 3.8.0).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i32)]
pub enum InitError {
    /// `ENOTIME`: no (usable) timer.
    TimerUnavailable = 1,
    /// `ECOARSETIME`: a zero delta during the power-up test, or a GCD of at
    /// least 2^31.
    TimerTooCoarse = 2,
    /// `ENOMONOTONIC`: more than three backwards steps in the power-up test.
    TimerNotMonotonic = 3,
    /// `EMINVARIATION`: unused since 3.8.0, kept for ABI compatibility.
    MinimalVariation = 4,
    /// `EVARVAR`: unused since 3.8.0, kept for ABI compatibility.
    VariationOfVariationMissing = 5,
    /// `EMINVARVAR`: the deltas vary by less than one GCD unit per `osr`
    /// samples.
    MinimalVariationOfVariation = 6,
    /// `EPROGERR`: invalid `osr` or contradictory flags.
    ProgrammingError = 7,
    /// `ESTUCK`: more than 90% of the power-up measurements were stuck.
    Stuck = 8,
    /// `EHEALTH`: an APT or lag-predictor failure during the power-up test.
    Health = 9,
    /// `ERCT`: an RCT failure during the power-up test.
    Rct = 10,
    /// `EHASH`: the conditioning-function known-answer test failed.
    Hash = 11,
    /// `EMEM`: memory allocation failed.
    Memory = 12,
    /// `EGCD`: GCD self test failed.
    Gcd = 13,
}

impl fmt::Display for InitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

#[cfg(feature = "std")]
impl std::error::Error for InitError {}

/// Read errors, numerically identical to upstream `JENT_ERR_*` codes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i32)]
pub enum ReadError {
    /// `JENT_ERR_EINVAL`
    NullCollector = -1,
    /// `JENT_ERR_RCT`
    Rct = -2,
    /// `JENT_ERR_APT`
    Apt = -3,
    /// `JENT_ERR_NOTIME`
    TimerUnavailable = -4,
    /// `JENT_ERR_LAG`
    Lag = -5,
    /// `JENT_ERR_RCT_PERMANENT`
    RctPermanent = -6,
    /// `JENT_ERR_APT_PERMANENT`
    AptPermanent = -7,
    /// `JENT_ERR_LAG_PERMANENT`
    LagPermanent = -8,
    /// `JENT_ERR_RCT_MEM`
    RctMemory = -9,
    /// `JENT_ERR_RCT_MEM_PERMANENT`
    RctMemoryPermanent = -10,
    /// `JENT_ERR_SELFTEST`: a conditioning known-answer test failed.
    SelfTest = -11,
}

impl ReadError {
    pub fn c_code(self) -> isize {
        self as isize
    }

    /// `jent_health_err`: map a non-empty set of health failure bits to the
    /// error reported for it, permanent failures first.
    // [PROOF L-C4] = upstream jent_health_err on every u32 (permanent bits first; any
    // non-empty mask ↦ error, never success). On defined bits: is_permanent ⟺ a
    // permanent bit is set, and is_intermittent = ¬is_permanent.
    pub fn from_health(failure: HealthFailure) -> Self {
        if failure.contains(HealthFailure::RCT.permanent()) {
            return Self::RctPermanent;
        }
        if failure.contains(HealthFailure::APT.permanent()) {
            return Self::AptPermanent;
        }
        if failure.contains(HealthFailure::LAG.permanent()) {
            return Self::LagPermanent;
        }
        if failure.contains(HealthFailure::RCT_MEMORY.permanent()) {
            return Self::RctMemoryPermanent;
        }
        if failure.contains(HealthFailure::RCT) {
            return Self::Rct;
        }
        if failure.contains(HealthFailure::APT) {
            return Self::Apt;
        }
        if failure.contains(HealthFailure::RCT_MEMORY) {
            return Self::RctMemory;
        }
        Self::Lag
    }

    pub fn is_permanent(self) -> bool {
        matches!(
            self,
            Self::RctPermanent | Self::AptPermanent | Self::LagPermanent | Self::RctMemoryPermanent
        )
    }

    pub fn is_intermittent(self) -> bool {
        matches!(self, Self::Rct | Self::Apt | Self::Lag | Self::RctMemory)
    }
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

#[cfg(feature = "std")]
impl std::error::Error for ReadError {}
