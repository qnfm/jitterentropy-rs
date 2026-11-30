//! SP 800-90B / AIS 20/31 health tests, ported from upstream
//! `jitterentropy-health.c` (jitterentropy-library 3.8.0).
//!
//! All tests operate on the GCD-normalised time delta of one measurement:
//!
//! * stuck test (`jent_stuck`): a measurement is stuck when its delta, or its
//!   first or second discrete derivative, is zero;
//! * RCT (SP 800-90B 4.4.1) on the stuck indicator;
//! * APT (SP 800-90B 4.4.2) on the full 64-bit delta, window 512;
//! * lag predictor (SP 800-90B 6.3.8 based), history 8, window 2^17;
//! * RCT with memory, on the stuck indicator of every third measurement of
//!   one 256-bit output block.
//!
//! Failure bits are sticky: once set they stay set for the lifetime of the
//! collector, exactly as upstream `ec->health_failure`.

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HealthFailure(pub u32);

impl HealthFailure {
    pub const NONE: Self = Self(0);
    pub const RCT: Self = Self(1 << 0);
    pub const APT: Self = Self(1 << 1);
    pub const LAG: Self = Self(1 << 2);
    pub const RCT_MEMORY: Self = Self(1 << 3);
    pub const PERMANENT_SHIFT: u32 = 16;
    pub const PERMANENT_MASK: u32 = 0xffff << Self::PERMANENT_SHIFT;

    pub const fn bits(self) -> u32 {
        self.0
    }
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }
    pub const fn permanent(self) -> Self {
        Self(self.0 << Self::PERMANENT_SHIFT)
    }
    pub const fn is_permanent(self) -> bool {
        self.0 & Self::PERMANENT_MASK != 0
    }
}

impl core::ops::BitOr for HealthFailure {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl core::ops::BitOrAssign for HealthFailure {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

/// Largest supported oversampling rate (`JENT_MAX_OSR`); all cutoff tables
/// have this many entries, indexed by `osr - 1`.
pub const MAX_OSR: u32 = 20;
/// Number of measurements after a (re-)initialisation that only prime the
/// stuck test's derivative history (`JENT_STUCK_PRIME`).
pub const STUCK_PRIME: u8 = 2;
/// `JENT_APT_WINDOW_SIZE`
pub const APT_WINDOW: u32 = 512;
/// `JENT_LAG_HISTORY_SIZE`
pub const LAG_HISTORY: usize = 8;
const LAG_MASK: u32 = LAG_HISTORY as u32 - 1;
/// `JENT_LAG_WINDOW_SIZE`
pub const LAG_WINDOW: u32 = 1 << 17;
/// NTG.1 safety factor applied to the RCT cutoffs (`jent_rct_init(ec, 8)`).
pub const NTG1_RCT_SAFETY: u32 = 8;

// [PROOF L-H0] Cutoff tables of upstream 3.8.0 (jitterentropy-health.c), index osr − 1.
// Intermittent ≤ permanent; monotone in osr; RCT_MEM_CUTOFF[i] = 107·(i + 1).
pub const APT_CUTOFF: [u32; 20] = [
    325, 422, 459, 477, 488, 494, 499, 502, 505, 507, 508, 509, 510, 511, 512, 512, 512, 512, 512,
    512,
];
pub const APT_CUTOFF_PERMANENT: [u32; 20] = [
    355, 447, 479, 494, 502, 507, 510, 512, 512, 512, 512, 512, 512, 512, 512, 512, 512, 512, 512,
    512,
];
pub const APT_CUTOFF_NTG1: [u32; 20] = [
    17, 71, 136, 191, 236, 272, 301, 325, 345, 361, 375, 388, 398, 407, 415, 422, 429, 434, 439,
    444,
];
pub const APT_CUTOFF_PERMANENT_NTG1: [u32; 20] = [
    26, 92, 162, 221, 267, 303, 332, 355, 375, 390, 404, 415, 425, 433, 440, 447, 453, 458, 462,
    466,
];
pub const LAG_GLOBAL_CUTOFF: [u32; 20] = [
    66444, 93505, 104762, 110876, 114708, 117331, 119238, 120687, 121824, 122740, 123494, 124125,
    124661, 125121, 125521, 125872, 126182, 126458, 126705, 126927,
];
pub const LAG_GLOBAL_CUTOFF_PERMANENT: [u32; 20] = [
    66877, 93897, 105109, 111189, 114994, 117597, 119487, 120921, 122046, 122952, 123697, 124319,
    124848, 125302, 125696, 126042, 126347, 126618, 126861, 127080,
];
pub const LAG_LOCAL_CUTOFF: [u32; 20] = [
    38, 75, 111, 146, 181, 215, 250, 284, 318, 351, 385, 419, 452, 485, 518, 551, 584, 617, 650,
    683,
];
pub const LAG_LOCAL_CUTOFF_PERMANENT: [u32; 20] = [
    60, 119, 177, 234, 291, 347, 404, 460, 516, 571, 627, 683, 738, 793, 848, 903, 958, 1013, 1068,
    1123,
];
pub const RCT_MEM_CUTOFF: [u32; 20] = [
    107, 214, 321, 428, 535, 642, 749, 856, 963, 1070, 1177, 1284, 1391, 1498, 1605, 1712, 1819,
    1926, 2033, 2140,
];
pub const RCT_MEM_CUTOFF_PERMANENT: [u32; 20] = [
    108, 215, 322, 429, 536, 643, 750, 857, 964, 1071, 1178, 1285, 1392, 1499, 1606, 1713, 1820,
    1927, 2034, 2141,
];
pub const RCT_MEM_CUTOFF_NTG1: [u32; 20] = [
    4, 46, 134, 255, 399, 560, 733, 856, 963, 1070, 1177, 1284, 1391, 1498, 1605, 1712, 1819, 1926,
    2033, 2140,
];
pub const RCT_MEM_CUTOFF_PERMANENT_NTG1: [u32; 20] = [
    5, 50, 142, 265, 410, 572, 746, 857, 964, 1071, 1178, 1285, 1392, 1499, 1606, 1713, 1820, 1927,
    2034, 2141,
];

/// Which cutoff set `jent_health_init` selects.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HealthMode {
    Common,
    Ntg1,
}

/// Result of feeding one delta to the stuck test.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct StuckVerdict {
    /// The measurement is stuck and must not be counted as an entropy-bearing
    /// sample.
    pub stuck: bool,
    /// The RCT with memory reached its intermittent cutoff outside a recovery:
    /// the caller must run the recovery loop (upstream calls
    /// `jent_random_data` `JENT_RCT_MEM_RECOVERY_LOOP_CNT` times from inside
    /// `jent_rct_mem_insert`).
    pub rct_mem_recovery: bool,
}

#[derive(Clone, Debug)]
pub struct HealthState {
    failure: HealthFailure,
    stuck_prime: u8,

    rct_count: u32,
    rct_cutoff: u32,
    rct_cutoff_permanent: u32,

    apt_base: u64,
    apt_base_set: bool,
    apt_count: u32,
    apt_observations: u32,
    apt_cutoff: u32,
    apt_cutoff_permanent: u32,

    lag_history: [u64; LAG_HISTORY],
    lag_scoreboard: [u32; LAG_HISTORY],
    lag_observations: u32,
    lag_best: u32,
    lag_success_count: u32,
    lag_success_run: u32,
    lag_global_cutoff: u32,
    lag_global_cutoff_permanent: u32,
    lag_local_cutoff: u32,
    lag_local_cutoff_permanent: u32,

    rct_mem_count: u32,
    rct_mem_ctr: u32,
    rct_mem_nosr: u32,
    rct_mem_cutoff: u32,
    rct_mem_cutoff_permanent: u32,
    in_recovery: bool,
}

impl HealthState {
    /// `jent_health_init` on a zeroed collector. `None` for `osr == 0` or
    /// `osr > MAX_OSR`.
    pub fn new(osr: u32, mode: HealthMode) -> Option<Self> {
        let mut h = Self {
            failure: HealthFailure::NONE,
            stuck_prime: 0,
            rct_count: 0,
            rct_cutoff: 0,
            rct_cutoff_permanent: 0,
            apt_base: 0,
            apt_base_set: false,
            apt_count: 0,
            apt_observations: 0,
            apt_cutoff: 0,
            apt_cutoff_permanent: 0,
            lag_history: [0; LAG_HISTORY],
            lag_scoreboard: [0; LAG_HISTORY],
            lag_observations: 0,
            lag_best: 0,
            lag_success_count: 0,
            lag_success_run: 0,
            lag_global_cutoff: 0,
            lag_global_cutoff_permanent: 0,
            lag_local_cutoff: 0,
            lag_local_cutoff_permanent: 0,
            rct_mem_count: 0,
            rct_mem_ctr: 0,
            rct_mem_nosr: 0,
            rct_mem_cutoff: 0,
            rct_mem_cutoff_permanent: 0,
            in_recovery: false,
        };
        if h.init(osr, mode) {
            Some(h)
        } else {
            None
        }
    }

    /// `jent_health_init`: resets the RCT count, the APT base, the lag
    /// predictor and the stuck priming, and selects the cutoffs for `osr`.
    /// Failure bits and the RCT-with-memory window are left untouched, as
    /// upstream. Returns `false` (and changes nothing but the RCT count) for an
    /// out-of-range `osr`.
    // [PROOF L-H0] Accepts exactly 1 ≤ osr ≤ 20; C_RCT = 30·osr, C_RCT,P = 60·osr
    // (NTG.1: ⌈·/8⌉); never modifies the failure mask F.
    pub fn init(&mut self, osr: u32, mode: HealthMode) -> bool {
        self.rct_count = 0;
        if osr == 0 || osr > MAX_OSR {
            return false;
        }
        let i = (osr - 1) as usize;
        self.apt_base_set = false;
        self.lag_reset();
        self.stuck_prime = STUCK_PRIME;

        self.lag_global_cutoff = LAG_GLOBAL_CUTOFF[i];
        self.lag_global_cutoff_permanent = LAG_GLOBAL_CUTOFF_PERMANENT[i];
        self.lag_local_cutoff = LAG_LOCAL_CUTOFF[i];
        self.lag_local_cutoff_permanent = LAG_LOCAL_CUTOFF_PERMANENT[i];

        self.rct_cutoff = 30 * osr;
        self.rct_cutoff_permanent = 60 * osr;
        match mode {
            HealthMode::Common => {
                self.apt_cutoff = APT_CUTOFF[i];
                self.apt_cutoff_permanent = APT_CUTOFF_PERMANENT[i];
                self.rct_mem_cutoff = RCT_MEM_CUTOFF[i];
                self.rct_mem_cutoff_permanent = RCT_MEM_CUTOFF_PERMANENT[i];
            }
            HealthMode::Ntg1 => {
                self.apt_cutoff = APT_CUTOFF_NTG1[i];
                self.apt_cutoff_permanent = APT_CUTOFF_PERMANENT_NTG1[i];
                self.rct_cutoff = self.rct_cutoff.div_ceil(NTG1_RCT_SAFETY);
                self.rct_cutoff_permanent = self.rct_cutoff_permanent.div_ceil(NTG1_RCT_SAFETY);
                self.rct_mem_cutoff = RCT_MEM_CUTOFF_NTG1[i];
                self.rct_mem_cutoff_permanent = RCT_MEM_CUTOFF_PERMANENT_NTG1[i];
            }
        }
        true
    }

    /// All failure bits raised so far (sticky).
    pub fn failure(&self) -> HealthFailure {
        self.failure
    }

    /// Compatibility alias of [`Self::failure`].
    pub fn last_failure(&self) -> HealthFailure {
        self.failure
    }

    pub(crate) fn raise(&mut self, f: HealthFailure) {
        self.failure |= f;
    }

    /// Start of one 256-bit block (`jent_random_data_one`): open a new
    /// RCT-with-memory window of `nosr` measurements.
    pub fn begin_block(&mut self, nosr: u32) {
        self.rct_mem_ctr = 0;
        self.rct_mem_nosr = nosr;
    }

    pub fn set_in_recovery(&mut self, v: bool) {
        self.in_recovery = v;
    }

    pub fn rct_cutoff(&self) -> u32 {
        self.rct_cutoff
    }
    pub fn rct_cutoff_permanent(&self) -> u32 {
        self.rct_cutoff_permanent
    }

    /// `jent_health_duplicate`: carry the test state of the collector being
    /// replaced after an intermittent failure into its successor, primed so
    /// that a repetition of the failure is only reported as permanent.
    // [PROOF L-H6] F unchanged; rct_count := C_RCT (a continued stuck run fails
    // permanently after C_RCT,P − C_RCT more stuck deltas); lag state copied (Inv-LAG
    // transfers). [PROOF N-4] The rct_mem priming is dead, as upstream: begin_block
    // zeroes the window counter and the next insert then zeroes the count.
    pub fn duplicate_from(&mut self, old: &HealthState) {
        self.rct_count = self.rct_cutoff;
        self.rct_mem_count = old.rct_mem_cutoff;
        if old.apt_observations != 0 {
            self.apt_reinit(old.apt_base, 0, old.apt_observations);
        }
        self.lag_success_run = old.lag_success_run;
        self.lag_success_count = old.lag_success_count;
        self.lag_best = old.lag_best;
        self.lag_observations = old.lag_observations;
        self.lag_scoreboard = old.lag_scoreboard;
        self.lag_history = old.lag_history;
    }

    #[inline]
    fn lag_hist(&self, loc: u32) -> u64 {
        self.lag_history
            [(self.lag_observations.wrapping_sub(loc).wrapping_sub(1) & LAG_MASK) as usize]
    }

    /// `jent_stuck`: classify one delta and feed all health tests.
    // [PROOF L-H5] stuck(Δ) ⟺ Δ = 0 ∨ Δ − h₀ = 0 ∨ (Δ − h₀) − (h₀ − h₁) = 0 over the lag
    // history (h₀ newest). While priming (2 deltas) only the history is fed and the
    // verdict is "stuck". F only grows, by defined bits only. Order as upstream
    // jent_stuck: APT, lag, RCT, RCT-mem — all see every non-priming delta.
    pub fn stuck(&mut self, delta: u64) -> StuckVerdict {
        let delta2 = delta.wrapping_sub(self.lag_hist(0));
        let delta3 = delta2.wrapping_sub(self.lag_hist(0).wrapping_sub(self.lag_hist(1)));
        let stuck = delta == 0 || delta2 == 0 || delta3 == 0;

        if self.stuck_prime > 0 {
            self.stuck_prime -= 1;
            self.lag_insert(delta);
            return StuckVerdict {
                stuck: true,
                rct_mem_recovery: false,
            };
        }

        self.apt_insert(delta);
        self.lag_insert(delta);
        self.rct_insert(stuck);
        let rct_mem_recovery = self.rct_mem_insert(stuck);
        StuckVerdict {
            stuck,
            rct_mem_recovery,
        }
    }

    // [PROOF L-H1] c' = stuck ? sat(c + 1) : 0; c = length of the current stuck run.
    // RCT_P ⟺ c' ≥ C_P; RCT ⟺ c' = C < C_P (SP 800-90B §4.4.1).
    fn rct_insert(&mut self, stuck: bool) {
        if stuck {
            self.rct_count = self.rct_count.saturating_add(1);
            if self.rct_count >= self.rct_cutoff_permanent {
                self.failure |= HealthFailure::RCT.permanent();
            } else if self.rct_count == self.rct_cutoff {
                self.failure |= HealthFailure::RCT;
            }
        } else {
            self.rct_count = 0;
        }
    }

    fn apt_reinit(&mut self, delta: u64, count: u32, observations: u32) {
        self.apt_base = delta;
        self.apt_base_set = true;
        self.apt_count = if count != 0 { count } else { self.apt_cutoff };
        self.apt_observations = observations;
    }

    // [PROOF L-H2] Disjoint windows of 512: the first Δ of a window is the base (B = 1);
    // B counts repetitions of the base; APT_P ⟺ B ≥ C_P, APT ⟺ B = C < C_P (§4.4.2).
    fn apt_insert(&mut self, delta: u64) {
        if !self.apt_base_set {
            self.apt_reinit(delta, 1, 1);
            return;
        }
        if delta == self.apt_base {
            self.apt_count = self.apt_count.saturating_add(1);
            if self.apt_count >= self.apt_cutoff_permanent {
                self.failure |= HealthFailure::APT.permanent();
            } else if self.apt_count == self.apt_cutoff {
                self.failure |= HealthFailure::APT;
            }
        }
        self.apt_observations += 1;
        if self.apt_observations >= APT_WINDOW {
            self.apt_base_set = false;
        }
    }

    fn lag_reset(&mut self) {
        self.lag_success_count = 0;
        self.lag_success_run = 0;
        self.lag_best = 0;
        self.lag_observations = 0;
        self.lag_scoreboard = [0; LAG_HISTORY];
        self.lag_history = [0; LAG_HISTORY];
    }

    // [PROOF L-H3] Inv-LAG: n < 2^17 ∧ best < 8 ∧ ∀i. score_i ≤ n ∧ run ≤ succ ≤ n
    // is preserved (no overflow, no out-of-bounds). Prediction = h_best; LAG_P ⟺ run ≥
    // C_loc,P ∨ succ ≥ C_glob,P; LAG ⟺ otherwise run ≥ C_loc ∨ succ ≥ C_glob (§6.3.8).
    fn lag_insert(&mut self, delta: u64) {
        if (self.lag_observations as usize) < LAG_HISTORY {
            self.lag_history[self.lag_observations as usize] = delta;
            self.lag_observations += 1;
            return;
        }

        if self.lag_hist(self.lag_best) == delta {
            self.lag_success_count += 1;
            self.lag_success_run += 1;
            if self.lag_success_run >= self.lag_local_cutoff_permanent
                || self.lag_success_count >= self.lag_global_cutoff_permanent
            {
                self.failure |= HealthFailure::LAG.permanent();
            } else if self.lag_success_run >= self.lag_local_cutoff
                || self.lag_success_count >= self.lag_global_cutoff
            {
                self.failure |= HealthFailure::LAG;
            }
        } else {
            self.lag_success_run = 0;
        }

        for i in 0..LAG_HISTORY as u32 {
            if self.lag_hist(i) == delta {
                self.lag_scoreboard[i as usize] += 1;
                if self.lag_scoreboard[i as usize] > self.lag_scoreboard[self.lag_best as usize] {
                    self.lag_best = i;
                }
            }
        }

        self.lag_history[(self.lag_observations & LAG_MASK) as usize] = delta;
        self.lag_observations += 1;
        if self.lag_observations >= LAG_WINDOW {
            self.lag_reset();
        }
    }

    /// Returns `true` when the recovery loop must be run by the caller.
    // [PROOF L-H4] Inv-RCTM: ctr ≤ nosr ∧ (ctr = 0 ∨ count ≤ ⌈ctr/3⌉). Only every third
    // slot of the window counts. Recovery ⟺ ¬in_recovery ∧ count = C (count := 0);
    // RCT_MEM only inside a recovery; both bits only inside the window. [PROOF N-7]
    // ctr is advanced here, before the caller's recovery (upstream: after); equal,
    // because the recovery ends its own block with ctr = nosr.
    fn rct_mem_insert(&mut self, stuck: bool) -> bool {
        let mut recovery = false;
        if self.rct_mem_ctr == 0 {
            self.rct_mem_count = 0;
        }
        let in_window = self.rct_mem_ctr < self.rct_mem_nosr;
        let skip = self.rct_mem_ctr % 3 != 0;

        if stuck && in_window && !skip {
            self.rct_mem_count += 1;
        }

        if self.rct_mem_count >= self.rct_mem_cutoff_permanent {
            if in_window {
                self.failure |= HealthFailure::RCT_MEMORY.permanent();
            }
        } else if self.rct_mem_count == self.rct_mem_cutoff {
            if !self.in_recovery {
                self.rct_mem_count = 0;
                recovery = true;
            } else if in_window {
                self.failure |= HealthFailure::RCT_MEMORY;
            }
        }

        if in_window {
            self.rct_mem_ctr += 1;
        }
        recovery
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn primed(osr: u32, mode: HealthMode) -> HealthState {
        let mut h = HealthState::new(osr, mode).expect("valid osr");
        h.begin_block(u32::MAX);
        h
    }

    #[test]
    fn osr_bounds() {
        assert!(HealthState::new(0, HealthMode::Common).is_none());
        assert!(HealthState::new(21, HealthMode::Common).is_none());
        assert!(HealthState::new(20, HealthMode::Ntg1).is_some());
    }

    #[test]
    fn zero_delta_is_stuck_not_an_error() {
        let mut h = primed(3, HealthMode::Common);
        for d in [5u64, 9, 20] {
            h.stuck(d);
        }
        assert!(h.stuck(0).stuck);
        assert!(h.failure().is_empty());
    }

    #[test]
    fn rct_intermittent_then_permanent() {
        let mut h = primed(3, HealthMode::Common);
        let mut n = 0;
        while !h.failure().contains(HealthFailure::RCT) {
            h.stuck(7);
            n += 1;
        }
        // two priming measurements, then 30 * osr stuck ones
        assert_eq!(n, 2 + 90);
        assert!(!h.failure().is_permanent());
        while !h.failure().is_permanent() {
            h.stuck(7);
            n += 1;
        }
        assert_eq!(n, 2 + 180);
        assert!(h.failure().contains(HealthFailure::RCT.permanent()));
    }

    #[test]
    fn ntg1_rct_uses_safety_factor() {
        let h = HealthState::new(3, HealthMode::Ntg1).expect("valid osr");
        assert_eq!(h.rct_cutoff(), 12);
        assert_eq!(h.rct_cutoff_permanent(), 23);
    }

    #[test]
    fn duplicate_primes_rct_to_cutoff() {
        let old = primed(3, HealthMode::Common);
        let mut new = primed(4, HealthMode::Common);
        new.duplicate_from(&old);
        assert_eq!(new.rct_count, new.rct_cutoff);
        assert_eq!(new.rct_mem_count, old.rct_mem_cutoff);
    }
}

#[cfg(any(test, kani))]
#[path = "../verification/harness/health.rs"]
mod verification;
