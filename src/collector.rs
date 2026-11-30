//! Entropy collector, a port of the upstream jitterentropy-library 3.8.0
//! collection loop (`jitterentropy-noise.c`, `jitterentropy-base.c`).
//!
//! One *measurement* is: memory-access loop, one time stamp, delta to the
//! previous time stamp divided by the timer GCD, stuck/health test, SHA3-256
//! hash loop, and insertion of the delta into the entropy pool. One 256-bit
//! output block is produced after `roundup3((256 + safety) * osr)` measurements
//! that were not stuck. The entropy pool is SHAKE256; each block squeezes 32
//! output bytes plus 32 bytes that re-key the pool (backtracking resistance).

#[cfg(feature = "alloc")]
use alloc::{vec, vec::Vec};
use sha3::{Digest, Sha3_256};
use zeroize::Zeroize;

use crate::conditioner::{Conditioner, Shake256Conditioner};
use crate::error::{InitError, ReadError};
use crate::flags::Flags;
use crate::health::{HealthFailure, HealthMode, HealthState};
#[cfg(feature = "alloc")]
use crate::memory::MemoryNoise;
use crate::memory::PRNG_SEED;
use crate::status::Status;
use crate::timer::{CallbackTimer, PlatformTimer, Timer};
use crate::JENT_VERSION;

/// `JENT_MIN_OSR`: smaller requested values (including 0) are raised to it.
// [PROOF A-3] osr ∈ [3, 20] after clamping, as upstream 3.8.0.
pub const MIN_OSR: u32 = 3;
/// `JENT_MAX_OSR`: larger requested values are rejected.
pub const MAX_OSR: u32 = crate::health::MAX_OSR;
/// `DATA_SIZE_BITS`: entropy (and output) per block.
pub const DATA_SIZE_BITS: u32 = 256;
pub const DATA_SIZE_BYTES: usize = (DATA_SIZE_BITS / 8) as usize;
/// `ENTROPY_SAFETY_FACTOR`: extra samples per block in FIPS/NTG.1 mode.
pub const ENTROPY_SAFETY_FACTOR: u32 = 64 + 1;
/// `JENT_POWERUP_TESTLOOPCOUNT`
pub const POWERUP_TESTLOOPCOUNT: usize = 1024;
/// Discarded warm-up measurements of the power-up test (`CLEARCACHE`).
pub const POWERUP_CLEARCACHE: usize = 100;
/// `JENT_STUCK_INIT_THRES(JENT_POWERUP_TESTLOOPCOUNT)`
pub const POWERUP_STUCK_THRESHOLD: usize = POWERUP_TESTLOOPCOUNT * 9 / 10;
/// `JENT_MEM_ACC_LOOP_DEFAULT`
pub const MEM_ACC_LOOP_DEFAULT: usize = 128;
/// `JENT_MEM_ACC_LOOP_INIT`
pub const MEM_ACC_LOOP_INIT: usize = 3;
/// `JENT_HASH_LOOP_INIT`
pub const HASH_LOOP_INIT: usize = 3;
/// `JENT_RCT_MEM_RECOVERY_LOOP_CNT`
pub const RCT_MEM_RECOVERY_LOOPS: usize = 10;

const POOL_LABEL: &[u8] = b"jitterentropy-rs/v2 pool";
const CHAIN_LABEL: &[u8] = b"jitterentropy-rs/v2 chain";

/// `JENT_ADJUSTED_MEASURE_JITTER_LOOP_CTR`: number of non-stuck
/// measurements per 256-bit block, `roundup3((256 + safety) * osr)`.
// [PROOF L-C1] n_osr = roundup3((256 + 65·fips)·osr) ∈ [768, 6420]; n_osr/3 = 107·osr
// = C_RCTmem in FIPS mode and < C_RCTmem otherwise (RCT-mem cannot fire outside FIPS).
pub const fn measure_loop_count(osr: u32, fips: bool) -> u64 {
    let safety = if fips { ENTROPY_SAFETY_FACTOR } else { 0 } as u64;
    let n = (DATA_SIZE_BITS as u64 + safety) * osr as u64;
    n.div_ceil(3) * 3
}

/// `jent_gcd64`
// [PROOF L-C2] Euclid: the greatest common divisor; gcd(a, b) = 0 ⟺ a = b = 0.
pub fn gcd_u64(mut a: u64, mut b: u64) -> u64 {
    if a < b {
        core::mem::swap(&mut a, &mut b);
    }
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

/// Online form of `jent_gcd_analyze_internal` + `jent_gcd_verdict`.
#[derive(Clone, Copy, Debug, Default)]
pub struct GcdAnalysis {
    nelem: usize,
    last: u64,
    running_gcd: u64,
    delta_sum: u64,
}

impl GcdAnalysis {
    pub fn add(&mut self, delta: u64) {
        if self.nelem == 0 {
            self.running_gcd = delta;
        } else {
            self.delta_sum = self.delta_sum.saturating_add(delta.abs_diff(self.last));
            self.running_gcd = gcd_u64(delta, self.running_gcd);
        }
        self.last = delta;
        self.nelem += 1;
    }

    /// The GCD to divide future deltas by, or the power-up error.
    // [PROOF L-C3] Ok(g) ⇒ 1 ≤ g < 2^31 − 1 ∧ g | every power-up delta: the division
    // in `measure` is total (all-zero deltas give delta_sum = 0 < nelem ⇒ Err).
    pub fn verdict(&self, osr: u32) -> Result<u64, InitError> {
        if self.nelem == 0 {
            return Err(InitError::TimerNotMonotonic);
        }
        let sum = self
            .delta_sum
            .checked_div(self.running_gcd)
            .unwrap_or(self.delta_sum);
        if sum.saturating_mul(osr as u64) < self.nelem as u64 {
            return Err(InitError::MinimalVariationOfVariation);
        }
        if self.running_gcd >= (u32::MAX / 2) as u64 {
            return Err(InitError::TimerTooCoarse);
        }
        Ok(self.running_gcd)
    }
}

/// Which noise source a measurement exercises (`jent_measure_jitter*`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Source {
    /// Memory access and hash loop together (`jent_measure_jitter`).
    Combined,
    /// Memory access only, timed on its own (NTG.1/FIPS startup).
    Memory,
    /// Hash loop only, timed on its own (NTG.1/FIPS startup).
    Sha3,
}

/// `enum jent_startup_state`
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StartupState {
    Memory,
    Sha3,
    Completed,
}

#[derive(Clone, Debug)]
pub struct EntropyCollectorBuilder {
    osr: u32,
    flags: Flags,
    memory_size: Option<usize>,
}

impl Default for EntropyCollectorBuilder {
    fn default() -> Self {
        Self {
            osr: MIN_OSR,
            flags: Flags::empty(),
            memory_size: None,
        }
    }
}

impl EntropyCollectorBuilder {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn osr(mut self, osr: u32) -> Self {
        self.osr = osr;
        self
    }
    pub fn flags(mut self, flags: Flags) -> Self {
        self.flags = flags;
        self
    }
    /// Explicit size in bytes (a power of two) of the memory-access region,
    /// overriding the flag-selected size. Treated as a caller-set size, so
    /// it is kept across health-failure resets.
    pub fn memory_size(mut self, memory_size: usize) -> Self {
        self.memory_size = Some(memory_size);
        self
    }

    pub fn build(self) -> Result<EntropyCollector<PlatformTimer>, InitError> {
        EntropyCollector::with_timer(self.osr, self.flags, self.memory_size, PlatformTimer)
    }

    pub fn build_with_timer<T: Timer>(self, timer: T) -> Result<EntropyCollector<T>, InitError> {
        EntropyCollector::with_timer(self.osr, self.flags, self.memory_size, timer)
    }

    pub fn build_with_callback<F: FnMut() -> u64>(
        self,
        f: F,
    ) -> Result<EntropyCollector<CallbackTimer<F>>, InitError> {
        self.build_with_timer(CallbackTimer::new(f))
    }
}

// [PROOF D-STATE] S = (osr, flags, τ = prev_time, g = gcd, M = memory, η = health
// incl. failure mask F, π = pool, startup_state, fips). Only `timer` is read from
// the environment (A-1).
pub struct EntropyCollector<T: Timer = PlatformTimer> {
    osr: u32,
    flags: Flags,
    timer: T,
    #[cfg(feature = "alloc")]
    memory: Option<MemoryNoise>,
    #[cfg_attr(not(feature = "alloc"), allow(dead_code))]
    memory_size_override: Option<usize>,
    max_mem_set: bool,
    hash_loop_count: usize,
    health: HealthState,
    pool: Shake256Conditioner,
    prev_time: u64,
    gcd: u64,
    fips: bool,
    startup_state: StartupState,
    reinit_count: u32,
}

impl EntropyCollector<PlatformTimer> {
    pub fn new(osr: u32, flags: Flags) -> Result<Self, InitError> {
        Self::with_timer(osr, flags, None, PlatformTimer)
    }
}

impl<T: Timer> EntropyCollector<T> {
    pub fn osr(&self) -> u32 {
        self.osr
    }

    pub fn flags(&self) -> Flags {
        self.flags
    }

    /// Common timer GCD established by the power-up test; every delta is
    /// divided by it.
    pub fn timer_gcd(&self) -> u64 {
        self.gcd
    }

    /// Number of health-failure resets this collector went through.
    pub fn reinit_count(&self) -> u32 {
        self.reinit_count
    }

    /// `jent_entropy_init_ex` + `jent_entropy_collector_alloc`.
    pub fn with_timer(
        osr: u32,
        flags: Flags,
        memory_size: Option<usize>,
        timer: T,
    ) -> Result<Self, InitError> {
        let fips = flags.contains(Flags::FORCE_FIPS)
            || flags.contains(Flags::NTG1)
            || cfg!(feature = "force-fips");
        let mut flags = flags;
        if fips {
            flags |= Flags::FORCE_SECURE_MEM;
        }
        // Arguments every allocation refuses (EPROGERR).
        if osr > MAX_OSR
            || (flags.contains(Flags::DISABLE_MEMORY_ACCESS) && fips)
            || (flags.contains(Flags::FORCE_INTERNAL_TIMER)
                && flags.contains(Flags::DISABLE_INTERNAL_TIMER))
        {
            return Err(InitError::ProgrammingError);
        }
        // This crate has no internal (thread-based) timer: a request to force
        // it fails as upstream does without JENT_CONF_ENABLE_INTERNAL_TIMER.
        if flags.contains(Flags::FORCE_INTERNAL_TIMER) {
            return Err(InitError::TimerUnavailable);
        }
        if !conditioner_selftest() {
            return Err(InitError::Hash);
        }
        if flags.contains(Flags::NTG1) {
            flags |= Flags::DISABLE_INTERNAL_TIMER;
        }

        let mut ec = Self {
            osr: osr.max(MIN_OSR),
            flags,
            timer,
            #[cfg(feature = "alloc")]
            memory: None,
            memory_size_override: memory_size,
            max_mem_set: flags.memsize_field() != 0 || memory_size.is_some(),
            hash_loop_count: flags.hash_loop().count(),
            health: HealthState::new(MIN_OSR, HealthMode::Common)
                .ok_or(InitError::ProgrammingError)?,
            pool: Shake256Conditioner::default(),
            prev_time: 0,
            gcd: 1,
            fips,
            startup_state: StartupState::Completed,
            reinit_count: 0,
        };
        ec.configure(ec.osr, flags)?;
        ec.startup()?;
        Ok(ec)
    }

    fn health_mode(&self) -> HealthMode {
        if self.flags.contains(Flags::NTG1) {
            HealthMode::Ntg1
        } else {
            HealthMode::Common
        }
    }

    /// Allocate the noise sources for `(osr, flags)`, run the power-up test
    /// on them and reset the collector to a freshly allocated state
    /// (`jent_entropy_init_ex` followed by `jent_entropy_collector_alloc_internal`).
    fn configure(&mut self, osr: u32, mut flags: Flags) -> Result<(), InitError> {
        if !(MIN_OSR..=MAX_OSR).contains(&osr) {
            return Err(InitError::ProgrammingError);
        }
        #[cfg(feature = "alloc")]
        {
            self.memory = None;
            if !flags.contains(Flags::DISABLE_MEMORY_ACCESS) {
                flags = flags.update_memsize(0);
                let size = self.memory_size_override.unwrap_or(flags.memory_bytes());
                self.memory = Some(MemoryNoise::new(size).ok_or(InitError::Memory)?);
            }
        }
        if self.fips && self.memory_len() == 0 {
            // FIPS/NTG.1 need the memory noise source (jent_memaccess_contradicts)
            return Err(InitError::ProgrammingError);
        }
        flags = flags.update_hashloop(0);
        self.osr = osr;
        self.flags = flags;
        self.hash_loop_count = flags.hash_loop().count();

        self.gcd = self.power_up_test()?;

        self.health =
            HealthState::new(osr, self.health_mode()).ok_or(InitError::ProgrammingError)?;
        self.pool = Shake256Conditioner::default();
        self.pool.absorb(POOL_LABEL);
        self.startup_state = if self.fips {
            StartupState::Memory
        } else {
            StartupState::Completed
        };
        Ok(())
    }

    /// `jent_time_entropy_init`: returns the timer GCD on success.
    fn power_up_test(&mut self) -> Result<u64, InitError> {
        let fips = self.fips;
        self.fips = true;
        self.gcd = 1;
        self.prev_time = 0;
        self.health =
            HealthState::new(self.osr, self.health_mode()).ok_or(InitError::ProgrammingError)?;
        let r = self.power_up_test_inner();
        self.fips = fips;
        r
    }

    // [PROOF D-POWERUP] 1 + 100 + 1024 health-tested measurements (FIPS cutoffs);
    // rejects a zero delta, > 3 backwards steps, any health failure, a GCD verdict
    // error (L-C3) and > 90 % stuck; returns g.
    fn power_up_test_inner(&mut self) -> Result<u64, InitError> {
        let map = |_: ReadError| InitError::TimerUnavailable;
        self.measure(Source::Combined, false).map_err(map)?;

        let mut gcd = GcdAnalysis::default();
        let mut time_backwards = 0usize;
        let mut count_stuck = 0usize;
        for i in 0..POWERUP_CLEARCACHE + POWERUP_TESTLOOPCOUNT {
            let start = self.prev_time;
            let (delta, stuck) = self.measure(Source::Combined, true).map_err(map)?;
            let end = self.prev_time;

            if start == 0 || end == 0 {
                return Err(InitError::TimerUnavailable);
            }
            if delta == 0 {
                return Err(InitError::TimerTooCoarse);
            }
            if i < POWERUP_CLEARCACHE {
                continue;
            }
            if stuck {
                count_stuck += 1;
            }
            if end <= start {
                time_backwards += 1;
                continue;
            }
            gcd.add(delta);
        }

        if time_backwards > 3 {
            return Err(InitError::TimerNotMonotonic);
        }
        let f = self.health.failure();
        if !f.is_empty() {
            return Err(
                if f.contains(HealthFailure::RCT) || f.contains(HealthFailure::RCT.permanent()) {
                    InitError::Rct
                } else {
                    InitError::Health
                },
            );
        }
        let g = gcd.verdict(self.osr)?;
        if count_stuck > POWERUP_STUCK_THRESHOLD {
            return Err(InitError::Stuck);
        }
        Ok(g)
    }

    /// `jent_entropy_collector_startup`: run the (FIPS/NTG.1 staged) start-up
    /// collection, resetting on health failures.
    // [PROOF T-S3] Terminates: each pass either completes the staged start-up or
    // resets, and every reset raises osr by ≥ 1 or fails (osr ≤ 20); nested resets
    // use startup = false.
    fn startup(&mut self) -> Result<(), InitError> {
        loop {
            self.random_data()
                .map_err(|_| InitError::TimerUnavailable)?;
            let f = self.reported_failure();
            if !f.is_empty() {
                if !self.fips {
                    return Err(InitError::Health);
                }
                self.health_failure_reset(false)
                    .map_err(|_| InitError::Health)?;
            }
            if self.startup_state == StartupState::Completed {
                return Ok(());
            }
        }
    }

    /// `jent_health_failure_reset`: replace this collector, after an
    /// intermittent health failure, by one with a higher OSR, a larger hash
    /// loop and (unless set by the caller) a larger memory region, whose health
    /// tests continue from the old state such that a repetition of the failure
    /// is reported as permanent. On error the collector keeps reporting its
    /// original failure. Crate-private, as upstream: it is only invoked for
    /// reported intermittent failures (and during FIPS start-up), so it can
    /// never clear a permanent failure of a running collector.
    // [PROOF N-2] Crate-private (fixed in e464470): called only by fill_bytes_safe on a
    // reported intermittent error (⇒ FIPS ∧ no permanent bit, L-C4) and by FIPS
    // start-up, so it never clears a permanent failure of a running collector (T-S2).
    // On error F ⊇ old F ≠ ∅: the collector keeps failing.
    pub(crate) fn health_failure_reset(&mut self, startup: bool) -> Result<(), ReadError> {
        let old = self.health.clone();
        let r = self.health_failure_reset_inner(startup, &old);
        if r.is_err() {
            self.health.raise(old.failure());
            if self.health.failure().is_empty() {
                self.health.raise(HealthFailure::RCT.permanent());
            }
        }
        r.map_err(|_| ReadError::from_health(self.health.failure()))
    }

    fn health_failure_reset_inner(&mut self, startup: bool, old: &HealthState) -> Result<(), ()> {
        let mut osr = self.osr + 1;
        if osr > MAX_OSR {
            return Err(());
        }
        let mut flags = self.flags;
        if self.fips {
            flags |= Flags::DISABLE_INTERNAL_TIMER;
        }
        if !self.max_mem_set {
            flags = flags.update_memsize(1);
        }
        flags = flags.update_hashloop(1);

        while self.configure(osr, flags).is_err() {
            osr += 1;
            if osr > MAX_OSR {
                return Err(());
            }
        }
        self.reinit_count += 1;
        if startup {
            self.startup().map_err(|_| ())?;
        }
        self.health.duplicate_from(old);
        Ok(())
    }

    pub fn status(&self) -> Status {
        Status::new(
            self.osr,
            self.flags,
            self.memory_len(),
            self.health.failure().bits(),
        )
    }

    pub fn version(&self) -> u32 {
        JENT_VERSION
    }

    /// Health failures reported to the caller (`jent_health_failure`): all of
    /// them in FIPS/NTG.1 mode, as upstream. Outside FIPS mode upstream
    /// reports none; this crate still reports permanent failures, which also
    /// bounds the collection loop for a timer that is stuck for good.
    // [PROOF N-1] F_rep = F in FIPS mode, F ∩ PERMANENT_MASK otherwise (upstream: ∅). The
    // deviation reports permanent failures outside FIPS and makes T-S3 hold there.
    fn reported_failure(&self) -> HealthFailure {
        let f = self.health.failure();
        if self.fips {
            f
        } else {
            HealthFailure(f.bits() & HealthFailure::PERMANENT_MASK)
        }
    }

    /// `jent_read_entropy(ec, NULL, 0)`: the health status of the collector.
    pub fn health_status(&self) -> Result<(), ReadError> {
        let f = self.reported_failure();
        if f.is_empty() {
            Ok(())
        } else {
            Err(ReadError::from_health(f))
        }
    }

    /// `jent_read_entropy`: fill `out`, 32 bytes per collected block. On error
    /// `out` is wiped and nothing is returned. An empty `out` only queries the
    /// health status.
    // [PROOF T-S1] Fail closed: Err(_) ⇒ out = 0^len, even if earlier blocks of the
    // same call succeeded. [PROOF T-S2] F_rep ≠ ∅ ⇒ Err(from_health(F_rep)) before any
    // timer read (health_status runs first).
    pub fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), ReadError> {
        if out.is_empty() {
            return self.health_status();
        }
        if let Err(e) = self.try_fill_bytes(out) {
            out.zeroize();
            return Err(e);
        }
        Ok(())
    }

    /// `jent_read_entropy_safe`: as [`Self::fill_bytes`], but an intermittent
    /// health failure resets the collector (see
    /// [`Self::health_failure_reset`]) and the read is retried.
    // [PROOF T-S3] Each retry follows a successful reset, which raised osr by ≥ 1:
    // at most MAX_OSR − MIN_OSR = 17 retries. Permanent errors are returned (T-S2).
    pub fn fill_bytes_safe(&mut self, out: &mut [u8]) -> Result<(), ReadError> {
        if out.is_empty() {
            return self.health_status();
        }
        loop {
            match self.fill_bytes(out) {
                Err(e) if e.is_intermittent() => {
                    if self.health_failure_reset(true).is_err() {
                        return Err(e);
                    }
                }
                r => return r,
            }
        }
    }

    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), ReadError> {
        self.health_status()?;
        for chunk in out.chunks_mut(DATA_SIZE_BYTES) {
            let mut block = self.block()?;
            chunk.copy_from_slice(&block[..chunk.len()]);
            block.zeroize();
        }
        Ok(())
    }

    #[cfg(feature = "alloc")]
    pub fn read_entropy(&mut self, len: usize) -> Result<Vec<u8>, ReadError> {
        let mut out = vec![0u8; len];
        self.fill_bytes(&mut out)?;
        Ok(out)
    }

    /// One 256-bit block: collect, check health, squeeze.
    #[inline(never)]
    // [PROOF D-BLOCK] B_k = Z[0..32] with Z = π.squeeze(64) over the deltas of this block;
    // π := absorb(CHAIN ‖ Z[32..64]) (D-COND). Output only if F_rep = ∅ after
    // collection. [PROOF T-E1] H(B_k | past) ≤ min(256, Σ_reads h).
    fn block(&mut self) -> Result<[u8; DATA_SIZE_BYTES], ReadError> {
        self.random_data()?;
        self.health_status()?;
        let pool = core::mem::take(&mut self.pool);
        let mut squeezed = pool.finalize_block();
        let mut out = [0u8; DATA_SIZE_BYTES];
        out.copy_from_slice(&squeezed[..DATA_SIZE_BYTES]);
        self.pool.absorb(CHAIN_LABEL);
        self.pool.absorb(&squeezed[DATA_SIZE_BYTES..]);
        squeezed.zeroize();
        Ok(out)
    }

    /// `jent_random_data`
    // [PROOF T-E0] Completed: one priming measurement (absorbed, not health-tested)
    // plus random_data_one; FIPS/NTG.1 start-up: one memory-only and one SHA-3-only
    // block, each followed by jent_health_init (re-arms stuck priming).
    fn random_data(&mut self) -> Result<(), ReadError> {
        match self.startup_state {
            StartupState::Memory => {
                self.random_data_one(Source::Memory)?;
                self.startup_state = StartupState::Sha3;
                self.health.init(self.osr, self.health_mode());
                self.random_data_one(Source::Sha3)?;
                self.startup_state = StartupState::Completed;
                self.health.init(self.osr, self.health_mode());
            }
            StartupState::Sha3 => {
                self.random_data_one(Source::Sha3)?;
                self.startup_state = StartupState::Completed;
                self.health.init(self.osr, self.health_mode());
            }
            StartupState::Completed => {
                // priming of prev_time, outside the health tests
                self.measure(Source::Combined, false)?;
                self.random_data_one(Source::Combined)?;
            }
        }
        Ok(())
    }

    /// `jent_random_data_one`: collect `measure_loop_count` measurements that
    /// are not stuck, or stop at the first reported health failure.
    #[inline(never)]
    // [PROOF T-S3] Ends after n_osr non-stuck measurements or at F_rep ≠ ∅. Fewer than
    // C_RCT,P = 60·osr consecutive stuck measurements precede RCT_P (L-H1), which is
    // always reported (N-1): ≤ 2 + (n_osr + 1)·60·osr iterations (2 = stuck priming). The guard below is
    // unreachable (L-C1). [PROOF T-E2] Under A-4 the block absorbs ≥ n_osr/osr ≥
    // 256 + 65·fips bits.
    fn random_data_one(&mut self, source: Source) -> Result<(), ReadError> {
        let nosr = measure_loop_count(self.osr, self.fips);
        if nosr > u16::MAX as u64 || nosr < DATA_SIZE_BITS as u64 {
            self.health.raise(HealthFailure::RCT_MEMORY.permanent());
            return Ok(());
        }
        self.health.begin_block(nosr as u32);
        let mut ctr = 0u64;
        while self.reported_failure().is_empty() {
            let (_, stuck) = self.measure(source, true)?;
            if stuck {
                continue;
            }
            ctr += 1;
            if ctr >= nosr {
                break;
            }
        }
        Ok(())
    }

    /// One measurement of `source`; returns the GCD-normalised delta and
    /// whether it is stuck (always `false` when `health` is off).
    #[inline(never)]
    // [PROOF D-MEAS] Combined: 16 untimed reads seed the memory PRNG (only if memory),
    // then Δ = (t − τ) mod 2^64 / g with g ≥ 1 (L-C3), τ := t; stuck test; hash loop;
    // π := absorb(0x03 ‖ le64(Δ) ‖ digest). Reads per measurement: 17 or 1 (T-E0).
    fn measure(&mut self, source: Source, health: bool) -> Result<(u64, bool), ReadError> {
        let (domain, delta, mut digest) = match source {
            Source::Combined => {
                self.memaccess_pseudorandom()?;
                let now = self.now()?;
                let delta = now.wrapping_sub(self.prev_time) / self.gcd;
                self.prev_time = now;
                let stuck = health && self.stuck(delta)?;
                let digest = self.hash_loop(self.hash_loop_count);
                self.hash_insert(0x03, delta, &digest);
                return Ok((delta, stuck));
            }
            Source::Memory => {
                let start = self.now()?;
                self.memaccess_deterministic(MEM_ACC_LOOP_DEFAULT * MEM_ACC_LOOP_INIT);
                let end = self.now()?;
                (0x01, end.wrapping_sub(start) / self.gcd, [0u8; 32])
            }
            Source::Sha3 => {
                self.prev_time = self.now()?;
                let digest = self.hash_loop(self.hash_loop_count * HASH_LOOP_INIT);
                let now = self.now()?;
                (0x02, now.wrapping_sub(self.prev_time) / self.gcd, digest)
            }
        };
        let stuck = health && self.stuck(delta)?;
        self.hash_insert(domain, delta, &digest);
        digest.zeroize();
        Ok((delta, stuck))
    }

    /// `jent_stuck`, including the RCT-with-memory recovery loop.
    fn stuck(&mut self, delta: u64) -> Result<bool, ReadError> {
        let v = self.health.stuck(delta);
        if v.rct_mem_recovery {
            self.rct_mem_recovery()?;
        }
        Ok(v.stuck)
    }

    /// Recovery branch of `jent_rct_mem_insert`: collect
    /// `RCT_MEM_RECOVERY_LOOPS` blocks into the pool with the normal noise
    /// source; a repetition of the failure is then reported.
    // [PROOF L-H4 / N-7] Recursion depth 1: in_recovery is set, so no nested recovery
    // is requested; each of the 10 inner blocks terminates by T-S3.
    fn rct_mem_recovery(&mut self) -> Result<(), ReadError> {
        let saved = self.startup_state;
        self.health.set_in_recovery(true);
        self.startup_state = StartupState::Completed;
        let mut r = Ok(());
        for _ in 0..RCT_MEM_RECOVERY_LOOPS {
            r = self.random_data();
            if r.is_err() {
                break;
            }
        }
        self.startup_state = saved;
        self.health.set_in_recovery(false);
        r
    }

    #[inline]
    fn now(&mut self) -> Result<u64, ReadError> {
        self.timer.now().ok_or(ReadError::TimerUnavailable)
    }

    /// `jent_memaccess_pseudorandom` (untimed: it runs inside the interval of
    /// the following time stamp).
    fn memaccess_pseudorandom(&mut self) -> Result<(), ReadError> {
        if self.memory_len() == 0 {
            return Ok(());
        }
        let mut state = PRNG_SEED;
        for i in 0..16 {
            let t = self.now()?;
            state[i / 4] ^= ((t & 0xff) as u32) << (8 * (i % 4));
        }
        #[cfg(feature = "alloc")]
        if let Some(mem) = self.memory.as_mut() {
            mem.access_pseudorandom(state, MEM_ACC_LOOP_DEFAULT);
        }
        state.zeroize();
        Ok(())
    }

    fn memaccess_deterministic(&mut self, _loops: usize) {
        #[cfg(feature = "alloc")]
        if let Some(mem) = self.memory.as_mut() {
            mem.access_deterministic(_loops);
        }
    }

    /// `jent_hash_loop`: `count` chained SHA3-256 operations.
    #[inline(never)]
    fn hash_loop(&self, count: usize) -> [u8; 32] {
        let mut digest = [0u8; 32];
        for j in 0..count as u64 {
            let mut h = Sha3_256::new();
            h.update(digest);
            h.update(self.health.failure().bits().to_le_bytes());
            h.update(j.to_le_bytes());
            digest = h.finalize().into();
        }
        digest
    }

    /// `jent_hash_insert`: only the delta carries entropy; the domain
    /// separator and the hash-loop digest are additional data.
    fn hash_insert(&mut self, domain: u8, delta: u64, digest: &[u8; 32]) {
        self.pool.absorb(&[domain]);
        self.pool.absorb(&delta.to_le_bytes());
        self.pool.absorb(digest);
    }

    fn memory_len(&self) -> usize {
        #[cfg(feature = "alloc")]
        {
            self.memory.as_ref().map(|m| m.len()).unwrap_or(0)
        }
        #[cfg(not(feature = "alloc"))]
        {
            0
        }
    }

    /// Maps health failure bits to the error reported for them
    /// (`jent_health_err`).
    pub fn map_failure(failure: HealthFailure) -> ReadError {
        ReadError::from_health(failure)
    }
}

/// SHAKE256 known-answer test of the entropy pool (`jent_selftest`/EHASH):
/// SHAKE256("") = 46b9dd2b...
fn conditioner_selftest() -> bool {
    const KAT: [u8; 8] = [0x46, 0xb9, 0xdd, 0x2b, 0x0b, 0xa8, 0x8d, 0x13];
    let out = Shake256Conditioner::default().finalize_block();
    out[..8] == KAT
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone)]
    struct CounterTimer {
        t: u64,
        state: u64,
    }

    impl CounterTimer {
        fn new() -> Self {
            Self {
                t: 0,
                state: 0x1234_5678_9abc_def0,
            }
        }
    }

    impl Timer for CounterTimer {
        fn now(&mut self) -> Option<u64> {
            self.state ^= self.state << 13;
            self.state ^= self.state >> 7;
            self.state ^= self.state << 17;
            self.t = self.t.wrapping_add(37 + (self.state & 0x1f));
            Some(self.t)
        }
    }

    /// Jittery timer whose ticks are multiples of `step` (a coarse clock).
    #[cfg(not(feature = "force-fips"))]
    struct SteppedTimer(CounterTimer, u64);
    #[cfg(not(feature = "force-fips"))]
    impl Timer for SteppedTimer {
        fn now(&mut self) -> Option<u64> {
            self.0.now().map(|t| t * self.1)
        }
    }

    #[cfg(not(feature = "force-fips"))] // DISABLE_MEMORY_ACCESS is rejected in FIPS mode
    #[test]
    fn collector_builds_with_counter_timer() {
        let mut ec = EntropyCollector::with_timer(
            1,
            Flags::DISABLE_MEMORY_ACCESS,
            None,
            CounterTimer::new(),
        )
        .expect("deterministic jitter-like test timer should pass startup validation");
        assert_eq!(ec.osr(), MIN_OSR);
        let mut out = [0u8; 64];
        ec.fill_bytes(&mut out)
            .expect("collector should fill bytes with deterministic test timer");
        assert!(out.iter().any(|&b| b != 0));
        assert_ne!(out[..32], out[32..]);
    }

    #[cfg(not(feature = "force-fips"))] // DISABLE_MEMORY_ACCESS is rejected in FIPS mode
    #[test]
    fn osr_bounds_match_upstream() {
        for (osr, ok) in [(0, true), (3, true), (20, true), (21, false)] {
            let r = EntropyCollector::with_timer(
                osr,
                Flags::DISABLE_MEMORY_ACCESS,
                None,
                CounterTimer::new(),
            );
            assert_eq!(r.is_ok(), ok, "osr {osr}");
        }
    }

    #[test]
    fn measure_loop_count_matches_upstream() {
        assert_eq!(measure_loop_count(3, false), 768);
        assert_eq!(measure_loop_count(1, true), 321);
        assert_eq!(measure_loop_count(3, true), 963);
        assert_eq!(measure_loop_count(20, true), 6420);
    }

    #[cfg(not(feature = "force-fips"))] // DISABLE_MEMORY_ACCESS is rejected in FIPS mode
    #[test]
    fn coarse_timer_deltas_are_divided_by_gcd() {
        let ec = EntropyCollector::with_timer(
            3,
            Flags::DISABLE_MEMORY_ACCESS,
            None,
            SteppedTimer(CounterTimer::new(), 64),
        )
        .expect("a stepped jittery timer is usable after GCD normalisation");
        assert_eq!(ec.timer_gcd() % 64, 0);
    }

    #[cfg(not(feature = "force-fips"))] // DISABLE_MEMORY_ACCESS is rejected in FIPS mode
    #[test]
    fn zero_deltas_are_retried_not_fatal() {
        // In the read path a repeated time stamp (delta 0) is a stuck
        // measurement that is discarded and re-taken, not an error.
        #[allow(unused_mut)] // memory is only taken with `alloc`
        let mut ec = EntropyCollector::with_timer(
            3,
            Flags::DISABLE_MEMORY_ACCESS,
            None,
            CounterTimer::new(),
        )
        .expect("init");
        let mut inner = CounterTimer::new();
        let mut n = 0u64;
        let mut last = ec.prev_time;
        let mut out = [0u8; 32];
        let mut repeated = EntropyCollector {
            timer: CallbackTimer::new(move || {
                n += 1;
                if n % 7 != 0 {
                    last = last.wrapping_add(inner.now().unwrap_or(0) & 0xff | 1);
                }
                last
            }),
            osr: ec.osr,
            flags: ec.flags,
            #[cfg(feature = "alloc")]
            memory: ec.memory.take(),
            memory_size_override: None,
            max_mem_set: false,
            hash_loop_count: ec.hash_loop_count,
            health: ec.health.clone(),
            pool: Shake256Conditioner::default(),
            prev_time: ec.prev_time,
            gcd: ec.gcd,
            fips: false,
            startup_state: StartupState::Completed,
            reinit_count: 0,
        };
        repeated
            .fill_bytes(&mut out)
            .expect("zero deltas are stuck measurements, not errors");
        assert!(repeated.health.failure().is_empty());
    }

    #[cfg(feature = "alloc")] // FIPS mode requires the memory source
    #[test]
    fn fips_mode_uses_staged_startup_and_reads() {
        let mut ec =
            EntropyCollector::with_timer(3, Flags::FORCE_FIPS, Some(4096), CounterTimer::new())
                .expect("FIPS collector");
        assert!(ec.flags().contains(Flags::FORCE_SECURE_MEM));
        let mut out = [0u8; 40];
        ec.fill_bytes(&mut out).expect("FIPS read");
    }

    #[test]
    fn fips_without_memory_is_a_programming_error() {
        let r = EntropyCollector::with_timer(
            3,
            Flags::FORCE_FIPS | Flags::DISABLE_MEMORY_ACCESS,
            None,
            CounterTimer::new(),
        );
        assert_eq!(r.err(), Some(InitError::ProgrammingError));
    }

    #[test]
    fn constant_timer_fails_power_up() {
        let mut t = 0u64;
        let r = EntropyCollector::with_timer(
            3,
            Flags::DISABLE_MEMORY_ACCESS,
            None,
            CallbackTimer::new(move || {
                t += 10;
                t
            }),
        );
        assert!(r.is_err());
    }

    #[cfg(feature = "alloc")] // FIPS mode requires the memory source
    #[test]
    fn reset_raises_osr_and_hash_loop() {
        let mut ec =
            EntropyCollector::with_timer(3, Flags::FORCE_FIPS, Some(4096), CounterTimer::new())
                .expect("FIPS collector");
        ec.health_failure_reset(true).expect("reset");
        assert_eq!(ec.osr(), 4);
        assert_eq!(ec.flags().hash_loop().count(), 2);
        assert_eq!(ec.reinit_count(), 1);
        let mut out = [0u8; 32];
        ec.fill_bytes(&mut out).expect("read after reset");
    }
}

#[cfg(any(test, kani))]
#[path = "../verification/harness/collector.rs"]
mod verification;
