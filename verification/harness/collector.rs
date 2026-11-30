//! Verification harness for `src/collector.rs` and `src/error.rs`
//! (PROOF.md §5 L-C1..L-C4, §6 T-S1..T-S3, §7 T-E0).
//!
//! The Kani lemmas cover the pure arithmetic of the collection loop. The
//! collector itself runs SHA-3 and >10^3 timer reads per block, so its
//! state-machine theorems are checked by tests driving it with a scripted
//! timer whose every read is counted.

#[cfg(any(test, kani))]
use super::*;

/// Upstream `jent_health_err` (jitterentropy-base.c, 3.8.0), transcribed on
/// raw bits and `JENT_ERR_*` values.
#[cfg(any(test, kani))]
fn up_health_err(r: u32) -> i32 {
    const P: u32 = 16;
    if r & (1 << P) != 0 {
        return -6;
    }
    if r & (2 << P) != 0 {
        return -7;
    }
    if r & (4 << P) != 0 {
        return -8;
    }
    if r & (8 << P) != 0 {
        return -10;
    }
    if r & 1 != 0 {
        return -2;
    }
    if r & 2 != 0 {
        return -3;
    }
    if r & 8 != 0 {
        return -9;
    }
    -5
}

#[cfg(kani)]
mod proofs {
    use super::*;
    use crate::health::RCT_MEM_CUTOFF;

    /// L-C1 (block length): n_osr = roundup3((256 + 65·fips)·osr) is a
    /// multiple of 3 in [base, base + 2]; for every admissible osr it lies in
    /// [768, 6420], so the `nosr` guard of `random_data_one` is unreachable;
    /// the RCT-with-memory window holds n_osr/3 counted slots, which equals
    /// the common intermittent cutoff 107·osr in FIPS mode and is below it
    /// otherwise (§4.4: RCT-mem can only fire in FIPS mode, and only on a
    /// window whose every counted slot is stuck).
    #[kani::proof]
    fn l_c1_measure_loop_count() {
        let osr: u32 = kani::any();
        kani::assume((MIN_OSR..=MAX_OSR).contains(&osr));
        let fips: bool = kani::any();
        let n = measure_loop_count(osr, fips);
        let base = (256 + 65 * u64::from(fips)) * u64::from(osr);
        assert!(n % 3 == 0 && base <= n && n < base + 3);
        assert!((768..=6420).contains(&n));
        assert!(n >= u64::from(DATA_SIZE_BITS) && n <= u64::from(u16::MAX));
        let slots = n / 3;
        let cutoff = u64::from(RCT_MEM_CUTOFF[(osr - 1) as usize]);
        if fips {
            assert_eq!(slots, cutoff);
        } else {
            assert!(slots < cutoff);
        }
    }

    /// L-C2 (Euclid): `gcd_u64` returns a common divisor that every common
    /// divisor divides, and gcd(a, b) = 0 iff a = b = 0.
    #[kani::proof]
    #[kani::unwind(16)]
    fn l_c2_gcd() {
        let a = u64::from(kani::any::<u8>());
        let b = u64::from(kani::any::<u8>());
        let g = gcd_u64(a, b);
        assert_eq!(g == 0, a == 0 && b == 0);
        if g != 0 {
            assert!(a % g == 0 && b % g == 0);
            let d = u64::from(kani::any::<u8>());
            kani::assume(d != 0 && a % d == 0 && b % d == 0);
            assert!(g % d == 0);
        }
    }

    /// L-C3 (no division by zero): whatever deltas the power-up test feeds
    /// (zero included), a successful verdict g satisfies 1 <= g < 2^31 - 1
    /// and divides every delta, so `delta / gcd` in `measure` is total and
    /// exact on power-up deltas.
    #[kani::proof]
    #[kani::unwind(16)]
    fn l_c3_gcd_verdict() {
        let osr: u32 = kani::any();
        kani::assume((MIN_OSR..=MAX_OSR).contains(&osr));
        let d: [u8; 3] = kani::any();
        let mut a = GcdAnalysis::default();
        for x in d {
            a.add(u64::from(x));
        }
        if let Ok(g) = a.verdict(osr) {
            assert!(g >= 1 && g < u64::from(u32::MAX / 2));
            for x in d {
                assert_eq!(u64::from(x) % g, 0);
            }
        }
        assert!(GcdAnalysis::default().verdict(osr).is_err());
    }

    /// L-C4 (error mapping): `ReadError::from_health` equals upstream
    /// `jent_health_err` on every u32, is never a success, and on the
    /// defined bits it is permanent iff a permanent bit is set and
    /// intermittent otherwise.
    #[kani::proof]
    fn l_c4_from_health_is_upstream() {
        let r: u32 = kani::any();
        let e = ReadError::from_health(HealthFailure(r));
        assert_eq!(e as i32, up_health_err(r));
        assert!(e.c_code() < 0);
        assert!(!(e.is_permanent() && e.is_intermittent()));
        let defined = 0xf | (0xf << HealthFailure::PERMANENT_SHIFT);
        if r != 0 && r & !defined == 0 {
            assert_eq!(e.is_permanent(), r & HealthFailure::PERMANENT_MASK != 0);
            assert_eq!(e.is_intermittent(), !e.is_permanent());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Timer whose every read is counted. Deltas are 1 + 20 random bits
    /// (never stuck in practice, GCD 1) except while frozen (reads in
    /// `[freeze_at, thaw_at)` repeat the last value) and on every
    /// `zero_every`-th read (repeats the last value: a zero delta).
    struct ScriptTimer {
        t: u64,
        x: u64,
        reads: u64,
        freeze_at: u64,
        thaw_at: u64,
        zero_every: u64,
        zeros: u64,
        /// From read `.0` on, measurement m (17 reads each, memory source
        /// on) repeats the previous time stamp iff m % 3 == `.1`.
        third_stuck: Option<(u64, u64)>,
    }

    impl ScriptTimer {
        fn new(seed: u64) -> Self {
            Self {
                t: 1 << 32,
                x: seed | 1,
                reads: 0,
                freeze_at: u64::MAX,
                thaw_at: u64::MAX,
                zero_every: 0,
                zeros: 0,
                third_stuck: None,
            }
        }
    }

    impl Timer for ScriptTimer {
        fn now(&mut self) -> Option<u64> {
            self.reads += 1;
            if (self.freeze_at..self.thaw_at).contains(&self.reads) {
                return Some(self.t);
            }
            if let Some((start, phase)) = self.third_stuck {
                if self.reads > start && ((self.reads - start - 1) / 17) % 3 == phase {
                    return Some(self.t);
                }
            }
            if self.zero_every != 0 && self.reads % self.zero_every == 0 {
                self.zeros += 1;
                return Some(self.t);
            }
            self.x ^= self.x << 13;
            self.x ^= self.x >> 7;
            self.x ^= self.x << 17;
            self.t += 1 + (self.x & 0xf_ffff);
            Some(self.t)
        }
    }

    type Ec = EntropyCollector<ScriptTimer>;

    #[cfg(not(feature = "force-fips"))]
    fn plain(osr: u32, seed: u64) -> Ec {
        EntropyCollector::with_timer(
            osr,
            Flags::DISABLE_MEMORY_ACCESS,
            None,
            ScriptTimer::new(seed),
        )
        .expect("jittery timer passes the power-up test")
    }

    #[cfg(feature = "alloc")]
    fn with_mem(osr: u32, flags: Flags, seed: u64) -> Ec {
        EntropyCollector::with_timer(osr, flags, Some(1 << 12), ScriptTimer::new(seed))
            .expect("jittery timer passes the power-up test")
    }

    /// T-E0 / D-BLOCK: one 32-byte block costs exactly one priming read plus
    /// n_osr measurements of one read each (no memory source), and a 3-block
    /// request costs three times that: the output is a function of exactly
    /// these readings.
    #[cfg(not(feature = "force-fips"))]
    #[test]
    fn t_e0_reads_per_block_without_memory() {
        for osr in [3u32, 5, 20] {
            let mut ec = plain(osr, 7 + u64::from(osr));
            let nosr = measure_loop_count(osr, false);
            for blocks in [1u64, 3] {
                let r0 = ec.timer.reads;
                let mut out = [0u8; 96];
                ec.fill_bytes(&mut out[..32 * blocks as usize])
                    .expect("read");
                assert_eq!(ec.timer.reads - r0, blocks * (1 + nosr), "osr {osr}");
            }
            // a partial block costs a full block
            let r0 = ec.timer.reads;
            ec.fill_bytes(&mut [0u8; 33]).expect("read");
            assert_eq!(ec.timer.reads - r0, 2 * (1 + nosr));
        }
    }

    /// T-E0 with the memory source: every measurement takes 16 untimed reads
    /// seeding the access PRNG and one timed read. In FIPS mode the staged
    /// start-up ends with `jent_health_init`, which re-arms the stuck priming,
    /// so the first block takes 2 more (untested) measurements.
    #[cfg(feature = "alloc")]
    #[test]
    fn t_e0_reads_per_block_with_memory() {
        for (osr, flags) in [
            (3u32, Flags::empty()),
            (3, Flags::FORCE_FIPS),
            (4, Flags::NTG1),
        ] {
            let mut ec = with_mem(osr, flags, 99);
            let nosr = measure_loop_count(osr, ec.fips);
            let prime = 2 * u64::from(ec.fips);
            for extra in [prime, 0] {
                let r0 = ec.timer.reads;
                ec.fill_bytes(&mut [0u8; 32]).expect("read");
                assert_eq!(ec.timer.reads - r0, 17 * (1 + nosr + extra), "{flags:?}");
            }
        }
    }

    /// D-BLOCK: stuck measurements (zero deltas) are not counted; the block
    /// ends after exactly n_osr non-stuck measurements.
    #[cfg(not(feature = "force-fips"))]
    #[test]
    fn d_block_counts_only_non_stuck() {
        for k in [2u64, 5, 11] {
            let mut ec = plain(3, k);
            ec.timer.zero_every = k;
            let nosr = measure_loop_count(3, false);
            let (r0, z0) = (ec.timer.reads, ec.timer.zeros);
            ec.fill_bytes(&mut [0u8; 32])
                .expect("isolated zero deltas are only stuck");
            let (r, z) = (ec.timer.reads - r0, ec.timer.zeros - z0);
            // the priming read may be one of the zero reads; it is not tested
            assert!(
                r - 1 - z == nosr || r - z == nosr,
                "k {k}: {r} reads, {z} zero"
            );
            assert!(z > 0 && ec.health.failure().is_empty());
        }
    }

    /// Determinism (A-1): the output is a function of the timer readings.
    #[test]
    fn output_is_a_function_of_the_readings() {
        #[cfg(feature = "alloc")]
        let mk = |s| with_mem(3, Flags::empty(), s);
        #[cfg(not(feature = "alloc"))]
        let mk = |s| plain(3, s);
        let (mut a, mut b, mut c) = (mk(1), mk(1), mk(2));
        let (mut x, mut y, mut z) = ([0u8; 64], [0u8; 64], [0u8; 64]);
        a.fill_bytes(&mut x).expect("read");
        b.fill_bytes(&mut y).expect("read");
        c.fill_bytes(&mut z).expect("read");
        assert_eq!(x, y);
        assert_ne!(x, z);
        assert_ne!(x[..32], x[32..]);
    }

    /// L-C4 on the 256 masks of defined bits (Kani covers all of u32).
    #[test]
    fn l_c4_from_health_defined_masks() {
        for m in 0u32..256 {
            let r = (m & 0xf) | ((m >> 4) << HealthFailure::PERMANENT_SHIFT);
            assert_eq!(
                ReadError::from_health(HealthFailure(r)) as i32,
                up_health_err(r)
            );
        }
    }

    /// T-S3 (termination, non-FIPS): a timer that stops for good makes every
    /// later measurement stuck; the read ends with a permanent failure (RCT_P,
    /// or LAG_P whose local cutoff is lower for osr >= 2) after at most one
    /// priming read plus 60·osr measurements, instead of looping forever as
    /// upstream does outside FIPS mode (N-1).
    /// T-S1 (fail closed): the whole buffer is wiped, including blocks that
    /// were already produced by the same call.
    #[cfg(not(feature = "force-fips"))]
    #[test]
    fn t_s1_t_s3_stopped_timer_non_fips() {
        for osr in [3u32, 7] {
            let mut ec = plain(osr, 3);
            let nosr = measure_loop_count(osr, false);
            // the second block of the request hits the stopped timer
            ec.timer.freeze_at = ec.timer.reads + 1 + nosr + 4;
            let r0 = ec.timer.reads;
            let mut out = [0xaau8; 80];
            let e = ec.fill_bytes(&mut out).expect_err("stopped timer");
            assert!(e.is_permanent(), "{e:?}");
            assert!(out.iter().all(|&b| b == 0));
            let r = ec.timer.reads - r0;
            assert!(
                r <= (1 + nosr) + 1 + u64::from(60 * osr),
                "osr {osr}: {r} reads"
            );
        }
    }

    /// T-S2 (permanent failures are absorbing): once a permanent failure is
    /// reported, every read fails with the same error, wipes the buffer and
    /// takes no further timer reading, in `fill_bytes` and `fill_bytes_safe`.
    #[cfg(not(feature = "force-fips"))]
    #[test]
    fn t_s2_permanent_is_absorbing() {
        let mut ec = plain(3, 5);
        ec.timer.freeze_at = ec.timer.reads + 1;
        let e = ec.fill_bytes(&mut [0u8; 32]).expect_err("stopped timer");
        assert!(e.is_permanent());
        let r0 = ec.timer.reads;
        ec.timer.freeze_at = u64::MAX;
        for _ in 0..3 {
            let mut out = [0x55u8; 40];
            assert_eq!(ec.fill_bytes(&mut out), Err(e));
            assert!(out.iter().all(|&b| b == 0));
            assert_eq!(ec.fill_bytes_safe(&mut out), Err(e));
            assert_eq!(ec.health_status(), Err(e));
        }
        assert_eq!(ec.timer.reads, r0);
        assert_eq!(ec.reinit_count(), 0);
    }

    /// N-1 / reported failures: for every mask of defined bits the status
    /// reports `from_health` of all bits in FIPS mode and of the permanent
    /// bits only otherwise; a reported failure fails reads without timer
    /// reads, and `fill_bytes_safe` never resets on a permanent failure.
    #[cfg(feature = "alloc")]
    #[test]
    fn reported_failure_all_masks() {
        let mut cases: alloc::vec::Vec<Ec> = alloc::vec::Vec::new();
        #[cfg(not(feature = "force-fips"))]
        cases.push(plain(3, 11));
        #[cfg(feature = "alloc")]
        cases.push(with_mem(3, Flags::FORCE_FIPS, 11));
        for mut ec in cases {
            let h0 = ec.health.clone();
            for m in 0u32..256 {
                let f = HealthFailure((m & 0xf) | ((m >> 4) << HealthFailure::PERMANENT_SHIFT));
                ec.health = h0.clone();
                ec.health.raise(f);
                let rep = if ec.fips {
                    f
                } else {
                    HealthFailure(f.bits() & HealthFailure::PERMANENT_MASK)
                };
                let expect = if rep.is_empty() {
                    Ok(())
                } else {
                    Err(ReadError::from_health(rep))
                };
                assert_eq!(ec.health_status(), expect, "mask {m:#x} fips {}", ec.fips);
                if rep.is_permanent() {
                    let r0 = ec.timer.reads;
                    assert_eq!(ec.fill_bytes_safe(&mut [1u8; 8]), expect);
                    assert_eq!(ec.fill_bytes(&mut [1u8; 8]), expect);
                    assert_eq!((ec.timer.reads, ec.reinit_count()), (r0, 0));
                }
            }
        }
    }

    /// T-S3 (FIPS): an intermittent failure whose reset cannot succeed (the
    /// timer is stopped, so every power-up test fails) is returned after at
    /// most MAX_OSR - osr configuration attempts; the collector is then dead
    /// (osr = MAX_OSR) and every further call fails without timer reads.
    #[cfg(feature = "alloc")]
    #[test]
    fn t_s3_fips_unrecoverable_intermittent() {
        let mut ec = with_mem(3, Flags::FORCE_FIPS, 21);
        ec.timer.freeze_at = ec.timer.reads + 1;
        let mut out = [0x77u8; 32];
        assert_eq!(ec.fill_bytes_safe(&mut out), Err(ReadError::Rct));
        assert!(out.iter().all(|&b| b == 0));
        assert_eq!(ec.osr(), MAX_OSR);
        assert!(ec.health.failure().contains(HealthFailure::RCT));
        let r0 = ec.timer.reads;
        assert_eq!(ec.fill_bytes_safe(&mut out), Err(ReadError::Rct));
        assert_eq!(ec.fill_bytes(&mut out), Err(ReadError::Rct));
        assert_eq!(ec.timer.reads, r0);
    }

    /// T-S2 (FIPS recovery): a transient stall raises RCT once;
    /// `fill_bytes_safe` replaces the collector by one with a higher osr
    /// (whose health state continues the old one, L-H6) and succeeds.
    #[cfg(feature = "alloc")]
    #[test]
    fn t_s2_fips_transient_stall_recovers_then_escalates() {
        let mut ec = with_mem(3, Flags::FORCE_FIPS, 31);
        let n = ec.timer.reads;
        ec.timer.freeze_at = n + 1;
        ec.timer.thaw_at = n + 17 * (30 * 3 + 6);
        let mut out = [0u8; 64];
        ec.fill_bytes_safe(&mut out)
            .expect("reset after a transient stall");
        assert!(ec.osr() > 3 && ec.reinit_count() == 1);
        assert!(out.iter().any(|&b| b != 0));
        assert!(ec.health.failure().is_empty());
    }

    /// N-9 (upstream observation): in FIPS common mode the RCT-with-memory
    /// cutoff equals the number of counted slots, 107·osr (L-C1), so it is
    /// reached when every third measurement is stuck, although no RCT, APT or
    /// lag test fires. Upstream documents the common-mode test as unable to
    /// fail; it cannot fail permanently (cutoff + 1 is unreachable), but the
    /// 10-block recovery runs and, if the pattern persists, RCT_MEM is
    /// reported (by L-H4 that bit is only raised inside a recovery).
    /// `fill_bytes_safe` then resets the collector to a higher osr.
    #[cfg(feature = "alloc")]
    #[test]
    fn n9_rct_mem_recovery_reachable_in_fips_common_mode() {
        let mut hits = 0;
        for phase in 0..3 {
            let mut ec = with_mem(3, Flags::FORCE_FIPS, 41);
            ec.fill_bytes(&mut [0u8; 32]).expect("warm-up read");
            ec.timer.third_stuck = Some((ec.timer.reads, phase));
            match ec.fill_bytes(&mut [0u8; 32]) {
                Ok(()) => {}
                Err(ReadError::RctMemory) => {
                    hits += 1;
                    assert_eq!(ec.health.failure(), HealthFailure::RCT_MEMORY);
                    ec.timer.third_stuck = None;
                    ec.fill_bytes_safe(&mut [0u8; 32]).expect("reset recovers");
                    assert_eq!((ec.osr(), ec.reinit_count()), (4, 1));
                }
                Err(e) => panic!("phase {phase}: {e:?}"),
            }
        }
        assert_eq!(hits, 1, "exactly one phase aligns with the counted slots");
    }
}
