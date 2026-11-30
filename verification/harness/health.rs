//! Verification harness for `src/health.rs` (PROOF.md §4, L-H0..L-H7, T-H).
//!
//! Kani lemmas quantify over *every* state that satisfies the stated
//! invariant (not only reachable ones); the tests check the history-based
//! specifications of §4.1 on adversarial streams.

#[cfg(any(test, kani))]
use super::*;

#[cfg(any(test, kani))]
fn table(osr: u32, mode: HealthMode) -> HealthState {
    HealthState::new(osr, mode).expect("1 <= osr <= 20")
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// All failure bits the health tests define (intermittent | permanent).
    const DEFINED: u32 = 0xf | (0xf << HealthFailure::PERMANENT_SHIFT);

    fn any_mode() -> HealthMode {
        if kani::any() {
            HealthMode::Common
        } else {
            HealthMode::Ntg1
        }
    }

    /// A state with the cutoffs of some valid (osr, mode) and an arbitrary
    /// failure mask.
    fn any_configured() -> (HealthState, u32, HealthMode) {
        let osr: u32 = kani::any();
        kani::assume((1..=MAX_OSR).contains(&osr));
        let mode = any_mode();
        let mut h = table(osr, mode);
        h.failure = HealthFailure(kani::any());
        (h, osr, mode)
    }

    /// L-H0 (configuration): `init` accepts exactly 1 <= osr <= 20, selects
    /// the per-OSR cutoffs, never touches the failure mask, and the
    /// intermittent cutoff of every test lies strictly below (RCT, lag,
    /// RCT-mem) or at most at (APT) its permanent cutoff; in common mode the
    /// RCT-mem permanent cutoff is exactly one above the intermittent one.
    #[kani::proof]
    fn l_h0_init_cutoffs() {
        let osr: u32 = kani::any();
        let mode = any_mode();
        let mut h = table(3, HealthMode::Common);
        let f0 = HealthFailure(kani::any());
        h.failure = f0;
        let ok = h.init(osr, mode);
        assert_eq!(ok, (1..=MAX_OSR).contains(&osr));
        assert_eq!(h.failure, f0);
        if !ok {
            return;
        }
        let i = (osr - 1) as usize;
        let (rc, rp) = match mode {
            HealthMode::Common => (30 * osr, 60 * osr),
            HealthMode::Ntg1 => ((30 * osr).div_ceil(8), (60 * osr).div_ceil(8)),
        };
        assert_eq!((h.rct_cutoff, h.rct_cutoff_permanent), (rc, rp));
        assert!(1 <= h.rct_cutoff && h.rct_cutoff < h.rct_cutoff_permanent);
        assert!(1 < h.apt_cutoff && h.apt_cutoff <= h.apt_cutoff_permanent);
        assert!(h.apt_cutoff_permanent <= APT_WINDOW);
        assert!(h.lag_local_cutoff < h.lag_local_cutoff_permanent);
        assert!(h.lag_global_cutoff < h.lag_global_cutoff_permanent);
        assert!(h.lag_global_cutoff_permanent < LAG_WINDOW);
        assert!(h.rct_mem_cutoff < h.rct_mem_cutoff_permanent);
        if mode == HealthMode::Common {
            assert_eq!(h.rct_mem_cutoff_permanent, h.rct_mem_cutoff + 1);
            assert_eq!(h.rct_mem_cutoff, 107 * osr);
        }
        assert_eq!(h.lag_local_cutoff, LAG_LOCAL_CUTOFF[i]);
        assert_eq!(
            (h.stuck_prime, h.rct_count, h.lag_observations),
            (STUCK_PRIME, 0, 0)
        );
        assert!(!h.apt_base_set);
    }

    /// L-H1 (RCT step): c' = stuck ? sat(c+1) : 0; RCT_P is raised iff
    /// stuck ∧ c' >= C_P; RCT iff stuck ∧ c' = C < C_P; nothing else
    /// changes in the failure mask.
    #[kani::proof]
    fn l_h1_rct_step() {
        let (mut h, _, _) = any_configured();
        let c: u32 = kani::any();
        h.rct_count = c;
        let f0 = h.failure;
        let stuck: bool = kani::any();
        h.rct_insert(stuck);
        let c1 = if stuck { c.saturating_add(1) } else { 0 };
        assert_eq!(h.rct_count, c1);
        let perm = stuck && c1 >= h.rct_cutoff_permanent;
        let int = stuck && !perm && c1 == h.rct_cutoff;
        let mut expect = f0.bits();
        if perm {
            expect |= HealthFailure::RCT.permanent().bits();
        }
        if int {
            expect |= HealthFailure::RCT.bits();
        }
        assert_eq!(h.failure.bits(), expect);
    }

    /// L-H2 (APT step, SP 800-90B 4.4.2 with disjoint windows of 512): an
    /// unset base takes Δ with B = 1 and n = 1; otherwise B grows iff Δ
    /// equals the base, APT_P is raised iff B' >= C_P, APT iff B' = C < C_P,
    /// n grows by one and the window closes at n' >= 512.
    #[kani::proof]
    fn l_h2_apt_step() {
        let (mut h, _, _) = any_configured();
        h.apt_base = kani::any();
        h.apt_base_set = kani::any();
        h.apt_count = kani::any();
        h.apt_observations = kani::any();
        // Not only < APT_WINDOW: `duplicate_from` may re-arm a closed window.
        kani::assume(h.apt_observations < u32::MAX);
        let (b, set, cnt, n, f0) = (
            h.apt_base,
            h.apt_base_set,
            h.apt_count,
            h.apt_observations,
            h.failure,
        );
        let d: u64 = kani::any();
        h.apt_insert(d);
        if !set {
            assert!(h.apt_base_set && h.apt_base == d);
            assert_eq!((h.apt_count, h.apt_observations, h.failure), (1, 1, f0));
            return;
        }
        let c1 = if d == b { cnt.saturating_add(1) } else { cnt };
        assert_eq!(h.apt_count, c1);
        assert_eq!(h.apt_observations, n + 1);
        assert_eq!(h.apt_base_set, n + 1 < APT_WINDOW);
        let perm = d == b && c1 >= h.apt_cutoff_permanent;
        let int = d == b && !perm && c1 == h.apt_cutoff;
        let mut expect = f0.bits();
        if perm {
            expect |= HealthFailure::APT.permanent().bits();
        }
        if int {
            expect |= HealthFailure::APT.bits();
        }
        assert_eq!(h.failure.bits(), expect);
    }

    /// Inv-LAG: the lag predictor's counters are bounded by the number of
    /// observations in the current window, which is below LAG_WINDOW.
    fn inv_lag(h: &HealthState) -> bool {
        h.lag_observations < LAG_WINDOW
            && (h.lag_best as usize) < LAG_HISTORY
            && h.lag_scoreboard.iter().all(|&s| s <= h.lag_observations)
            && h.lag_success_run <= h.lag_success_count
            && h.lag_success_count <= h.lag_observations
    }

    /// L-H3 (lag predictor step): Inv-LAG is preserved, no index or
    /// arithmetic overflow occurs, and LAG / LAG_P are raised exactly by
    /// the local (run) and global (count) cutoffs of SP 800-90B 6.3.8.
    #[kani::proof]
    #[kani::unwind(10)]
    fn l_h3_lag_step() {
        let (mut h, _, _) = any_configured();
        h.lag_history = kani::any();
        h.lag_scoreboard = kani::any();
        h.lag_observations = kani::any();
        h.lag_best = kani::any();
        h.lag_success_count = kani::any();
        h.lag_success_run = kani::any();
        kani::assume(inv_lag(&h));
        let f0 = h.failure;
        let filling = (h.lag_observations as usize) < LAG_HISTORY;
        let d: u64 = kani::any();
        let hit = !filling && h.lag_hist(h.lag_best) == d;
        let (run, cnt) = (h.lag_success_run + 1, h.lag_success_count + 1);
        h.lag_insert(d);
        assert!(inv_lag(&h));
        let perm =
            hit && (run >= h.lag_local_cutoff_permanent || cnt >= h.lag_global_cutoff_permanent);
        let int = hit && !perm && (run >= h.lag_local_cutoff || cnt >= h.lag_global_cutoff);
        let mut expect = f0.bits();
        if perm {
            expect |= HealthFailure::LAG.permanent().bits();
        }
        if int {
            expect |= HealthFailure::LAG.bits();
        }
        assert_eq!(h.failure.bits(), expect);
    }

    /// Inv-RCTM: the window counter never passes the window, and the stuck
    /// count of a started window is at most the number of counted slots
    /// (every third measurement), ⌈ctr/3⌉.
    fn inv_rctm(h: &HealthState) -> bool {
        h.rct_mem_ctr <= h.rct_mem_nosr
            && (h.rct_mem_ctr == 0 || h.rct_mem_count <= h.rct_mem_ctr.div_ceil(3))
    }

    /// L-H4 (RCT with memory step): Inv-RCTM is preserved, no overflow, a
    /// recovery is requested only outside a recovery and exactly when the
    /// count reaches the intermittent cutoff (and then restarts at 0), the
    /// intermittent bit is only raised inside a recovery, and both bits are
    /// only raised inside the window.
    #[kani::proof]
    fn l_h4_rct_mem_step() {
        let (mut h, _, _) = any_configured();
        h.rct_mem_ctr = kani::any();
        h.rct_mem_nosr = kani::any();
        h.rct_mem_count = kani::any();
        h.in_recovery = kani::any();
        kani::assume(h.rct_mem_nosr <= u16::MAX as u32);
        kani::assume(inv_rctm(&h));
        let (ctr, f0, rec) = (h.rct_mem_ctr, h.failure, h.in_recovery);
        let in_window = ctr < h.rct_mem_nosr;
        let base = if ctr == 0 { 0 } else { h.rct_mem_count };
        let stuck: bool = kani::any();
        let counted = base + u32::from(stuck && in_window && ctr % 3 == 0);
        let recovery = h.rct_mem_insert(stuck);
        assert!(inv_rctm(&h));
        assert_eq!(h.rct_mem_ctr, ctr + u32::from(in_window));
        let perm = counted >= h.rct_mem_cutoff_permanent;
        assert_eq!(recovery, !perm && counted == h.rct_mem_cutoff && !rec);
        assert_eq!(h.rct_mem_count, if recovery { 0 } else { counted });
        let mut expect = f0.bits();
        if perm && in_window {
            expect |= HealthFailure::RCT_MEMORY.permanent().bits();
        }
        if !perm && counted == h.rct_mem_cutoff && rec && in_window {
            expect |= HealthFailure::RCT_MEMORY.bits();
        }
        assert_eq!(h.failure.bits(), expect);
    }

    /// L-H5 (stuck test): a zero delta is always stuck; during priming every
    /// measurement is stuck and no test but the lag history sees it; the
    /// failure mask only grows, and only by defined bits; a recovery is
    /// never requested inside a recovery.
    #[kani::proof]
    #[kani::unwind(10)]
    fn l_h5_stuck_spec() {
        let (mut h, _, _) = any_configured();
        h.lag_history = kani::any();
        h.lag_observations = kani::any();
        kani::assume(h.lag_observations < LAG_WINDOW);
        h.lag_success_count = h.lag_observations;
        h.lag_success_run = 0;
        h.stuck_prime = kani::any();
        kani::assume(h.stuck_prime <= STUCK_PRIME);
        h.rct_count = kani::any();
        h.in_recovery = kani::any();
        h.rct_mem_nosr = kani::any();
        kani::assume(h.rct_mem_nosr <= u16::MAX as u32);
        let (f0, prime, rct, apt, rec) = (
            h.failure,
            h.stuck_prime,
            h.rct_count,
            h.apt_observations,
            h.in_recovery,
        );
        let d: u64 = kani::any();
        let v = h.stuck(d);
        if d == 0 {
            assert!(v.stuck);
        }
        if prime > 0 {
            assert!(v.stuck && !v.rct_mem_recovery);
            // Priming feeds only the lag predictor (upstream jent_stuck), so
            // only lag bits may appear.
            assert_eq!((h.rct_count, h.apt_observations), (rct, apt));
            let lag = HealthFailure::LAG.bits() | HealthFailure::LAG.permanent().bits();
            assert_eq!((h.failure.bits() & !f0.bits()) & !lag, 0);
            assert_eq!(h.stuck_prime, prime - 1);
        }
        assert_eq!(h.failure.bits() & f0.bits(), f0.bits());
        assert_eq!((h.failure.bits() & !f0.bits()) & !DEFINED, 0);
        assert!(!(v.rct_mem_recovery && rec));
    }

    /// L-H6 (duplication): `duplicate_from` never changes the failure mask,
    /// starts the RCT at its intermittent cutoff, and copies a valid lag
    /// state (Inv-LAG transfers).
    #[kani::proof]
    fn l_h6_duplicate() {
        let (mut old, _, _) = any_configured();
        old.lag_observations = kani::any();
        old.lag_best = kani::any();
        old.lag_success_count = kani::any();
        old.lag_success_run = kani::any();
        old.lag_scoreboard = kani::any();
        kani::assume(inv_lag(&old));
        old.apt_observations = kani::any();
        let (mut new, _, _) = any_configured();
        let f0 = new.failure;
        new.duplicate_from(&old);
        assert_eq!(new.failure, f0);
        assert_eq!(new.rct_count, new.rct_cutoff);
        assert!(inv_lag(&new));
        assert_eq!(new.apt_base_set, old.apt_observations != 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic xorshift for the adversarial streams.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    /// T-H (RCT): for every prefix of a stuck/non-stuck stream, rct_count is
    /// the length of the current stuck run, RCT is set iff some run reached
    /// exactly C before reaching C_P, and RCT_P iff some run reached C_P.
    #[test]
    fn t_h_rct_matches_run_spec() {
        for osr in [1u32, 3, 20] {
            for seed in 1..40u64 {
                let mut h = table(osr, HealthMode::Common);
                let mut rng = Rng(seed);
                let (mut run, mut int, mut perm) = (0u32, false, false);
                let bias = seed % 8; // long runs for small biases
                for _ in 0..4000 {
                    let stuck = rng.next() % 64 >= bias;
                    h.rct_insert(stuck);
                    run = if stuck { run + 1 } else { 0 };
                    perm |= run >= 60 * osr;
                    int |= run == 30 * osr && run < 60 * osr;
                    assert_eq!(h.rct_count, run);
                    assert_eq!(h.failure.contains(HealthFailure::RCT), int);
                    assert_eq!(h.failure.contains(HealthFailure::RCT.permanent()), perm);
                }
            }
        }
    }

    /// T-H (APT): the failure mask equals the SP 800-90B APT computed on the
    /// partition of the stream into disjoint windows of 512 observations,
    /// each counting repetitions of its first value.
    #[test]
    fn t_h_apt_matches_disjoint_window_spec() {
        for (osr, mode) in [
            (1, HealthMode::Common),
            (3, HealthMode::Ntg1),
            (8, HealthMode::Common),
        ] {
            for alphabet in [1u64, 2, 3, 5, 64] {
                let mut h = table(osr, mode);
                let mut rng = Rng(alphabet * 7919 + u64::from(osr));
                let mut hist = [0u64; 5 * APT_WINDOW as usize];
                for x in hist.iter_mut() {
                    *x = rng.next() % alphabet;
                    h.apt_insert(*x);
                }
                let (mut int, mut perm) = (false, false);
                for w in hist.chunks(APT_WINDOW as usize) {
                    let mut b = 0u32;
                    for &d in w {
                        if d == w[0] {
                            b += 1;
                            if b >= h.apt_cutoff_permanent {
                                perm = true;
                            } else if b == h.apt_cutoff {
                                int = true;
                            }
                        }
                    }
                }
                assert_eq!(
                    h.failure.contains(HealthFailure::APT),
                    int,
                    "osr {osr} a {alphabet}"
                );
                assert_eq!(h.failure.contains(HealthFailure::APT.permanent()), perm);
            }
        }
    }

    /// T-H (lag): a stream of period p ≤ 8 is predicted from its second
    /// post-history observation on, so LAG fires after exactly
    /// 8 + 1 + C_local insertions and LAG_P after 8 + 1 + C_local,P.
    #[test]
    fn t_h_lag_periodic_stream() {
        for osr in [1u32, 3, 20] {
            for p in 2..=8u64 {
                let mut h = table(osr, HealthMode::Common);
                let (mut n_int, mut n_perm) = (0u32, 0u32);
                for n in 1..=2000u32 {
                    h.lag_insert(100 + u64::from(n) % p);
                    if n_int == 0 && h.failure.contains(HealthFailure::LAG) {
                        n_int = n;
                    }
                    if h.failure.contains(HealthFailure::LAG.permanent()) {
                        n_perm = n;
                        break;
                    }
                }
                let i = (osr - 1) as usize;
                assert_eq!(n_int, 9 + LAG_LOCAL_CUTOFF[i], "osr {osr} p {p}");
                assert_eq!(n_perm, 9 + LAG_LOCAL_CUTOFF_PERMANENT[i]);
            }
        }
    }

    /// T-H (lag, negative): a stream without repetitions inside the history
    /// window is never predicted.
    #[test]
    fn t_h_lag_no_false_positive_on_fresh_values() {
        let mut h = table(1, HealthMode::Common);
        for n in 0..200_000u64 {
            h.lag_insert(n);
        }
        assert!(h.failure.is_empty());
    }

    /// L-H6 (escalation after a reset): the duplicated RCT continues the
    /// stuck run from C, so continuing it fails permanently after C_P - C
    /// further stuck measurements without an intermittent alarm in between.
    #[test]
    fn l_h6_duplicate_escalates_continued_run() {
        let old = table(3, HealthMode::Common);
        let mut new = table(4, HealthMode::Common);
        new.duplicate_from(&old);
        for _ in 0..(new.rct_cutoff_permanent - new.rct_cutoff - 1) {
            new.rct_insert(true);
        }
        assert!(new.failure.is_empty());
        new.rct_insert(true);
        assert_eq!(new.failure, HealthFailure::RCT.permanent());
    }

    /// L-H0 (tables): monotone in osr, intermittent ≤ permanent, permanent
    /// RCT-mem cutoff = intermittent + 1, and the common RCT-mem cutoff is
    /// 107·osr (used by the reachability corollary in §4.4).
    #[test]
    fn l_h0_tables() {
        for i in 0..MAX_OSR as usize {
            assert!(APT_CUTOFF[i] <= APT_CUTOFF_PERMANENT[i] && APT_CUTOFF_PERMANENT[i] <= 512);
            assert!(APT_CUTOFF_NTG1[i] < APT_CUTOFF_PERMANENT_NTG1[i]);
            assert!(LAG_LOCAL_CUTOFF[i] < LAG_LOCAL_CUTOFF_PERMANENT[i]);
            assert!(LAG_GLOBAL_CUTOFF[i] < LAG_GLOBAL_CUTOFF_PERMANENT[i]);
            assert_eq!(RCT_MEM_CUTOFF_PERMANENT[i], RCT_MEM_CUTOFF[i] + 1);
            assert!(RCT_MEM_CUTOFF_NTG1[i] < RCT_MEM_CUTOFF_PERMANENT_NTG1[i]);
            assert_eq!(RCT_MEM_CUTOFF[i], 107 * (i as u32 + 1));
            if i > 0 {
                for t in [
                    &APT_CUTOFF,
                    &APT_CUTOFF_PERMANENT,
                    &APT_CUTOFF_NTG1,
                    &LAG_LOCAL_CUTOFF,
                    &LAG_GLOBAL_CUTOFF,
                    &RCT_MEM_CUTOFF_NTG1,
                ] {
                    assert!(t[i - 1] <= t[i]);
                }
            }
        }
    }
}
