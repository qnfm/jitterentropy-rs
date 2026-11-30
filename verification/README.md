# Verification

| Path | Content |
|---|---|
| [`PROOF.md`](PROOF.md) | Math model, theorems and proofs, notes N-1..N-9, math-to-code index (upstream 3.8.0 semantics) |
| `harness/*.rs` | Kani proofs and Rust tests, attached to each module through `#[path]` |
| `scripts/bounds.py` | Recomputes all 12 health cutoff tables of `src/health.rs` and the numbers of PROOF.md §5–§7 |

Source annotations: `grep -rn "\[PROOF" src/`. Each tag is listed in PROOF.md §9.

## Running

```sh
# Differential, exhaustive and scenario tests (T-H, T-S1..3, T-E0, L-C4, L-F, L-M, N-1, N-9)
cargo test --lib verification
cargo test --lib --no-default-features verification
cargo test --lib --features alloc,force-fips verification

# Bounded model checking (24 harnesses, a few minutes on 16 threads)
cargo install --locked kani-verifier && cargo kani setup   # once
cargo kani -Z stubbing -j 16 --output-format terse

# A single harness
cargo kani -Z stubbing --harness l_h3_lag_step

# Cutoff tables and numbers quoted in PROOF.md (Python 3 standard library only)
python3 verification/scripts/bounds.py
```

CI: [`.github/workflows/kani.yml`](../.github/workflows/kani.yml) runs `bounds.py` and all Kani harnesses
(pinned Kani 0.68.0) on pushes and pull requests touching `src/` or `verification/`, and weekly.

## Status (Kani 0.68.0 / CBMC 6.11.0): 24/24 harnesses verified

| Kani harness | Claim | Result |
|---|---|---|
| `l_h0_init_cutoffs` | L-H0: `init` domain, cutoff ordering, F untouched | ✅ |
| `l_h1_rct_step`, `l_h2_apt_step`, `l_h3_lag_step`, `l_h4_rct_mem_step` | L-H1..L-H4 step lemmas over all states satisfying Inv-APT / Inv-LAG / Inv-RCTM | ✅ |
| `l_h5_stuck_spec`, `l_h6_duplicate` | L-H5 stuck predicate and priming, L-H6 duplication | ✅ |
| `l_f1_…` … `l_f5_fields_disjoint_and_commute` | L-F1..L-F5 against literal upstream transcriptions, all `u32` | ✅ |
| `l_m0_new_accepts_pow2_only`, `l_m1_pseudorandom_in_bounds`, `l_m2_deterministic_preserves_inv` | L-M0..L-M2 | ✅ |
| `l_c1_measure_loop_count`, `l_c2_gcd`, `l_c3_gcd_verdict`, `l_c4_from_health_is_upstream` | L-C1..L-C4 | ✅ |
| `l_x1_read_entropy_guards` … `l_x4_status_guards` | L-X1..L-X4 | ✅ |

| Rust test (harness) | Claim |
|---|---|
| `t_h_rct_matches_run_spec`, `t_h_apt_matches_disjoint_window_spec`, `t_h_lag_periodic_stream`, `t_h_lag_no_false_positive_on_fresh_values` | T-H, differential against the history definitions |
| `l_h0_tables`, `l_h6_duplicate_escalates_continued_run` | L-H0, L-H6 |
| `l_f_exhaustive_fields`, `l_m2_step_closed_all_sizes`, `l_m3_deterministic_walk_full_period`, `l_m4_xoshiro_known_answer` | L-F, L-M2', L-M3, L-M4 |
| `t_e0_reads_per_block_*`, `d_block_counts_only_non_stuck`, `output_is_a_function_of_the_readings` | T-E0, D-BLOCK, L-DET |
| `t_s1_t_s3_stopped_timer_non_fips`, `t_s2_permanent_is_absorbing`, `t_s3_fips_unrecoverable_intermittent`, `t_s2_fips_transient_stall_recovers_then_escalates` | T-S1..T-S3 |
| `reported_failure_all_masks`, `l_c4_from_health_defined_masks` | N-1, L-C4 |
| `n9_rct_mem_recovery_reachable_in_fips_common_mode` | N-9 |

Notes on modelling:

* `MemoryNoise` is `mem::forget`-ed in Kani harnesses: its `Drop` calls `zeroize`, whose inline-asm barrier
  Kani cannot model (trust base A-2).
* The FFI guard harnesses stub the post-guard call with a panicking function, so a passing proof also shows
  that guard inputs never reach it. `Status::to_json` is stubbed in L-X4.
* Collector tests use a scripted `Timer` that counts reads and can freeze, zero, or make every third
  measurement stuck.
