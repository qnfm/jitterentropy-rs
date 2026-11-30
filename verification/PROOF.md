# Verification of `jitterentropy-rs`: mathematical model, proofs, and math-to-code map

| | |
|---|---|
| Subject | `jitterentropy-rs` (crate `jitterentropy`, `JENT_VERSION` 3.8.0), branch `verification`, rebased onto the 3.8.0 port on `main` |
| Specification references | [S1] S. Müller, *CPU Time Jitter Based Non-Physical True Random Number Generator*, v2.2.0 (<https://www.chronox.de/jent/CPU-Jitter-NPTRNG-v2.2.0.pdf>); [S2] upstream C library `smuellerDD/jitterentropy-library` **v3.8.0** (`jitterentropy-base.c`, `jitterentropy-noise.c`, `jitterentropy-health.c`, `jitterentropy-gcd.c`, `tests/health/cutoffs.py`); [S3] NIST SP 800-90B (2018) |
| Machine-checked artefacts | Kani 0.68 / CBMC 6.11 harnesses and Rust tests in `verification/harness/*.rs`; numerics in `verification/scripts/bounds.py` |
| How to reproduce | [`verification/README.md`](README.md) |

Every claim is tagged `[PROOF X-n]`. The tag appears as a comment next to the code the claim is about, and §9
lists each tag with its file and line. Tags: **A** assumption, **D** definition, **L** lemma, **T** theorem,
**N** note on a deviation or upstream observation, **F** finding of the previous (pre-3.8.0) proof.

---

## 0. Summary of results

| # | Claim | Status | Evidence |
|---|---|---|---|
| T-S1 | `fill_bytes` fails closed: on `Err`, the whole buffer is zero | **Proved** | §5.4, `t_s1_t_s3_stopped_timer_non_fips` |
| T-S2 | A reported permanent failure is absorbing for a running collector | **Proved** | §5.4, `t_s2_permanent_is_absorbing`, L-C4 |
| T-S3 | Every read (`fill_bytes`, `fill_bytes_safe`, start-up) terminates, also with a stopped timer | **Proved** (explicit bound) | §5.4, `t_s3_fips_unrecoverable_intermittent` |
| T-H | The four health tests compute the SP 800-90B / upstream 3.8.0 definitions | **Proved** (Kani step lemmas L-H1..L-H5 + induction; differential tests) | §4 |
| L-H0 | Cutoff tables equal their statistical definitions for osr 1..20 | **Proved** (independent recomputation) | §4.5, `bounds.py` |
| L-F1..5 | Flag decoding/updating = upstream `jent_hashloop_cnt`/`jent_update_*` | **Proved** (Kani, all 2^32 inputs) | §5.1 |
| L-M0..4 | Memory noise is in bounds; walk has full period; PRNG = xoshiro128** | **Proved** (Kani + algebra + KAT) | §5.2 |
| L-C1..4 | Block size, GCD, GCD verdict, error mapping = upstream | **Proved** (Kani) | §5.3 |
| L-X1..4 | FFI guards never dereference caller pointers; code classes are disjoint | **Proved** (Kani) | §5.5 |
| T-E0 | Exact timer-read count per block | **Proved** (tests with a counting timer) | §7.1 |
| T-E1 | $H(B_k\mid\text{past})\le\min(256,\ \text{reads}_k\cdot h)$ | **Proved** (upper bound) | §7.2 |
| T-E2 | Under upstream's assumption A-4, each block absorbs $\ge 256+65\cdot\mathrm{fips}$ bits (FIPS: full entropy) | **Proved, conditional on A-4** | §7.3 |
| N-1..N-9 | Deviations from upstream and upstream observations | **Documented**, witnesses where applicable | §8 |

**Bottom line.** Relative to the previous proof (3.7.0-style rewrite, c9c4d5f), the 3.8.0 port removes all
defects that were found: GCD normalisation (F-1), stuck handling (F-2), the safe-read loop (F-3), the upstream
health tests (F-4), and the entropy accounting (F-5). The crate is memory-safe on the checked paths, fails
closed, terminates, and its health tests and tables match upstream 3.8.0. The only entropy claim that depends on
the platform is upstream's own: at least $1/\mathrm{osr}$ bit per non-stuck delta (A-4). It must be
established by measurement (`VALIDATION.md` items 3–5).

---

## 1. Scope, trust base, and assumptions

**In scope.** All of `src/` with the feature sets `default` (std, alloc, ffi), `--no-default-features`,
`alloc`, `alloc,force-fips` and `--all-features`.

**Trust base.**

* **A-1 (noise source)** `[PROOF A-1]` `src/timer.rs`. The readings $R_0,R_1,\ldots\in\mathbb Z_{2^{64}}$
  returned by `Timer::now` are the only source of entropy. $h:=\sup_j H(R_j\mid R_{<j})$. Nothing in the
  crate proves $h>0$.
* **A-2 (primitives).** `sha3` implements SHAKE256 correctly. `zeroize` writes are not elided. `rustc` and
  `core` are correct. SHAKE256 is treated as a vetted conditioner (SP 800-90B §3.1.5.1.1).
* **A-3 (configuration)** `[PROOF A-3]`. After clamping, $\mathrm{osr}\in[3,20]$, as upstream.
* **A-4 (upstream entropy assumption, [S2] `jent_random_data_one`, [S1] §3.1).** Each non-stuck delta that is
  health-tested and passes contributes at least $1/\mathrm{osr}$ bit of min-entropy, conditionally on the
  past.
* **A-5 (Kani).** Kani proofs are bounded model checks. Each harness states its bounds (`kani::unwind`,
  `kani::assume`). Unbounded claims add an induction or algebraic step, which is written out here.

**Out of scope.** Timing side channels, compiler effects on jitter (VALIDATION item 9), platform
measurements, and the internals of SHAKE256.

---

## 2. Notation

* $\mathbb Z_{2^{64}}$ is `u64` arithmetic, and $\mathrm{sat}(c+1)=\min(c+1,2^{32}-1)$.
* $\mathrm{roundup}_3(x)=3\lceil x/3\rceil$, and $\mathrm{fips}\in\{0,1\}$ is FIPS or NTG.1 mode.
* $\Delta$ is the GCD-normalised delta of one measurement. $h_0,h_1$ are the two newest entries of the lag
  history.
* The failure mask $F\subseteq\{\mathrm{RCT},\mathrm{APT},\mathrm{LAG},\mathrm{RCTM}\}\times\{\mathrm{int},\mathrm{perm}\}$
  is stored as bit $b$ (intermittent) and bit $b\ll16$ (permanent), `HealthFailure`.
* $F_{\mathrm{rep}}$ is the reported failure (N-1). $\mathrm{DEFINED}$ is the set of the eight defined bits.
* $n_{\mathrm{osr}}:=\mathrm{roundup}_3((256+65\,\mathrm{fips})\cdot\mathrm{osr})$ (L-C1).

---

## 3. Mathematical model of the generator

### 3.1 State (D-STATE)

$S=(\mathrm{osr},\mathrm{flags},\mathrm{fips},\tau,g,M,\eta,\pi,\sigma)$:

* $\tau$: previous time stamp.
* $g\ge1$: timer GCD.
* $M$: memory region and cursor.
* $\eta$: health state, including $F$.
* $\pi$: SHAKE256 pool.
* $\sigma\in\{\mathsf{Memory},\mathsf{Sha3},\mathsf{Completed}\}$: start-up stage.

`timer` is the only input from the environment.

### 3.2 Measurement (D-MEAS)

For the `Combined` source (the runtime source):

1. If memory is enabled, 16 untimed reads seed xoshiro128**, and `access_pseudorandom` touches $M$.
2. $t:=$ read, $\Delta:=((t-\tau)\bmod 2^{64})/g$, $\tau:=t$.
3. If health is on, $v:=\mathrm{stuck}_\eta(\Delta)$ (L-H5). It may run the RCT-memory recovery (L-H4).
4. $d:=$ hash loop of $2^{r}$ SHA3-256 iterations (L-F1).
5. $\pi:=\mathrm{absorb}(\pi,\ \mathtt{03}\,\|\,\mathrm{le}_{64}(\Delta)\,\|\,d)$.

So a measurement costs 17 reads with memory and 1 without. The start-up sources `Memory` and `Sha3` time only
memory access or only hashing (2 reads each). They use domain bytes `01` and `02`.

### 3.3 Block (D-BLOCK) and conditioning (D-COND)

`random_data`, in stage $\mathsf{Completed}$:

1. One priming measurement that is not health-tested.
2. Then `random_data_one`: `begin_block(n_osr)`, followed by measurements until $n_{\mathrm{osr}}$ of them are
   non-stuck or $F_{\mathrm{rep}}\ne\emptyset$.

In stages $\mathsf{Memory}$ and $\mathsf{Sha3}$ (FIPS/NTG.1 start-up only), one full block of the respective
source is collected. Each is followed by `jent_health_init`, which re-arms the 2-delta stuck priming.

`block`:

1. Run `random_data`.
2. Return $\mathrm{Err}$ if $F_{\mathrm{rep}}\ne\emptyset$.
3. $Z:=\mathrm{SHAKE256}(\pi)[0..64]$, $B:=Z[0..32]$, $\pi:=\mathrm{absorb}(\varnothing,\ \mathrm{CHAIN}\,\|\,Z[32..64])$.

The output $B$ is 256 bits, the 3.8.0 `DATA_SIZE_BITS`. N-5 covers the conditioner choice.

### 3.4 Power-up and start-up (D-POWERUP)

`power_up_test`:

1. Forces FIPS cutoffs.
2. Performs $1+100+1024$ health-tested measurements.
3. Rejects any of: a zero delta (`TimerTooCoarse`); more than 3 backward steps; any health failure; a GCD
   verdict error (L-C3); more than 921 stuck deltas.
4. Otherwise returns $g$.

In FIPS/NTG.1 mode `startup` then runs the staged blocks. Any reported failure triggers
`health_failure_reset(false)`, as upstream (N-8).

### 3.5 Determinism (L-DET)

Given the reading sequence, every transition above is a deterministic function of $S$ and of the readings
consumed. No other input exists (D-STATE).

*Proof.* By inspection of D-MEAS/D-BLOCK. The memory PRNG is seeded only from readings. ∎

Test `output_is_a_function_of_the_readings`: two collectors with identical scripted timers produce identical
output.

---

## 4. Health tests (T-H)

Each non-priming delta passes through `stuck` (L-H5), which runs **APT, lag, RCT, RCT-mem** in this order, as
upstream `jent_stuck`. Lemmas L-H1..L-H4 are Kani-proved *one-step* lemmas over **all** states satisfying the
stated invariant. T-H follows by induction over the number of inserts, because `init` establishes every
invariant (L-H0).

### 4.1 RCT (L-H1, SP 800-90B §4.4.1)

With $c$ the length of the current run of stuck deltas: $c'=\mathrm{stuck}?\ \mathrm{sat}(c+1):0$.

* $\mathrm{RCT_P}$ is raised iff $\mathrm{stuck}\wedge c'\ge C_P$.
* $\mathrm{RCT}$ is raised iff $\mathrm{stuck}\wedge c'=C<C_P$.

Here $C=30\,\mathrm{osr}$ and $C_P=60\,\mathrm{osr}$ (NTG.1: $\lceil\cdot/8\rceil$). That is
$\lceil-\log_2\alpha/H\rceil$ with $H=1/\mathrm{osr}$ and $\alpha=2^{-30}$, $2^{-60}$. Kani: `l_h1_rct_step`.
Differential test: `t_h_rct_matches_run_spec`.

### 4.2 APT (L-H2, SP 800-90B §4.4.2)

Windows are disjoint and hold 512 deltas. The first delta of a window is the base $b$, and $B$ counts the
occurrences of $b$, starting at $B=1$. $\mathrm{APT_P}$ is raised iff $B\ge C_P$, and $\mathrm{APT}$ iff
$B=C<C_P$. After 512 observations the next delta starts a new window.

Inv-APT is $1\le\text{obs}\le 511$ while a base is set. Kani: `l_h2_apt_step`. Test:
`t_h_apt_matches_disjoint_window_spec`.

### 4.3 Lag predictor (L-H3, SP 800-90B §6.3.8)

The history holds 8 entries, with lags $1..8$. Each lag has a scoreboard, and the prediction is the entry at the
best lag. $\mathrm{succ}$ counts correct predictions in the window ($2^{17}$ inserts), and $\mathrm{run}$ is the
current run of correct predictions.

* $\mathrm{LAG_P}$ is raised iff $\mathrm{run}\ge C^{loc}_P\vee\mathrm{succ}\ge C^{glob}_P$.
* $\mathrm{LAG}$ is raised otherwise when $\mathrm{run}\ge C^{loc}\vee\mathrm{succ}\ge C^{glob}$.

**Inv-LAG:** $n<2^{17}\wedge\mathrm{best}<8\wedge\forall i.\ \mathrm{score}_i\le n\wedge\mathrm{run}\le\mathrm{succ}\le n$.

Kani (`l_h3_lag_step`) proves that one insert preserves Inv-LAG, which excludes every overflow and
out-of-bounds index, and that it computes the transition above. Tests:

* `t_h_lag_periodic_stream`: a period-$k$ stream fires LAG exactly at insert $8+C^{loc}+1$ and LAG_P at
  $8+C^{loc}_P+1$.
* `t_h_lag_no_false_positive_on_fresh_values`.

### 4.4 RCT with memory (L-H4, upstream 3.8.0 `jent_rct_mem_insert`)

The window is $n_{\mathrm{osr}}$ inserts long (counter $\mathrm{ctr}$, reset by `begin_block`). It counts *all*
inserts, stuck or not. Only slots with $\mathrm{ctr}\equiv0\pmod3$ count stuck deltas into $\kappa$.

**Inv-RCTM:** $\mathrm{ctr}\le n_{\mathrm{osr}}\wedge(\mathrm{ctr}=0\vee\kappa\le\lceil\mathrm{ctr}/3\rceil)$.

Step:

* If $\kappa\ge C_P$ inside the window, $\mathrm{RCTM_P}$ is raised.
* Else, if $\kappa=C$:
  * outside a recovery, $\kappa:=0$ and a **recovery** is requested;
  * inside a recovery, RCTM is raised.

The recovery collects 10 normal blocks with `in_recovery` set. Kani (`l_h4_rct_mem_step`) proves that the
invariant is preserved, that a recovery is never requested inside a recovery (recursion depth 1), and that RCTM
is raised only inside a recovery.

### 4.5 Stuck predicate, priming, duplication, and cutoff tables

* **L-H5** (`l_h5_stuck_spec`):
  * $\mathrm{stuck}(\Delta)\iff\Delta=0\vee\Delta-h_0=0\vee(\Delta-h_0)-(h_0-h_1)=0$ (wrapping).
  * While $\text{prime}>0$ the delta only feeds the lag history, the verdict is "stuck", RCT and APT are
    untouched, and only lag bits can appear in $F$.
  * $F$ only grows, and only by DEFINED bits.
* **L-H6** (`l_h6_duplicate`, `l_h6_duplicate_escalates_continued_run`):
  * `duplicate_from` keeps $F$, sets the RCT count to $C$ so that a continued stuck run becomes permanent after
    $C_P-C$ more stuck deltas, and copies the lag state (Inv-LAG transfers).
  * N-4: the RCT-mem priming in it is dead, as upstream.
* **L-H0** (`l_h0_init_cutoffs`, `l_h0_tables`, `bounds.py`):
  * `init` accepts exactly $1\le\mathrm{osr}\le20$ and never touches $F$.
  * Every intermittent cutoff is below its permanent cutoff; for APT it is at most equal.
  * In common mode, $C_{\mathrm{RCTM}}=107\,\mathrm{osr}$ and $C_{\mathrm{RCTM},P}=C_{\mathrm{RCTM}}+1$.
  * All 12 tables equal the definitions below, recomputed independently of upstream's `cutoffs.py`. All 240
    entries match.

| Table | Definition ($p=2^{-m/\mathrm{osr}}$, $m=1$ common, $m=8$ NTG.1) |
|---|---|
| APT, APT_P | $\min(2+\mathrm{qbinom}(1-\alpha,511,p),512)$, $\alpha=2^{-30},2^{-60}$ |
| LAG global | $1+\mathrm{qbinom}(1-\alpha,2^{17}-8,2^{-1/\mathrm{osr}})$, $\alpha=2^{-22},2^{-44}$ |
| LAG local | $\min\{r:\Pr[\text{run}\ge r\text{ in }2^{17}-8\text{ trials}]\le\alpha\}$ (Feller XIII.7 closed form), same $\alpha$ |
| RCT-mem | $\min(\lfloor np+\tau\sqrt{np'(1-p')}\rfloor,\ n+[\mathrm{perm}])$, $n=107\,\mathrm{osr}$, $p=2p_m$, $p'=\min(p,\frac12)$, $\tau=4,5$ |

### Theorem T-H

For every finite delta sequence fed to a freshly initialised state, the failure mask after the sequence is the
union of the per-test alarms of §4.1–§4.4, evaluated on that sequence as defined there.

*Proof.* `init` establishes Inv-APT, Inv-LAG and Inv-RCTM, and zeroes the counters (L-H0). Each insert is one
application of `stuck`, which applies L-H2, L-H3, L-H1, L-H4 in that order. Each of these preserves its
invariant and updates its counter exactly as the definition does, and none touches another test's state (Kani
frames). By induction on the length of the sequence, the counters equal the history functions and $F$ is the
union of the alarms. ∎

---

## 5. Safety and functional lemmas

### 5.1 Flags (`src/flags.rs`)

Kani compares each function against a literal transcription of upstream (`up_*`) over all `u32` inputs:

* **L-F1:** the hash loop is $2^{\min(f,8)-1}$, or 1 if $f=0$, where $f$ is bits 23..27.
* **L-F3:** the memory size is a power of two in $[2^{10},2^{29}]$. Field 0 means the default $2^{18}$
  (N-6).
* **L-F2, L-F4:** `update_hashloop` and `update_memsize` equal upstream whenever upstream does not wrap. They
  saturate at the field maximum otherwise (N-3) and preserve all other bits.
* **L-F5:** the fields are disjoint and the updates commute.

### 5.2 Memory noise (`src/memory.rs`)

* **L-M0:** `new(n)` succeeds iff $n$ is a non-zero power of two.
* **L-M1:** every pseudorandom index is $x\,\&\,(n-1)<n$, so it is in bounds for any PRNG output.
* **L-M2:** Inv-MEM ($\mathrm{loc}<n$) is preserved, with $\mathrm{loc}'=(\mathrm{loc}+\ell\cdot127)\bmod n$.
  Kani proves this for $n\le8$. `l_m2_step_closed_all_sizes` proves the step closed for every $n\le$
  `isize::MAX`.
* **L-M3:** $\gcd(127,2^k)=1$, so the walk has full period $n$. `l_m3_deterministic_walk_full_period` checks
  this for all $k\le 16$.
* **L-M4:** the PRNG is xoshiro128**, checked by a known-answer test against the reference sequence.

### 5.3 Collector arithmetic (`src/collector.rs`, `src/error.rs`)

* **L-C1** (`l_c1_measure_loop_count`, all $\mathrm{osr}\in[3,20]$ and both modes):
  * $n_{\mathrm{osr}}\in[768,6420]$.
  * In FIPS mode $n_{\mathrm{osr}}/3=107\,\mathrm{osr}=C_{\mathrm{RCTM}}$. Otherwise $n_{\mathrm{osr}}/3<C_{\mathrm{RCTM}}$, so RCT-mem cannot fire outside FIPS.
  * The guard in `random_data_one` is unreachable.
* **L-C2** (`l_c2_gcd`): Euclid computes the gcd, and $\gcd=0\iff a=b=0$.
* **L-C3** (`l_c3_gcd_verdict`): $\mathrm{Ok}(g)\Rightarrow 1\le g<2^{31}-1$ and $g$ divides every
  accepted power-up delta. So the division in D-MEAS is total. All-zero deltas give $\mathrm{Err}$.
* **L-C4** (`l_c4_from_health_is_upstream`, all `u32`):
  * `from_health` equals upstream `jent_health_err`: permanent bits first, and any non-empty mask maps to an
    error.
  * On DEFINED masks, `is_permanent` holds iff a permanent bit is set, and `is_intermittent` is its negation
    (`l_c4_from_health_defined_masks`).

### 5.4 Read path: T-S1, T-S2, T-S3

**T-S1 (fail closed).** `fill_bytes` returns $\mathrm{Err}\Rightarrow \mathrm{out}=0^{len}$.

*Proof.* Every error path from `try_fill_bytes` reaches `out.zeroize()` before it returns. That includes later
blocks failing after earlier ones succeeded. The intermediate `block` buffer is zeroized after each copy. ∎

**T-S2 (absorbing).** If $F_{\mathrm{rep}}$ contains a permanent bit, every later `fill_bytes` and
`fill_bytes_safe` returns that error without reading the timer.

*Proof.*

1. `health_status` runs first and returns $\mathrm{Err}(\mathrm{from\_health}(F_{\mathrm{rep}}))$.
2. $F$ only grows (L-H5). Only `health_failure_reset` and start-up `init` write $F$ differently.
3. `health_failure_reset` is crate-private (N-2). It is called only by `fill_bytes_safe` on an
   *intermittent* error, which by L-C4 means no permanent bit is set, and by start-up.
4. On reset failure, $F\supseteq F_{old}\ne\emptyset$.

∎ Test: `t_s2_permanent_is_absorbing`.

**T-S3 (termination).** In `random_data_one`, a run of stuck measurements longer than $C_P=60\,\mathrm{osr}$
raises $\mathrm{RCT_P}$ (L-H1). That bit is reported in every mode (N-1), so the loop exits.

A block therefore performs at most $2+(n_{\mathrm{osr}}+1)\cdot60\,\mathrm{osr}$ measurements. The 2 is the
stuck priming, and the RCT-mem recovery adds 10 blocks at depth 1 (L-H4). `fill_bytes_safe` retries only after
a successful reset, and every reset raises osr by at least 1 within $[3,20]$. That gives at most 17 retries.
`startup` follows the same argument.

Witnesses:

* `t_s1_t_s3_stopped_timer_non_fips`: a stopped timer gives a permanent error and a zeroed buffer.
* `t_s3_fips_unrecoverable_intermittent`: a FIPS stall exhausts osr and fails.
* `t_s2_fips_transient_stall_recovers_then_escalates`.

### 5.5 C ABI (`src/ffi.rs`)

* **L-X1, L-X2, L-X4:** the null and length guards return −1. Kani uses dangling pointers and stubs the
  post-guard call with a panic, so a passing proof also shows that guard inputs never reach it.
* **L-X3:** $\mathrm{code}(r,n)\ge0\iff r=\mathrm{Ok}$, and then it equals $\min(len,\mathrm{SSIZE\_MAX})>0$.
  Otherwise the code is in $[-11,-1]$.

Non-guard paths rely on the documented `# Safety` preconditions.

---

## 6. Statistical properties (source model)

**Source model M(osr).** Conditional on the past, every value of a non-stuck delta has probability
$\le 2^{-1/\mathrm{osr}}$. This is A-4 in min-entropy form.

* **Cutoffs.** Under M(osr), each table of §4.5 is by construction the smallest cutoff whose per-window
  false-alarm probability is $\le\alpha$:
  * RCT and APT: $2^{-30}$ intermittent, $2^{-60}$ permanent.
  * Lag: $2^{-22}$ intermittent, $2^{-44}$ permanent per $2^{17}$-window. The lower $\alpha$ compensates for
    the two-sided union over the local and global statistics.
  * RCT-mem: $\tau$-sigma bound.

  `bounds.py` recomputes all tables. Binomial tails are summed in log space, and the run probability is
  evaluated without cancellation, which is needed at $\alpha=2^{-44}$.
* **APT uses disjoint windows**, as SP 800-90B §4.4.2 requires. This fixes the sliding-window false-alarm drift
  of the old rewrite.
* **RCT-mem in FIPS common mode (N-9).** Its intermittent cutoff equals the number of counted slots,
  $n_{\mathrm{osr}}/3$ (L-C1). It fires iff *every* counted slot is stuck, which has probability
  $\le\Pr[\text{stuck}]^{107\,\mathrm{osr}}$. Its permanent cutoff, $+1$, is unreachable within a window.

---

## 7. Entropy accounting

### 7.1 T-E0 (reads per block)

In stage $\mathsf{Completed}$, a block with $s$ stuck measurements consumes $(1+n_{\mathrm{osr}}+s)\cdot r$
timer reads, where $r=17$ with memory and $r=1$ without. In the first FIPS block after start-up, $s\ge2$
because of the priming.

*Proof.* D-BLOCK and D-MEAS. ∎

Tests with a read-counting timer:

* `t_e0_reads_per_block_without_memory`: 769 / 964 reads at osr 3.
* `t_e0_reads_per_block_with_memory`: $17\cdot(1+n_{\mathrm{osr}})$.
* `d_block_counts_only_non_stuck`: stuck measurements are retried and not counted.

### 7.2 T-E1 (upper bound)

$H(B_k\mid\mathcal R_{<k})\le\min(256,\ |\mathcal R_k|\cdot h)$, where $\mathcal R_k$ are the readings
consumed by block $k$.

*Proof.* By L-DET, $B_k$ is a function of $\mathcal R_{<k}$ and $\mathcal R_k$. Apply the data-processing
inequality and the chain rule, and use $|B_k|=256$ bits. Hash-loop repetitions, labels and the PRNG seed
are functions of the readings and add nothing. ∎

### 7.3 T-E2 (lower bound under A-4)

Each block absorbs at least $n_{\mathrm{osr}}$ non-stuck, health-tested deltas (§3.3, T-S3). Under A-4:

$$h_{in}\ \ge\ n_{\mathrm{osr}}/\mathrm{osr}\ \ge\ 256+65\cdot\mathrm{fips}.$$

With the vetted conditioner (A-2, SP 800-90B §3.1.5.1.2, $n_{out}=256$):

* FIPS: $h_{in}\ge321\ge 256+64$, so $B_k$ has **full entropy**.
* Non-FIPS: $h_{in}\ge 256$, and the output entropy is $\approx 256-\varepsilon$, not full entropy. This
  matches upstream.

`bounds.py` §7 prints the values for osr 3..20. ∎

This is exactly upstream's accounting. The crate cannot verify A-4 itself, and VALIDATION.md's non-claims
section says so.

---

## 8. Findings and notes

### 8.1 Status of the findings of the previous proof (c9c4d5f, pre-3.8.0 rewrite)

| ID | Finding | Status after the 3.8.0 port |
|---|---|---|
| F-1 | GCD computed but never applied; even-granularity timer accepted, then dead | **Resolved**: Δ/g (D-MEAS, L-C3) |
| F-2 | One zero delta aborts the whole read | **Resolved**: a zero delta is stuck and retried (L-H5, `d_block_counts_only_non_stuck`) |
| F-3 | `jent_read_entropy_safe` single retry, fresh state, −1 on `NULL,0` | **Resolved**: loops (T-S3), duplicates health state (L-H6), `len = 0` is a status query and `len` is clamped to `SSIZE_MAX` (L-X2, L-X3) |
| F-4 | Health tests differ from upstream | **Resolved**: T-H, L-H0 |
| F-5 | osr samples per 512-bit block | **Resolved**: $n_{\mathrm{osr}}$ per 256-bit block (T-E2) |
| F-6 | Memory noise outside the timed interval | **Resolved**: the memory access precedes the timed read (D-MEAS) |
| F-7 | Version/flags/osr range mismatch | **Resolved**: 3.8.0, upstream flags (L-F1..5), osr ∈ [3,20] |

### 8.2 Notes on the 3.8.0 port

| ID | Note | Evidence |
|---|---|---|
| N-1 | Outside FIPS, upstream reports no failure. This crate reports **permanent** failures, which T-S2/T-S3 need for a stuck timer. | `reported_failure_all_masks`, `t_s1_t_s3_stopped_timer_non_fips` |
| N-2 | `health_failure_reset` was `pub` and could clear a permanent failure. It is now `pub(crate)` (fixed on `main`, e464470). | T-S2 |
| N-3 | Upstream `jent_update_hashloop`/`memsize` wrap a full field into adjacent bits. This crate saturates (fixed on `main`, e464470). | L-F2, L-F4 |
| N-4 | The RCT-mem priming in `duplicate` is dead code, as upstream. | L-H6 |
| N-5 | The conditioner is SHAKE256, not upstream's XDRBG-256 / SHA3 construction. Output bits are not upstream-identical. Entropy claims rely only on A-2. | D-COND, VALIDATION item 7 |
| N-6 | There is no cache-size detection. A zero memory field means $2^{18}$ bytes. | L-F3 |
| N-7 | The RCT-mem `ctr` is advanced before the recovery; upstream advances it after. The two are equivalent, because the recovery ends its own block with `ctr = nosr` and the outer window is then closed. | L-H4 |
| N-8 | FIPS start-up resets on *any* reported failure, including permanent ones, as upstream. T-S2 concerns running collectors. | §3.4 |
| N-9 | Upstream describes the common-mode RCT-mem test as unable to fail. In FIPS common mode its intermittent cutoff equals the number of counted slots, so a stream in which every third measurement is stuck, which no other test flags, triggers the recovery and then RCT_MEM. `fill_bytes_safe` recovers by reset to osr+1. It can never fail permanently. | `n9_rct_mem_recovery_reachable_in_fips_common_mode`, `bounds.py` §5 |

No memory-safety or undefined-behaviour defect was found on the checked paths.

---

## 9. Math-to-code index

Every tag appears verbatim as `// [PROOF …]` at the given location. Run `grep -rn "\[PROOF" src/` to list them.

| Tag | Location | Object |
|---|---|---|
| A-1 | `src/timer.rs:7` | readings $R_j$, $h$ |
| A-3 | `src/collector.rs:28` | osr ∈ [3,20] |
| L-C1 | `src/collector.rs:57` | $n_{\mathrm{osr}}$ |
| L-C2 | `src/collector.rs:66` | Euclid |
| L-C3 | `src/collector.rs:101` | GCD verdict |
| D-STATE | `src/collector.rs:193` | $S$ |
| D-POWERUP | `src/collector.rs:358` | power-up predicate |
| T-S3 | `src/collector.rs:414`, `:545`, `:629` | start-up, safe read, block bound |
| N-2 | `src/collector.rs:443` | crate-private reset |
| N-1 | `src/collector.rs:504` | $F_{\mathrm{rep}}$ |
| T-S1, T-S2 | `src/collector.rs:528` | fail closed, absorbing |
| D-BLOCK, T-E1 | `src/collector.rs:582` | $B_k$, upper bound |
| T-E0 | `src/collector.rs:599` | reads per block |
| T-E2 | `src/collector.rs:632` | lower bound under A-4 |
| D-MEAS | `src/collector.rs:658` | $\Delta$, pool update |
| L-H4 / N-7 | `src/collector.rs:704` | recovery depth 1 |
| D-COND | `src/conditioner.rs:6` | SHAKE256 pool |
| L-C4 | `src/error.rs:84` | `jent_health_err` |
| L-X3 | `src/ffi.rs:68` | return codes |
| L-X1 | `src/ffi.rs:96` | `jent_read_entropy` guards |
| L-X2 | `src/ffi.rs:130` | `jent_read_entropy_safe` guards |
| L-X4 | `src/ffi.rs:160` | status guards |
| L-F1 | `src/flags.rs:61` | hash loop |
| L-F3, N-6 | `src/flags.rs:72` | memory size |
| L-F2, N-3 | `src/flags.rs:88` | hash-loop update |
| L-F4, L-F5 | `src/flags.rs:109` | memsize update, commutation |
| L-H0 | `src/health.rs:75`, `:226` | tables, `init` |
| L-H6, N-4 | `src/health.rs:299` | duplication |
| L-H5 | `src/health.rs:324` | stuck predicate |
| L-H1 | `src/health.rs:352` | RCT |
| L-H2 | `src/health.rs:374` | APT |
| L-H3 | `src/health.rs:404` | lag, Inv-LAG |
| L-H4, N-7 | `src/health.rs:447` | RCT-mem, Inv-RCTM |
| L-M4 | `src/memory.rs:24` | xoshiro128** |
| L-M0 | `src/memory.rs:48` | power-of-two size |
| L-M1 | `src/memory.rs:70` | index mask |
| L-M2, L-M3 | `src/memory.rs:83` | walk invariant, period |

Harnesses live in `verification/harness/{health,flags,memory,collector,ffi}.rs`. Each is attached to its
module through `#[path = "../verification/harness/<m>.rs"] mod verification;`. The gate is
`cfg(any(test, kani))`; for memory it adds `feature = "alloc"`, and for ffi it is `cfg(kani)`. The harnesses
reach private state without widening the API.

---

## 10. Residual proof obligations

1. **A-4:** measure the per-delta min-entropy on each target with the deployed timer path (SP 800-90B non-IID
   estimators, restart tests; VALIDATION items 3–5). T-E2 holds only under A-4.
2. **N-5:** porting XDRBG-256 would make the output bit-identical to upstream (VALIDATION item 7). It is not
   needed for T-E2.
3. Raise the Kani bounds as solver time allows: L-C2 to wider operands, L-M1/L-M2 to larger regions.
   L-M2' and L-M3 already cover all sizes algebraically.
4. A full-system (not per-step) model check of `fill_bytes` with a symbolic timer is out of reach for
   CBMC. T-S1..T-S3 rest on the per-step lemmas plus the arguments above and the scenario tests.
