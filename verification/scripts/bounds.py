#!/usr/bin/env python3
"""Numerical side-conditions for verification/PROOF.md (§4.5, §6, §7).

1. Recomputes every health-test cutoff table of src/health.rs from the
   statistical definitions quoted in upstream jitterentropy 3.8.0
   (jitterentropy-health.c), independently of upstream's tests/health/cutoffs.py,
   and compares them with the tables parsed from src/health.rs.
2. Prints the block sizes n_osr, the RCT-with-memory reachability facts (L-C1,
   N-9) and the entropy accounting of §7 (T-E0..T-E2).

Binomial tails are summed in log space with math.lgamma (relative error
~1e-12, far below the margins); run probabilities use the Feller/Kelsey-McKay-
Turan closed form with a fixed-point root, evaluated without cancellation. Python 3 standard library only.

Usage: python3 verification/scripts/bounds.py   (exit status 1 on a mismatch)
"""
import math
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HEALTH_RS = (ROOT / "src" / "health.rs").read_text()

APT_WINDOW = 512
LAG_WINDOW = 1 << 17
LAG_HISTORY = 8
MAX_OSR = 20
SAFETY = 65  # ENTROPY_SAFETY_FACTOR (64 + 1)


def rust_table(name):
    m = re.search(r"pub const %s: \[u32; 20\] = \[([^\]]*)\]" % name, HEALTH_RS)
    if not m:
        sys.exit("table %s not found in src/health.rs" % name)
    return [int(x) for x in m.group(1).replace("\n", " ").split(",") if x.strip()]


def log_pmf(n, p, k):
    return (math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1)
            + k * math.log(p) + (n - k) * math.log1p(-p))


def upper_tail(n, p, k):
    """P[Bin(n, p) >= k]."""
    if k <= 0:
        return 1.0
    if k > n:
        return 0.0
    terms = [log_pmf(n, p, i) for i in range(k, n + 1)]
    m = max(terms)
    return math.exp(m) * sum(math.exp(t - m) for t in terms)


def qbinom(alpha, n, p):
    """min{k : P[X <= k] >= 1 - alpha} = min{k : P[X >= k + 1] <= alpha}."""
    lo, hi = 0, n
    while lo < hi:
        mid = (lo + hi) // 2
        if upper_tail(n, p, mid + 1) <= alpha:
            hi = mid
        else:
            lo = mid + 1
    return lo


def run_prob(r, n, p):
    """P[some run of >= r successes in n Bernoulli(p) trials] (Feller XIII.7).

    With x = 1 + e the root near 1 of 1 - x + q p^r x^(r+1) = 0,
    P[no run] = A x^-(n+1), A = (1 - p x) / ((r + 1 - r x) q), and
    A - 1 = e (r q - p) / ((1 - r e) q) exactly; both factors are formed via
    log1p/expm1 so that tails far below 2^-53 keep full relative precision.
    """
    q = 1 - p
    e = 0.0
    for _ in range(200):
        e_new = q * p ** r * math.exp((r + 1) * math.log1p(e))
        if e_new == e:
            break
        e = e_new
    a_minus_1 = e * (r * q - p) / ((1 - r * e) * q)
    if a_minus_1 <= -1:  # short runs: P[no run] underflows to 0
        return 1.0
    return -math.expm1(math.log1p(a_minus_1) - (n + 1) * math.log1p(e))


def run_cutoff(alpha, n, p):
    """Shortest run length whose probability of occurring is at most alpha."""
    r = 1
    while run_prob(r, n, p) > alpha:
        r += 1
    return r


def computed_tables():
    t = {}
    a30, a60, a22, a44 = 2.0 ** -30, 2.0 ** -60, 2.0 ** -22, 2.0 ** -44
    osrs = range(1, MAX_OSR + 1)
    for name, margin, alpha in [("APT_CUTOFF", 1, a30), ("APT_CUTOFF_PERMANENT", 1, a60),
                                ("APT_CUTOFF_NTG1", 8, a30),
                                ("APT_CUTOFF_PERMANENT_NTG1", 8, a60)]:
        t[name] = [min(2 + qbinom(alpha, APT_WINDOW - 1, 2 ** (-margin / o)), APT_WINDOW)
                   for o in osrs]
    n_lag = LAG_WINDOW - LAG_HISTORY
    for name, alpha in [("LAG_GLOBAL_CUTOFF", a22), ("LAG_GLOBAL_CUTOFF_PERMANENT", a44)]:
        t[name] = [1 + qbinom(alpha, n_lag, 2 ** (-1 / o)) for o in osrs]
    for name, alpha in [("LAG_LOCAL_CUTOFF", a22), ("LAG_LOCAL_CUTOFF_PERMANENT", a44)]:
        t[name] = [run_cutoff(alpha, n_lag, 2 ** (-1 / o)) for o in osrs]
    for name, margin, tau, cap in [("RCT_MEM_CUTOFF", 1, 4, 0), ("RCT_MEM_CUTOFF_PERMANENT", 1, 5, 1),
                                   ("RCT_MEM_CUTOFF_NTG1", 8, 4, 0),
                                   ("RCT_MEM_CUTOFF_PERMANENT_NTG1", 8, 5, 1)]:
        vals = []
        for o in osrs:
            n = 107 * o
            p = 2 ** (1 - margin / o)
            pv = min(p, 0.5)
            vals.append(min(math.floor(n * p + tau * math.sqrt(n * pv * (1 - pv))), n + cap))
        t[name] = vals
    return t


def section(title):
    print("\n" + title + "\n" + "=" * len(title))


ok = True

section("§4.5 Cutoff tables of src/health.rs vs. their statistical definitions")
for name, vals in computed_tables().items():
    rust = rust_table(name)
    diff = [(i + 1, r, c) for i, (r, c) in enumerate(zip(rust, vals)) if r != c]
    print("%-32s %s" % (name, "matches (osr 1..20)" if not diff else "MISMATCH (osr, rust, computed) %s" % diff))
    ok &= not diff
print("RCT: C = 30·osr, C_P = 60·osr = ceil(-log2(alpha)/H), H = 1/osr, alpha = 2^-30 / 2^-60;"
      " NTG.1: ceil(C/8)")

section("§5 L-C1 block sizes and RCT-with-memory reachability")
rct_mem = rust_table("RCT_MEM_CUTOFF")
rct_mem_ntg1 = rust_table("RCT_MEM_CUTOFF_NTG1")
print(" osr | n_osr  n_osr/3  C_mem (common) | n_osr  n_osr/3  C_mem  C_mem(NTG.1) | min h_in")
for o in range(3, MAX_OSR + 1):
    n0 = -(-256 * o // 3) * 3
    n1 = -(-(256 + SAFETY) * o // 3) * 3
    c0, c1 = rct_mem[o - 1], rct_mem_ntg1[o - 1]
    assert 768 <= n0 <= 6420 and 768 <= n1 <= 6420
    assert n0 // 3 < c0, "non-FIPS: RCT-mem unreachable"
    assert n1 // 3 == c0, "FIPS common: cutoff == #slots (N-9)"
    print("%4d | %5d  %6d  %6d          | %5d  %6d  %5d  %6d       | %d / %d"
          % (o, n0, n0 // 3, c0, n1, n1 // 3, c0, c1, n0 // o, n1 // o))
print("non-FIPS: n_osr/3 < C_mem for every osr -> RCT-mem never fires.")
print("FIPS common: n_osr/3 == C_mem -> reached iff every counted slot is stuck (N-9);"
      " C_mem + 1 unreachable -> never permanent.")

section("§6 Termination bounds (T-S3)")
for o in [3, 20]:
    for fips in [False, True]:
        n = -(-(256 + SAFETY * fips) * o // 3) * 3
        print("osr %2d fips %-5s: per block <= 2 + (n_osr + 1)·60·osr = %d measurements;"
              " fill_bytes_safe <= %d resets" % (o, fips, 2 + (n + 1) * 60 * o, MAX_OSR - o))

section("§7 Entropy accounting (T-E0..T-E2)")
for o in [3, 5, 20]:
    for fips in [False, True]:
        n = -(-(256 + SAFETY * fips) * o // 3) * 3
        print("osr %2d fips %-5s: reads/block = %d (no memory) / %d (memory);"
              " A-4 lower bound h_in >= n_osr/osr = %.2f bits; full entropy (>= 256 + 64): %s"
              % (o, fips, 1 + n, 17 * (1 + n), n / o, n / o >= 320))

print()
print("ALL CHECKS PASSED" if ok else "MISMATCHES FOUND")
sys.exit(0 if ok else 1)
