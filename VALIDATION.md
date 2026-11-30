# Validation plan

This rewrite is not considered production-valid until the following are complete:

1. API parity review against the exact target version of `jitterentropy.h`.
2. Differential error-code review against the upstream C API.
3. Platform timer validation on each target CPU/OS pair.
4. Raw-noise capture in initialization and runtime phases.
5. SP800-90B entropy assessment with the same timer path used in deployment.
6. Review and port of health-test thresholds against the upstream source and lab guidance.
7. Conditioning review: replace the SHAKE256 placeholder with a faithful XDRBG-256 port if exact 3.8.0 behavior is required.
8. Fuzz FFI entry points with null, aliasing, and extreme-length inputs.
9. Compile core entropy path with controlled optimization strategy and inspect emitted code.
10. Independent cryptographic implementation audit.
11. Add cbindgen-generated headers for downstream C consumers.
12. Add raw-sample export utilities that are excluded from production builds.

## Non-claims

Each 32-byte output block is credited with at most 256 bits, collected from `roundup3((256 + safety) * osr)` non-stuck deltas under the assumption of at least `1/osr` bit of entropy per delta; that assumption must be established by the raw-noise assessment. Conditioning cannot create more entropy than the measured raw source provides.

## Formal verification

[`verification/PROOF.md`](verification/PROOF.md) gives the mathematical model, proofs (Kani-checked where
marked), the math-to-code index and notes N-1..N-9 on deviations from upstream 3.8.0. It proves fail-closed
reads, absorbing permanent failures, termination, equality of the health tests and cutoff tables with upstream
3.8.0, and the entropy accounting of T-E2, which is conditional on the `1/osr` bit per delta assumption
above. Those results bear on items 1, 2, 6 and 8. To reproduce them, see
[`verification/README.md`](verification/README.md).
