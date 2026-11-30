//! Verification harness for `src/flags.rs` (PROOF.md §5.1, L-F1..L-F4).
//!
//! The reference functions transcribe upstream 3.8.0 `jent_hashloop_cnt`,
//! `jent_memsize`, `jent_update_hashloop` and `jent_update_memsize`
//! (src/jitterentropy-base.c) for a build without cache-size detection
//! (`jent_cache_size_roundup() == 0`), with C `unsigned int` semantics.

#[cfg(any(test, kani))]
use super::*;

#[cfg(any(test, kani))]
const MAX_MEMSIZE_FIELD: u32 = 20; // JENT_FLAGS_TO_MAX_MEMSIZE(JENT_MAX_MEMSIZE_MAX)
#[cfg(any(test, kani))]
const MAX_HASHLOOP_FIELD: u32 = 8; // JENT_FLAGS_TO_HASHLOOP(JENT_MAX_HASHLOOP)

#[cfg(any(test, kani))]
fn up_hashloop_cnt(flags: u32) -> u32 {
    let mut cnt = (flags >> 23) & 0xf;
    if cnt > MAX_HASHLOOP_FIELD {
        cnt = MAX_HASHLOOP_FIELD;
    }
    if cnt == 0 {
        1
    } else {
        1 << (cnt - 1)
    }
}

#[cfg(any(test, kani))]
fn up_memsize(flags: u32) -> u64 {
    let mut m = flags >> 27;
    if m > MAX_MEMSIZE_FIELD {
        m = MAX_MEMSIZE_FIELD;
    }
    m = if m == 0 { 18 } else { m + 9 };
    1u64 << m
}

#[cfg(any(test, kani))]
fn up_update_hashloop(mut flags: u32, inc: u32) -> u32 {
    let mut max = (flags >> 23) & 0xf;
    if max == 0 && inc != 0 {
        max = 1;
        while (1u32 << (max - 1)) < 1 {
            max += 1;
        }
    }
    max = max.wrapping_add(inc);
    if max > MAX_HASHLOOP_FIELD {
        max = MAX_HASHLOOP_FIELD;
    }
    flags &= !(0xf << 23);
    flags | (max << 23)
}

#[cfg(any(test, kani))]
#[allow(clippy::implicit_saturating_sub)] // literal upstream transcription
fn up_update_memsize(mut flags: u32, inc: u32) -> u32 {
    let mut max = flags >> 27;
    if max == 0 {
        max = 18; // JENT_DEFAULT_MEMORY_BITS (no cache size known)
        max = if max > 9 { max - 9 } else { 0 };
    } else {
        max = max.wrapping_add(inc);
    }
    if max > MAX_MEMSIZE_FIELD {
        max = MAX_MEMSIZE_FIELD;
    }
    flags &= !(0xffff_ffffu32 << 27);
    flags | (max << 27)
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// L-F1: the hash-loop count equals upstream `jent_hashloop_cnt` for
    /// every flags value, and is a power of two in [1, 128].
    #[kani::proof]
    fn l_f1_hash_loop_matches_upstream() {
        let f: u32 = kani::any();
        let c = Flags(f).hash_loop().count();
        assert_eq!(c as u32, up_hashloop_cnt(f));
        assert!(c.is_power_of_two() && c <= 128);
        assert_eq!(
            HashLoop::from_field(Flags(f).hash_loop().raw()),
            Flags(f).hash_loop()
        );
    }

    /// L-F2: `update_hashloop` equals upstream `jent_update_hashloop` for
    /// every flags value and every increment for which the C addition does
    /// not wrap; on wrap-around the Rust version saturates at the maximum.
    /// Bits outside the hash-loop field are preserved, and an increment of 1
    /// doubles the count up to 128.
    #[kani::proof]
    fn l_f2_update_hashloop_matches_upstream() {
        let (f, inc): (u32, u32) = (kani::any(), kani::any());
        let r = Flags(f).update_hashloop(inc);
        let field = (f >> 23) & 0xf;
        if field.max(1).checked_add(inc).is_some() {
            assert_eq!(r.bits(), up_update_hashloop(f, inc));
        } else {
            assert_eq!(r.hash_loop_field(), MAX_HASHLOOP_FIELD);
        }
        assert_eq!(r.bits() & !Flags::HASHLOOP_MASK, f & !Flags::HASHLOOP_MASK);
        assert!(r.hash_loop_field() <= MAX_HASHLOOP_FIELD);
        let c = Flags(f).hash_loop().count();
        assert_eq!(
            Flags(f).update_hashloop(1).hash_loop().count(),
            (2 * c).min(128)
        );
    }

    /// L-F3: `memory_bytes` equals upstream `jent_memsize` and is a power of
    /// two in [2^10, 2^29]; `update_memsize(0)` never changes it.
    #[kani::proof]
    fn l_f3_memory_bytes_matches_upstream() {
        let f: u32 = kani::any();
        let m = Flags(f).memory_bytes();
        assert_eq!(m as u64, up_memsize(f));
        assert!(m.is_power_of_two() && (1 << 10..=1 << 29).contains(&m));
        assert_eq!(Flags(f).update_memsize(0).memory_bytes(), m);
    }

    /// L-F4: `update_memsize` equals upstream `jent_update_memsize` (no cache
    /// size known) whenever the C addition does not wrap, saturates
    /// otherwise, keeps all other bits, and never shrinks the region.
    #[kani::proof]
    fn l_f4_update_memsize_matches_upstream() {
        let (f, inc): (u32, u32) = (kani::any(), kani::any());
        let r = Flags(f).update_memsize(inc);
        if (f >> 27).checked_add(inc).is_some() {
            assert_eq!(r.bits(), up_update_memsize(f, inc));
        } else {
            assert_eq!(r.memsize_field(), MAX_MEMSIZE_FIELD);
        }
        assert_eq!(r.bits() & !Flags::MEMSIZE_MASK, f & !Flags::MEMSIZE_MASK);
        assert!(r.memsize_field() >= 1 && r.memsize_field() <= MAX_MEMSIZE_FIELD);
        assert!(r.memory_bytes() >= Flags(f).memory_bytes());
    }

    /// L-F5: the option bits (0..8), the hash-loop field (23..26) and the
    /// memory-size field (27..31) are pairwise disjoint, so the two field
    /// updates commute and never touch an option bit.
    #[kani::proof]
    fn l_f5_fields_disjoint_and_commute() {
        assert_eq!(Flags::HASHLOOP_MASK & Flags::MEMSIZE_MASK, 0);
        assert_eq!((Flags::HASHLOOP_MASK | Flags::MEMSIZE_MASK) & 0x1ff, 0);
        let (f, a, b): (u32, u32, u32) = (kani::any(), kani::any(), kani::any());
        let x = Flags(f).update_hashloop(a).update_memsize(b);
        let y = Flags(f).update_memsize(b).update_hashloop(a);
        assert_eq!(x, y);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// L-F1..L-F4 exhaustively over every field value and small increments
    /// (the option bits are covered by the Kani proofs).
    #[test]
    fn l_f_exhaustive_fields() {
        for hl in 0..16u32 {
            for ms in 0..32u32 {
                let f = (ms << 27) | (hl << 23) | 0x1ff;
                assert_eq!(Flags(f).hash_loop().count() as u32, up_hashloop_cnt(f));
                assert_eq!(Flags(f).memory_bytes() as u64, up_memsize(f));
                for inc in 0..4 {
                    assert_eq!(
                        Flags(f).update_hashloop(inc).bits(),
                        up_update_hashloop(f, inc)
                    );
                    assert_eq!(
                        Flags(f).update_memsize(inc).bits(),
                        up_update_memsize(f, inc)
                    );
                }
            }
        }
    }
}
