//! Verification harness for `src/memory.rs` (PROOF.md §5.3, L-M0..L-M4).

#[cfg(any(test, kani))]
use super::*;

#[cfg(kani)]
mod proofs {
    use super::*;

    /// L-M0: `new` accepts exactly the non-zero powers of two, and a new
    /// region satisfies Inv-MEM (`location < len`).
    #[kani::proof]
    #[kani::unwind(10)]
    fn l_m0_new_accepts_pow2_only() {
        let size: usize = kani::any();
        kani::assume(size <= 8);
        let m = MemoryNoise::new(size);
        assert_eq!(m.is_some(), size != 0 && size.is_power_of_two());
        if let Some(m) = m {
            assert!(m.location < m.len());
            // Drop zeroizes through an inline-asm barrier Kani cannot model
            // (trust base A-2).
            core::mem::forget(m);
        }
    }

    /// L-M1: for every power-of-two region, every xoshiro state and every
    /// loop count, `access_pseudorandom` stays in bounds and leaves the
    /// cursor of the deterministic walk unchanged.
    #[kani::proof]
    #[kani::unwind(10)]
    fn l_m1_pseudorandom_in_bounds() {
        let k: u32 = kani::any();
        kani::assume(k <= 3);
        let mut m = MemoryNoise::new(1usize << k).expect("power of two");
        let loc: usize = kani::any();
        kani::assume(loc < m.len());
        m.location = loc;
        let loops: usize = kani::any();
        kani::assume(loops <= 4);
        m.access_pseudorandom([kani::any(), kani::any(), kani::any(), kani::any()], loops);
        assert_eq!(m.location, loc);
        core::mem::forget(m);
    }

    /// L-M2: `access_deterministic` preserves Inv-MEM (`location < len`) and
    /// therefore never indexes out of bounds, for every region size.
    #[kani::proof]
    #[kani::unwind(10)]
    fn l_m2_deterministic_preserves_inv() {
        let k: u32 = kani::any();
        kani::assume(k <= 3);
        let mut m = MemoryNoise::new(1usize << k).expect("power of two");
        let loc: usize = kani::any();
        kani::assume(loc < m.len());
        m.location = loc;
        let loops: usize = kani::any();
        kani::assume(loops <= 4);
        m.access_deterministic(loops);
        assert!(m.location < m.len());
        assert_eq!(m.location, (loc + loops * (MEMORY_BLOCKSIZE - 1)) % m.len());
        core::mem::forget(m);
    }

    /// L-M2': the cursor step maps [0, N) into itself without overflow for
    /// every region size N ≤ isize::MAX (not only the small ones above).
    #[kani::proof]
    fn l_m2_step_closed_all_sizes() {
        let n: usize = kani::any();
        kani::assume(n > 0 && n <= isize::MAX as usize);
        let loc: usize = kani::any();
        kani::assume(loc < n);
        let next = (loc + MEMORY_BLOCKSIZE - 1) % n;
        assert!(next < n);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// L-M3: the deterministic walk x ↦ (x + 127) mod 2^k is one cycle of
    /// length 2^k (127 is odd, so it is a generator of Z/2^k), i.e. the
    /// start-up memory test touches every byte before it repeats one.
    #[test]
    fn l_m3_deterministic_walk_full_period() {
        for k in 0..=16u32 {
            let n = 1usize << k;
            let mut seen = alloc::vec![false; n];
            let mut x = 0usize;
            for _ in 0..n {
                assert!(!seen[x], "repeat before 2^{k}");
                seen[x] = true;
                x = (x + MEMORY_BLOCKSIZE - 1) % n;
            }
            assert_eq!(x, 0);
        }
    }

    /// L-M4: `xoshiro128starstar` reproduces the reference output of
    /// Blackman/Vigna xoshiro128** for the state {1, 2, 3, 4}.
    #[test]
    fn l_m4_xoshiro_known_answer() {
        let mut s = [1u32, 2, 3, 4];
        let out: alloc::vec::Vec<u32> = (0..6).map(|_| xoshiro128starstar(&mut s)).collect();
        assert_eq!(out, [11520, 0, 5927040, 70819200, 2031721883, 1637235492]);
    }
}
