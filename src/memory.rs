//! Memory-access noise source (`jent_memaccess_*`, upstream 3.8.0).
//!
//! The collector runs these loops *inside* the timed interval of a
//! measurement, so their cache and memory-bus timing variations are part of
//! the measured delta.

#[cfg(feature = "alloc")]
use alloc::vec::Vec;
#[cfg(feature = "alloc")]
use core::hint::black_box;
#[cfg(feature = "alloc")]
use zeroize::Zeroize;

/// `JENT_MEMORY_BLOCKSIZE`: stride of the deterministic access pattern is
/// `MEMORY_BLOCKSIZE - 1`.
pub const MEMORY_BLOCKSIZE: usize = 128;

/// Initial xoshiro128** state of `jent_memaccess_pseudorandom`, before the
/// low bytes of 16 time stamps are mixed in.
pub const PRNG_SEED: [u32; 4] = [0x8e93_eec0, 0xce65_608a, 0xa8d4_6b46, 0xe83c_ef69];

/// One step of xoshiro128** (`xoshiro128starstar`).
#[inline]
// [PROOF L-M4] xoshiro128** (Blackman–Vigna), known-answer tested.
pub fn xoshiro128starstar(s: &mut [u32; 4]) -> u32 {
    let result = s[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
    let t = s[1] << 9;
    s[2] ^= s[0];
    s[3] ^= s[1];
    s[1] ^= s[2];
    s[0] ^= s[3];
    s[2] ^= t;
    s[3] = s[3].rotate_left(11);
    result
}

#[cfg(feature = "alloc")]
#[derive(Debug)]
pub struct MemoryNoise {
    buf: Vec<u8>,
    location: usize,
}

#[cfg(feature = "alloc")]
impl MemoryNoise {
    /// Allocate a zeroed region of `size` bytes; `size` must be a non-zero
    /// power of two so that `size - 1` is an address mask.
    // [PROOF L-M0] Accepts exactly the non-zero powers of two (len − 1 is an index mask).
    pub fn new(size: usize) -> Option<Self> {
        if size == 0 || !size.is_power_of_two() {
            return None;
        }
        let mut buf = Vec::new();
        buf.try_reserve_exact(size).ok()?;
        buf.resize(size, 0);
        Some(Self { buf, location: 0 })
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// `jent_memaccess_pseudorandom`: increment `loops` bytes at addresses
    /// drawn from xoshiro128** started at `state`.
    #[inline(never)]
    // [PROOF L-M1] Every index is x & (len − 1) < len: in bounds for every PRNG output.
    pub fn access_pseudorandom(&mut self, mut state: [u32; 4], loops: usize) {
        let mask = self.buf.len() - 1;
        for _ in 0..loops {
            let idx = xoshiro128starstar(&mut state) as usize & mask;
            self.buf[idx] = black_box(self.buf[idx]).wrapping_add(1);
        }
        state.zeroize();
    }

    /// `jent_memaccess_deterministic`: increment `loops` bytes with a fixed
    /// stride of `MEMORY_BLOCKSIZE - 1`, wrapping at the region size.
    #[inline(never)]
    // [PROOF L-M2] Inv-MEM: location < len is preserved; location' = (location +
    // loops·127) mod len. [PROOF L-M3] 127 is odd, so the walk has full period len.
    pub fn access_deterministic(&mut self, loops: usize) {
        let wrap = self.buf.len();
        for _ in 0..loops {
            let idx = self.location;
            self.buf[idx] = black_box(self.buf[idx]).wrapping_add(1);
            self.location = (self.location + MEMORY_BLOCKSIZE - 1) % wrap;
        }
    }
}

#[cfg(feature = "alloc")]
impl Drop for MemoryNoise {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

#[cfg(all(feature = "alloc", any(test, kani)))]
#[path = "../verification/harness/memory.rs"]
mod verification;
