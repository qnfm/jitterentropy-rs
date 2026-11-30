//! Collector flags, bit-compatible with upstream `jitterentropy.h` 3.8.0.

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Flags(pub u32);

/// Memory-size exponent used when no `JENT_MAX_MEMSIZE_*` field is given and
/// no cache size is known (`JENT_DEFAULT_MEMORY_BITS`): 2^18 = 256 KiB.
pub const DEFAULT_MEMORY_BITS: u32 = 18;
/// `JENT_MAX_MEMSIZE_OFFSET`: field `f` means 2^(f + 9) bytes.
pub const MEMSIZE_OFFSET: u32 = 9;
/// Largest memory-size field (`JENT_MAX_MEMSIZE_512MB`).
pub const MEMSIZE_FIELD_MAX: u32 = 20;
/// Largest hash-loop field (`JENT_HASHLOOP_128`).
pub const HASHLOOP_FIELD_MAX: u32 = 8;
/// Hash-loop count used when the field is 0 (`JENT_HASH_LOOP_DEFAULT`).
pub const HASH_LOOP_DEFAULT: usize = 1;

impl Flags {
    /// Unused upstream; accepted for API compatibility.
    pub const DISABLE_STIR: Self = Self(1 << 0);
    /// Unused upstream; accepted for API compatibility.
    pub const DISABLE_UNBIAS: Self = Self(1 << 1);
    pub const DISABLE_MEMORY_ACCESS: Self = Self(1 << 2);
    pub const FORCE_INTERNAL_TIMER: Self = Self(1 << 3);
    pub const DISABLE_INTERNAL_TIMER: Self = Self(1 << 4);
    pub const FORCE_FIPS: Self = Self(1 << 5);
    pub const NTG1: Self = Self(1 << 6);
    pub const CACHE_ALL: Self = Self(1 << 7);
    /// Implied by `FORCE_FIPS` and `NTG1`. This crate always zeroizes the
    /// collector state on drop and offers no memory locking, so - as upstream
    /// on platforms without such extras - the flag has no further effect.
    pub const FORCE_SECURE_MEM: Self = Self(1 << 8);

    pub const MEMSIZE_SHIFT: u32 = 27;
    pub const HASHLOOP_SHIFT: u32 = 23;
    pub const HASHLOOP_MASK: u32 = 0xf << Self::HASHLOOP_SHIFT;
    pub const MEMSIZE_MASK: u32 = 0x1f << Self::MEMSIZE_SHIFT;

    pub const fn empty() -> Self {
        Self(0)
    }
    pub const fn bits(self) -> u32 {
        self.0
    }
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Raw hash-loop field (`JENT_FLAGS_TO_HASHLOOP`), 0..=15.
    pub const fn hash_loop_field(self) -> u32 {
        (self.0 & Self::HASHLOOP_MASK) >> Self::HASHLOOP_SHIFT
    }

    /// Raw memory-size field (`JENT_FLAGS_TO_MAX_MEMSIZE`), 0..=31.
    pub const fn memsize_field(self) -> u32 {
        self.0 >> Self::MEMSIZE_SHIFT
    }

    /// `jent_hashloop_cnt`: field 0 selects the default, field `n` selects
    /// 2^(n-1) loops, clamped to 128.
    // [PROOF L-F1] = upstream jent_hashloop_cnt: f = bits 23..27; 1 if f = 0, else 2^(min(f, 8) − 1).
    pub const fn hash_loop(self) -> HashLoop {
        HashLoop::from_field(self.hash_loop_field())
    }

    pub const fn memory_limit(self) -> MemoryLimit {
        MemoryLimit::from_raw(self.memsize_field())
    }

    /// `jent_memsize`: size in bytes of the memory-access region selected by
    /// the (possibly auto) memory-size field.
    // [PROOF L-F3] A power of two in [2^10, 2^29]; field 0 = default 2^18 (no cache-size
    // detection, [PROOF N-6]).
    pub const fn memory_bytes(self) -> usize {
        let mut f = self.memsize_field();
        if f > MEMSIZE_FIELD_MAX {
            f = MEMSIZE_FIELD_MAX;
        }
        let bits = if f == 0 {
            DEFAULT_MEMORY_BITS
        } else {
            f + MEMSIZE_OFFSET
        };
        1usize << bits
    }

    /// `jent_update_hashloop(flags, inc)`.
    // [PROOF L-F2] = upstream jent_update_hashloop whenever it does not wrap; saturates at
    // the field maximum instead ([PROOF N-3]); all other bits are preserved.
    pub const fn update_hashloop(self, inc: u32) -> Self {
        let mut f = self.hash_loop_field();
        if f == 0 && inc != 0 {
            // smallest field whose count covers JENT_HASH_LOOP_DEFAULT
            f = 1;
            while (1usize << (f - 1)) < HASH_LOOP_DEFAULT {
                f += 1;
            }
        }
        f = f.saturating_add(inc);
        if f > HASHLOOP_FIELD_MAX {
            f = HASHLOOP_FIELD_MAX;
        }
        Self((self.0 & !Self::HASHLOOP_MASK) | (f << Self::HASHLOOP_SHIFT))
    }

    /// `jent_update_memsize(flags, inc)` without cache-size detection: an
    /// auto (0) field is pinned to `DEFAULT_MEMORY_BITS`, a set field grows
    /// by `inc`; both are clamped to 512 MiB.
    // [PROOF L-F4] = upstream jent_update_memsize whenever it does not wrap; saturates
    // ([PROOF N-3]); other bits preserved. [PROOF L-F5] The two fields are disjoint and
    // their updates commute.
    pub const fn update_memsize(self, inc: u32) -> Self {
        let mut f = self.memsize_field();
        if f == 0 {
            f = DEFAULT_MEMORY_BITS - MEMSIZE_OFFSET;
        } else {
            f = f.saturating_add(inc);
        }
        if f > MEMSIZE_FIELD_MAX {
            f = MEMSIZE_FIELD_MAX;
        }
        Self((self.0 & !Self::MEMSIZE_MASK) | (f << Self::MEMSIZE_SHIFT))
    }

    /// Hash-loop field raised by one step (`jent_update_hashloop(flags, 1)`).
    pub const fn with_increased_hash_loop(self) -> Self {
        self.update_hashloop(1)
    }

    pub fn increase_hash_loop(self) -> Self {
        self.update_hashloop(1)
    }
}

impl core::ops::BitOr for Flags {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl core::ops::BitOrAssign for Flags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HashLoop {
    X1,
    X2,
    X4,
    X8,
    X16,
    X32,
    X64,
    X128,
}

impl HashLoop {
    /// Decode an upstream hash-loop field: 0 is the default (1 loop),
    /// `n >= 1` is 2^(n-1) loops, clamped to 128.
    pub const fn from_field(field: u32) -> Self {
        match field {
            0 | 1 => Self::X1,
            2 => Self::X2,
            3 => Self::X4,
            4 => Self::X8,
            5 => Self::X16,
            6 => Self::X32,
            7 => Self::X64,
            _ => Self::X128,
        }
    }

    pub const fn count(self) -> usize {
        match self {
            Self::X1 => 1,
            Self::X2 => 2,
            Self::X4 => 4,
            Self::X8 => 8,
            Self::X16 => 16,
            Self::X32 => 32,
            Self::X64 => 64,
            Self::X128 => 128,
        }
    }

    pub const fn next_saturating(self) -> Self {
        match self {
            Self::X1 => Self::X2,
            Self::X2 => Self::X4,
            Self::X4 => Self::X8,
            Self::X8 => Self::X16,
            Self::X16 => Self::X32,
            Self::X32 => Self::X64,
            Self::X64 => Self::X128,
            Self::X128 => Self::X128,
        }
    }

    /// Upstream flag field (`JENT_HASHLOOP_<n>` >> 23), 1..=8.
    pub const fn raw(self) -> u32 {
        match self {
            Self::X1 => 1,
            Self::X2 => 2,
            Self::X4 => 3,
            Self::X8 => 4,
            Self::X16 => 5,
            Self::X32 => 6,
            Self::X64 => 7,
            Self::X128 => 8,
        }
    }

    /// Flag bits selecting this hash-loop count.
    pub const fn flags(self) -> Flags {
        Flags(self.raw() << Flags::HASHLOOP_SHIFT)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemoryLimit {
    Auto,
    KiB(u32),
}

impl MemoryLimit {
    pub const fn from_raw(raw: u32) -> Self {
        if raw == 0 {
            Self::Auto
        } else if raw > MEMSIZE_FIELD_MAX {
            // Upstream defines encodings only through JENT_MAX_MEMSIZE_512MB
            // and clamps larger fields (jent_memsize).
            Self::KiB(512 * 1024)
        } else {
            // Upstream encodes 1 => 1 KiB, 2 => 2 KiB, ... 20 => 512 MiB.
            Self::KiB(1 << (raw - 1))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_limit_matches_upstream_flag_encoding() {
        assert_eq!(MemoryLimit::from_raw(0), MemoryLimit::Auto);
        assert_eq!(MemoryLimit::from_raw(1), MemoryLimit::KiB(1));
        assert_eq!(MemoryLimit::from_raw(10), MemoryLimit::KiB(512));
        assert_eq!(MemoryLimit::from_raw(11), MemoryLimit::KiB(1024));
        assert_eq!(MemoryLimit::from_raw(20), MemoryLimit::KiB(512 * 1024));
        assert_eq!(MemoryLimit::from_raw(31), MemoryLimit::KiB(512 * 1024));
    }

    #[test]
    fn hash_loop_matches_upstream_3_8_encoding() {
        // JENT_HASHLOOP_1 = 1 << 23 ... JENT_HASHLOOP_128 = 8 << 23
        assert_eq!(Flags(0).hash_loop().count(), HASH_LOOP_DEFAULT);
        for n in 1..=8u32 {
            assert_eq!(Flags(n << 23).hash_loop().count(), 1 << (n - 1));
            assert_eq!(HashLoop::from_field(n).flags().bits(), n << 23);
        }
        assert_eq!(Flags(15 << 23).hash_loop(), HashLoop::X128);
        // the hash-loop field does not overlap the memory-size field
        assert_eq!(Flags::HASHLOOP_MASK & Flags::MEMSIZE_MASK, 0);
        assert_eq!(Flags::HASHLOOP_MASK & 0x1ff, 0);
    }

    #[test]
    fn update_hashloop_matches_upstream() {
        assert_eq!(Flags(0).update_hashloop(0).hash_loop_field(), 0);
        assert_eq!(Flags(0).update_hashloop(1).hash_loop_field(), 2);
        assert_eq!(Flags(7 << 23).update_hashloop(1).hash_loop_field(), 8);
        assert_eq!(Flags(8 << 23).update_hashloop(1).hash_loop_field(), 8);
        assert_eq!(Flags(1 << 5).update_hashloop(1).bits() & 0x1ff, 1 << 5);
        assert_eq!(
            Flags(3 << 23).update_hashloop(u32::MAX).hash_loop_field(),
            8
        );
    }

    #[test]
    fn update_memsize_matches_upstream() {
        assert_eq!(Flags(0).update_memsize(1).memsize_field(), 9);
        assert_eq!(Flags(0).memory_bytes(), 256 * 1024);
        assert_eq!(Flags(9 << 27).update_memsize(1).memsize_field(), 10);
        assert_eq!(Flags(20 << 27).update_memsize(1).memsize_field(), 20);
        assert_eq!(Flags(31 << 27).memory_bytes(), 512 * 1024 * 1024);
        assert_eq!(Flags(3 << 27).update_memsize(u32::MAX).memsize_field(), 20);
    }
}

#[cfg(any(test, kani))]
#[path = "../verification/harness/flags.rs"]
mod verification;
