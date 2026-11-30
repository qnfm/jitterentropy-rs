#![cfg(feature = "ffi")]

#[cfg(feature = "alloc")]
use alloc::boxed::Box;
use core::{
    ffi::{c_char, c_int, c_uint},
    ptr, slice,
};

use crate::error::ReadError;
use crate::{collector::EntropyCollector, flags::Flags, JENT_VERSION};

#[inline]
fn ssize_max() -> usize {
    isize::MAX as usize
}

#[repr(C)]
pub struct rand_data {
    inner: EntropyCollector,
}

#[unsafe(no_mangle)]
pub extern "C" fn jent_version() -> c_uint {
    JENT_VERSION as c_uint
}

#[unsafe(no_mangle)]
pub extern "C" fn jent_entropy_init() -> c_int {
    jent_entropy_init_ex(0, 0)
}

/// Run the power-up self test for `(osr, flags)`. Returns 0 or a positive
/// `InitError` code.
#[unsafe(no_mangle)]
pub extern "C" fn jent_entropy_init_ex(osr: c_uint, flags: c_uint) -> c_int {
    match EntropyCollector::new(osr, Flags(flags)) {
        Ok(_) => 0,
        Err(e) => e as c_int,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn jent_entropy_collector_alloc(osr: c_uint, flags: c_uint) -> *mut rand_data {
    match EntropyCollector::new(osr, Flags(flags)) {
        Ok(inner) => Box::into_raw(Box::new(rand_data { inner })),
        Err(_) => ptr::null_mut(),
    }
}

/// Free an entropy collector allocated by [`jent_entropy_collector_alloc`].
///
/// # Safety
///
/// `ec` must be either null or a pointer previously returned by
/// `jent_entropy_collector_alloc` that has not already been freed. Passing any
/// other pointer, passing the same pointer twice, or using the pointer after
/// this function returns is undefined behavior.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jent_entropy_collector_free(ec: *mut rand_data) {
    if !ec.is_null() {
        unsafe {
            drop(Box::from_raw(ec));
        }
    }
}

// [PROOF L-X3] code(r, n) ≥ 0 ⟺ r = Ok, then = n = min(len, SSIZE_MAX) > 0; else ∈ [−11, −1].
fn code(r: Result<(), ReadError>, ok: usize) -> isize {
    match r {
        Ok(()) => ok as isize,
        Err(e) => e.c_code(),
    }
}

/// Fill `data` with entropy bytes from an existing collector
/// (upstream `jent_read_entropy`).
///
/// Returns `len` (clamped to `SSIZE_MAX`) on success or a negative
/// `JENT_ERR_*` code; on error no bytes of `data` are left written. With
/// `len == 0` it returns the health status of the collector (0 or the code of
/// the reported failure) and `data` may be null.
///
/// # Safety
///
/// `ec` must be null or a valid pointer to a live `rand_data` allocated by
/// this crate. Unless `len` is 0, `data` must be valid for writes of `len`
/// bytes (or of `isize::MAX` bytes if `len` is larger). The memory regions
/// referenced by `ec` and `data` must not overlap.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jent_read_entropy(
    ec: *mut rand_data,
    data: *mut c_char,
    len: usize,
) -> isize {
    // [PROOF L-X1] Guards return −1 without dereferencing ec or data.
    if ec.is_null() || (data.is_null() && len > 0) {
        return ReadError::NullCollector.c_code();
    }
    let ec = unsafe { &mut *ec };
    if len == 0 {
        return code(ec.inner.health_status(), 0);
    }
    let len = core::cmp::min(len, ssize_max());
    let out = unsafe { slice::from_raw_parts_mut(data.cast::<u8>(), len) };
    code(ec.inner.fill_bytes(out), len)
}

/// Fill `data` with entropy, recovering from intermittent health failures
/// (upstream `jent_read_entropy_safe`).
///
/// An intermittent failure (`JENT_ERR_RCT`, `_APT`, `_LAG`, `_RCT_MEM`)
/// re-creates the collector in place with a higher OSR, a larger hash loop
/// and memory region, and the read is retried; `*ecp` keeps pointing to the
/// (re-created) collector. Permanent failures and failures of the reset are
/// returned to the caller.
///
/// # Safety
///
/// `ecp` must be null or a valid pointer to a collector pointer. If `*ecp` is
/// non-null, it must point to a live `rand_data` allocated by this crate.
/// Unless `len` is 0, `data` must be valid for writes of `len` bytes (or of
/// `isize::MAX` bytes if `len` is larger).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jent_read_entropy_safe(
    ecp: *mut *mut rand_data,
    data: *mut c_char,
    len: usize,
) -> isize {
    // [PROOF L-X2] Guards return −1 without dereferencing ecp or data.
    if ecp.is_null() || (data.is_null() && len > 0) {
        return ReadError::NullCollector.c_code();
    }
    let ec = unsafe { *ecp };
    if len == 0 {
        return unsafe { jent_read_entropy(ec, data, 0) };
    }
    if ec.is_null() {
        return ReadError::NullCollector.c_code();
    }
    let ec = unsafe { &mut *ec };
    let len = core::cmp::min(len, ssize_max());
    let out = unsafe { slice::from_raw_parts_mut(data.cast::<u8>(), len) };
    code(ec.inner.fill_bytes_safe(out), len)
}

/// Write collector status JSON into a caller-provided buffer.
///
/// # Safety
///
/// `ec` must be a valid, non-null pointer to a live `rand_data`. `buf` must be
/// valid for writes of `buflen` bytes. If `buflen` is nonzero, the buffer must
/// be writable for the full length and must not alias `ec`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jent_status(
    ec: *const rand_data,
    buf: *mut c_char,
    buflen: usize,
) -> c_int {
    // [PROOF L-X4] Guards return −1 without dereferencing or formatting.
    if ec.is_null() || buf.is_null() || buflen == 0 {
        return -1;
    }
    #[cfg(feature = "alloc")]
    {
        let status = unsafe { &*ec }.inner.status().to_json();
        let bytes = status.as_bytes();
        let n = core::cmp::min(bytes.len(), buflen.saturating_sub(1));
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), buf.cast::<u8>(), n);
            *buf.add(n) = 0;
        }
        n as c_int
    }
    #[cfg(not(feature = "alloc"))]
    {
        -1
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn jent_secure_memory_supported() -> c_int {
    0
}

#[cfg(kani)]
#[path = "../verification/harness/ffi.rs"]
mod verification;
