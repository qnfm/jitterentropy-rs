//! Verification harness for `src/ffi.rs` (PROOF.md §5.5, L-X1..L-X4).
//!
//! The guard proofs pass *dangling* non-null pointers: had a guard path
//! dereferenced one, Kani would report a pointer-validity failure. Work after
//! the guards is replaced by stubs that panic (proving it is not reached) or
//! return a sentinel (proving the delegation and its arguments).

#[cfg(kani)]
use super::*;
#[cfg(kani)]
use core::ptr::NonNull;

#[cfg(kani)]
mod proofs {
    use super::*;

    fn any_ec() -> *mut rand_data {
        if kani::any() {
            ptr::null_mut()
        } else {
            NonNull::<rand_data>::dangling().as_ptr()
        }
    }

    fn any_buf() -> *mut c_char {
        if kani::any() {
            ptr::null_mut()
        } else {
            NonNull::<c_char>::dangling().as_ptr()
        }
    }

    #[allow(dead_code)] // used only through #[kani::stub]
    fn stub_fill_bytes<T: crate::timer::Timer>(
        _: &mut crate::collector::EntropyCollector<T>,
        _: &mut [u8],
    ) -> Result<(), ReadError> {
        panic!("guard bypassed: fill_bytes reached")
    }

    #[allow(dead_code)] // used only through #[kani::stub]
    fn stub_health_status<T: crate::timer::Timer>(
        _: &crate::collector::EntropyCollector<T>,
    ) -> Result<(), ReadError> {
        panic!("guard bypassed: health_status reached")
    }

    const DELEGATED: isize = 0x5a5a;

    #[allow(dead_code)] // used only through #[kani::stub]
    unsafe fn stub_read_entropy(_: *mut rand_data, _: *mut c_char, len: usize) -> isize {
        assert_eq!(len, 0, "only the status query is delegated");
        DELEGATED
    }

    /// L-X1: `jent_read_entropy` returns JENT_ERR_EINVAL (-1) for a null
    /// collector, and for a null buffer with len > 0, without dereferencing
    /// either pointer and without reaching the collector.
    #[kani::proof]
    #[kani::stub(crate::collector::EntropyCollector::fill_bytes, stub_fill_bytes)]
    #[kani::stub(crate::collector::EntropyCollector::health_status, stub_health_status)]
    fn l_x1_read_entropy_guards() {
        let (ec, data, len) = (any_ec(), any_buf(), kani::any::<usize>());
        kani::assume(ec.is_null() || (data.is_null() && len > 0));
        assert_eq!(unsafe { jent_read_entropy(ec, data, len) }, -1);
    }

    /// L-X2: `jent_read_entropy_safe` returns -1 for a null `ecp`, and for a
    /// null buffer with len > 0, without dereferencing anything; otherwise it
    /// reads `*ecp` once: len = 0 delegates the status query to
    /// `jent_read_entropy(*ecp, data, 0)`, and a null `*ecp` with len > 0 is
    /// -1 without reaching the collector.
    #[kani::proof]
    #[kani::stub(jent_read_entropy, stub_read_entropy)]
    #[kani::stub(crate::collector::EntropyCollector::fill_bytes_safe, stub_fill_bytes)]
    fn l_x2_read_entropy_safe_guards() {
        let (data, len) = (any_buf(), kani::any::<usize>());
        if kani::any() {
            let ecp: *mut *mut rand_data = if kani::any() {
                ptr::null_mut()
            } else {
                NonNull::dangling().as_ptr()
            };
            kani::assume(ecp.is_null() || (data.is_null() && len > 0));
            assert_eq!(unsafe { jent_read_entropy_safe(ecp, data, len) }, -1);
        } else {
            let mut inner = any_ec();
            kani::assume(!(data.is_null() && len > 0));
            kani::assume(len == 0 || inner.is_null());
            let rc = unsafe { jent_read_entropy_safe(&mut inner, data, len) };
            assert_eq!(rc, if len == 0 { DELEGATED } else { -1 });
        }
    }

    /// L-X3 (return-value contract): for every request length the value
    /// returned by the read entry points is >= 0 iff the read succeeded, and
    /// is then the clamped length min(len, SSIZE_MAX) > 0; an error is one
    /// of the JENT_ERR_* codes in [-11, -1].
    #[kani::proof]
    fn l_x3_return_code() {
        let len: usize = kani::any();
        kani::assume(len > 0);
        let n = core::cmp::min(len, ssize_max());
        let r = if kani::any() {
            Ok(())
        } else {
            Err(match kani::any::<u8>() % 4 {
                0 => ReadError::from_health(crate::health::HealthFailure(kani::any())),
                1 => ReadError::TimerUnavailable,
                2 => ReadError::SelfTest,
                _ => ReadError::NullCollector,
            })
        };
        let rc = code(r, n);
        assert_eq!(rc >= 0, r.is_ok());
        if r.is_ok() {
            assert!(rc > 0 && rc as usize == n && n <= isize::MAX as usize);
        } else {
            assert!((-11..=-1).contains(&rc));
        }
    }

    #[allow(dead_code)] // used only through #[kani::stub]
    fn stub_to_json(_: &crate::status::Status) -> alloc::string::String {
        panic!("guard bypassed: to_json reached")
    }

    /// L-X4: `jent_status` returns -1 for a null collector, a null buffer or
    /// a zero length without dereferencing or formatting anything.
    #[kani::proof]
    #[kani::stub(crate::status::Status::to_json, stub_to_json)]
    fn l_x4_status_guards() {
        let ec = any_ec() as *const rand_data;
        let (buf, len) = (any_buf(), kani::any::<usize>());
        kani::assume(ec.is_null() || buf.is_null() || len == 0);
        assert_eq!(unsafe { jent_status(ec, buf, len) }, -1);
    }
}
