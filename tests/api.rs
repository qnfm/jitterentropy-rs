use jitterentropy::{EntropyCollectorBuilder, Flags, Timer};

#[derive(Clone)]
struct TestTimer {
    t: u64,
    state: u64,
}

impl TestTimer {
    fn new() -> Self {
        Self {
            t: 0,
            state: 0x1234_5678_9abc_def0,
        }
    }
}

impl Timer for TestTimer {
    fn now(&mut self) -> Option<u64> {
        self.state ^= self.state << 13;
        self.state ^= self.state >> 7;
        self.state ^= self.state << 17;
        self.t = self.t.wrapping_add(37 + (self.state & 0x1f));
        Some(self.t)
    }
}

#[test]
fn version_is_upstream_compatible_shape() {
    assert!(jitterentropy::version() >= 3_070_100);
}

#[test]
fn status_json_is_available() {
    let ec = EntropyCollectorBuilder::new()
        .flags(Flags::empty())
        .build_with_timer(TestTimer::new())
        .unwrap();

    let status = ec.status();
    assert_eq!(status.version, jitterentropy::version());
}

#[cfg(feature = "ffi")]
#[test]
fn ffi_read_matches_upstream_contract() {
    use jitterentropy::ffi::*;
    use std::ptr;
    assert_eq!(jent_version(), 3_080_000);
    unsafe {
        assert_eq!(jent_read_entropy(ptr::null_mut(), ptr::null_mut(), 0), -1);
        let ec = jent_entropy_collector_alloc(0, 0);
        assert!(!ec.is_null());
        // len 0 reports the health status and accepts a null buffer
        assert_eq!(jent_read_entropy(ec, ptr::null_mut(), 0), 0);
        assert_eq!(jent_read_entropy(ec, ptr::null_mut(), 1), -1);
        let mut buf = [0u8; 33];
        assert_eq!(jent_read_entropy(ec, buf.as_mut_ptr().cast(), 33), 33);
        let mut ecp = ec;
        assert_eq!(
            jent_read_entropy_safe(&mut ecp, buf.as_mut_ptr().cast(), 33),
            33
        );
        assert_eq!(ecp, ec);
        jent_entropy_collector_free(ec);
    }
}

#[cfg(feature = "alloc")] // NTG.1 requires the memory source
#[test]
fn ntg1_collector_reads_with_platform_timer() {
    let mut ec = EntropyCollectorBuilder::new()
        .flags(Flags::NTG1)
        .build()
        .unwrap();
    assert!(ec.flags().contains(Flags::DISABLE_INTERNAL_TIMER));
    let mut out = [0u8; 64];
    ec.fill_bytes(&mut out).unwrap();
}
