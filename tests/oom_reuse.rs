use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;

use lzo1x_999::{Encoder, Error};

struct FaultAllocator;

static FAULT_ENABLED: AtomicBool = AtomicBool::new(false);
static FAULT_COUNTDOWN: AtomicUsize = AtomicUsize::new(0);
static TEST_LOCK: Mutex<()> = Mutex::new(());

thread_local! {
    static ARMED: Cell<bool> = const { Cell::new(false) };
}

impl FaultAllocator {
    #[inline]
    fn should_fail() -> bool {
        if !FAULT_ENABLED.load(Ordering::Relaxed) {
            return false;
        }
        let armed = ARMED.try_with(Cell::get).unwrap_or(false);
        if !armed {
            return false;
        }
        let prev = FAULT_COUNTDOWN.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
            v.checked_sub(1)
        });
        matches!(prev, Ok(1))
    }
}

unsafe impl GlobalAlloc for FaultAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if Self::should_fail() {
            return null_mut();
        }
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if Self::should_fail() {
            return null_mut();
        }
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if Self::should_fail() {
            return null_mut();
        }
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: FaultAllocator = FaultAllocator;

struct FaultGuard;

impl FaultGuard {
    fn arm(fail_on_nth: usize) -> Self {
        assert!(fail_on_nth >= 1);
        ARMED.with(|c| c.set(true));
        FAULT_COUNTDOWN.store(fail_on_nth, Ordering::Relaxed);
        FAULT_ENABLED.store(true, Ordering::Release);
        Self
    }
}

impl Drop for FaultGuard {
    fn drop(&mut self) {
        FAULT_ENABLED.store(false, Ordering::Release);
        ARMED.with(|c| c.set(false));
    }
}

#[test]
fn candidates_head2_oom_leaves_encoder_safe_to_reuse() {
    let _lock = TEST_LOCK.lock().unwrap();

    // `input1` has `"AB"` at p=0 and again at p=2. With a pre-reserved `out`
    // buffer, the very first allocation inside `encode_traced_into` is the
    // `candidates` vector reservation for the 2-byte `"AB"` match at p=2.
    let input1 = b"ABAB____";

    // `input2` starts with a match (`"MMMMMM"`), followed by 1 literal `'X'`
    // and then `"AB"`. If the failed `candidates` call leaked `head2["AB"]`
    // at `cur == next_base`, `"AB"` in `input2` would spuriously match
    // position 0 (`"MM"`) as a 2-byte pair match and corrupt the output.
    let input2 = b"MMMMMMXABZ1234567890";

    let expected1 = Encoder::new().encode_traced(input1);
    let expected2 = Encoder::new().encode_traced(input2);

    let mut enc = Encoder::try_new().unwrap();
    let mut out = Vec::with_capacity(1024);
    out.extend_from_slice(&[0xDE, 0xAD]);

    let err = {
        let _guard = FaultGuard::arm(1);
        enc.encode_traced_into(input1, &mut out)
    };
    assert_eq!(err, Err(Error::Alloc));
    assert_eq!(out, &[0xDE, 0xAD]);

    // Reusing the encoder after `Error::Alloc` must produce bit-exact output.
    assert_eq!(enc.encode_traced(input2), expected2);
    assert_eq!(enc.encode_traced(input1), expected1);
}

#[test]
fn every_alloc_failure_point_preserves_prefix_and_encoder_reuse() {
    let _lock = TEST_LOCK.lock().unwrap();

    // Exercise 2-byte matches, 3+ byte matches, deferrals, and output growth.
    let mut input1 = Vec::new();
    input1.extend_from_slice(b"ABAB");
    for i in 0..64u8 {
        input1.extend_from_slice(&[b'A' + (i % 7), b'B' + (i % 5), b'C' + (i % 3), i]);
    }
    let half = input1.clone();
    input1.extend_from_slice(&half);

    let input2 = b"MMMMMMXABZ_QRSTQRSTQRST_hello_hello_hello";

    let expected1 = Encoder::new().encode_traced(&input1);
    let expected2 = Encoder::new().encode_traced(input2);

    let mut failures_observed = 0usize;

    for fail_on in 1..=64 {
        let mut enc = Encoder::try_new().unwrap();
        let mut out = vec![0xAA, 0xBB];

        let (res, countdown_left) = {
            let _guard = FaultGuard::arm(fail_on);
            let r = enc.encode_traced_into(&input1, &mut out);
            (r, FAULT_COUNTDOWN.load(Ordering::Relaxed))
        };

        match res {
            Err(Error::Alloc) => {
                failures_observed += 1;
                assert_eq!(
                    out,
                    &[0xAA, 0xBB],
                    "prefix not preserved on fail_on={fail_on}"
                );
                assert_eq!(
                    enc.encode_traced(input2),
                    expected2,
                    "reused encoder corrupted input2 after fail_on={fail_on}"
                );
                assert_eq!(
                    enc.encode_traced(&input1),
                    expected1,
                    "reused encoder corrupted input1 after fail_on={fail_on}"
                );
            }
            Ok(trace) => {
                assert_eq!(out[..2], [0xAA, 0xBB]);
                assert_eq!(&out[2..], expected1.0.as_slice());
                assert_eq!(trace, expected1.1);
                if countdown_left > 0 {
                    // Fewer than `fail_on` allocations occurred; all points covered.
                    break;
                }
                // Otherwise a speculative allocation (e.g., `let _ = out.try_reserve(n / 2)`)
                // failed and was ignored; keep stepping to cover subsequent allocations.
            }
            Err(other) => panic!("unexpected error: {other:?}"),
        }
    }

    assert!(
        failures_observed >= 3,
        "expected multiple distinct allocation failure points, saw {failures_observed}"
    );
}
