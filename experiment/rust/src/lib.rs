// PQ-152. Regtest lab adapter, public verification only. No signing.
use sqisign_verify::{Level3, PublicKey, Signature};
use std::{ffi::c_int, panic::catch_unwind, slice};

fn check(pk: &[u8], sig: &[u8], msg: &[u8]) -> bool {
    let Ok(key) = PublicKey::<Level3>::from_bytes(pk) else { return false; };
    let Ok(signature) = Signature::<Level3>::from_bytes(sig) else { return false; };
    key.verify(msg, &signature).is_ok()
}

// The C++ caller validates buffer lengths before taking the pointers.
// Null pointers, decode errors, verification errors and unwinding panics fail closed.
unsafe fn verify(pk: *const u8, sig: *const u8, msg: *const u8, n: usize) -> c_int {
    if pk.is_null() || sig.is_null() || msg.is_null() {
        return 0;
    }
    let accepted = catch_unwind(|| {
        // SAFETY: see the contracts of the two C ABI entry points below.
        unsafe {
            check(slice::from_raw_parts(pk, 129),
                  slice::from_raw_parts(sig, 306),
                  slice::from_raw_parts(msg, n))
        }
    });
    i32::from(matches!(accepted, Ok(true)))
}

/// Verify a payment in the PQ-149 lab format.
///
/// # Safety
/// Non-null pointers must reference readable, immutable buffers containing
/// at least 129, 306 and 404 bytes, respectively, for the duration of this call.
#[no_mangle]
pub unsafe extern "C" fn pq149_verify(
    pk: *const u8, sig: *const u8, msg: *const u8,
) -> c_int {
    unsafe { verify(pk, sig, msg, 404) }
}

/// Verify a PQ-151 exit or a PQ-153 or PQ-154 payment with change.
///
/// # Safety
/// Non-null pointers must reference readable, immutable buffers containing
/// at least 129, 306 and n bytes, respectively, for the duration of this call.
#[no_mangle]
pub unsafe extern "C" fn pq151_exit_verify(
    pk: *const u8, sig: *const u8, msg: *const u8, n: usize,
) -> c_int {
    if !matches!(n, 263 | 275 | 400 | 576 | 516 | 544) {
        return 0;
    }
    unsafe { verify(pk, sig, msg, n) }
}
