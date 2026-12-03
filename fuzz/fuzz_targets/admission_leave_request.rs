//! frasil-admission's readers of a leave request on arbitrary bytes
//! (admission.md, 2.13 The leave request), and its checks before the
//! roster's (3.17 Leave requests, steps 1 to 3). They never panic, each
//! refuses only with its procedure's classes, and what a reader accepts is
//! the one encoding of what it returns.
#![no_main]

use frasil_admission::AdmissionClass;
use frasil_admission::leave::LeaveRequest;
use frasil_base::ErrorClass;
use frasil_crypto::device::{DeviceKeys, KeyRing};
use frasil_crypto::schemes::Signer;
use frasil_crypto::wrap::xwing_public;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    match LeaveRequest::read(data) {
        Ok(request) => assert_eq!(request.encode(), data, "a second encoding"),
        Err(error) => assert!(
            matches!(
                error,
                AdmissionClass::Shared(ErrorClass::Malformed | ErrorClass::UnsupportedVersion)
            ),
            "{error:?}"
        ),
    }

    let signer = Signer::from_seeds(&[8; 32], &[9; 32], Some(&xwing_public(&[10; 32])));
    let mut keys = KeyRing::new();
    keys.add_device(DeviceKeys {
        ed: *signer.identity_key(),
        keys: signer.keys().clone(),
    });
    if let Err(error) = LeaveRequest::verify(data, &keys) {
        assert!(
            matches!(
                error,
                AdmissionClass::Shared(
                    ErrorClass::Malformed
                        | ErrorClass::UnsupportedVersion
                        | ErrorClass::NoHybridKey
                        | ErrorClass::BadSignature
                )
            ),
            "{error:?}"
        );
    }
});
