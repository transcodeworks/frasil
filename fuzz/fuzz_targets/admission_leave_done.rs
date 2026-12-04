//! frasil-admission's readers of a leave acknowledgement on arbitrary bytes
//! (admission.md, 2.13 The leave request, the leave acknowledgement), and
//! the leaver's checks of one (3.17 Leave requests, "An acknowledgement at
//! the leaver", steps 1 to 5). They never panic, each refuses only with its
//! procedure's classes, what the reader accepts is the one encoding of what
//! it returns, and the check refuses in its steps' order.
#![no_main]

use frasil_admission::AdmissionClass;
use frasil_admission::leave::LeaveDone;
use frasil_base::ErrorClass;
use frasil_crypto::device::{DeviceKeys, KeyRing};
use frasil_crypto::schemes::Signer;
use frasil_crypto::wrap::xwing_public;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let read = LeaveDone::read(data);
    match &read {
        Ok(done) => {
            // Key 1 of the signed map is the one encoding of the record.
            let outer = frasil_base::cbor::decode(data).expect("a signed map that read");
            let record = outer.as_map().expect("a map")[&1]
                .as_bytes()
                .expect("key 1 is bytes");
            assert_eq!(done.encode(), record, "a second encoding");
        }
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
    // Steps 2 and 5 pass for any request and signer, then each fails: a
    // refusal is only the procedure's, and `UnknownRequest` only once the
    // maps read.
    for (kept, entitled) in [(true, true), (false, true), (true, false)] {
        match LeaveDone::verify(data, |_, _, _| kept, &keys, |_| entitled) {
            Ok(done) => assert_eq!(Ok(done), read),
            Err(error) => {
                assert!(
                    matches!(
                        error,
                        AdmissionClass::UnknownRequest
                            | AdmissionClass::NotAnAdministrator
                            | AdmissionClass::Shared(
                                ErrorClass::Malformed
                                    | ErrorClass::UnsupportedVersion
                                    | ErrorClass::NoHybridKey
                                    | ErrorClass::BadSignature
                            )
                    ),
                    "{error:?}"
                );
                if !kept && read.is_ok() {
                    assert_eq!(error, AdmissionClass::UnknownRequest);
                }
                if error == AdmissionClass::NotAnAdministrator {
                    assert!(kept && !entitled);
                }
                if read.is_err() {
                    assert_eq!(Err(error), read.clone().map(|_| ()));
                }
            }
        }
    }
});
