//! frasil-admission's readers of a decline notice on arbitrary bytes
//! (admission.md, 2.13, the decline notice), and a device's checks of one
//! (3.10 Welcomes, "The person's other devices", "Taking", steps 1 to 8).
//! They never panic, each refuses only with its procedure's classes, what
//! the reader accepts is the one encoding of what it returns, and the
//! checks refuse in their steps' order.
#![no_main]

use frasil_admission::AdmissionClass;
use frasil_admission::notice::{DeclineNotice, NoticeOutcome, on_notice};
use frasil_base::ErrorClass;
use frasil_identity::{DeviceList, MemberKeys};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

/// A person's list of one device, the device that checks.
fn list() -> &'static (DeviceList, frasil_crypto::device::DeviceId) {
    static LIST: OnceLock<(DeviceList, frasil_crypto::device::DeviceId)> = OnceLock::new();
    LIST.get_or_init(|| {
        let keys = MemberKeys::from_seeds(&[1; 32], &[2; 32], &[3; 32]);
        let first = DeviceList::first_event(&keys);
        let list = DeviceList::new(&first).expect("a list");
        (list, *keys.device_id())
    })
}

fuzz_target!(|data: &[u8]| {
    let read = DeclineNotice::read(data);
    match &read {
        Ok(notice) => {
            // Key 1 of the signed map is the one encoding of the notice.
            let outer = frasil_base::cbor::decode(data).expect("a signed map that read");
            let record = outer.as_map().expect("a map")[&1]
                .as_bytes()
                .expect("key 1 is bytes");
            assert_eq!(notice.encode(), record, "a second encoding");
            assert!(notice.grants.contains(&notice.senior));
            assert!(notice.grants.windows(2).all(|pair| pair[0] < pair[1]));
        }
        Err(error) => assert!(
            matches!(
                error,
                AdmissionClass::Shared(ErrorClass::Malformed | ErrorClass::UnsupportedVersion)
            ),
            "{error:?}"
        ),
    }

    let (list, me) = list();
    let merged = list.merge();
    let person = list.person_id();
    for (wall, taken) in [(None, false), (Some(1_792_540_800), false), (Some(0), true)] {
        match on_notice(data, me, &person, &merged, wall, |_| taken) {
            Ok(NoticeOutcome::Taken(notice)) => assert_eq!(Ok(notice), read),
            // Step 3: the only device of the list is this one.
            Ok(NoticeOutcome::Skipped) => {
                let notice = read.clone().expect("a notice that read");
                assert_eq!(notice.device, *me);
                assert_eq!(notice.person, person);
            }
            Err(error) => {
                assert!(
                    matches!(
                        error,
                        AdmissionClass::WrongPerson
                            | AdmissionClass::UntrustedSigner
                            | AdmissionClass::Shared(
                                ErrorClass::Malformed
                                    | ErrorClass::UnsupportedVersion
                                    | ErrorClass::NoHybridKey
                                    | ErrorClass::BadSignature
                                    | ErrorClass::Expired
                                    | ErrorClass::Replayed
                            )
                    ),
                    "{error:?}"
                );
                if read.is_err() {
                    assert_eq!(Err(error), read.clone().map(|_| ()));
                }
                if let Ok(notice) = &read {
                    // A notice of this device's person is never refused
                    // as another's; one signed by another device is
                    // refused before its signature is checked.
                    assert_eq!(
                        error == AdmissionClass::WrongPerson,
                        notice.person != person
                    );
                    if notice.person == person && notice.device != *me {
                        assert_eq!(error, AdmissionClass::UntrustedSigner);
                    }
                }
            }
        }
    }
});
