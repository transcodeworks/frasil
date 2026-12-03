//! frasil-admission's reader of ext-guests.md's offer key 13 on arbitrary
//! bytes ("The guest preset"): an offer may carry it only beside `session`.
//! The reader never panics, refuses only as `Malformed`, and what it
//! accepts is the one encoding of what it returns.
#![no_main]

use frasil_admission::{AdmissionClass, JoinerType, Offer};
use frasil_base::ErrorClass;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    for joiner in [JoinerType::Device, JoinerType::Person] {
        match Offer::read(data, joiner) {
            Ok(offer) => {
                assert!(offer.expires_at.is_none() || offer.session.is_some());
                assert_eq!(Offer::read(&offer.encode(), joiner), Ok(offer));
            }
            Err(error) => assert_eq!(error, AdmissionClass::Shared(ErrorClass::Malformed)),
        }
    }
});
