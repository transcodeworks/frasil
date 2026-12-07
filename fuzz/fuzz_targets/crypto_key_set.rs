//! frasil-crypto's key-set statement on arbitrary bytes as the content of a
//! `frasil:key-set` unit (crypto.md, "Checking a key-set statement"):
//! `decode`, steps 1 to 5, and `check_key_set`, all ten. They never panic;
//! they refuse only with the procedure's classes; a statement they accept
//! is the one encoding of its fields; and nothing passes the signature
//! steps that the fixed device did not sign.
#![no_main]

use frasil_crypto::ErrorClass;
use frasil_crypto::key_set::{self, Carrier, Pin, check_key_set, pin_key_set};
use frasil_crypto::schemes::Signer;
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

fn signer() -> &'static Signer {
    static SIGNER: OnceLock<Signer> = OnceLock::new();
    SIGNER.get_or_init(|| Signer::from_seeds(&[1; 32], &[2; 32], Some(&[3; 1216])))
}

fuzz_target!(|data: &[u8]| {
    let [flags, content @ ..] = data else {
        return;
    };
    match key_set::decode(content) {
        Ok(decoded) => {
            assert_eq!(decoded.statement.encode(), decoded.bytes);
            let _ = Pin::of(&decoded);
        }
        Err(class) => assert!(matches!(
            class,
            ErrorClass::Malformed | ErrorClass::UnsupportedVersion
        )),
    }
    let signer = signer();
    let author = *signer.device_id();
    let carrier = Carrier {
        content,
        author: &author,
        ed: signer.identity_key(),
        kc: signer.kc(),
    };
    let keys = (flags & 1 != 0).then_some(signer.keys());
    match check_key_set(&carrier, keys) {
        Ok((decoded, pin)) => {
            // Only the device's own signature passes, and its pin is its own.
            assert_eq!(content, key_set::sign(signer, &decoded.bytes).as_slice());
            assert_eq!(
                pin_key_set(&pin, Some(&pin)),
                key_set::PinOutcome::Unchanged
            );
        }
        Err(class) => assert!(matches!(
            class,
            ErrorClass::Malformed
                | ErrorClass::UnsupportedVersion
                | ErrorClass::BadSignature
                | ErrorClass::NoHybridKey
                | ErrorClass::NotCommitted
        )),
    }
});
