//! SLH-DSA-SHA2-192s known answers: the subset of NIST's ACVP-Server
//! vectors vendored in `docs/spec/reference/kats/slhdsa-sha2-192s.json`,
//! run against the `slh-dsa` crate Frasil uses for a device's continuity key
//! (crypto.md, sections 2.1 and 2.7).
//!
//! - keyGen: `slh_keygen_internal(SK.seed, SK.prf, PK.seed)` (FIPS 205,
//!   Algorithm 18) gives each answer's secret and public key, and so does
//!   the crate's key generation from a random source fed the three
//!   components in the order `slh_keygen` (Algorithm 21) draws them.
//! - sigGen: deterministic `slh_sign_internal` (Algorithm 19, no `addrnd`)
//!   gives each answer's signature, over the message itself for the internal
//!   interface and over `M'` for the external one.
//! - sigVer: `slh_verify_internal` (Algorithm 20) accepts and refuses as
//!   each answer says.
//!
//! A fixed answer over the empty message, on components NIST did not
//! choose, is the reference code's (`slhdsa.py`, `EMPTY_MESSAGE_*`): the
//! signature a device makes to check its derivation (crypto.md, section
//! 2.7, "Checking the derivation"). Native only: a browser has no file
//! system.
#![cfg(not(target_arch = "wasm32"))]

use frasil_testkit::hex;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use slh_dsa::signature::rand_core::{TryCryptoRng, TryRng};
use slh_dsa::{Sha2_192s, Signature, SigningKey, VerifyingKey};
use std::convert::Infallible;
use std::path::PathBuf;

const N: usize = 24;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KnownAnswers {
    source: serde_json::Value,
    #[serde(rename = "keyGen")]
    key_gen: Vec<KeyGen>,
    #[serde(rename = "sigGen")]
    sig_gen: Vec<SigGen>,
    #[serde(rename = "sigVer")]
    sig_ver: Vec<SigVer>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyGen {
    #[serde(rename = "tcId")]
    tc_id: u64,
    #[serde(rename = "skSeed", deserialize_with = "hex::bytes")]
    sk_seed: Vec<u8>,
    #[serde(rename = "skPrf", deserialize_with = "hex::bytes")]
    sk_prf: Vec<u8>,
    #[serde(rename = "pkSeed", deserialize_with = "hex::bytes")]
    pk_seed: Vec<u8>,
    #[serde(deserialize_with = "hex::bytes")]
    sk: Vec<u8>,
    #[serde(deserialize_with = "hex::bytes")]
    pk: Vec<u8>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SigGen {
    #[serde(rename = "tcId")]
    tc_id: u64,
    #[serde(rename = "signatureInterface")]
    signature_interface: String,
    #[serde(deserialize_with = "hex::bytes")]
    sk: Vec<u8>,
    #[serde(deserialize_with = "hex::bytes")]
    pk: Vec<u8>,
    #[serde(deserialize_with = "hex::bytes")]
    message: Vec<u8>,
    #[serde(default, deserialize_with = "hex::bytes")]
    context: Vec<u8>,
    #[serde(deserialize_with = "hex::bytes")]
    signature: Vec<u8>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SigVer {
    #[serde(rename = "tcId")]
    tc_id: u64,
    #[serde(deserialize_with = "hex::bytes")]
    pk: Vec<u8>,
    #[serde(deserialize_with = "hex::bytes")]
    message: Vec<u8>,
    #[serde(deserialize_with = "hex::bytes")]
    signature: Vec<u8>,
    #[serde(rename = "testPassed")]
    test_passed: bool,
    reason: String,
}

fn known_answers() -> KnownAnswers {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/spec/reference/kats/slhdsa-sha2-192s.json");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    serde_json::from_str(&text).expect("the vendored known answers")
}

/// A random source that replays the given bytes, in order, and then fails.
struct Replay(Vec<u8>);

impl TryRng for Replay {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        unreachable!("key generation draws only bytes")
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        unreachable!("key generation draws only bytes")
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Infallible> {
        assert!(dest.len() <= self.0.len(), "drew more than was given");
        let rest = self.0.split_off(dest.len());
        dest.copy_from_slice(&self.0);
        self.0 = rest;
        Ok(())
    }
}

impl TryCryptoRng for Replay {}

#[test]
fn the_source_is_nist_acvp_at_a_pinned_commit() {
    let answers = known_answers();
    assert_eq!(
        answers.source["repository"],
        "https://github.com/usnistgov/ACVP-Server"
    );
    assert_eq!(
        answers.source["commit"],
        "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
    );
}

#[test]
fn key_generation_from_three_components() {
    let answers = known_answers();
    assert_eq!(answers.key_gen.len(), 10);
    for test in &answers.key_gen {
        let id = test.tc_id;
        assert_eq!(test.sk.len(), 4 * N, "test {id}");
        assert_eq!(test.pk.len(), 2 * N, "test {id}");
        let key = SigningKey::<Sha2_192s>::slh_keygen_internal(
            &test.sk_seed,
            &test.sk_prf,
            &test.pk_seed,
        );
        assert_eq!(key.to_bytes().as_slice(), test.sk, "test {id}");
        assert_eq!(key.as_ref().to_bytes().as_slice(), test.pk, "test {id}");

        // Algorithm 21 draws SK.seed, then SK.prf, then PK.seed.
        let mut replay = Replay([&test.sk_seed[..], &test.sk_prf, &test.pk_seed].concat());
        let drawn = SigningKey::<Sha2_192s>::new(&mut replay);
        assert!(replay.0.is_empty(), "test {id}");
        assert_eq!(drawn.to_bytes().as_slice(), test.sk, "test {id}");
    }
}

#[test]
fn deterministic_signing() {
    let answers = known_answers();
    assert_eq!(answers.sig_gen.len(), 3);
    for test in &answers.sig_gen {
        let id = test.tc_id;
        let key = SigningKey::<Sha2_192s>::try_from(test.sk.as_slice()).unwrap();
        assert_eq!(key.as_ref().to_bytes().as_slice(), test.pk, "test {id}");
        let signature = match test.signature_interface.as_str() {
            "internal" => key.slh_sign_internal(&[&test.message], None),
            "external" => {
                // M' = 0x00 || u8(len(ctx)) || ctx || M (FIPS 205,
                // Algorithm 22), signed through Algorithm 19 both ways.
                let length = u8::try_from(test.context.len()).unwrap();
                let through_internal =
                    key.slh_sign_internal(&[&[0, length], &test.context, &test.message], None);
                let external = key
                    .try_sign_with_context(&test.message, &test.context, None)
                    .unwrap();
                assert_eq!(through_internal, external, "test {id}");
                external
            }
            other => panic!("test {id}: interface {other}"),
        };
        assert_eq!(signature.to_bytes().as_slice(), test.signature, "test {id}");
    }
}

#[test]
fn verification() {
    let answers = known_answers();
    assert_eq!(answers.sig_ver.len(), 7);
    for test in &answers.sig_ver {
        let id = test.tc_id;
        let key = VerifyingKey::<Sha2_192s>::try_from(test.pk.as_slice()).unwrap();
        // A signature of the wrong length is refused when it is read.
        let verdict =
            Signature::<Sha2_192s>::try_from(test.signature.as_slice()).is_ok_and(|signature| {
                key.slh_verify_internal(&[&test.message], &signature)
                    .is_ok()
            });
        assert_eq!(verdict, test.test_passed, "test {id}: {}", test.reason);
    }
}

#[test]
fn the_empty_message_agrees_with_the_reference_code() {
    let components: Vec<u8> = (0u8..72).collect();
    let key = SigningKey::<Sha2_192s>::slh_keygen_internal(
        &components[..N],
        &components[N..2 * N],
        &components[2 * N..],
    );
    let public = key.as_ref();
    assert_eq!(
        hex::encode(public.to_bytes()),
        "303132333435363738393a3b3c3d3e3f4041424344454647\
         b6f282ce116ff59bce2d9fc4a67c6031dabdce326c34f541"
    );
    let signature = key.slh_sign_internal(&[], None);
    assert_eq!(signature.to_bytes().len(), 16_224);
    assert_eq!(
        hex::encode(Sha256::digest(signature.to_bytes())),
        "109483b5a9d1e0615dbc053f90bfaa4b47444273b1aa23e9832d1d81a5b51d4b"
    );
    assert!(public.slh_verify_internal(&[], &signature).is_ok());
    assert!(public.slh_verify_internal(&[&[0]], &signature).is_err());
}
