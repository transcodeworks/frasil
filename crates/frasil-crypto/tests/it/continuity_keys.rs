//! `crypto.json` `continuity_keys`: a continuity key's known answers
//! (crypto.md, "Key sets", "Checking the derivation", and "Test vectors").
//!
//! - NIST's ACVP answers for SLH-DSA-SHA2-192s, run against the `slh-dsa`
//!   crate Frasil uses:
//!   - keyGen: `slh_keygen_internal(SK.seed, SK.prf, PK.seed)` (FIPS 205,
//!     Algorithm 18) gives each answer's secret and public key, and so does
//!     the crate's key generation from a random source fed the three
//!     components in the order `slh_keygen` (Algorithm 21) draws them.
//!   - sigGen: deterministic `slh_sign_internal` (Algorithm 19, no
//!     `addrnd`) gives each answer's signature, over the message itself for
//!     the internal interface and over `M'` for the external one.
//!   - sigVer: `slh_verify_internal` (Algorithm 20) accepts and refuses as
//!     each answer says.
//! - The empty message, signed under components NIST did not choose.
//! - Each step of a device's derivation from its identity seed, and of a
//!   passkey member's from its PRF output, to the hash in entry 4 and the
//!   hash of the check's signature, through
//!   [`frasil_crypto::continuity`].
//!
//! `frasil-wasm` runs this file again on wasm32 in Node.js, where only the
//! two derivations run: they are what a browser computes, through
//! `frasil-crypto`, which is optimised, while the known answers would call
//! the `slh-dsa` crate from this unoptimised test crate.

use frasil_base::notation::push_field;
use frasil_crypto::continuity::{ContinuityKey, answers};
use frasil_crypto::labels::{CONTINUITY_KEY, PASSKEY_CONTINUITY, PASSKEY_EXTRACT};
use frasil_crypto::primitives::{hkdf_expand, hkdf_extract, sha256};
use frasil_crypto::sizes;
use frasil_testkit::hex;
use frasil_testkit::vectors;
use serde::Deserialize;
#[cfg(not(target_arch = "wasm32"))]
use slh_dsa::signature::rand_core::{TryCryptoRng, TryRng};
use slh_dsa::{Sha2_192s, SigningKey};
#[cfg(not(target_arch = "wasm32"))]
use slh_dsa::{Signature, VerifyingKey};
#[cfg(not(target_arch = "wasm32"))]
use std::convert::Infallible;

const FILE: &str = "crypto.json";
const N: usize = 24;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
struct ContinuityKeys {
    sizes: Sizes,
    source: serde_json::Value,
    #[serde(rename = "keyGen")]
    key_gen: Vec<KeyGen>,
    #[serde(rename = "sigGen")]
    sig_gen: Vec<SigGen>,
    #[serde(rename = "sigVer")]
    sig_ver: Vec<SigVer>,
    empty_message: EmptyMessage,
    devices: Vec<Derivation>,
    passkey_members: Vec<Derivation>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
struct Sizes {
    components: usize,
    public_key: usize,
    secret_key: usize,
    signature: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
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
    frasil: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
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
    frasil: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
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
    frasil: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
struct EmptyMessage {
    #[serde(deserialize_with = "hex::bytes")]
    components: Vec<u8>,
    #[serde(deserialize_with = "hex::bytes")]
    public_key: Vec<u8>,
    #[serde(deserialize_with = "hex::array")]
    signature_sha256: [u8; 32],
}

/// One derivation, a device's (`identity_seed`) or a passkey member's
/// (`prf_output` and `person_id`).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Derivation {
    name: String,
    #[serde(default, deserialize_with = "optional_array")]
    identity_seed: Option<[u8; 32]>,
    #[serde(default, deserialize_with = "optional_array")]
    prf_output: Option<[u8; 32]>,
    #[serde(default, deserialize_with = "optional_array")]
    person_id: Option<[u8; 32]>,
    #[serde(deserialize_with = "hex::array")]
    prk: [u8; 32],
    #[serde(deserialize_with = "hex::bytes")]
    info: Vec<u8>,
    #[serde(deserialize_with = "hex::array")]
    continuity_bytes: [u8; 72],
    #[serde(deserialize_with = "hex::array")]
    sk_seed: [u8; N],
    #[serde(deserialize_with = "hex::array")]
    sk_prf: [u8; N],
    #[serde(deserialize_with = "hex::array")]
    pk_seed: [u8; N],
    #[serde(deserialize_with = "hex::array")]
    public_key: [u8; 48],
    #[serde(deserialize_with = "hex::array")]
    entry_hash: [u8; 32],
    #[serde(deserialize_with = "hex::array")]
    empty_message_signature_sha256: [u8; 32],
}

fn optional_array<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<[u8; 32]>, D::Error> {
    hex::array(deserializer).map(Some)
}

fn continuity_keys() -> ContinuityKeys {
    vectors::family(FILE, "continuity_keys")
}

/// A random source that replays the given bytes, in order, and then fails.
#[cfg(not(target_arch = "wasm32"))]
struct Replay(Vec<u8>);

#[cfg(not(target_arch = "wasm32"))]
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

#[cfg(not(target_arch = "wasm32"))]
impl TryCryptoRng for Replay {}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn the_sizes_and_the_source() {
    let family = continuity_keys();
    assert_eq!(family.sizes.components, sizes::CONTINUITY_COMPONENTS);
    assert_eq!(family.sizes.public_key, sizes::SLHDSA_PUBLIC);
    assert_eq!(family.sizes.secret_key, sizes::SLHDSA_SECRET);
    assert_eq!(family.sizes.signature, sizes::SLHDSA_SIGNATURE);
    assert_eq!(
        family.source["repository"],
        "https://github.com/usnistgov/ACVP-Server"
    );
    assert_eq!(
        family.source["commit"],
        "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn key_generation_from_three_components() {
    let family = continuity_keys();
    assert_eq!(family.key_gen.len(), 10);
    for test in &family.key_gen {
        let id = test.tc_id;
        assert_eq!(test.frasil, "keys match", "test {id}");
        assert_eq!(test.sk.len(), sizes::SLHDSA_SECRET, "test {id}");
        assert_eq!(test.pk.len(), sizes::SLHDSA_PUBLIC, "test {id}");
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

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn deterministic_signing() {
    let family = continuity_keys();
    assert_eq!(family.sig_gen.len(), 3);
    for test in &family.sig_gen {
        let id = test.tc_id;
        assert_eq!(test.frasil, "signature matches", "test {id}");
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

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn verification() {
    let family = continuity_keys();
    assert_eq!(family.sig_ver.len(), 7);
    for test in &family.sig_ver {
        let id = test.tc_id;
        let expected = if test.test_passed { "valid" } else { "invalid" };
        assert_eq!(test.frasil, expected, "test {id}");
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

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn the_empty_message() {
    let case = continuity_keys().empty_message;
    let c = &case.components;
    let key = SigningKey::<Sha2_192s>::slh_keygen_internal(&c[..N], &c[N..2 * N], &c[2 * N..]);
    let public = key.as_ref();
    assert_eq!(public.to_bytes().as_slice(), case.public_key);
    let signature = key.slh_sign_internal(&[], None);
    assert_eq!(signature.to_bytes().len(), sizes::SLHDSA_SIGNATURE);
    assert_eq!(sha256(&[&signature.to_bytes()]), case.signature_sha256);
    assert!(public.slh_verify_internal(&[], &signature).is_ok());
    assert!(public.slh_verify_internal(&[&[0]], &signature).is_err());
}

/// Each step from `prk` on, and the key `derived` gives.
fn check_steps(case: &Derivation, derived: &ContinuityKey) {
    let name = &case.name;
    let mut c = [0; sizes::CONTINUITY_COMPONENTS];
    hkdf_expand(&case.prk, &case.info, &mut c).unwrap();
    assert_eq!(c, case.continuity_bytes, "{name}");
    assert_eq!(c[..N], case.sk_seed, "{name}");
    assert_eq!(c[N..2 * N], case.sk_prf, "{name}");
    assert_eq!(c[2 * N..], case.pk_seed, "{name}");
    let key =
        SigningKey::<Sha2_192s>::slh_keygen_internal(&case.sk_seed, &case.sk_prf, &case.pk_seed);
    assert_eq!(
        key.as_ref().to_bytes().as_slice(),
        case.public_key,
        "{name}"
    );
    assert_eq!(sha256(&[&case.public_key]), case.entry_hash, "{name}");

    assert_eq!(*derived.public().as_bytes(), case.public_key, "{name}");
    assert_eq!(derived.public().hash(), case.entry_hash, "{name}");
    assert_eq!(
        answers::check_derivation_signature_sha256(derived),
        Ok(case.empty_message_signature_sha256),
        "{name}"
    );
    assert_eq!(derived.check_derivation(), Ok(()), "{name}");
}

#[test]
fn a_device_derives_from_its_identity_seed() {
    let devices = continuity_keys().devices;
    assert!(devices.len() >= 3);
    assert!(
        devices
            .iter()
            .any(|case| case.identity_seed == Some([0; 32]))
    );
    for case in &devices {
        let seed = case.identity_seed.expect("a device's identity seed");
        assert!(case.prf_output.is_none() && case.person_id.is_none());
        assert_eq!(*hkdf_extract(&[0; 32], &seed), case.prk, "{}", case.name);
        assert_eq!(case.info, CONTINUITY_KEY, "{}", case.name);
        check_steps(case, &ContinuityKey::from_identity_seed(&seed));
    }
}

#[test]
fn a_passkey_member_derives_from_its_prf_output() {
    let members = continuity_keys().passkey_members;
    assert!(members.len() >= 3);
    assert!(members.iter().any(|case| case.prf_output == Some([0; 32])));
    for case in &members {
        let output = case.prf_output.expect("a PRF output");
        let person = case.person_id.expect("a person ID");
        assert!(case.identity_seed.is_none());
        assert_eq!(
            *hkdf_extract(PASSKEY_EXTRACT, &output),
            case.prk,
            "{}",
            case.name
        );
        let mut info = PASSKEY_CONTINUITY.to_vec();
        push_field(&mut info, &person);
        assert_eq!(case.info, info, "{}", case.name);
        check_steps(case, &ContinuityKey::from_passkey(&person, &output));
    }
}

/// A measurement, not a check: what deriving a device's continuity key and
/// checking its derivation cost here, the median of five. Run with
/// `--run-ignored only`. Native only: wasm32 has no clock here.
#[cfg(not(target_arch = "wasm32"))]
#[test]
#[ignore]
fn deriving_and_checking_cost() {
    use std::time::{Duration, Instant};
    fn median(mut times: Vec<Duration>) -> Duration {
        times.sort();
        times[times.len() / 2]
    }
    let mut derive = Vec::new();
    let mut check = Vec::new();
    for round in 0..5u8 {
        let start = Instant::now();
        let key = ContinuityKey::from_identity_seed(&[round; 32]);
        derive.push(start.elapsed());
        let start = Instant::now();
        key.check_derivation().unwrap();
        check.push(start.elapsed());
    }
    println!(
        "deriving a continuity key: {:?}; checking its derivation: {:?}",
        median(derive),
        median(check)
    );
}
