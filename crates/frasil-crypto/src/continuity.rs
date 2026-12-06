//! A device's continuity key, SLH-DSA-SHA2-192s (FIPS 205), and the check
//! of its derivation (crypto.md, "Primitives" and "Key sets").
//!
//! ```text
//! c        = HKDF-Expand(HKDF-Extract(none, identity seed), "frasil/continuity-key/v1", 72)
//! SK.seed  = c[0..24]
//! SK.prf   = c[24..48]
//! PK.seed  = c[48..72]
//! (SK, PK) = slh_keygen_internal(SK.seed, SK.prf, PK.seed)       FIPS 205, Algorithm 18
//! continuity key = PK = PK.seed || PK.root                       48 bytes
//! ```
//!
//! A passkey member takes its 72 bytes from its PRF output instead
//! (identity.md, "Passkey members"):
//! `HKDF-Expand(HKDF-Extract("frasil/passkey-extract/v1", prf_output),
//! "frasil/passkey/continuity/v1" || field(person_id), 72)`.
//!
//! - [`ContinuityKey`] holds the key pair. Nothing is sealed or stored for
//!   it: it is derived again from its source when used, and its secret
//!   never leaves the device.
//! - [`ContinuityPublicKey`] is `PK`, 48 bytes, and its SHA-256 is what a
//!   key-set statement's entry of code 4 holds.
//! - [`ContinuityKey::check_derivation`] signs the empty message with
//!   deterministic `slh_sign_internal` (Algorithm 19) and verifies the
//!   signature with `slh_verify_internal` (Algorithm 20) under the 48
//!   bytes of `PK`. A device runs it before it first writes a statement,
//!   and a failure is `BadDerivation` (crypto.md, "Error classes"), which
//!   its client reports to its application.
//!
//! Protocol 1 signs nothing else under a continuity key and verifies
//! nothing under one, so this module has no other signing and no
//! verifying of its own.
//!
//! The arithmetic is RustCrypto's `slh-dsa`, whose signing key clears
//! `SK.seed` and `SK.prf` when it drops. Deriving a key runs in a thread of
//! 16 KiB of stack. Checking it needs more than 64 KiB: a thread of 64 KiB
//! overflows and one of 80 KiB suffices, with this crate optimised as in a
//! release build or the workspace's dev profile, and one of 192 KiB
//! suffices with it unoptimised (measured on aarch64 macOS, whose stacks
//! grow in pages of 16 KiB). The signature alone takes 16,224 bytes of it.

use crate::CryptoClass;
use crate::labels::{CONTINUITY_KEY, PASSKEY_CONTINUITY, PASSKEY_EXTRACT};
use crate::primitives::{hkdf_expand, hkdf_extract, sha256};
use crate::sizes::{CONTINUITY_COMPONENTS, SLHDSA_PUBLIC};
use frasil_base::notation::push_field;
use slh_dsa::{Sha2_192s, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

/// `n`, the length of each of the three components.
const N: usize = 24;
const _: () = assert!(3 * N == CONTINUITY_COMPONENTS);

/// A continuity key, `PK.seed || PK.root`: 48 bytes.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ContinuityPublicKey([u8; SLHDSA_PUBLIC]);

impl ContinuityPublicKey {
    /// The 48 bytes.
    pub fn as_bytes(&self) -> &[u8; SLHDSA_PUBLIC] {
        &self.0
    }

    /// `SHA-256(PK)`: what a key-set statement's entry of code 4 holds
    /// (crypto.md, "Key sets").
    pub fn hash(&self) -> [u8; 32] {
        sha256(&[&self.0])
    }
}

impl core::fmt::Debug for ContinuityPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "ContinuityPublicKey({:02x?}…)", &self.0[..8])
    }
}

/// A continuity key pair, derived from its source. It has no `Clone` or
/// comparison, and its `Debug` shows the first bytes of the public key
/// only: the secret key is never printed, copied or compared, and drops
/// cleared.
pub struct ContinuityKey {
    key: SigningKey<Sha2_192s>,
    public: ContinuityPublicKey,
}

impl ContinuityKey {
    /// A device's continuity key, from its identity seed.
    pub fn from_identity_seed(identity_seed: &[u8; 32]) -> Self {
        let prk = hkdf_extract(&[0; 32], identity_seed);
        Self::from_prk(&prk, CONTINUITY_KEY)
    }

    /// A passkey member's continuity key, from its person ID and its PRF
    /// output (identity.md, "Passkey members").
    pub fn from_passkey(person_id: &[u8; 32], prf_output: &[u8; 32]) -> Self {
        let prk = hkdf_extract(PASSKEY_EXTRACT, prf_output);
        let mut info = PASSKEY_CONTINUITY.to_vec();
        push_field(&mut info, person_id);
        Self::from_prk(&prk, &info)
    }

    /// `c = HKDF-Expand(prk, info, 72)`, read as its three components, then
    /// `slh_keygen_internal(c[0..24], c[24..48], c[48..72])`: the
    /// components in the order in which `slh_keygen` (Algorithm 21) draws
    /// them, passed as they are.
    fn from_prk(prk: &[u8; 32], info: &[u8]) -> Self {
        let mut c = Zeroizing::new([[0u8; N]; 3]);
        hkdf_expand(prk, info, c.as_flattened_mut()).expect("72 bytes is a valid HKDF length");
        let [sk_seed, sk_prf, pk_seed] = &*c;
        let key = keygen(sk_seed, sk_prf, pk_seed);
        let mut public = [0; SLHDSA_PUBLIC];
        public.copy_from_slice(key.as_ref().to_bytes().as_slice());
        Self {
            key,
            public: ContinuityPublicKey(public),
        }
    }

    /// The continuity key, `PK`.
    pub fn public(&self) -> &ContinuityPublicKey {
        &self.public
    }

    /// Checks the derivation (crypto.md, "Key sets", "Checking the
    /// derivation"): signs the empty message with `slh_sign_internal`,
    /// deterministic, with no `addrnd`, and verifies the signature with
    /// `slh_verify_internal` under the 48 bytes of [`Self::public`], whose
    /// SHA-256 entry 4 holds. A device whose check fails writes no
    /// statement.
    ///
    /// The signature never leaves.
    ///
    /// # Errors
    ///
    /// `BadDerivation` when the signature does not verify.
    pub fn check_derivation(&self) -> Result<(), CryptoClass> {
        self.signed_and_verified().map(drop)
    }

    /// The check's signature, once it verified.
    fn signed_and_verified(&self) -> Result<slh_dsa::Signature<Sha2_192s>, CryptoClass> {
        let signature = self.key.slh_sign_internal(&[], None);
        let public = VerifyingKey::<Sha2_192s>::try_from(&self.public.as_bytes()[..])
            .map_err(|_| CryptoClass::BadDerivation)?;
        public
            .slh_verify_internal(&[], &signature)
            .map_err(|_| CryptoClass::BadDerivation)?;
        Ok(signature)
    }
}

impl core::fmt::Debug for ContinuityKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ContinuityKey")
            .field("public", &format_args!("{:02x?}…", &self.public.0[..8]))
            .finish_non_exhaustive()
    }
}

/// What crypto.json's `continuity_keys` records of a check, for the vector
/// tests: not part of the interface.
#[doc(hidden)]
pub mod answers {
    use super::{ContinuityKey, CryptoClass, sha256};

    /// [`ContinuityKey::check_derivation`], returning the SHA-256 of the
    /// signature that verified.
    ///
    /// # Errors
    ///
    /// `BadDerivation` when the signature does not verify.
    pub fn check_derivation_signature_sha256(key: &ContinuityKey) -> Result<[u8; 32], CryptoClass> {
        let signature = key.signed_and_verified()?;
        Ok(sha256(&[signature.to_bytes().as_slice()]))
    }
}

/// FIPS 205, Algorithm 18, on components whose lengths the types fix.
fn keygen(sk_seed: &[u8; N], sk_prf: &[u8; N], pk_seed: &[u8; N]) -> SigningKey<Sha2_192s> {
    SigningKey::slh_keygen_internal(sk_seed, sk_prf, pk_seed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_derivation_checks_and_differs_by_source() {
        let device = ContinuityKey::from_identity_seed(&[1; 32]);
        let again = ContinuityKey::from_identity_seed(&[1; 32]);
        assert_eq!(device.public(), again.public());
        assert_eq!(
            answers::check_derivation_signature_sha256(&device).unwrap(),
            answers::check_derivation_signature_sha256(&again).unwrap()
        );
        assert_eq!(device.check_derivation(), Ok(()));
        let passkey = ContinuityKey::from_passkey(&[2; 32], &[1; 32]);
        assert_ne!(device.public(), passkey.public());
        assert_ne!(
            passkey.public(),
            ContinuityKey::from_passkey(&[3; 32], &[1; 32]).public()
        );
        // The same person ID under another PRF output.
        assert_ne!(
            passkey.public(),
            ContinuityKey::from_passkey(&[2; 32], &[5; 32]).public()
        );
        assert_eq!(
            device.public().hash(),
            sha256(&[device.public().as_bytes()])
        );
    }

    #[test]
    fn the_sizes_are_the_parameter_set_s() {
        let key = ContinuityKey::from_identity_seed(&[0; 32]);
        let signature = key.key.slh_sign_internal(&[], None);
        assert_eq!(signature.to_bytes().len(), crate::sizes::SLHDSA_SIGNATURE);
        assert_eq!(key.key.to_bytes().len(), crate::sizes::SLHDSA_SECRET);
        assert_eq!(
            key.public().as_bytes()[..N],
            key.key.to_bytes()[2 * N..3 * N]
        );
    }

    #[test]
    fn a_key_checked_under_another_public_key_fails() {
        let mut key = ContinuityKey::from_identity_seed(&[4; 32]);
        key.public.0[47] ^= 1;
        assert_eq!(key.check_derivation(), Err(CryptoClass::BadDerivation));
    }

    #[test]
    fn debug_shows_eight_public_bytes_only() {
        let public = ContinuityPublicKey(core::array::from_fn(|i| i as u8));
        assert_eq!(
            format!("{public:?}"),
            "ContinuityPublicKey([00, 01, 02, 03, 04, 05, 06, 07]…)"
        );
        let key = ContinuityKey::from_identity_seed(&[0; 32]);
        let shown = format!("{key:?}");
        let first: String = key.public().as_bytes()[..8]
            .iter()
            .map(|b| format!("{b:02x}, "))
            .collect();
        assert_eq!(
            shown,
            format!(
                "ContinuityKey {{ public: [{}]…, .. }}",
                first.trim_end_matches(", ")
            )
        );
    }
}
