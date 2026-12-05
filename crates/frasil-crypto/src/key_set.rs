//! Key sets: a device's key-set statement, its check and its pin
//! (crypto.md, "Key sets", "Checking a key-set statement" and "Key-set
//! pins").
//!
//! ```text
//! statement    = CBOR {0: 1, 1: device ID (32), 2: seq, 3: prev (32), 4: entries}
//! entry        = CBOR [code, state, SHA-256(public key) (32)]
//! statement ID = SHA-256("frasil/key-set-id/v1" || statement)
//! tbs          = "frasil/key-set/v1" || field(statement) || field(u8(2))
//! signed       = CBOR {1: statement (bytes), 2: the device's scheme-2 signature of tbs}
//! ```
//!
//! A unit of type `frasil:key-set` in a space's system stream carries
//! `signed` as its content (units.md, "Frasil's own units").
//!
//! - [`Statement`] is a statement as its fields; [`Statement::of_device`]
//!   is the one a protocol 1 device signs, at `seq` 1, binding its three
//!   committed keys and its continuity key.
//! - [`sign`] gives `signed`; [`decode`] reads a unit's content as steps
//!   1 to 5 of `check_key_set` do, refusing more than [`MAX_SIGNED_BYTES`]
//!   before it decodes anything; [`check_key_set`] runs all ten steps.
//! - [`Pin`] is what a replica keeps of a device's statement, and
//!   [`pin_key_set`] the procedure that decides whether a valid statement
//!   becomes the pin, leaves it, or conflicts with it.
//!
//! A key that a statement binds and the device ID does not commit to gives
//! no authority in protocol 1: nothing here verifies, wraps or signs under
//! one.

use crate::continuity::ContinuityPublicKey;
use crate::device::{DeviceId, HybridKeys, IdentityKey, KeysCommitment};
use crate::labels::{KEY_SET, KEY_SET_ID};
use crate::primitives::sha256;
use crate::schemes::{
    Scheme, Signer, ed25519_verify_strict, hybrid_ed25519_message, hybrid_mldsa_message,
};
use crate::sizes::{ED25519_SIGNATURE, SCHEME2_SIGNATURE};
use crate::{ErrorClass, mldsa65};
use frasil_base::cbor::{self, KeyRules, Map, UnknownKeys, Value};
use frasil_base::notation::push_field;
use std::collections::BTreeMap;

/// The statement version this implementation knows.
pub const VERSION: u64 = 1;
/// The most entries a statement holds.
pub const MAX_ENTRIES: usize = 16;
/// The largest algorithm code.
pub const LAST_CODE: u64 = 65_535;
/// The most bytes `signed` can be: a statement of [`MAX_ENTRIES`] entries,
/// codes 1 to 4 and twelve codes above 255, at `seq` 2^64 − 1 with `prev`,
/// is 701 bytes, and signs to 4,083 (crypto.md, "Key sets"). Step 1 of
/// `check_key_set` refuses a longer content before it decodes anything.
pub const MAX_SIGNED_BYTES: usize = 4_083;

/// Algorithm code 1: Ed25519, signing.
pub const CODE_ED25519: u16 = 1;
/// Algorithm code 2: ML-DSA-65, signing.
pub const CODE_MLDSA65: u16 = 2;
/// Algorithm code 3: X-Wing, wrapping.
pub const CODE_XWING: u16 = 3;
/// Algorithm code 4: SLH-DSA-SHA2-192s, continuity.
pub const CODE_SLHDSA: u16 = 4;
/// The codes protocol 1 assigns, each present and bound in every statement.
pub const KNOWN_CODES: [u16; 4] = [CODE_ED25519, CODE_MLDSA65, CODE_XWING, CODE_SLHDSA];

/// An entry's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntryState {
    /// 0: the key is bound.
    Bound,
    /// 1: the key is retired.
    Retired,
}

impl EntryState {
    fn code(self) -> u64 {
        match self {
            Self::Bound => 0,
            Self::Retired => 1,
        }
    }
}

/// An entry, `[code, state, SHA-256(public key)]`. A code from 5 up is
/// carried and hashed, and names no key anything uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Entry {
    /// The algorithm code, 1 to 65,535.
    pub code: u16,
    /// Bound or retired.
    pub state: EntryState,
    /// The SHA-256 of the public key.
    pub hash: [u8; 32],
}

/// A key-set statement, as its fields.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Statement {
    /// The device the statement is of.
    pub device: DeviceId,
    /// Its number among the device's statements, from 1.
    pub seq: u64,
    /// The ID of the device's statement at `seq − 1`; `None` at `seq` 1.
    pub prev: Option<[u8; 32]>,
    /// The device's key set, strictly ascending by code.
    pub entries: Vec<Entry>,
}

impl Statement {
    /// The statement a protocol 1 device signs: `seq` 1, and entries 1 to
    /// 4, each bound, naming its Ed25519, ML-DSA-65 and X-Wing keys and its
    /// continuity key. It is a function of the device's keys alone.
    ///
    /// # Panics
    ///
    /// If the signer has no X-Wing key: only a device writes a statement.
    pub fn of_device(signer: &Signer, continuity: &ContinuityPublicKey) -> Self {
        let xwing = signer
            .keys()
            .xwing()
            .expect("a device that writes a statement has an X-Wing key");
        let bound = |code, hash| Entry {
            code,
            state: EntryState::Bound,
            hash,
        };
        Self {
            device: *signer.device_id(),
            seq: 1,
            prev: None,
            entries: vec![
                bound(CODE_ED25519, sha256(&[&signer.identity_key().0])),
                bound(CODE_MLDSA65, sha256(&[signer.mldsa_public()])),
                bound(CODE_XWING, sha256(&[xwing])),
                bound(CODE_SLHDSA, continuity.hash()),
            ],
        }
    }

    /// `statement`, the deterministic CBOR map. It writes the fields as
    /// they are and checks nothing.
    pub fn encode(&self) -> Vec<u8> {
        let mut map = Map::new();
        map.insert(0, Value::Unsigned(VERSION));
        map.insert(1, Value::from(&self.device.0[..]));
        map.insert(2, Value::Unsigned(self.seq));
        if let Some(prev) = &self.prev {
            map.insert(3, Value::from(&prev[..]));
        }
        let entries = self
            .entries
            .iter()
            .map(|entry| {
                Value::Array(vec![
                    Value::Unsigned(u64::from(entry.code)),
                    Value::Unsigned(entry.state.code()),
                    Value::from(&entry.hash[..]),
                ])
            })
            .collect();
        map.insert(4, Value::Array(entries));
        Value::Map(map).encode()
    }

    /// The entry of `code`, if the statement holds one.
    pub fn entry(&self, code: u16) -> Option<&Entry> {
        self.entries.iter().find(|entry| entry.code == code)
    }
}

/// `SHA-256("frasil/key-set-id/v1" || statement)`: the statement's ID. It
/// leaves out the signature, so a statement signed again is the same
/// statement.
pub fn statement_id(statement: &[u8]) -> [u8; 32] {
    sha256(&[KEY_SET_ID, statement])
}

/// `tbs = "frasil/key-set/v1" || field(statement) || field(u8(2))`.
pub fn tbs(statement: &[u8]) -> Vec<u8> {
    let mut out = KEY_SET.to_vec();
    push_field(&mut out, statement);
    push_field(&mut out, &[2]);
    out
}

/// `signed`, the content of the `frasil:key-set` unit that carries the
/// statement:
/// `{1: statement, 2: signature}`, the signature under scheme 2, signed
/// deterministically.
pub fn sign(signer: &Signer, statement: &[u8]) -> Vec<u8> {
    let signature = signer.sign(Scheme::Hybrid, &tbs(statement));
    let mut map = Map::new();
    map.insert(1, Value::from(statement));
    map.insert(2, Value::from(signature));
    Value::Map(map).encode()
}

/// A unit's content that passed steps 1 to 5 of `check_key_set`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decoded {
    /// The statement, as its fields.
    pub statement: Statement,
    /// The statement's bytes, `signed`'s key 1.
    pub bytes: Vec<u8>,
    /// The scheme-2 signature, `signed`'s key 2.
    pub signature: Vec<u8>,
}

impl Decoded {
    /// The statement's ID.
    pub fn id(&self) -> [u8; 32] {
        statement_id(&self.bytes)
    }
}

/// Steps 1 to 5 of `check_key_set`, which read the unit's content alone.
///
/// # Errors
///
/// `Malformed`, or `UnsupportedVersion` for a statement of another version
/// (step 3).
pub fn decode(content: &[u8]) -> Result<Decoded, ErrorClass> {
    // 1. At most MAX_SIGNED_BYTES, before anything is decoded; then a
    //    deterministic CBOR map with keys 1 and 2 only, and nothing after
    //    it; key 1 bytes, key 2 bytes of 3,373.
    if content.len() > MAX_SIGNED_BYTES {
        return Err(ErrorClass::Malformed);
    }
    let Value::Map(signed) = cbor::decode(content)? else {
        return Err(ErrorClass::Malformed);
    };
    KeyRules {
        required: &[1, 2],
        optional: &[],
        unknown: UnknownKeys::Malformed,
    }
    .check(&signed)?;
    let bytes = signed[&1].as_bytes()?.to_vec();
    let signature = signed[&2].as_bytes()?;
    if signature.len() != SCHEME2_SIGNATURE {
        return Err(ErrorClass::Malformed);
    }
    // 2. The statement is a deterministic CBOR map whose key 0 is unsigned.
    let Value::Map(map) = cbor::decode(&bytes)? else {
        return Err(ErrorClass::Malformed);
    };
    let version = map.get(&0).ok_or(ErrorClass::Malformed)?.as_unsigned()?;
    // 3. Version 1.
    if version != VERSION {
        return Err(ErrorClass::UnsupportedVersion);
    }
    // 4. Keys among 0 to 4, keys 1, 2 and 4 present; the fields.
    KeyRules {
        required: &[0, 1, 2, 4],
        optional: &[3],
        unknown: UnknownKeys::Malformed,
    }
    .check(&map)?;
    let device = DeviceId(map[&1].as_byte_array::<32>()?);
    let seq = map[&2].as_unsigned()?;
    if seq < 1 {
        return Err(ErrorClass::Malformed);
    }
    let prev = match map.get(&3) {
        Some(prev) if seq > 1 => Some(prev.as_byte_array::<32>()?),
        None if seq == 1 => None,
        _ => return Err(ErrorClass::Malformed),
    };
    let items = map[&4].as_array()?;
    if items.is_empty() || items.len() > MAX_ENTRIES {
        return Err(ErrorClass::Malformed);
    }
    let mut entries: Vec<Entry> = Vec::with_capacity(items.len());
    for item in items {
        let [code, state, hash] = item.as_array()? else {
            return Err(ErrorClass::Malformed);
        };
        let code = code.as_unsigned()?;
        if !(1..=LAST_CODE).contains(&code) {
            return Err(ErrorClass::Malformed);
        }
        let code = u16::try_from(code).map_err(|_| ErrorClass::Malformed)?;
        let state = match state.as_unsigned()? {
            0 => EntryState::Bound,
            1 => EntryState::Retired,
            _ => return Err(ErrorClass::Malformed),
        };
        if entries.last().is_some_and(|last| last.code >= code) {
            return Err(ErrorClass::Malformed);
        }
        entries.push(Entry {
            code,
            state,
            hash: hash.as_byte_array::<32>()?,
        });
    }
    let statement = Statement {
        device,
        seq,
        prev,
        entries,
    };
    // 5. Codes 1 to 4, each bound.
    if KNOWN_CODES.iter().any(|&code| {
        statement
            .entry(code)
            .is_none_or(|entry| entry.state != EntryState::Bound)
    }) {
        return Err(ErrorClass::Malformed);
    }
    Ok(Decoded {
        statement,
        bytes,
        signature: signature.to_vec(),
    })
}

/// The unit that carries a statement, as `check_key_set` reads it: its
/// content, its writer, and its envelope's `ed` and `kc`.
#[derive(Debug, Clone, Copy)]
pub struct Carrier<'a> {
    /// The unit's content, `signed`.
    pub content: &'a [u8],
    /// The unit's writer, the device ID of its `ed` and `kc`.
    pub author: &'a DeviceId,
    /// The unit's `ed`, which passed its check when the unit was read.
    pub ed: &'a IdentityKey,
    /// The unit's `kc`.
    pub kc: &'a KeysCommitment,
}

/// `check_key_set(unit)`, every step in order (crypto.md, "Checking a
/// key-set statement"). `keys` are keys the replica holds for the
/// unit's `kc`, from any source; they count only if they hash to it.
/// Returns the statement and its pin.
///
/// # Errors
///
/// In the procedure's order: `Malformed` (steps 1 and 2),
/// `UnsupportedVersion` (3), `Malformed` (4 to 6), `BadSignature` (7, the
/// Ed25519 half), `NoHybridKey` (8, pending), `NotCommitted` (9) and
/// `BadSignature` (10, the ML-DSA-65 half).
pub fn check_key_set(
    unit: &Carrier<'_>,
    keys: Option<&HybridKeys>,
) -> Result<(Decoded, Pin), ErrorClass> {
    let decoded = check_key_set_content(unit)?;
    check_key_set_signature(&decoded, unit, keys)?;
    let pin = Pin::of(&decoded);
    Ok((decoded, pin))
}

/// Steps 1 to 6 of `check_key_set`, which read the unit's content and
/// writer alone: the statement, before its signature is checked.
///
/// # Errors
///
/// `Malformed` (steps 1 and 2), `UnsupportedVersion` (3) and `Malformed`
/// (4 to 6).
pub fn check_key_set_content(unit: &Carrier<'_>) -> Result<Decoded, ErrorClass> {
    // 1 to 5.
    let decoded = decode(unit.content)?;
    // 6. The unit's writer.
    if decoded.statement.device != *unit.author {
        return Err(ErrorClass::Malformed);
    }
    Ok(decoded)
}

/// Steps 7 to 10 of `check_key_set`, on content that passed steps 1 to 6
/// ([`check_key_set_content`]).
///
/// # Errors
///
/// `BadSignature` (7, the Ed25519 half), `NoHybridKey` (8, pending),
/// `NotCommitted` (9) and `BadSignature` (10, the ML-DSA-65 half).
pub fn check_key_set_signature(
    decoded: &Decoded,
    unit: &Carrier<'_>,
    keys: Option<&HybridKeys>,
) -> Result<(), ErrorClass> {
    let tbs = tbs(&decoded.bytes);
    let signature = &decoded.signature;
    // 7. The Ed25519 half, strictly, under the unit's ed.
    if !ed25519_verify_strict(
        &unit.ed.0,
        &hybrid_ed25519_message(unit.ed, &tbs),
        &signature[..ED25519_SIGNATURE],
    ) {
        return Err(ErrorClass::BadSignature);
    }
    // 8. Keys that hash to the unit's kc.
    let keys = keys
        .filter(|keys| keys.commitment() == unit.kc)
        .ok_or(ErrorClass::NoHybridKey)?;
    // 9. Entries 1 to 3 name the keys the device ID commits to; keys with
    //    no X-Wing key give entry 3 nothing to name.
    let named = |code, key: &[u8]| {
        decoded
            .statement
            .entry(code)
            .is_some_and(|entry| entry.hash == sha256(&[key]))
    };
    let committed = named(CODE_ED25519, &unit.ed.0)
        && named(CODE_MLDSA65, keys.mldsa())
        && keys.xwing().is_some_and(|xwing| named(CODE_XWING, xwing));
    if !committed {
        return Err(ErrorClass::NotCommitted);
    }
    // 10. The ML-DSA-65 half under that key.
    let m_ml = hybrid_mldsa_message(unit.ed, keys.mldsa(), &tbs);
    if mldsa65::verify(keys.mldsa(), &m_ml, &signature[ED25519_SIGNATURE..]) {
        Ok(())
    } else {
        Err(ErrorClass::BadSignature)
    }
}

/// A replica's pin of a device's statements: the `seq`, ID, `prev` and
/// entry of code 4 of one valid statement (crypto.md, "Key-set pins").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Pin {
    /// The statement's `seq`.
    pub seq: u64,
    /// The statement's ID.
    pub id: [u8; 32],
    /// The statement's `prev`; `None` at `seq` 1.
    pub prev: Option<[u8; 32]>,
    /// The hash its entry of code 4 holds: the SHA-256 of the continuity
    /// key it binds.
    pub continuity: [u8; 32],
}

impl Pin {
    /// The pin of a statement that passed steps 1 to 5.
    pub fn of(decoded: &Decoded) -> Self {
        let continuity = decoded
            .statement
            .entry(CODE_SLHDSA)
            .expect("step 5 found code 4")
            .hash;
        Self {
            seq: decoded.statement.seq,
            id: decoded.id(),
            prev: decoded.statement.prev,
            continuity,
        }
    }
}

/// What `pin_key_set` did with a valid statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PinOutcome {
    /// The statement became the device's pin (steps 1 and 5).
    Pinned,
    /// The pin stays, and nothing is reported (steps 3, 4 and 6).
    Unchanged,
    /// `KeySetConflict`: the pin stays, and the client reports the
    /// statement to its application (steps 2 to 5).
    Conflict,
}

/// `pin_key_set(s, p)`, in order (crypto.md, "Key-set pins"): `s` a valid
/// statement of a device, `p` that device's pin, if any.
pub fn pin_key_set(s: &Pin, p: Option<&Pin>) -> PinOutcome {
    use PinOutcome::{Conflict, Pinned, Unchanged};
    // 1. No pin.
    let Some(p) = p else {
        return Pinned;
    };
    // 2. The continuity key, at any seq.
    if s.continuity != p.continuity {
        return Conflict;
    }
    let agrees = |same: bool, then| if same { then } else { Conflict };
    // 3. The pin's seq.
    if s.seq == p.seq {
        return agrees(s.id == p.id, Unchanged);
    }
    // 4. The seq before.
    if Some(s.seq) == p.seq.checked_sub(1) {
        return agrees(Some(s.id) == p.prev, Unchanged);
    }
    // 5. The seq after.
    if Some(s.seq) == p.seq.checked_add(1) {
        return agrees(s.prev == Some(p.id), Pinned);
    }
    // 6. Any other seq.
    Unchanged
}

/// `pin_key_set` on `s`, then, each time a statement becomes the pin, on
/// each statement in `kept` one `seq` above the new pin, in turn
/// (crypto.md, "Key-set pins"): a statement past a gap waits until those
/// between are pinned. `kept` is every valid statement of the device the
/// replica keeps, `s` among them, by `seq`, each `seq`'s in the order the
/// replica kept them; a pin that moves reads only the `seq` above it.
/// Returns the pin after, and each statement run with its outcome.
pub fn offer(
    s: &Pin,
    pin: Option<Pin>,
    kept: &BTreeMap<u64, Vec<Pin>>,
) -> (Option<Pin>, Vec<(Pin, PinOutcome)>) {
    let mut pin = pin;
    let mut runs = Vec::new();
    let mut queue = std::collections::VecDeque::from([*s]);
    while let Some(current) = queue.pop_front() {
        let outcome = pin_key_set(&current, pin.as_ref());
        runs.push((current, outcome));
        if outcome == PinOutcome::Pinned {
            pin = Some(current);
            if let Some(above) = current.seq.checked_add(1).and_then(|seq| kept.get(&seq)) {
                queue.extend(above.iter().copied());
            }
        }
    }
    (pin, runs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pin(seq: u64, id: u8, prev: Option<u8>, continuity: u8) -> Pin {
        Pin {
            seq,
            id: [id; 32],
            prev: prev.map(|prev| [prev; 32]),
            continuity: [continuity; 32],
        }
    }

    #[test]
    fn each_step_of_pin_key_set() {
        use PinOutcome::{Conflict, Pinned, Unchanged};
        let p = pin(2, 2, Some(1), 9);
        assert_eq!(pin_key_set(&p, None), Pinned);
        assert_eq!(pin_key_set(&pin(5, 5, Some(4), 8), Some(&p)), Conflict);
        assert_eq!(pin_key_set(&p, Some(&p)), Unchanged);
        assert_eq!(pin_key_set(&pin(2, 7, Some(1), 9), Some(&p)), Conflict);
        assert_eq!(pin_key_set(&pin(1, 1, None, 9), Some(&p)), Unchanged);
        assert_eq!(pin_key_set(&pin(1, 7, None, 9), Some(&p)), Conflict);
        assert_eq!(pin_key_set(&pin(3, 3, Some(2), 9), Some(&p)), Pinned);
        assert_eq!(pin_key_set(&pin(3, 3, Some(7), 9), Some(&p)), Conflict);
        assert_eq!(pin_key_set(&pin(4, 4, Some(3), 9), Some(&p)), Unchanged);
        let top = pin(u64::MAX, 1, Some(0), 9);
        assert_eq!(pin_key_set(&top, Some(&top)), Unchanged);
    }
}
