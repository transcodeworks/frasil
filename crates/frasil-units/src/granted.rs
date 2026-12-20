//! Granted copies (units.md, sections 2.12 and 3.11, "Granted copies").
//!
//! A `frasil:granted` unit of the system stream carries, in this space's
//! own log, part of the log of a space that this space's roster grants
//! (admission.md, 3.13). Its content is a deterministic CBOR map:
//!
//! | Key | Name | Value |
//! |---|---|---|
//! | 1 | `space` | bytes(32): the granted space |
//! | 2 | `entry` | bytes: one copy entry, inline; optional |
//! | 3 | `parts` | 1 to 64 pairs `[locator, carries]`, strictly ascending by locator; optional |
//!
//! At least one of keys 2 and 3 is present. A **copy entry** is a
//! deterministic CBOR map whose keys 1 to 9 are each optional, at least one
//! present: [`CopyEntry`]. A part's entry holds keys 1 to 5 only.
//!
//! Content keys from 4 and entry keys from 10 are a later version's: they
//! refuse the content as `UnsupportedVersion`. Any other content that does
//! not read is refused as `Malformed`. Either way the unit stays valid
//! (section 3.2, step 17).
//!
//! The events of keys 1 and 5 are kept as their bytes. Reading the content
//! does not decode them; whoever takes them decodes each and drops alone
//! one that does not decode, as a list copy's events are dropped.

use crate::body::{Stub, read_snapshot_stubs, stubs_value};
use crate::ids::{event_ids, ids_value};
use crate::limits::LOCATOR_BYTES;
use crate::limits::granted::{
    CONTENT_KEYS, ENTRY_KEYS, MAX_AT, MAX_BODY_KEYS, MAX_CARRIES, MAX_EVENTS, MAX_LISTS,
    MAX_PART_BYTES, MAX_PARTS, MAX_PLACED, MAX_RECORDS, MAX_UNJOINED, PART_KEYS,
};
use crate::own::{BodyKey, read_body_key_pairs};
use crate::snapshot::read_proofs;
use frasil_adapter::Locator;
use frasil_base::ErrorClass;
use frasil_base::cbor::{self, Malformed, Map, Value};
use frasil_events::EventId;

/// One part of a copy (key 3): an object of this space whose plaintext is
/// a copy entry of keys 1 to 5, and the events whose bytes that entry
/// holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyPart {
    /// The object's locator (section 2.8).
    pub locator: Locator,
    /// 1 to 8,192 event IDs, strictly ascending: the events of the part's
    /// keys 1 and 5.
    pub carries: Vec<EventId>,
}

/// A device-list event and where its copy stands in the granted space's
/// log (a copy entry's key 6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placed {
    /// The list event's ID.
    pub list_event: EventId,
    /// 0 to 64 IDs, strictly ascending: of the granted space's space
    /// events that are the checkpoint of key 9 or follow it (all of them
    /// without key 9), the earliest that have in their past a
    /// `frasil:list` unit of that space carrying the list event. Empty
    /// when such a unit is in its log and no such space event follows it
    /// yet.
    pub at: Vec<EventId>,
}

/// A checkpoint of the granted space and where its record can be read (a
/// copy entry's key 7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyRecord {
    /// The checkpoint's ID.
    pub checkpoint: EventId,
    /// The object key of its record object (roster.md, "The record
    /// object").
    pub record_key: [u8; 32],
    /// An object of this space whose plaintext is that record object's
    /// stored bytes.
    pub locator: Locator,
}

/// A copy entry (section 2.12). Every key is optional; an empty vector or
/// `None` stands for an absent key, and at least one key is present.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CopyEntry {
    /// Key 1: 1 to 4,096 signed events of the granted space's log, each as
    /// its bytes, not decoded; written in the order given.
    pub events: Vec<Vec<u8>>,
    /// Key 2: 1 to 8,192 stubs of six or seven elements, kind 4, as a
    /// space snapshot's; written ascending by event ID.
    pub stubs: Vec<Stub>,
    /// Key 3: 1 to 4,096 body keys of the granted space's space events;
    /// written ascending by event ID.
    pub body_keys: Vec<BodyKey>,
    /// Key 4: 1 to 256 equivocation proofs, as a log entry's key 5;
    /// written in the order given.
    pub proofs: Vec<Vec<u8>>,
    /// Key 5: 1 to 4,096 signed device-list events, each as its bytes,
    /// decoded only as far as its event ID; written ascending by event ID.
    pub lists: Vec<Vec<u8>>,
    /// Key 6: 1 to 4,096 places of list events, relative to key 9; written
    /// ascending by list event ID.
    pub placed: Vec<Placed>,
    /// Key 7: 1 to 16 checkpoints' records; written ascending by
    /// checkpoint ID.
    pub records: Vec<CopyRecord>,
    /// Key 8: 1 to 4,096 IDs of the granted space's space events that
    /// follow the checkpoint of key 9 (any, without key 9), each with
    /// another space event that follows it in its past that no path of
    /// space events alone leads to from it; written ascending.
    pub unjoined: Vec<EventId>,
    /// Key 9: the newest checkpoint of the granted space in effect at the
    /// copy's writer, which keys 6 and 8 are relative to; `None` when none
    /// was. Present only with key 6, 7 or 8.
    pub checkpoint: Option<EventId>,
}

/// A `frasil:granted` unit's content (section 2.12).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantedCopy {
    /// Key 1: the granted space whose events the copy carries.
    pub space: EventId,
    /// Key 2: the inline copy entry, if any.
    pub entry: Option<CopyEntry>,
    /// Key 3: the parts, empty for none; written ascending by locator.
    pub parts: Vec<CopyPart>,
}

fn byte_strings(items: &[Vec<u8>]) -> Value {
    Value::Array(
        items
            .iter()
            .map(|item| Value::from(item.as_slice()))
            .collect(),
    )
}

fn body_key_pairs(pairs: &[BodyKey]) -> Value {
    let mut pairs = pairs.to_vec();
    pairs.sort_unstable_by_key(|(id, _)| *id);
    Value::Array(
        pairs
            .into_iter()
            .map(|(id, key)| Value::Array(vec![Value::from(id.0), Value::from(key)]))
            .collect(),
    )
}

/// The event ID of a signed event, from its outer array alone: `[event,
/// signature]`, two byte strings, the ID the hash of `event` (events.md,
/// 2.5). Neither the map nor the signature is checked.
///
/// # Errors
///
/// `Malformed` when the bytes are not such an array.
pub fn signed_event_id(signed: &[u8]) -> Result<EventId, Malformed> {
    let outer = cbor::decode(signed)?;
    let [event, signature] = outer.as_array()? else {
        return Err(Malformed);
    };
    signature.as_bytes()?;
    Ok(frasil_events::envelope::event_id(event.as_bytes()?))
}

/// 1 to `limit` byte strings.
fn read_byte_strings(value: &Value, limit: usize) -> Result<Vec<Vec<u8>>, Malformed> {
    let items = value.as_array()?;
    if items.is_empty() || items.len() > limit {
        return Err(Malformed);
    }
    items
        .iter()
        .map(|item| item.as_bytes().map(<[u8]>::to_vec))
        .collect()
}

fn read_placed(value: &Value) -> Result<Vec<Placed>, Malformed> {
    let items = value.as_array()?;
    if items.is_empty() || items.len() > MAX_PLACED {
        return Err(Malformed);
    }
    let mut out: Vec<Placed> = Vec::with_capacity(items.len());
    for item in items {
        let [list_event, at] = item.as_array()? else {
            return Err(Malformed);
        };
        let list_event = EventId(list_event.as_byte_array()?);
        if out.last().is_some_and(|last| last.list_event >= list_event) {
            return Err(Malformed);
        }
        out.push(Placed {
            list_event,
            at: event_ids(at, 0, MAX_AT)?,
        });
    }
    Ok(out)
}

fn read_records(value: &Value) -> Result<Vec<CopyRecord>, Malformed> {
    let items = value.as_array()?;
    if items.is_empty() || items.len() > MAX_RECORDS {
        return Err(Malformed);
    }
    let mut out: Vec<CopyRecord> = Vec::with_capacity(items.len());
    for item in items {
        let [checkpoint, record_key, locator] = item.as_array()? else {
            return Err(Malformed);
        };
        let record = CopyRecord {
            checkpoint: EventId(checkpoint.as_byte_array()?),
            record_key: record_key.as_byte_array()?,
            locator: locator.as_byte_array::<LOCATOR_BYTES>()?,
        };
        if out
            .last()
            .is_some_and(|last| last.checkpoint >= record.checkpoint)
        {
            return Err(Malformed);
        }
        out.push(record);
    }
    Ok(out)
}

/// A map's keys against a format's: one greater than `known` is a later
/// version's (`UnsupportedVersion`), checked first; one outside `allowed`
/// is `Malformed`.
fn check_keys(map: &Map, known: u64, allowed: u64) -> Result<(), ErrorClass> {
    if map.keys().any(|key| *key > known) {
        return Err(ErrorClass::UnsupportedVersion);
    }
    if map.keys().any(|key| !(1..=allowed).contains(key)) {
        return Err(ErrorClass::Malformed);
    }
    Ok(())
}

impl CopyEntry {
    /// Whether no key is present, which no entry may be.
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
            && self.stubs.is_empty()
            && self.body_keys.is_empty()
            && self.proofs.is_empty()
            && self.lists.is_empty()
            && self.placed.is_empty()
            && self.records.is_empty()
            && self.unjoined.is_empty()
            && self.checkpoint.is_none()
    }

    /// The entry's map, each key present when it has an item.
    ///
    /// # Errors
    ///
    /// `Malformed` if a list event of key 5 is not a signed event's outer
    /// array, whose event ID orders it.
    fn to_value(&self) -> Result<Value, Malformed> {
        let mut map = Map::new();
        if !self.events.is_empty() {
            map.insert(1, byte_strings(&self.events));
        }
        if !self.stubs.is_empty() {
            map.insert(2, stubs_value(&self.stubs));
        }
        if !self.body_keys.is_empty() {
            map.insert(3, body_key_pairs(&self.body_keys));
        }
        if !self.proofs.is_empty() {
            map.insert(4, byte_strings(&self.proofs));
        }
        if !self.lists.is_empty() {
            let mut lists = self
                .lists
                .iter()
                .map(|signed| Ok((signed_event_id(signed)?, signed)))
                .collect::<Result<Vec<_>, Malformed>>()?;
            lists.sort_unstable_by_key(|(id, _)| *id);
            map.insert(
                5,
                Value::Array(
                    lists
                        .into_iter()
                        .map(|(_, signed)| Value::from(signed.as_slice()))
                        .collect(),
                ),
            );
        }
        if !self.placed.is_empty() {
            let mut placed = self.placed.clone();
            placed.sort_unstable_by_key(|placed| placed.list_event);
            map.insert(
                6,
                Value::Array(
                    placed
                        .iter()
                        .map(|placed| {
                            Value::Array(vec![
                                Value::from(placed.list_event.0),
                                ids_value(&placed.at),
                            ])
                        })
                        .collect(),
                ),
            );
        }
        if !self.records.is_empty() {
            let mut records = self.records.clone();
            records.sort_unstable_by_key(|record| record.checkpoint);
            map.insert(
                7,
                Value::Array(
                    records
                        .iter()
                        .map(|record| {
                            Value::Array(vec![
                                Value::from(record.checkpoint.0),
                                Value::from(record.record_key),
                                Value::from(record.locator),
                            ])
                        })
                        .collect(),
                ),
            );
        }
        if !self.unjoined.is_empty() {
            map.insert(8, ids_value(&self.unjoined));
        }
        if let Some(checkpoint) = self.checkpoint {
            map.insert(9, Value::from(checkpoint.0));
        }
        Ok(Value::Map(map))
    }

    /// Reads a copy entry's bytes: deterministic CBOR, a map; no key from
    /// 10 (`UnsupportedVersion`); keys 1 to `allowed`, at least one, each
    /// with its table's type, order and count (`Malformed`).
    fn read(data: &[u8], allowed: u64) -> Result<Self, ErrorClass> {
        let value = cbor::decode(data)?;
        let map = value.as_map()?;
        check_keys(map, ENTRY_KEYS, allowed)?;
        if map.is_empty() {
            return Err(ErrorClass::Malformed);
        }
        let mut entry = Self::default();
        if let Some(value) = map.get(&1) {
            entry.events = read_byte_strings(value, MAX_EVENTS)?;
        }
        if let Some(value) = map.get(&2) {
            entry.stubs = read_snapshot_stubs(value)?;
            if entry.stubs.is_empty() {
                return Err(ErrorClass::Malformed);
            }
        }
        if let Some(value) = map.get(&3) {
            entry.body_keys = read_body_key_pairs(value, MAX_BODY_KEYS)?;
            if entry.body_keys.is_empty() {
                return Err(ErrorClass::Malformed);
            }
        }
        if let Some(value) = map.get(&4) {
            entry.proofs = read_proofs(value)?;
        }
        if let Some(value) = map.get(&5) {
            let lists = read_byte_strings(value, MAX_LISTS)?;
            let ids = lists
                .iter()
                .map(|signed| signed_event_id(signed))
                .collect::<Result<Vec<_>, _>>()?;
            if !ids.windows(2).all(|pair| pair[0] < pair[1]) {
                return Err(ErrorClass::Malformed);
            }
            entry.lists = lists;
        }
        if let Some(value) = map.get(&6) {
            entry.placed = read_placed(value)?;
        }
        if let Some(value) = map.get(&7) {
            entry.records = read_records(value)?;
        }
        if let Some(value) = map.get(&8) {
            entry.unjoined = event_ids(value, 1, MAX_UNJOINED)?;
        }
        if let Some(value) = map.get(&9) {
            if !(map.contains_key(&6) || map.contains_key(&7) || map.contains_key(&8)) {
                return Err(ErrorClass::Malformed);
            }
            entry.checkpoint = Some(EventId(value.as_byte_array()?));
        }
        Ok(entry)
    }
}

/// A copy entry's deterministic encoding: a copy's inline key 2, or the
/// plaintext of a part's object.
///
/// # Errors
///
/// `Malformed` if a list event of key 5 is not a signed event's outer
/// array, whose event ID orders it.
pub fn copy_entry_bytes(entry: &CopyEntry) -> Result<Vec<u8>, Malformed> {
    Ok(entry.to_value()?.encode())
}

/// Reads a part's entry, the plaintext of an object a copy's key 3 names
/// (section 2.12, "Parts"), in order: at most 4,194,304 bytes
/// (`TooLarge`); deterministic CBOR, a map (`Malformed`); no key from 10
/// (`UnsupportedVersion`); keys 1 to 5 only, at least one, each as the
/// entry's table says (`Malformed`). A part that does not read is not
/// taken; it refuses nothing else of the copy.
///
/// # Errors
///
/// `TooLarge`, `Malformed` or `UnsupportedVersion`.
pub fn read_part_entry(plaintext: &[u8]) -> Result<CopyEntry, ErrorClass> {
    if plaintext.len() as u64 > MAX_PART_BYTES {
        return Err(ErrorClass::TooLarge);
    }
    CopyEntry::read(plaintext, PART_KEYS)
}

/// A `frasil:granted` unit's content: the space, the inline entry, then
/// the parts, ascending by locator, each `carries` ascending.
///
/// # Errors
///
/// As [`copy_entry_bytes`] for the inline entry.
pub fn granted_copy_content(copy: &GrantedCopy) -> Result<Vec<u8>, Malformed> {
    let mut map = Map::from([(1, Value::from(copy.space.0))]);
    if let Some(entry) = &copy.entry {
        map.insert(2, Value::from(copy_entry_bytes(entry)?.as_slice()));
    }
    if !copy.parts.is_empty() {
        let mut parts = copy.parts.clone();
        parts.sort_unstable_by_key(|part| part.locator);
        map.insert(
            3,
            Value::Array(
                parts
                    .iter()
                    .map(|part| {
                        Value::Array(vec![Value::from(part.locator), ids_value(&part.carries)])
                    })
                    .collect(),
            ),
        );
    }
    Ok(Value::Map(map).encode())
}

/// Reads a `frasil:granted` unit's content (sections 2.12 and 3.11), in
/// order: deterministic CBOR, a map (`Malformed`); no key from 4
/// (`UnsupportedVersion`); key 1, a space ID, and key 2 or 3 or both
/// (`Malformed`); key 2, when present, the bytes of a copy entry of keys 1
/// to 9 (`Malformed`, or `UnsupportedVersion` for a key from 10); key 3,
/// when present, 1 to 64 parts strictly ascending by locator, each
/// `carries` 1 to 8,192 event IDs strictly ascending (`Malformed`).
///
/// # Errors
///
/// `Malformed` or `UnsupportedVersion`, either of which refuses the content
/// and leaves the unit valid.
pub fn read_granted_copy(content: &[u8]) -> Result<GrantedCopy, ErrorClass> {
    let value = cbor::decode(content)?;
    let map = value.as_map()?;
    check_keys(map, CONTENT_KEYS, CONTENT_KEYS)?;
    if !map.contains_key(&1) || !(map.contains_key(&2) || map.contains_key(&3)) {
        return Err(ErrorClass::Malformed);
    }
    let space = EventId(map[&1].as_byte_array()?);
    let entry = match map.get(&2) {
        Some(value) => Some(CopyEntry::read(value.as_bytes()?, ENTRY_KEYS)?),
        None => None,
    };
    let mut parts: Vec<CopyPart> = Vec::new();
    if let Some(value) = map.get(&3) {
        let items = value.as_array()?;
        if items.is_empty() || items.len() > MAX_PARTS {
            return Err(ErrorClass::Malformed);
        }
        for item in items {
            let [locator, carries] = item.as_array()? else {
                return Err(ErrorClass::Malformed);
            };
            let part = CopyPart {
                locator: locator.as_byte_array::<LOCATOR_BYTES>()?,
                carries: event_ids(carries, 1, MAX_CARRIES)?,
            };
            if parts
                .last()
                .is_some_and(|last| last.locator >= part.locator)
            {
                return Err(ErrorClass::Malformed);
            }
            parts.push(part);
        }
    }
    Ok(GrantedCopy {
        space,
        entry,
        parts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn part(byte: u8, carries: &[u8]) -> CopyPart {
        CopyPart {
            locator: [byte; 64],
            carries: carries.iter().map(|b| EventId([*b; 32])).collect(),
        }
    }

    #[test]
    fn a_copy_is_written_in_its_orders_and_read_back() {
        let copy = GrantedCopy {
            space: EventId([1; 32]),
            entry: Some(CopyEntry {
                placed: vec![
                    Placed {
                        list_event: EventId([5; 32]),
                        at: vec![EventId([9; 32]), EventId([8; 32])],
                    },
                    Placed {
                        list_event: EventId([4; 32]),
                        at: Vec::new(),
                    },
                ],
                unjoined: vec![EventId([3; 32]), EventId([2; 32])],
                checkpoint: Some(EventId([7; 32])),
                ..CopyEntry::default()
            }),
            parts: vec![part(7, &[3, 2]), part(6, &[1])],
        };
        let content = granted_copy_content(&copy).unwrap();
        let read = read_granted_copy(&content).unwrap();
        assert_eq!(read.parts[0].locator, [6; 64]);
        assert_eq!(
            read.parts[1].carries,
            vec![EventId([2; 32]), EventId([3; 32])]
        );
        let entry = read.entry.as_ref().unwrap();
        assert_eq!(entry.placed[0].list_event, EventId([4; 32]));
        assert_eq!(entry.placed[1].at, vec![EventId([8; 32]), EventId([9; 32])]);
        assert_eq!(entry.checkpoint, Some(EventId([7; 32])));
        assert_eq!(granted_copy_content(&read).unwrap(), content);
    }

    #[test]
    fn an_empty_entry_or_a_copy_of_neither_key_does_not_read() {
        let empty = copy_entry_bytes(&CopyEntry::default()).unwrap();
        assert!(CopyEntry::default().is_empty());
        assert_eq!(read_part_entry(&empty), Err(ErrorClass::Malformed));
        let neither = Value::Map(Map::from([(1, Value::from([1u8; 32]))])).encode();
        assert_eq!(read_granted_copy(&neither), Err(ErrorClass::Malformed));
    }

    #[test]
    fn a_later_versions_key_is_told_apart_from_a_broken_one() {
        let later = Value::Map(Map::from([
            (1, Value::from([1u8; 32])),
            (4, Value::from(&b""[..])),
        ]))
        .encode();
        assert_eq!(
            read_granted_copy(&later),
            Err(ErrorClass::UnsupportedVersion)
        );
        let zero = Value::Map(Map::from([
            (0, Value::from(&b""[..])),
            (1, Value::from([1u8; 32])),
        ]))
        .encode();
        assert_eq!(read_granted_copy(&zero), Err(ErrorClass::Malformed));
    }
}
