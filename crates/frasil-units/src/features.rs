//! Feature statements (units.md, 2.12 "Feature statements" and 3.11; the
//! numbers in overview.md, 5.6 Version policy, "Features").
//!
//! A `frasil:features` unit of the system stream states the features its
//! device implements and those the space is going to need. A reader ignores
//! every key but 1 and 2, so that a later document can add to a statement;
//! content it cannot read is ignored whole, and the unit's verdict never
//! changes. Of each device the latest statement counts, by its unit's
//! `seq`, and of a device that forked none. Only an administrator's needs
//! count, and several administrators' add up. A statement never refuses,
//! holds, delays or reorders anything.

use frasil_base::cbor::{self, Malformed, Value};
use std::collections::{BTreeMap, BTreeSet};

/// The most bytes a statement's content may hold.
pub const MAX_FEATURES_CONTENT: usize = 4096;
/// The most feature numbers in either array.
pub const MAX_FEATURE_NUMBERS: usize = 256;
/// Key 1: the features the device implements.
const HAS: u64 = 1;
/// Key 2: the features the space is going to need.
const NEEDS: u64 = 2;

/// A feature number, from 1 to 65,535 (overview.md, 5.6).
pub type Feature = u16;

/// Invite links (ext-invite-links.md).
pub const INVITE_LINKS: Feature = 1;
/// Restricted spaces (ext-restricted-spaces.md).
pub const RESTRICTED_SPACES: Feature = 2;
/// Unhosted spaces (ext-unhosted-spaces.md).
pub const UNHOSTED_SPACES: Feature = 3;
/// Administrator slots after a checkpoint (roster.md, 2.8 and 3.8): a
/// checkpoint record in the second form names it.
pub const ADMINISTRATOR_SLOTS: Feature = frasil_space::checkpoint_record::FEATURE_SLOTS;
/// The number kept for tests; never a feature.
pub const FOR_TESTS: Feature = 65_535;

/// A feature statement, as a reader reads it: keys it does not know are
/// left out.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FeatureStatement {
    /// Key 1: the features the device implements, strictly ascending;
    /// `None` when the statement says nothing of them.
    pub has: Option<Vec<Feature>>,
    /// Key 2: the features the space is going to need, strictly ascending;
    /// empty when it needs none.
    pub needs: Vec<Feature>,
}

/// Reads 0 to 256 feature numbers, strictly ascending, each 1 to 65,535.
fn numbers(value: &Value) -> Result<Vec<Feature>, Malformed> {
    let items = value.as_array()?;
    if items.len() > MAX_FEATURE_NUMBERS {
        return Err(Malformed);
    }
    let mut out: Vec<Feature> = Vec::with_capacity(items.len());
    for item in items {
        let number = Feature::try_from(item.as_unsigned()?).map_err(|_| Malformed)?;
        if number == 0 || out.last().is_some_and(|last| *last >= number) {
            return Err(Malformed);
        }
        out.push(number);
    }
    Ok(out)
}

impl FeatureStatement {
    /// Reads a `frasil:features` unit's content. Every key but 1 and 2 is
    /// ignored, whatever its value.
    ///
    /// # Errors
    ///
    /// `Malformed`, which ignores the content whole: more than 4,096
    /// bytes, not one deterministic CBOR map, or either array not 0 to 256
    /// feature numbers, strictly ascending. The unit's verdict does not
    /// change.
    pub fn read(content: &[u8]) -> Result<Self, Malformed> {
        if content.len() > MAX_FEATURES_CONTENT {
            return Err(Malformed);
        }
        let value = cbor::decode(content)?;
        let map = value.as_map()?;
        let has = map.get(&HAS).map(numbers).transpose()?;
        let needs = map
            .get(&NEEDS)
            .map(numbers)
            .transpose()?
            .unwrap_or_default();
        Ok(Self { has, needs })
    }

    /// The statement's content: key 2 left out when it needs nothing.
    ///
    /// # Panics
    ///
    /// When either array holds more than 256 numbers, a 0, or numbers out
    /// of order.
    pub fn encode(&self) -> Vec<u8> {
        let array = |numbers: &[Feature]| {
            assert!(numbers.len() <= MAX_FEATURE_NUMBERS, "at most 256 features");
            assert!(
                numbers.first().is_none_or(|first| *first > 0)
                    && numbers.windows(2).all(|pair| pair[0] < pair[1]),
                "feature numbers from 1, strictly ascending"
            );
            Value::Array(
                numbers
                    .iter()
                    .map(|number| Value::Unsigned(u64::from(*number)))
                    .collect(),
            )
        };
        let mut map = cbor::Map::new();
        if let Some(has) = &self.has {
            map.insert(HAS, array(has));
        }
        if !self.needs.is_empty() {
            map.insert(NEEDS, array(&self.needs));
        }
        Value::Map(map).encode()
    }
}

/// A `frasil:features` unit as a replica holds it: its device, its `seq`,
/// its content, and what the replica's view says of its device.
#[derive(Debug, Clone, Copy)]
pub struct StatementUnit<'a, D> {
    /// The unit's author.
    pub device: D,
    /// The unit's `seq` in its author's chain.
    pub seq: u64,
    /// The unit's content.
    pub content: &'a [u8],
    /// Whether the device holds `administer` in the replica's view.
    pub administers: bool,
    /// Whether the replica holds evidence of a fork against the device.
    pub forked: bool,
}

/// A `frasil:features` unit whose content reads, as a replica keeps it: its
/// device, its `seq`, the needs it states, and what the replica's view says
/// of its device.
#[derive(Debug, Clone, Copy)]
pub struct ReadUnit<'a, D> {
    /// The unit's author.
    pub device: D,
    /// The unit's `seq` in its author's chain.
    pub seq: u64,
    /// Key 2 of its statement: the features the space is going to need.
    pub needs: &'a [Feature],
    /// Whether the device holds `administer` in the replica's view.
    pub administers: bool,
    /// Whether the replica holds evidence of a fork against the device.
    pub forked: bool,
}

/// What a space is going to need, by the statements of its units (units.md,
/// 3.11): each feature with the administrators whose latest statement
/// names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Needs<D> {
    /// Each feature needed, with the devices that need it.
    pub needs: BTreeMap<Feature, BTreeSet<D>>,
}

impl<D> Default for Needs<D> {
    fn default() -> Self {
        Self {
            needs: BTreeMap::new(),
        }
    }
}

impl<D: Ord + Copy> Needs<D> {
    /// Reads the needs of `units`, whatever their verdicts and in any
    /// order: of each device that did not fork, the statement of its
    /// highest `seq` whose content reads, a unit whose content is ignored
    /// leaving the statement before it standing; of those, an
    /// administrator's needs.
    pub fn of<'a>(units: impl IntoIterator<Item = StatementUnit<'a, D>>) -> Self {
        let read: Vec<(StatementUnit<'a, D>, Vec<Feature>)> = units
            .into_iter()
            .filter_map(|unit| {
                let statement = FeatureStatement::read(unit.content).ok()?;
                Some((unit, statement.needs))
            })
            .collect();
        Self::of_read(read.iter().map(|(unit, needs)| ReadUnit {
            device: unit.device,
            seq: unit.seq,
            needs,
            administers: unit.administers,
            forked: unit.forked,
        }))
    }

    /// [`of`](Self::of), of units whose content was read already: those
    /// whose content is ignored are left out by the caller.
    pub fn of_read<'a>(units: impl IntoIterator<Item = ReadUnit<'a, D>>) -> Self {
        let mut latest: BTreeMap<D, (u64, bool, &'a [Feature])> = BTreeMap::new();
        for unit in units {
            if unit.forked {
                continue;
            }
            if latest
                .get(&unit.device)
                .is_some_and(|(seq, _, _)| *seq >= unit.seq)
            {
                continue;
            }
            latest.insert(unit.device, (unit.seq, unit.administers, unit.needs));
        }
        let mut needs: BTreeMap<Feature, BTreeSet<D>> = BTreeMap::new();
        for (device, (_, administers, numbers)) in latest {
            if administers {
                for number in numbers {
                    needs.entry(*number).or_default().insert(device);
                }
            }
        }
        Self { needs }
    }

    /// The features needed that `implemented` lacks, ascending, and the
    /// devices that need any of them.
    pub fn lacking(&self, implemented: &[Feature]) -> (Vec<Feature>, BTreeSet<D>) {
        let mut missing = Vec::new();
        let mut asked_by = BTreeSet::new();
        for (number, devices) in &self.needs {
            if !implemented.contains(number) {
                missing.push(*number);
                asked_by.extend(devices.iter().copied());
            }
        }
        (missing, asked_by)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_statement_reads_back() {
        let statement = FeatureStatement {
            has: Some(vec![1, 2, 3]),
            needs: vec![FOR_TESTS],
        };
        assert_eq!(FeatureStatement::read(&statement.encode()), Ok(statement));
        let empty = FeatureStatement::default();
        assert_eq!(empty.encode(), [0xa0]);
        assert_eq!(FeatureStatement::read(&[0xa0]), Ok(empty));
    }

    #[test]
    fn an_older_statement_after_a_newer_one_does_not_replace_it() {
        let need = FeatureStatement {
            has: None,
            needs: vec![FOR_TESTS],
        }
        .encode();
        let none = FeatureStatement::default().encode();
        let unit = |seq, content| StatementUnit {
            device: 1u8,
            seq,
            content,
            administers: true,
            forked: false,
        };
        let needs = Needs::of([unit(5, none.as_slice()), unit(3, need.as_slice())]);
        assert!(needs.needs.is_empty());
        let needs = Needs::of([unit(3, need.as_slice()), unit(5, &[0x80][..])]);
        assert_eq!(
            needs.lacking(&[1, 2, 3]),
            (vec![FOR_TESTS], BTreeSet::from([1]))
        );
    }
}
