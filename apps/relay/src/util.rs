//! Small helpers the modules share.

use std::collections::{BTreeMap, BTreeSet};

/// Lowercase hex.
pub(crate) fn hex(bytes: &[u8]) -> String {
    frasil_base::notation::hex::encode(bytes)
}

/// Exactly `N` bytes from lowercase hex.
pub(crate) fn unhex<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != 2 * N || text.bytes().any(|b| b.is_ascii_uppercase()) {
        return None;
    }
    frasil_base::notation::hex::decode(text)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
}

/// Logs a line to standard error. A peer logs no token, proof or content.
pub(crate) fn log(line: impl core::fmt::Display) {
    eprintln!("frasil-relay: {line}");
}

/// The keys memory changed while a reading of the records runs, so that
/// the reading takes memory's value for each of them, whatever that change
/// was: one undone before the reading ends counts as well, since the
/// reading may have found the state in between. Nothing is noted while no
/// reading runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Touched<K> {
    noted: Option<BTreeSet<K>>,
    every: bool,
}

impl<K> Default for Touched<K> {
    fn default() -> Self {
        Self {
            noted: None,
            every: false,
        }
    }
}

/// What memory changed while a reading ran ([`Touched::end`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Noted<K> {
    /// The keys changed.
    pub keys: BTreeSet<K>,
    /// Whether memory was replaced whole meanwhile, as by a reading of its
    /// own: memory's value stands for every key.
    pub every: bool,
}

impl<K: Ord> Touched<K> {
    /// A reading begins: each change from now on is noted.
    pub(crate) fn begin(&mut self) {
        self.noted = Some(BTreeSet::new());
        self.every = false;
    }

    /// Notes that memory changed `key`, while a reading runs.
    pub(crate) fn note(&mut self, key: K) {
        if let Some(noted) = &mut self.noted {
            noted.insert(key);
        }
    }

    /// The reading ends: what memory changed since it began. Nothing more
    /// is noted.
    pub(crate) fn end(&mut self) -> Noted<K> {
        Noted {
            keys: self.noted.take().unwrap_or_default(),
            every: core::mem::take(&mut self.every),
        }
    }

    /// What a state that replaces memory whole notes, `self` being what
    /// memory noted: while a reading runs, every key counts as changed.
    pub(crate) fn replaced(self) -> Self {
        Self {
            every: self.noted.is_some(),
            noted: self.noted,
        }
    }
}

/// A map read again from the records, with what memory changed while it
/// was read: each key of `touched` is as memory has it `now`, present or
/// absent, since the reading may predate its change; every other entry is
/// as the reading found it.
pub(crate) fn since_read<K: Ord + Clone, V: Clone>(
    touched: impl IntoIterator<Item = K>,
    now: &BTreeMap<K, V>,
    read: &mut BTreeMap<K, V>,
) {
    for key in touched {
        match now.get(&key) {
            Some(value) => {
                read.insert(key, value.clone());
            }
            None => {
                read.remove(&key);
            }
        }
    }
}

/// [`since_read`] for a set.
pub(crate) fn since_read_set<K: Ord + Clone>(
    touched: impl IntoIterator<Item = K>,
    now: &BTreeSet<K>,
    read: &mut BTreeSet<K>,
) {
    for key in touched {
        if now.contains(&key) {
            read.insert(key);
        } else {
            read.remove(&key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What memory changed during a reading stays, a change undone
    /// meanwhile among it; the rest is the reading's.
    #[test]
    fn a_reading_keeps_what_memory_changed_meanwhile() {
        let mut touched = Touched::default();
        touched.note(9);
        touched.begin();
        // Meanwhile memory replaced 1, removed 2, added 4, and changed 6
        // and changed it back.
        for key in [1, 2, 4, 6] {
            touched.note(key);
        }
        let now = BTreeMap::from([(1, "A"), (3, "c"), (4, "d"), (6, "f")]);
        // The reading found 6 as it was in between, and 3 and 5 changed by
        // another writer.
        let mut read = BTreeMap::from([(1, "a"), (2, "b"), (3, "C"), (5, "e"), (6, "F")]);
        let noted = touched.end();
        assert_eq!(noted.keys, BTreeSet::from([1, 2, 4, 6]), "9 came before");
        since_read(noted.keys, &now, &mut read);
        assert_eq!(
            read,
            BTreeMap::from([(1, "A"), (3, "C"), (4, "d"), (5, "e"), (6, "f")])
        );
        touched.note(7);
        assert!(touched.end().keys.is_empty(), "no reading runs");

        let now = BTreeSet::from([2, 3]);
        let mut read = BTreeSet::from([1, 2, 5]);
        since_read_set([1, 3], &now, &mut read);
        assert_eq!(read, BTreeSet::from([2, 3, 5]));

        let mut touched = Touched::<u8>::default();
        assert!(!touched.clone().replaced().end().every);
        touched.begin();
        assert!(touched.replaced().end().every);
    }
}
