//! Key-set statements (crypto.md, 2.7 "Key sets", 3.11 and 3.12): this
//! device's own, written in a unit of type `frasil:key-set` with its next
//! unit in a space, and the pins of the statements of the devices whose
//! units it keeps and opens.
//!
//! The device derives its continuity key, and checks the derivation, at
//! most once while it is open, and never under the engine's lock: from
//! when it opens, where a tokio runtime runs it in the background, or else
//! when it first writes, before it takes the lock. Its own pin at rest
//! shows that a check passed: a device that opens with it derives the key
//! again (some 20 ms) and does not check it again (some 200 ms).
//!
//! A replica checks each statement unit it keeps and opens in the commit
//! that keeps it, and one it could not open in the first commit after its
//! keys changed that opens it. The statements a space holds that no commit
//! checked while the device is open, such as those a store kept with no
//! `key_set` record for them, are checked and pinned at the space's first
//! need, in each device's `seq` order: the first commit that keeps events
//! of the space, or the first question about a pin or its conflicts.
//!
//! What one device costs is bounded. A statement whose ID is one the
//! device knows valid, its pin's or a conflict's among them, is not
//! verified again; of the others, the signatures of at most
//! [`MAX_CHECKED_STATEMENTS`] statement units of one device in one space
//! are checked while the device is open, taken in the order of the
//! device's chain there, and the device's later ones there are ignored
//! (crypto.md, 3.11). Its valid statements are indexed by
//! `seq`, so a pin that moves runs `pin_key_set` again only on those one
//! above it. Its statements that wait for its keys (`NoHybridKey`) are one
//! entry, the commitment they wait for, whatever their number: a commit
//! looks the keys up, and only once they are held checks that device's
//! kept statements again. Its pin keeps at most
//! [`MAX_KEY_SET_CONFLICTS`] conflicts, the first found.

use crate::device::{Engine, State, WeakEngine};
use crate::error::{Error, Result};
use crate::replica::Replica;
use frasil_base::ErrorClass;
use frasil_crypto::continuity::ContinuityKey;
use frasil_crypto::device::{DeviceId, HybridKeys, KeySource, KeysCommitment};
use frasil_crypto::key_set::{self, Carrier, Pin, PinOutcome, Statement};
use frasil_crypto::schemes::Scheme;
use frasil_events::{Event, EventId};
use frasil_store::KeySetRecord;
use frasil_store::tables::{MAX_KEY_SET_CONFLICTS, Table, TableValue};
use frasil_units::types;
use std::collections::{BTreeMap, BTreeSet};

/// What the device tells its application of key sets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeySetNews {
    /// A valid statement of `device`, carried by a unit of `space`,
    /// contradicts this device's pin of it (`KeySetConflict`, crypto.md,
    /// "Key-set pins"). The pin stays and nothing else changes.
    Conflict {
        /// The space whose unit carried the statement.
        space: EventId,
        /// The device whose statement it is.
        device: DeviceId,
        /// The statement's `seq`.
        seq: u64,
        /// The statement's ID.
        statement: [u8; 32],
    },
    /// This device's check of its continuity key's derivation failed
    /// (`BadDerivation`, crypto.md, 2.7): it writes no statement.
    BadDerivation,
}

/// A valid statement that contradicted this device's pin of its device
/// (`KeySetConflict`, crypto.md, "Key-set pins").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PinConflict {
    /// The space whose unit carried the statement.
    pub space: EventId,
    /// The statement's `seq`.
    pub seq: u64,
    /// The statement's ID.
    pub statement: [u8; 32],
}

/// The most statement units of one device in one space whose signatures a
/// replica checks while it is open (crypto.md, 3.11): a device signs one
/// statement in protocol 1, and writes it in a space once each time it
/// holds the space.
pub const MAX_CHECKED_STATEMENTS: usize = 16;

/// This device's statement as derived off the engine's lock, kept while
/// the device is open.
#[derive(Clone)]
pub(crate) enum Derived {
    /// The check passed, or the device's own pin of the statement was at
    /// rest when it was derived: the signed statement and its pin.
    Ready { signed: Vec<u8>, pin: Pin },
    /// The check failed.
    Failed,
}

/// This device's statement, once taken into the engine's state.
enum Own {
    /// The check passed: the signed statement and its pin, and whether
    /// the pin is at rest.
    Ready {
        signed: Vec<u8>,
        pin: Pin,
        at_rest: bool,
    },
    /// The check failed: the device writes no statement while it is open.
    Failed,
}

/// A device's pin as this device holds it.
#[derive(Debug, Clone)]
struct Held {
    pin: Pin,
    /// The first conflicts found, in the order found, each with whether
    /// its space is kept at rest: only those are written in the record.
    conflicts: Vec<(PinConflict, bool)>,
    /// The record at rest, if any.
    stored: Option<KeySetRecord>,
}

impl Held {
    /// A pin found now, with nothing at rest.
    fn new(pin: Pin) -> Self {
        Self {
            pin,
            conflicts: Vec::new(),
            stored: None,
        }
    }

    /// The pin and conflicts of a record at rest.
    fn of(record: KeySetRecord) -> Self {
        Self {
            pin: Pin {
                seq: record.seq,
                id: record.statement,
                prev: record.prev,
                continuity: record.continuity,
            },
            conflicts: record
                .conflicts
                .iter()
                .map(|conflict| {
                    let kept = PinConflict {
                        space: EventId(conflict.space),
                        seq: conflict.seq,
                        statement: conflict.statement,
                    };
                    (kept, true)
                })
                .collect(),
            stored: Some(record),
        }
    }

    /// The record to keep at rest: the pin, and the conflicts found in
    /// spaces kept at rest.
    fn record(&self) -> KeySetRecord {
        KeySetRecord {
            seq: self.pin.seq,
            statement: self.pin.id,
            prev: self.pin.prev,
            continuity: self.pin.continuity,
            conflicts: self
                .conflicts
                .iter()
                .filter(|(_, at_rest)| *at_rest)
                .map(|(conflict, _)| frasil_store::KeySetConflict {
                    seq: conflict.seq,
                    statement: conflict.statement,
                    space: conflict.space.0,
                })
                .collect(),
        }
    }

    /// Keeps a conflict, unless its statement is kept already or the pin
    /// keeps [`MAX_KEY_SET_CONFLICTS`]; a conflict found in a space kept at
    /// rest replaces the same statement's found in memory only.
    fn note(&mut self, conflict: PinConflict, at_rest: bool) {
        if let Some(kept) = self
            .conflicts
            .iter_mut()
            .find(|(kept, _)| kept.statement == conflict.statement)
        {
            if at_rest && !kept.1 {
                *kept = (conflict, true);
            }
            return;
        }
        if self.conflicts.len() < MAX_KEY_SET_CONFLICTS {
            self.conflicts.push((conflict, at_rest));
        }
    }

    /// The record to put, if what is at rest differs from it.
    fn due(&mut self) -> Option<KeySetRecord> {
        let record = self.record();
        if self.stored.as_ref() == Some(&record) {
            return None;
        }
        self.stored = Some(record.clone());
        Some(record)
    }
}

/// The valid statements of one device that this device keeps while it is
/// open, by `seq`, each once.
#[derive(Debug, Default)]
struct Kept {
    by_seq: BTreeMap<u64, Vec<Pin>>,
    ids: BTreeSet<[u8; 32]>,
}

impl Kept {
    fn add(&mut self, pin: Pin) {
        if self.ids.insert(pin.id) {
            self.by_seq.entry(pin.seq).or_default().push(pin);
        }
    }
}

/// A unit that carries this device's statement, signed to go before its
/// next unit in a space, in the same commit.
pub(crate) struct StatementUnit {
    /// The unit, signed.
    pub(crate) signed: Vec<u8>,
    /// Its ID.
    pub(crate) id: EventId,
    /// The pin of the statement it carries.
    pin: Pin,
    /// Whether the space is kept in memory only.
    memory_only: bool,
    /// Records the commit puts: this device's own pin, if it changed.
    pub(crate) records: Vec<(Table, Vec<u8>, Option<TableValue>)>,
}

impl StatementUnit {
    /// The `seq` of the statement it carries, for its `key_set_written`
    /// record.
    pub(crate) fn statement_seq(&self) -> u64 {
        self.pin.seq
    }
}

/// The device's key-set state while it is open.
#[derive(Default)]
pub(crate) struct KeySets {
    /// This device's statement, from its first need.
    own: Option<Own>,
    /// By space, the `seq` of the latest statement of this device that a
    /// unit it wrote there carries (0, none): its `key_set_written` record,
    /// read at first need (at-rest.md, "Tables"; crypto.md, "How often").
    written: BTreeMap<EventId, u64>,
    /// The pins, by device: read from the `key_set` table at first need,
    /// then kept with it.
    pins: Option<BTreeMap<DeviceId, Held>>,
    /// Every valid statement checked while the device is open, by device:
    /// what `pin_key_set` runs again on once a pin moves (crypto.md,
    /// "Key-set pins").
    valid: BTreeMap<DeviceId, Kept>,
    /// Statement units whose check is done, valid or not.
    checked: BTreeSet<EventId>,
    /// By space, the valid units of the system stream the replica could not
    /// open, whose type it cannot tell yet, with the generation of its
    /// opening keys then: they are opened again once it changed.
    unopened: BTreeMap<EventId, (BTreeSet<EventId>, u64)>,
    /// By space and device, the statement units whose signatures were
    /// checked while the device is open: at most
    /// [`MAX_CHECKED_STATEMENTS`] each (crypto.md, 3.11).
    verified: BTreeMap<(EventId, DeviceId), BTreeSet<EventId>>,
    /// The devices some of whose kept statements wait for keys
    /// (`NoHybridKey`), with the commitment they wait for.
    waiting: BTreeMap<DeviceId, KeysCommitment>,
    /// The devices whose held statements were all checked while the device
    /// is open, so that `valid` holds those found before it opened too.
    scanned: BTreeSet<DeviceId>,
    /// The spaces whose held statements were all checked and pinned while
    /// the device is open.
    swept: BTreeSet<EventId>,
    /// The statements reported as conflicts: each is reported once, and
    /// those a record at rest keeps were reported before.
    reported: BTreeSet<[u8; 32]>,
    /// For tests: the device checks and pins no statement of another
    /// device, as code that knows no key sets.
    #[cfg(test)]
    ignored: bool,
    /// For tests: how many times steps 7 to 10 ran while the device is
    /// open.
    #[cfg(test)]
    signature_checks: usize,
}

/// Runs `work` where it holds up no async worker; in a browser, which has
/// one thread, in place.
async fn off_the_worker<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    #[cfg(not(target_arch = "wasm32"))]
    {
        match tokio::task::spawn_blocking(work).await {
            Ok(out) => out,
            Err(error) => std::panic::resume_unwind(error.into_panic()),
        }
    }
    #[cfg(target_arch = "wasm32")]
    {
        work()
    }
}

/// What checking a statement unit found (crypto.md, 3.11).
enum Checked {
    /// A valid statement, by its pin.
    Valid(Pin),
    /// One that waits for its writer's keys (`NoHybridKey`).
    Waits,
    /// One that failed, or that the bound on checked units ignores.
    Invalid,
}

impl KeySets {
    /// Whether a statement of this ID is one of `device`'s that this device
    /// knows valid: its pin, a conflict kept with it, or one found valid
    /// while it is open.
    fn known_valid(&self, device: &DeviceId, id: &[u8; 32]) -> bool {
        self.pins
            .as_ref()
            .and_then(|pins| pins.get(device))
            .is_some_and(|held| {
                held.pin.id == *id
                    || held
                        .conflicts
                        .iter()
                        .any(|(conflict, _)| conflict.statement == *id)
            })
            || self
                .valid
                .get(device)
                .is_some_and(|kept| kept.ids.contains(id))
    }

    /// Checks the statement a unit of `space` carries (crypto.md, 3.11).
    /// `content` is the unit's opened content, and `unit` the unit, whose
    /// writer, `ed` and `kc` the check reads; `keys` those the device holds
    /// for its `kc`. Steps 7 to 10 are skipped for a statement whose ID it
    /// knows valid, since `pin_key_set` reads only what the ID fixes and
    /// finds such a statement as before; and run on at most
    /// [`MAX_CHECKED_STATEMENTS`] units of one device in one space.
    fn check(
        &mut self,
        space: &EventId,
        unit: &Event,
        content: &[u8],
        keys: Option<&HybridKeys>,
    ) -> Checked {
        let carrier = Carrier {
            content,
            author: unit.author(),
            ed: unit.ed(),
            kc: unit.kc(),
        };
        let Ok(decoded) = key_set::check_key_set_content(&carrier) else {
            return Checked::Invalid;
        };
        let pin = Pin::of(&decoded);
        let author = *unit.author();
        if self.known_valid(&author, &pin.id) {
            return Checked::Valid(pin);
        }
        let units = self.verified.entry((*space, author)).or_default();
        if !units.contains(&unit.id()) {
            if units.len() >= MAX_CHECKED_STATEMENTS {
                return Checked::Invalid;
            }
            units.insert(unit.id());
        }
        #[cfg(test)]
        {
            self.signature_checks += 1;
        }
        match key_set::check_key_set_signature(&decoded, &carrier, keys) {
            Ok(()) => Checked::Valid(pin),
            Err(ErrorClass::NoHybridKey) => Checked::Waits,
            Err(_) => Checked::Invalid,
        }
    }
}

/// A statement unit found: the space that holds it, its ID and its
/// content.
type Found = (EventId, EventId, Vec<u8>);

/// The kept statement units of `device` that this device opens and no check
/// has run on, of any verdict, in every replica, with their spaces and
/// contents.
fn unchecked_of(key_sets: &KeySets, state: &State, device: &DeviceId) -> Vec<Found> {
    let mut found = Vec::new();
    for (space, replica) in &state.replicas {
        let Some(log) = replica.log() else {
            continue;
        };
        let ids: Vec<EventId> = log
            .chain_rev(device)
            .filter(|id| !key_sets.checked.contains(id))
            .collect();
        for (id, content) in replica.judged_system_units_split(ids, types::KEY_SET).0 {
            if replica.event(id).is_some_and(|unit| kept(replica, unit)) {
                found.push((*space, id, content));
            }
        }
    }
    in_chain_order(state, &mut found);
    found
}

/// Puts statement units found in the order their checks run: by space,
/// then each device's in the order of its chain there, by the unit's `seq`
/// and then by event ID, so that the bound on one device's checked units
/// takes its lowest first (crypto.md, 3.11, "A bound on one device's
/// units"). Drops a unit found twice.
fn in_chain_order(state: &State, found: &mut Vec<Found>) {
    found.sort_by_cached_key(|(space, id, _)| {
        let unit = state
            .replicas
            .get(space)
            .and_then(|replica| replica.event(*id));
        (
            *space,
            unit.map(|unit| *unit.author()),
            unit.map(Event::seq),
            *id,
        )
    });
    found.dedup_by_key(|(space, id, _)| (*space, *id));
}

impl KeySets {
    /// Forgets what the device found of a space's events: after it forgets
    /// the space, or drops it for its own erasure. Its `key_set_written`
    /// record goes with the space's other records, so a device that holds
    /// the space again writes its statement there once more (crypto.md,
    /// 2.7 Key sets, "How often").
    pub(crate) fn forget_space(&mut self, space: &EventId) {
        self.written.remove(space);
        self.swept.remove(space);
        self.unopened.remove(space);
        self.verified.retain(|(held, _), _| held != space);
    }

    /// Whether a conflict of this statement is news: the first time only.
    fn first_report(&mut self, statement: &[u8; 32]) -> bool {
        self.reported.insert(*statement)
    }

    /// Checks, once while the device is open, every statement of `device`
    /// that a replica keeps and that was not checked yet, into `valid`:
    /// those a restart left unchecked in memory, which the gap rule runs
    /// again once the pin reaches them (crypto.md, "Key-set pins").
    fn scan(&mut self, state: &State, device: &DeviceId) {
        if !self.scanned.insert(*device) {
            return;
        }
        for (space, id, content) in unchecked_of(self, state, device) {
            let Some(unit) = state
                .replicas
                .get(&space)
                .and_then(|replica| replica.event(id))
            else {
                continue;
            };
            let keys = state.keys().hybrid_keys(unit.kc());
            match self.check(&space, unit, &content, keys.as_ref()) {
                Checked::Waits => {
                    self.waiting.insert(*device, *unit.kc());
                }
                outcome => {
                    self.checked.insert(id);
                    if let Checked::Valid(pin) = outcome {
                        self.valid.entry(*device).or_default().add(pin);
                    }
                }
            }
        }
    }
}

impl Engine {
    /// The pins, read from the store at first need.
    async fn pins<'s>(&self, state: &'s mut State) -> Result<&'s mut BTreeMap<DeviceId, Held>> {
        if state.key_sets.pins.is_none() {
            let mut pins = BTreeMap::new();
            for (item, value) in state.vault.scan_device(Table::KeySet).await? {
                if let (Ok(device), TableValue::KeySet(record)) =
                    (<[u8; 32]>::try_from(item.as_slice()), value)
                {
                    state
                        .key_sets
                        .reported
                        .extend(record.conflicts.iter().map(|conflict| conflict.statement));
                    pins.insert(DeviceId(device), Held::of(record));
                }
            }
            state.key_sets.pins = Some(pins);
        }
        Ok(state.key_sets.pins.get_or_insert_default())
    }

    /// Keeps a conflict with `device`'s pin and reports it, once.
    fn conflict(&self, state: &mut State, device: DeviceId, conflict: PinConflict, at_rest: bool) {
        if let Some(held) = state
            .key_sets
            .pins
            .as_mut()
            .and_then(|pins| pins.get_mut(&device))
        {
            held.note(conflict, at_rest);
        }
        if state.key_sets.first_report(&conflict.statement) {
            self.report_key_set(KeySetNews::Conflict {
                space: conflict.space,
                device,
                seq: conflict.seq,
                statement: conflict.statement,
            });
        }
    }

    /// This device's statement, signed, with its pin and whether the pin
    /// is at rest; `None` once the check of its derivation failed. The
    /// first call takes the statement that [`key_set_ready`] derived, or
    /// derives it if nothing did (crypto.md, 2.7, "Checking the
    /// derivation"). `space` is where it is about to be written, which a
    /// conflict with an earlier pin names.
    ///
    /// [`key_set_ready`]: Self::key_set_ready
    async fn own_key_set(
        &self,
        state: &mut State,
        space: &EventId,
    ) -> Result<Option<(Vec<u8>, Pin, bool)>> {
        match &state.key_sets.own {
            Some(Own::Ready {
                signed,
                pin,
                at_rest,
            }) => return Ok(Some((signed.clone(), *pin, *at_rest))),
            Some(Own::Failed) => return Ok(None),
            None => {}
        }
        let me = self.device_id();
        let held = self.pins(state).await?.get(&me).map(|held| held.pin);
        // A derivation in the background needs no lock, so waiting for it
        // here, with the lock held, cannot deadlock.
        let derived = self
            .own_key_set_cell()
            .clone()
            .get_or_try_init(|| derive_own(self.downgrade(), held))
            .await?
            .clone();
        let (signed, pin) = match derived {
            Derived::Ready { signed, pin } => (signed, pin),
            Derived::Failed => {
                state.key_sets.own = Some(Own::Failed);
                self.report_key_set(KeySetNews::BadDerivation);
                return Ok(None);
            }
        };
        // The device pins its own statement only once a check passed, so a
        // pin of it at rest shows one did.
        let at_rest = held == Some(pin);
        // Another statement of this device ID pinned before is a conflict
        // here too (crypto.md, "Key-set pins").
        if let Some(held) = held
            && key_set::pin_key_set(&pin, Some(&held)) == PinOutcome::Conflict
        {
            let memory_only = state.vault.is_memory_only(&space.0);
            let conflict = PinConflict {
                space: *space,
                seq: pin.seq,
                statement: pin.id,
            };
            self.conflict(state, me, conflict, !memory_only);
        }
        state.key_sets.own = Some(Own::Ready {
            signed: signed.clone(),
            pin,
            at_rest,
        });
        Ok(Some((signed, pin, at_rest)))
    }

    /// Starts deriving this device's statement in the background, as the
    /// device opens, where a tokio runtime runs: by its first write the
    /// derivation, and the check of it unless the device's own pin of the
    /// statement is at rest, is done, and nothing waits for it under the
    /// engine's lock. Elsewhere, as in a browser, [`key_set_ready`] derives
    /// it at the first write.
    ///
    /// [`key_set_ready`]: Self::key_set_ready
    ///
    /// # Errors
    ///
    /// The store's, reading the device's own pin.
    pub(crate) async fn start_key_set(&self) -> Result<()> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            let Ok(runtime) = tokio::runtime::Handle::try_current() else {
                return Ok(());
            };
            let held = {
                let state = self.lock().await;
                match state
                    .vault
                    .get_device_item(Table::KeySet, &self.device_id().0)
                    .await?
                {
                    Some(TableValue::KeySet(record)) => Some(Held::of(record).pin),
                    _ => None,
                }
            };
            let cell = self.own_key_set_cell().clone();
            let engine = self.downgrade();
            drop(runtime.spawn(async move {
                let _ = cell.get_or_try_init(|| derive_own(engine, held)).await;
            }));
        }
        Ok(())
    }

    /// Waits until this device's statement is derived, deriving it here if
    /// nothing has started to, with the engine's lock held only to read
    /// the device's own pin: what a write does before it takes the lock,
    /// so that the derivation holds up no other work.
    pub(crate) async fn key_set_ready(&self) {
        let cell = self.own_key_set_cell().clone();
        if cell.initialized() {
            return;
        }
        let held = {
            let mut state = self.lock().await;
            if state.key_sets.own.is_some() {
                return;
            }
            let me = self.device_id();
            match self.pins(&mut state).await {
                Ok(pins) => pins.get(&me).map(|held| held.pin),
                // The write reports the store's error.
                Err(_) => return,
            }
        };
        let _ = cell
            .get_or_try_init(|| derive_own(self.downgrade(), held))
            .await;
    }

    /// [`lock`](Self::lock), for work that may write a unit: once this
    /// device's statement is derived ([`key_set_ready`]).
    ///
    /// [`key_set_ready`]: Self::key_set_ready
    pub(crate) async fn lock_to_write(&self) -> tokio::sync::MutexGuard<'_, State> {
        self.key_set_ready().await;
        self.lock().await
    }

    /// This device's pin of `device`'s key-set statements, if it holds
    /// one (crypto.md, "Key-set pins"): its own once it has written its
    /// statement, and another device's once it has kept and opened one of
    /// its units that carries a valid statement.
    ///
    /// # Errors
    ///
    /// The store's.
    pub async fn key_set_pin(&self, device: &DeviceId) -> Result<Option<Pin>> {
        let mut state = self.lock().await;
        self.sweep_key_sets(&mut state).await?;
        Ok(self
            .pins(&mut state)
            .await?
            .get(device)
            .map(|held| held.pin))
    }

    /// The valid statements of `device` that contradicted this device's
    /// pin of it (`KeySetConflict`, crypto.md, "Key-set pins"), in the
    /// order found: at most [`MAX_KEY_SET_CONFLICTS`], the first found.
    /// Those found in spaces kept at rest stay at rest with the pin; none
    /// is found again once reported.
    ///
    /// # Errors
    ///
    /// The store's.
    pub async fn key_set_conflicts(&self, device: &DeviceId) -> Result<Vec<PinConflict>> {
        let mut state = self.lock().await;
        self.sweep_key_sets(&mut state).await?;
        Ok(self
            .pins(&mut state)
            .await?
            .get(device)
            .map(|held| {
                held.conflicts
                    .iter()
                    .map(|(conflict, _)| *conflict)
                    .collect()
            })
            .unwrap_or_default())
    }

    /// Checks and pins, in a commit of their own, the held statements of
    /// each space that no commit checked while the device is open.
    async fn sweep_key_sets(&self, state: &mut State) -> Result<()> {
        let spaces: Vec<EventId> = state
            .replicas
            .keys()
            .filter(|space| !state.key_sets.swept.contains(*space))
            .copied()
            .collect();
        let mut puts: Vec<(DeviceId, KeySetRecord)> = Vec::new();
        for space in spaces {
            for (device, record) in self.take_key_sets(state, &space, &BTreeSet::new()).await? {
                puts.retain(|(put, _)| *put != device);
                puts.push((device, record));
            }
        }
        if puts.is_empty() {
            return Ok(());
        }
        let mut batch = crate::at_rest::Batch::default();
        for (device, record) in puts {
            state.vault.put_device(
                &mut batch,
                Table::KeySet,
                &device.0,
                &TableValue::KeySet(record),
            )?;
        }
        state.vault.commit(batch).await
    }

    /// Stops this device writing its statement while it is open, as a
    /// device that knows no key sets: for tests of what such a device
    /// changes.
    #[cfg(test)]
    pub(crate) async fn never_write_key_sets(&self) {
        self.lock().await.key_sets.own = Some(Own::Failed);
    }

    /// Stops this device checking and pinning other devices' statements
    /// while it is open, as a device that knows no key sets keeps them:
    /// for tests of a store that holds statements and no pin of them.
    #[cfg(test)]
    pub(crate) async fn never_pin_key_sets(&self) {
        self.lock().await.key_sets.ignored = true;
    }

    /// The `seq` of the latest statement of this device that a unit it
    /// wrote in `space` carries, 0 if none: its `key_set_written` record,
    /// or, for a space kept in memory only, which has none, the statement
    /// units of its own chain that the replica holds (crypto.md, "How
    /// often").
    async fn written_key_set(&self, state: &mut State, space: &EventId) -> Result<u64> {
        if let Some(seq) = state.key_sets.written.get(space) {
            return Ok(*seq);
        }
        let mut seq = 0;
        if !state.vault.is_memory_only(&space.0) {
            if let Some(TableValue::KeySetWritten(written)) =
                state.vault.get(&space.0, Table::KeySetWritten, &[]).await?
            {
                seq = written;
            }
        } else if let Some(replica) = state.replicas.get(space)
            && let Some(log) = replica.log()
        {
            let me = self.device_id();
            let ids: Vec<EventId> = log.chain_rev(&me).collect();
            for (_, content) in replica.judged_system_units_split(ids, types::KEY_SET).0 {
                if let Ok(decoded) = key_set::decode(&content) {
                    seq = seq.max(Pin::of(&decoded).seq);
                }
            }
        }
        state.key_sets.written.insert(*space, seq);
        Ok(seq)
    }

    /// The unit that carries this device's statement, signed to go just
    /// before its next unit in `space`, in the same commit (crypto.md, 2.7,
    /// "When it is written"), if one is due: unless a unit it wrote there
    /// carries a statement of this `seq` or above ("How often"). The unit
    /// takes `seq`, `prev`, `parents` and `cuts` as the next unit would; that
    /// one follows it.
    ///
    /// # Errors
    ///
    /// The store's, and those of deriving the statement.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn key_set_unit(
        &self,
        state: &mut State,
        space: &EventId,
        key_reference: &[u8],
        key: &frasil_keys::derive::Secret,
        seq: u64,
        prev: Option<EventId>,
        parents: &[EventId],
        cuts: &[EventId],
    ) -> Result<Option<StatementUnit>> {
        let Some(system) = state.replicas.get(space).and_then(Replica::system_stream) else {
            return Ok(None);
        };
        let Some((statement, pin, _)) = self.own_key_set(state, space).await? else {
            return Ok(None);
        };
        if self.written_key_set(state, space).await? >= pin.seq {
            return Ok(None);
        }
        let me = self.device_id();
        let replica = state.replicas.get(space).ok_or(Error::UnknownSpace)?;
        let mut inner = frasil_units::Inner::new(types::KEY_SET, statement);
        inner.refs = Self::unit_refs(state, space, &me);
        let draft = frasil_units::unit::Draft {
            log: *space,
            seq,
            prev,
            parents: parents.to_vec(),
            scheme: Scheme::Ed25519,
            stream: system,
            key_reference: key_reference.to_vec(),
            stream_prev: replica.last_unit_in(&system, &me),
            objects: Vec::new(),
            compacts: None,
            supersedes: Vec::new(),
        };
        let signed = draft
            .write_with_cuts(
                self.signer(),
                key,
                &inner.encode(),
                &self.platform().nonce::<24>()?,
                cuts,
            )
            .signed;
        let id = frasil_events::decode(&signed).map_err(Error::class)?.id();
        // The device pins its own statement when it writes it, keeping the
        // conflicts found before; the commit also puts its `key_set_written`
        // record.
        let memory_only = state.vault.is_memory_only(&space.0);
        let held = self.pins(state).await?.get(&me).cloned();
        let mut held = held.unwrap_or_else(|| Held::new(pin));
        held.pin = pin;
        let mut records = Vec::new();
        if !memory_only && held.stored.as_ref() != Some(&held.record()) {
            records.push((
                Table::KeySet,
                me.0.to_vec(),
                Some(TableValue::KeySet(held.record())),
            ));
        }
        Ok(Some(StatementUnit {
            signed,
            id,
            pin,
            memory_only,
            records,
        }))
    }

    /// After the commit that holds `unit` and the unit that follows it.
    pub(crate) async fn key_set_written(
        &self,
        state: &mut State,
        space: &EventId,
        unit: &StatementUnit,
    ) -> Result<()> {
        let me = self.device_id();
        let pin = unit.pin;
        let memory_only = unit.memory_only;
        let pins = self.pins(state).await?;
        let held = pins.entry(me).or_insert_with(|| Held::new(pin));
        held.pin = pin;
        if !memory_only {
            held.stored = Some(held.record());
            if let Some(Own::Ready { at_rest, .. }) = &mut state.key_sets.own {
                *at_rest = true;
            }
        }
        state.key_sets.valid.entry(me).or_default().add(pin);
        state.key_sets.checked.insert(unit.id);
        state.key_sets.written.insert(*space, pin.seq);
        Ok(())
    }

    /// Checks the statement of each unit of type `frasil:key-set` among
    /// `ids` that the replica keeps and opens, of every one the space holds
    /// that no check has run on at the space's first need, of each the
    /// replica could not open before and opens now, and of each kept
    /// statement of a device whose keys arrived since its statements waited
    /// for them; and pins each valid one, in each device's `seq` order
    /// (crypto.md, 3.11 and 3.12). A unit the replica does not open is no
    /// error. Returns the `key_set` records to put with the commit.
    pub(crate) async fn take_key_sets(
        &self,
        state: &mut State,
        space: &EventId,
        ids: &BTreeSet<EventId>,
    ) -> Result<Vec<(DeviceId, KeySetRecord)>> {
        #[cfg(test)]
        if state.key_sets.ignored {
            return Ok(Vec::new());
        }
        // What the checks know valid includes the pins at rest.
        self.pins(state).await?;
        let mut found: Vec<Found> = Vec::new();
        if let Some(replica) = state.replicas.get(space)
            && let Some(log) = replica.log()
        {
            let key_sets = &mut state.key_sets;
            let first = key_sets.swept.insert(*space);
            let mut candidates: BTreeSet<EventId> = if first {
                log.canonical().into_iter().collect()
            } else {
                ids.iter().copied().collect()
            };
            // Those it could not open, once its keys changed.
            let generation = replica.opening_keys();
            let (unopened, seen) = key_sets.unopened.entry(*space).or_default();
            if *seen != generation {
                candidates.append(unopened);
                *seen = generation;
            }
            candidates.retain(|id| !key_sets.checked.contains(id));
            let (opened, still) = replica.judged_system_units_split(candidates, types::KEY_SET);
            unopened.extend(still);
            for (id, content) in opened {
                if replica.event(id).is_some_and(|unit| kept(replica, unit)) {
                    found.push((*space, id, content));
                }
            }
        }
        // A device whose keys arrived: its kept statements are checked
        // again, and nothing else is looked at for those still waiting.
        let unblocked: Vec<DeviceId> = state
            .key_sets
            .waiting
            .iter()
            .filter(|(_, kc)| state.keys().hybrid_keys(kc).is_some())
            .map(|(device, _)| *device)
            .collect();
        for device in unblocked {
            state.key_sets.waiting.remove(&device);
            found.extend(unchecked_of(&state.key_sets, state, &device));
        }
        if found.is_empty() {
            return Ok(Vec::new());
        }
        in_chain_order(state, &mut found);
        // Each with the space that holds it and its unit's `seq`.
        let mut valid: Vec<(EventId, DeviceId, Pin, u64)> = Vec::new();
        for (held, id, content) in found {
            let Some(unit) = state
                .replicas
                .get(&held)
                .and_then(|replica| replica.event(id))
            else {
                continue;
            };
            let (author, seq, kc) = (*unit.author(), unit.seq(), *unit.kc());
            let keys = state.keys().hybrid_keys(&kc);
            let Some(unit) = state
                .replicas
                .get(&held)
                .and_then(|replica| replica.event(id))
            else {
                continue;
            };
            match state.key_sets.check(&held, unit, &content, keys.as_ref()) {
                Checked::Waits => {
                    state.key_sets.waiting.insert(author, kc);
                }
                outcome => {
                    state.key_sets.checked.insert(id);
                    if let Checked::Valid(pin) = outcome {
                        valid.push((held, author, pin, seq));
                    }
                }
            }
        }
        // In each device's order: by `seq`, and at one `seq` as its chain
        // holds them.
        valid.sort_by_key(|(_, device, pin, seq)| (*device, pin.seq, *seq));
        let mut touched: BTreeSet<DeviceId> = BTreeSet::new();
        for (held, device, pin, _) in valid {
            // Taking `state.key_sets` out lets the scan read the replicas.
            let mut key_sets = std::mem::take(&mut state.key_sets);
            key_sets.scan(state, &device);
            state.key_sets = key_sets;
            state.key_sets.valid.entry(device).or_default().add(pin);
            let at_rest = !state.vault.is_memory_only(&held.0);
            let before = self.pins(state).await?.get(&device).map(|held| held.pin);
            let none = BTreeMap::new();
            let kept = state
                .key_sets
                .valid
                .get(&device)
                .map_or(&none, |kept| &kept.by_seq);
            let (after, runs) = key_set::offer(&pin, before, kept);
            if let Some(after) = after {
                self.pins(state)
                    .await?
                    .entry(device)
                    .and_modify(|held| held.pin = after)
                    .or_insert_with(|| Held::new(after));
            }
            for (statement, outcome) in runs {
                if outcome == PinOutcome::Conflict {
                    let conflict = PinConflict {
                        space: held,
                        seq: statement.seq,
                        statement: statement.id,
                    };
                    self.conflict(state, device, conflict, at_rest);
                }
            }
            if at_rest {
                touched.insert(device);
            }
        }
        let mut puts = Vec::new();
        if let Some(pins) = state.key_sets.pins.as_mut() {
            for device in touched {
                if let Some(record) = pins.get_mut(&device).and_then(Held::due) {
                    puts.push((device, record));
                }
            }
        }
        Ok(puts)
    }

    /// After the device forgot a log: deletes, in a commit of its own,
    /// each pin of a device that no log it holds keeps an event of or a
    /// record naming (at-rest.md, "Tables", `key_set`).
    ///
    /// # Errors
    ///
    /// The store's.
    pub(crate) async fn prune_key_sets(&self, state: &mut State) -> Result<()> {
        let me = self.device_id();
        let pinned: Vec<DeviceId> = self.pins(state).await?.keys().copied().collect();
        let gone: Vec<DeviceId> = pinned
            .into_iter()
            .filter(|device| {
                *device != me
                    && state.keys().device_keys(device).is_none()
                    && !state.replicas.values().any(|replica| {
                        replica.names_author(device)
                            || replica
                                .log()
                                .is_some_and(|log| log.latest(device).is_some())
                    })
            })
            .collect();
        if gone.is_empty() {
            return Ok(());
        }
        let mut batch = crate::at_rest::Batch::default();
        for device in &gone {
            state
                .vault
                .delete_device(&mut batch, Table::KeySet, &device.0);
        }
        state.vault.commit(batch).await?;
        if let Some(pins) = state.key_sets.pins.as_mut() {
            for device in &gone {
                pins.remove(device);
                state.key_sets.valid.remove(device);
                state.key_sets.waiting.remove(device);
            }
        }
        Ok(())
    }
}

/// Derives this device's statement, with the engine held only while it
/// signs: its continuity key from its identity seed, the statement, and,
/// unless `held`, its own pin at rest, is that statement's pin, the check
/// of the derivation (crypto.md, 2.7, "Checking the derivation").
///
/// # Errors
///
/// [`Error::NotAllowed`] once the device is dropped; those of checking the
/// statement it signed.
async fn derive_own(engine: WeakEngine, held: Option<Pin>) -> Result<Derived> {
    let gone = || Error::NotAllowed("the device is closed");
    let seed = {
        let engine = engine.upgrade().ok_or_else(gone)?;
        zeroize::Zeroizing::new(engine.keys().identity_seed_bytes())
    };
    let key = off_the_worker(move || ContinuityKey::from_identity_seed(&seed)).await;
    let (signed, pin) = {
        let engine = engine.upgrade().ok_or_else(gone)?;
        let me = engine.device_id();
        let statement = Statement::of_device(engine.signer(), key.public());
        let signed = key_set::sign(engine.signer(), &statement.encode());
        let (_, pin) = key_set::check_key_set(
            &Carrier {
                content: &signed,
                author: &me,
                ed: engine.signer().identity_key(),
                kc: engine.signer().kc(),
            },
            Some(engine.signer().keys()),
        )
        .map_err(Error::class)?;
        (signed, pin)
    };
    if held != Some(pin)
        && off_the_worker(move || key.check_derivation())
            .await
            .is_err()
    {
        return Ok(Derived::Failed);
    }
    Ok(Derived::Ready { signed, pin })
}

/// Whether the replica keeps `event`: it is not dropped as a stranger's,
/// and, pending, its author is named (roster.md, "Strangers' events").
pub(crate) fn kept(replica: &Replica, event: &Event) -> bool {
    let id = event.id();
    let dropped = frasil_space::RosterClass::from(ErrorClass::Dropped);
    let is_dropped = replica
        .status(&id)
        .is_some_and(|status| status.class() == Some(dropped));
    !is_dropped && (!replica.is_pending(&id) || replica.names_author(event.author()))
}

#[cfg(test)]
#[path = "key_sets_tests.rs"]
mod tests;
