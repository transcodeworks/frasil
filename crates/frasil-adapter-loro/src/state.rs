//! A Loro stream's state: the main document, the suggestion layer, and
//! what steps 6 and 7 of the checks read (adapter-loro.md, sections 3.2 to
//! 3.5).
//!
//! **Derived, not accumulated.** The main document is always the base
//! snapshot's `main` with the blobs of the stream's accepted edits and
//! accepted suggestions imported. Loro's import is order-independent and
//! idempotent, so the state does not depend on the order in which units
//! arrive. When a unit already imported is found refused, as when an
//! earlier unit of the same peer arrives that overlaps it, the document is
//! built again without it (section 3.3, "Merge and rebuild").
//!
//! **Derived for what changed.** A unit handed over changes the verdicts
//! of step 6 only for itself and, where it is newly counted, for the units
//! of its peer after it in canonical order; unless it adds a `resubmits`,
//! which can change the verdict of any unit whose chain reaches it. It
//! changes what the main document holds only for the units whose verdict
//! or standing changed. A refresh derives those, and everything for a
//! new `resubmits`. It relies on a unit being handed over at one
//! place with one content each time, as a stream hands it. The result is
//! the one a derivation from every unit gives: a debug build compares the
//! two at every refresh in this crate's tests and wherever the `oracle`
//! feature is on.
//!
//! **Canonical order among one peer's units.** Step 6 compares a unit with
//! the units of its peer earlier in canonical order (events.md, by height,
//! then event ID), which the context's height gives.
//!
//! **Re-submissions.** Step 6 does not count the units a unit re-submits
//! (units.md, 3.11 "Re-submission"): the unit its `resubmits` names, the one
//! that unit's `resubmits` names, and so on, each only where its content is
//! byte for byte the re-submission's. The state keeps each placed unit's
//! `resubmits` and a digest of each counted unit's content for that.

use crate::LoroClass;
use crate::checks::{Change, Written, check_overlap, counted_span};
use crate::guard::{self, Import};
use crate::meta::{BlobMeta, Counter, OpId, Span};
use crate::peer::PeerId;
use crate::snapshot::{LayerRow, SnapshotState};
use frasil_adapter::{Author, Context, EventId};
use frasil_base::collect::CollectMap;
use frasil_base::errors::ErrorClass;
use frasil_crypto::primitives::sha256;
use loro::{EncodedBlobMode, ExportMode, LoroDoc, VersionVector};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

/// A unit's place in canonical order: its height, then its event ID.
type Place = (u64, EventId);

/// The SHA-256 digest of a unit's content: what step 6 compares a
/// re-submission's content with.
type Digest = [u8; 32];

/// A unit step 6 counts: its ID, its span, and its content's digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Counted {
    unit: EventId,
    span: Span,
    content: Digest,
}

/// One suggestion of the layer: its author and its operations.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Suggestion {
    /// The suggestion's author.
    pub author: Author,
    /// Its operations: its incarnation is its own `seq`.
    pub written: Written,
}

/// Where a suggestion stands (adapter-loro.md, section 3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Standing {
    /// No applied accept or dismiss names it.
    Open,
    /// Only dismisses name it.
    Dismissed,
    /// An accept names it: it is part of the main document.
    Accepted,
}

/// An applied accept or dismiss.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Closer {
    accept: bool,
    targets: Vec<EventId>,
}

/// What the base snapshot holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Base {
    /// Key 2, as loaded.
    main: Option<Vec<u8>>,
    /// Whether `main` is a shallow snapshot.
    history_free: bool,
    /// The counters the base snapshot holds per peer.
    counters: BTreeMap<PeerId, Counter>,
    /// Keys 3 and 4: the suggestions it holds.
    layer: BTreeMap<EventId, Suggestion>,
    /// Key 4: those dismissed.
    dismissed: BTreeSet<EventId>,
}

/// What [`State::refresh`] derives from the units.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Derived {
    /// Applied edits and suggestions refused at step 6.
    overlapped: BTreeSet<EventId>,
    /// Accepts and dismisses whose targets are all held.
    effective: BTreeSet<EventId>,
    /// Suggestions named by an effective accept.
    accepted: BTreeSet<EventId>,
    /// Suggestions named by an effective dismiss or in the base's key 4.
    dismissed: BTreeSet<EventId>,
}

/// What a refresh derives anew.
#[derive(Debug, Clone, Copy)]
enum Scope {
    /// Everything, from every unit.
    Whole,
    /// What one unit handed over changed: its own verdict at step 6, and,
    /// where it was counted for step 6 at a place it was not counted at
    /// before, the verdicts of the units of that peer from that place on.
    /// Every other verdict of step 6 stands: a unit's reads only the units
    /// of its own peer before it in canonical order, the units it
    /// re-submits, and the base's counter for its peer.
    Unit {
        id: EventId,
        counted: Option<(PeerId, Place)>,
    },
}

#[cfg(test)]
thread_local! {
    /// How many units' step 6 verdicts refreshes derived on this thread.
    static JUDGED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Generations of main documents, one per document built: a state built
/// again has a new one, so a holder of a reference to its document knows
/// to take the replacement.
static GENERATIONS: AtomicU64 = AtomicU64::new(1);

fn next_generation() -> u64 {
    GENERATIONS.fetch_add(1, Ordering::Relaxed)
}

/// An accepted edit whose operations wait on a refused unit's
/// ([`State::waiting_edits`]).
#[derive(Debug, Clone)]
pub struct WaitingEdit<'a> {
    /// The edit's unit.
    pub id: EventId,
    /// Its operations.
    pub written: &'a Written,
    /// The refused units it waits on, directly or through other waiting
    /// units: its operations are placed only once all of theirs are.
    pub rests_on: BTreeSet<EventId>,
}

/// A Loro stream's state.
pub struct State {
    doc: LoroDoc,
    /// The main document's generation: new with each document built.
    generation: u64,
    base: Base,
    /// Every unit handed over: what step 7 holds as a unit.
    placed: BTreeSet<EventId>,
    /// The units held through the base snapshot's cover and not handed
    /// over: step 7 holds them, and the state holds none of their content
    /// but what the base's `main` and its keys 3 and 4 carry.
    covered: BTreeSet<EventId>,
    /// The base is a history-free export, which keeps no suggestion, or
    /// may stand on one ([`loaded_from_export`](Self::loaded_from_export)).
    export: bool,
    /// What step 6 counts: the span of every placed unit whose content
    /// passes steps 1 and 3 to 5, by peer and place.
    ledger: BTreeMap<PeerId, BTreeMap<Place, Counted>>,
    /// The `resubmits` of each placed unit that has one.
    resubmits: BTreeMap<EventId, EventId>,
    /// Applied edits, with their places.
    edits: BTreeMap<EventId, (Place, Written)>,
    /// Applied suggestions, with their places and authors.
    suggestions: BTreeMap<EventId, (Place, Suggestion)>,
    /// Applied accepts and dismisses.
    closers: BTreeMap<EventId, Closer>,
    /// The blobs imported into `doc`, by unit ID.
    imported: BTreeSet<EventId>,
    /// Blobs the pinned Loro would not import into `doc`.
    unimportable: BTreeSet<EventId>,
    /// Blobs whose import the pinned Loro panicked in, into the main
    /// document or a preview: never imported again, into any document
    /// built, since each such import leaves a document that cannot be
    /// dropped ([`guard::discard`]).
    panicked: Mutex<BTreeSet<EventId>>,
    derived: Derived,
    /// Whether a unit was taken that no refresh has read since: the next
    /// refresh derives everything.
    stale: bool,
    /// Whether every refresh derives everything from every unit, as
    /// [`State::refresh_from_every_unit`] does: what a test compares the
    /// state with.
    #[cfg(test)]
    from_every_unit: bool,
}

impl fmt::Debug for State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("State")
            .field("oplog_vv", &self.doc.oplog_vv())
            .field("value", &self.doc.get_deep_value())
            .field("open", &self.open())
            .field("dismissed", &self.dismissed())
            .finish_non_exhaustive()
    }
}

impl Default for State {
    fn default() -> Self {
        Self::new()
    }
}

/// An empty document. Its own peer ID is never used: a replica never
/// commits to the main document.
/// Asks `doc` for the state of each container that `keys`, the container
/// IDs of a snapshot's state store, name: Loro decodes a container's tables
/// the first time its state is asked for, and panics on tables that do not
/// decode. A key that names no container Loro knows is left alone.
fn decode_states(doc: &LoroDoc, keys: &[Vec<u8>]) {
    use loro::{Container, ContainerID};
    for key in keys {
        let Ok(id) = ContainerID::try_from_bytes(key) else {
            continue;
        };
        match doc.get_container(id) {
            Some(Container::Text(text)) => {
                let _ = text.get_richtext_value();
            }
            Some(Container::List(list)) => {
                let _ = list.get_id_at(0);
            }
            Some(Container::MovableList(list)) => {
                let _ = list.get_creator_at(0);
            }
            Some(Container::Map(map)) => {
                let _ = map.get_last_editor("");
            }
            Some(Container::Tree(tree)) => {
                let _ = tree.nodes();
            }
            _ => {}
        }
    }
}

fn empty_doc() -> LoroDoc {
    LoroDoc::new()
}

impl State {
    /// A stream's state before any unit, over no base.
    pub fn new() -> Self {
        Self::over(Base::default(), empty_doc())
    }

    fn over(base: Base, doc: LoroDoc) -> Self {
        Self {
            doc,
            generation: next_generation(),
            base,
            placed: BTreeSet::new(),
            covered: BTreeSet::new(),
            export: false,
            ledger: BTreeMap::new(),
            resubmits: BTreeMap::new(),
            edits: BTreeMap::new(),
            suggestions: BTreeMap::new(),
            closers: BTreeMap::new(),
            imported: BTreeSet::new(),
            unimportable: BTreeSet::new(),
            panicked: Mutex::new(BTreeSet::new()),
            derived: Derived::default(),
            stale: false,
            #[cfg(test)]
            from_every_unit: false,
        }
    }

    /// `load(snapshot state) → state` (adapter-loro.md, section 3.3,
    /// "Rebuild"): an empty document with the state's `main` imported, and
    /// the suggestion layer restored from keys 3 and 4. A state that does
    /// not decode, that the checks of section 3.5, "Loading a state",
    /// refuse ([`snapshot::check`](crate::snapshot::check)), or whose
    /// `main` or suggestion blobs the pinned Loro does not read, is
    /// `Malformed`; so is one on which Loro panics, where panics unwind.
    ///
    /// Loro reads a container's state lazily: its value when the container
    /// is first read, its tables when it is first changed or its state
    /// first asked for. Every container's value, and the state of every
    /// container the state store holds, are read here, inside the catch, so
    /// that a value or a state Loro panics on refuses the state rather than
    /// panicking in a later read or edit (adapter-loro.md, 3.5, "Loading a
    /// state").
    pub fn load(bytes: &[u8]) -> Result<Self, ErrorClass> {
        let framed = crate::snapshot::check(bytes)?;
        let meta = guard::caught(|| LoroDoc::decode_import_blob_meta(&framed.main, true))
            .and_then(Result::ok)
            .ok_or(ErrorClass::Malformed)?;
        let history_free = match meta.mode {
            EncodedBlobMode::Snapshot => false,
            EncodedBlobMode::ShallowSnapshot => true,
            _ => return Err(ErrorClass::Malformed),
        };
        let doc = empty_doc();
        match guard::import(&doc, &framed.main) {
            Import::Imported => {}
            Import::Refused => return Err(ErrorClass::Malformed),
            Import::Panicked => {
                guard::discard(doc);
                return Err(ErrorClass::Malformed);
            }
        }
        let containers = crate::screen::state_containers(&framed.main);
        let read = containers.is_some_and(|containers| {
            guard::caught(|| {
                doc.get_deep_value();
                decode_states(&doc, &containers);
            })
            .is_some()
        });
        if !read {
            guard::discard(doc);
            return Err(ErrorClass::Malformed);
        }
        let mut counters: BTreeMap<PeerId, Counter> = doc
            .oplog_vv()
            .iter()
            .map(|(peer, counter)| (*peer, *counter))
            .collect_map();
        let mut layer = BTreeMap::new();
        let mut dismissed = BTreeSet::new();
        for (row, is_dismissed) in framed
            .suggestions
            .iter()
            .map(|row| (row, false))
            .chain(framed.dismissed.iter().map(|row| (row, true)))
        {
            let suggestion = suggestion_of(row)?;
            let peer = suggestion.written.peer;
            let end = suggestion.written.span.end;
            let counter = counters.entry(peer).or_default();
            *counter = (*counter).max(end);
            if is_dismissed {
                dismissed.insert(row.unit);
            }
            layer.insert(row.unit, suggestion);
        }
        let base = Base {
            main: Some(framed.main),
            history_free,
            counters,
            layer,
            dismissed,
        };
        let mut state = Self::over(base, doc);
        state.refresh(Scope::Whole);
        Ok(state)
    }

    /// The main document. An application reads it, and commits to it only
    /// through a lent reference, under an incarnation of its own whose
    /// operations a unit then carries (`committed_end`). Reading a root
    /// container that the document does not hold adds it, empty, to the
    /// document's value; compaction and [`matches`](Self::matches) do not
    /// see it.
    pub fn doc(&self) -> &LoroDoc {
        &self.doc
    }

    /// The main document's generation: it changes whenever the main
    /// document is built again (section 3.3, "Rebuild"), so a holder of a
    /// reference to it (`LoroDoc::clone`) knows to take the new one.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// The counter up to which the stream's units hold `peer`'s
    /// operations: the end of its highest span counted at step 6, whatever
    /// the unit's verdict, or the counter the base snapshot holds for it,
    /// whichever is higher. Operations of the peer in the main document
    /// beyond it are a lent document's, not yet written as a unit; a unit
    /// written below it is never written again under the peer (step 6).
    pub fn committed_end(&self, peer: PeerId) -> Counter {
        let base = self.base.counters.get(&peer).copied().unwrap_or(0);
        let units = self
            .ledger
            .get(&peer)
            .and_then(|units| units.values().map(|counted| counted.span.end).max())
            .unwrap_or(0);
        base.max(units)
    }

    /// The counter up to which the stream's accepted edits hold `peer`'s
    /// operations: as [`committed_end`](Self::committed_end), over the
    /// edits applied to the main document alone. Below
    /// [`committed_end`](Self::committed_end) once a unit of the peer was
    /// refused or withdrawn: its operations are no longer in the document,
    /// and the incarnation is not continued.
    pub fn applied_end(&self, peer: PeerId) -> Counter {
        let base = self.base.counters.get(&peer).copied().unwrap_or(0);
        let edits = self
            .edits
            .iter()
            .filter(|(id, _)| !self.derived.overlapped.contains(*id))
            .map(|(_, (_, written))| written)
            .filter(|written| written.peer == peer)
            .map(|written| written.span.end)
            .max()
            .unwrap_or(0);
        base.max(edits)
    }

    /// Whether the base's `main` is a shallow snapshot: a history-free
    /// export, or a compaction over one. Units concurrent with its cut
    /// cannot be imported over it ([`unimportable`](Self::unimportable)).
    pub fn is_history_free(&self) -> bool {
        self.base.history_free
    }

    /// The accepted units whose operations the pinned Loro does not import
    /// over the history-free base the state stands on: a concurrent branch
    /// wrote them before the export's cut, on history it dropped (units.md,
    /// 3.17 The adapter interface, item 5); the accepts that name a
    /// suggestion the export dropped ([`short_accepts`](Self::short_accepts));
    /// and the imported units whose operations wait inside Loro on theirs,
    /// directly or through another such unit. None of them shows until the
    /// stream loads a fresh export (units.md, 3.8 Rebuilds, "A document
    /// behind its base"). A blob Loro panicked in is not one: no export
    /// brings it in. Empty over a base with history.
    pub fn behind_base(&self) -> BTreeSet<EventId> {
        if !self.base.history_free {
            return BTreeSet::new();
        }
        let short = self.short_accepts();
        let mut behind: BTreeSet<EventId> = {
            let panicked = self.panicked.lock().unwrap_or_else(PoisonError::into_inner);
            self.unimportable
                .iter()
                .filter(|id| !panicked.contains(*id))
                .chain(&short)
                .copied()
                .collect()
        };
        if behind.is_empty() {
            return behind;
        }
        let vv = self.doc.oplog_vv();
        let pending: Vec<(EventId, &Written)> = self
            .imported
            .iter()
            .filter_map(|id| {
                let written = self.written(id)?;
                (!self.complete(&vv, written)).then_some((*id, written))
            })
            .collect();
        loop {
            let before = behind.len();
            for (id, written) in &pending {
                if behind.contains(id) {
                    continue;
                }
                // An operation no unit handed over holds is a dropped
                // suggestion's, where an accept names one.
                let behind_holds = |op: &OpId| {
                    let mut holders = self
                        .ledger
                        .get(&op.peer)
                        .into_iter()
                        .flat_map(BTreeMap::values)
                        .filter(|counted| counted.span.contains(op.counter))
                        .peekable();
                    if holders.peek().is_none() {
                        return !short.is_empty();
                    }
                    holders.any(|counted| behind.contains(&counted.unit))
                };
                let mut deps = written.deps.clone();
                if written.span.start > 0 {
                    deps.push(OpId::new(written.peer, written.span.start - 1));
                }
                if deps.iter().any(|op| {
                    vv.get(&op.peer).copied().unwrap_or(0) <= op.counter && behind_holds(op)
                }) {
                    behind.insert(*id);
                }
            }
            if behind.len() == before {
                return behind;
            }
        }
    }

    /// Whether this state, built over a fresh export, takes the place of
    /// `earlier`: it holds every operation the main document of `earlier`
    /// holds, and every operation of at least one unit of `earlier`'s
    /// [`behind_base`](Self::behind_base); each other unit of that set is
    /// behind this state's base too, so that none is counted as held
    /// without its operations. It loses nothing `earlier` shows, and brings
    /// in content it could not take. An accept of that set carries no
    /// operations of its own: this state settles it when its base's cover
    /// holds the accept. Either the base includes it, and its `main` holds
    /// what the accept brought in, or the base excludes it and it is handed
    /// over again: it waited where the base was exported too, so the
    /// export left nothing of it out ([`short_accepts`](Self::short_accepts)).
    ///
    /// With `again`, for an export taken before and taken again at open,
    /// where `earlier` is the state rebuilt without it: a unit `earlier`
    /// imported whose operations this state does not hold may be behind
    /// this state's base instead, as it was while the export was in use;
    /// the operations of `earlier`'s own base are all held.
    pub fn holds_all_of(&self, earlier: &State, again: bool) -> bool {
        let vv = self.doc.oplog_vv();
        let holds = |peer: &PeerId, end: Counter| vv.get(peer).copied().unwrap_or(0) >= end;
        let behind = self.behind_base();
        let brought = |id: &EventId| {
            if earlier.closers.contains_key(id) {
                return self.covered.contains(id);
            }
            earlier
                .written(id)
                .is_some_and(|written| holds(&written.peer, written.span.end))
        };
        let behind_before = earlier.behind_base();
        let kept = if again {
            let before = earlier.doc.oplog_vv();
            earlier
                .base
                .counters
                .iter()
                .all(|(peer, end)| holds(peer, *end))
                && earlier.imported.iter().all(|id| {
                    earlier
                        .written(id)
                        .is_none_or(|written| !earlier.complete(&before, written))
                        || brought(id)
                        || behind.contains(id)
                })
        } else {
            earlier
                .doc
                .oplog_vv()
                .iter()
                .all(|(peer, end)| holds(peer, *end))
        };
        kept && behind_before
            .iter()
            .all(|id| brought(id) || behind.contains(id))
            && behind_before.iter().any(brought)
    }

    /// The counters the base snapshot holds per peer: those of its `main`
    /// and of the suggestions it holds.
    pub fn base_counters(&self) -> &BTreeMap<PeerId, Counter> {
        &self.base.counters
    }

    /// Every suggestion of the layer, from units and from the base, with
    /// where it stands.
    pub fn layer(&self) -> BTreeMap<EventId, (&Suggestion, Standing)> {
        self.layer_suggestions()
            .into_iter()
            .map(|(id, suggestion)| (id, (suggestion, self.standing(&id))))
            .collect_map()
    }

    /// The open suggestions, ascending.
    pub fn open(&self) -> Vec<EventId> {
        self.with_standing(Standing::Open)
    }

    /// The dismissed suggestions, ascending.
    pub fn dismissed(&self) -> Vec<EventId> {
        self.with_standing(Standing::Dismissed)
    }

    /// The accepted suggestions, ascending.
    pub fn accepted(&self) -> Vec<EventId> {
        self.with_standing(Standing::Accepted)
    }

    fn with_standing(&self, standing: Standing) -> Vec<EventId> {
        self.layer()
            .into_iter()
            .filter(|(_, (_, found))| *found == standing)
            .map(|(id, _)| id)
            .collect()
    }

    /// The main document forked, with a suggestion of the layer imported:
    /// how an application shows it (section 3.4).
    pub fn preview(&self, suggestion: &EventId) -> Option<LoroDoc> {
        let id = suggestion;
        let suggestion = self.layer_suggestions().remove(id)?;
        let mut panicked = self.panicked.lock().unwrap_or_else(PoisonError::into_inner);
        if panicked.contains(id) {
            return None;
        }
        let fork = self.doc.fork();
        match guard::import(&fork, &suggestion.written.blob) {
            Import::Imported => Some(fork),
            Import::Refused => None,
            Import::Panicked => {
                panicked.insert(*id);
                guard::discard(fork);
                None
            }
        }
    }

    /// Whether two states match as section 3.5, "Checking a snapshot",
    /// compares them: both main documents have the same version vector and
    /// value, and both layers hold the same suggestions.
    ///
    /// Each side's document is compared as its units built it: reading a
    /// root container of [`doc`](Self::doc) adds it, empty, to the
    /// document's value.
    pub fn matches(&self, other: &State) -> bool {
        let (mine, theirs) = (self.built(), other.built());
        mine.oplog_vv() == theirs.oplog_vv()
            && mine.get_deep_value() == theirs.get_deep_value()
            && self.open() == other.open()
            && self.dismissed() == other.dismissed()
    }

    /// The main document as the base and the accepted units build it, in a
    /// new document: what compaction exports, whatever an application read
    /// of [`doc`](Self::doc).
    fn built(&self) -> LoroDoc {
        // Each of these imported into the main document already.
        let doc = empty_doc();
        if let Some(main) = &self.base.main {
            let _ = doc.import(main);
        }
        for id in &self.imported {
            if let Some(written) = self.written(id) {
                let _ = doc.import(&written.blob);
            }
        }
        doc
    }

    /// The operations of an applied edit or a suggestion of the layer.
    fn written(&self, id: &EventId) -> Option<&Written> {
        match (self.edits.get(id), self.suggestions.get(id)) {
            (Some((_, written)), _) => Some(written),
            (_, Some((_, suggestion))) => Some(&suggestion.written),
            _ => self
                .base
                .layer
                .get(id)
                .map(|suggestion| &suggestion.written),
        }
    }

    /// Applied edits and suggestions refused at step 6 (`LoroOverlap`),
    /// ascending. A unit applied before an earlier overlapping unit
    /// arrived is listed here once it does, and its operations are gone
    /// from the main document.
    pub fn refused(&self) -> Vec<(EventId, LoroClass)> {
        self.derived
            .overlapped
            .iter()
            .map(|id| (*id, LoroClass::LoroOverlap))
            .collect()
    }

    /// Accepted blobs the pinned Loro does not import into the main
    /// document, such as operations concurrent with a history-free base:
    /// the replica asks for a fresh export (units.md, section 3.8). A blob
    /// whose import Loro panicked in stays here whenever the document is
    /// built again, and is not imported again.
    pub fn unimportable(&self) -> &BTreeSet<EventId> {
        &self.unimportable
    }

    /// Marks units the replica holds besides those handed over, such as
    /// the units of the base snapshot's cover, as held for step 7. A
    /// suggestion accepted inside the cover is in neither key 3 nor key 4
    /// of the snapshot state, so an accept or dismiss after the cover that
    /// names it is held only through this.
    ///
    /// Over a history-free export that is not enough for an accept: the
    /// export kept no suggestion, so one that was open or dismissed at its
    /// cut is nowhere in the state ([`short_accepts`](Self::short_accepts)).
    pub fn hold(&mut self, units: impl IntoIterator<Item = EventId>) {
        let before = self.covered.len();
        self.covered.extend(units);
        if self.covered.len() != before {
            self.refresh(Scope::Whole);
        }
    }

    /// Marks the state as loaded from a history-free export, the state of a
    /// space snapshot's stream entry, or from a compaction that may stand
    /// on one, as any that a replica that started from a space snapshot
    /// loads (adapter-loro.md, 3.5 Compaction and history-free export,
    /// "Behind its base"). It changes nothing over a base with history.
    pub fn loaded_from_export(&mut self) {
        if !self.export {
            self.export = true;
            self.refresh(Scope::Whole);
        }
    }

    /// The accepts that name a suggestion the history-free export the
    /// state stands on dropped (adapter-loro.md, 3.5 Compaction and
    /// history-free export, "Behind its base"): one of their targets was
    /// neither handed over as a unit nor is in the export's key 3 or 4.
    /// The state cannot tell a suggestion accepted before the export's
    /// cut, whose operations its `main` holds, from one open or dismissed
    /// there, which it left out, so the accept is not applied: the stream
    /// is behind its base until it stands on an export whose cover holds
    /// the accept. An accept that the export's cover holds and that is
    /// handed over all the same, as one the export excludes, is not one:
    /// it waited where the export was made, where its target was not held
    /// either, so the export left nothing of it out, and it waits at step
    /// 7 as there. Empty over a compaction at a replica that did not start
    /// from a space snapshot, which uses one only once it matches, and
    /// over a base with history.
    pub fn short_accepts(&self) -> BTreeSet<EventId> {
        self.closers
            .iter()
            .filter(|(id, closer)| self.short(id, closer))
            .map(|(id, _)| *id)
            .collect()
    }

    fn short(&self, id: &EventId, closer: &Closer) -> bool {
        self.base.history_free
            && self.export
            && closer.accept
            && !self.covered.contains(id)
            && closer.targets.iter().any(|target| {
                !self.placed.contains(target) && !self.base.layer.contains_key(target)
            })
    }

    /// Counts a placed unit for steps 6 and 7, whatever its verdict.
    pub(crate) fn count(&mut self, context: &Context, content: &[u8]) {
        let id = context.event_id;
        let mut changed = self.placed.insert(id);
        let linked = self.link(context);
        let mut counted = None;
        if let Some((peer, span)) = counted_span(content, context) {
            let place = context.canonical();
            if self.record(peer, place, span, sha256(&[content])) {
                counted = Some((peer, place));
            }
        }
        changed |= linked || counted.is_some();
        if changed {
            // A new `resubmits` changes what any unit that reaches it
            // through its own counts at step 6.
            self.refresh(if linked {
                Scope::Whole
            } else {
                Scope::Unit { id, counted }
            });
        }
    }

    /// Records a counted unit's span and content digest; the first record
    /// of a unit stands.
    fn record(&mut self, peer: PeerId, place: Place, span: Span, content: Digest) -> bool {
        let units = self.ledger.entry(peer).or_default();
        if units.contains_key(&place) {
            return false;
        }
        let unit = place.1;
        units.insert(
            place,
            Counted {
                unit,
                span,
                content,
            },
        );
        true
    }

    /// Records a unit's `resubmits`, if it has one.
    fn link(&mut self, context: &Context) -> bool {
        match context.resubmits {
            Some(named) => self
                .resubmits
                .insert(context.event_id, named)
                .is_none_or(|before| before != named),
            None => false,
        }
    }

    /// Applies an accepted unit's change: section 3.3, "Apply", with steps
    /// 6 and 7 of the checks.
    pub(crate) fn apply(&mut self, context: &Context, change: &Change) -> Outcome {
        let id = context.event_id;
        let place = context.canonical();
        let placed = self.placed.insert(id);
        let linked = self.link(context);
        let mut counted = None;
        match change {
            Change::Snapshot => {
                // Read by the next refresh.
                self.stale |= placed || linked;
                return Outcome::Applied;
            }
            Change::Edit(written) => {
                if self.record(written.peer, place, written.span, digest(change)) {
                    counted = Some((written.peer, place));
                }
                self.edits.insert(id, (place, written.clone()));
            }
            Change::Suggestion(written) => {
                if self.record(written.peer, place, written.span, digest(change)) {
                    counted = Some((written.peer, place));
                }
                let suggestion = Suggestion {
                    author: context.author,
                    written: written.clone(),
                };
                self.suggestions.insert(id, (place, suggestion));
            }
            Change::Accept(targets) | Change::Dismiss(targets) => {
                let closer = Closer {
                    accept: matches!(change, Change::Accept(_)),
                    targets: targets.clone(),
                };
                self.closers.insert(id, closer);
            }
        }
        self.refresh(if linked {
            Scope::Whole
        } else {
            Scope::Unit { id, counted }
        });
        if self.derived.overlapped.contains(&id) {
            Outcome::Refused(LoroClass::LoroOverlap)
        } else if self.closers.contains_key(&id) && !self.derived.effective.contains(&id) {
            Outcome::Waiting(LoroClass::TargetNotHeld)
        } else {
            Outcome::Applied
        }
    }

    /// Step 6 on an applied unit: the units of its peer earlier in
    /// canonical order count, but those it re-submits.
    fn overlapped(&self, place: Place, written: &Written) -> bool {
        let units = self.ledger.get(&written.peer);
        let resubmitted = units
            .map(|units| self.resubmitted(place, units))
            .unwrap_or_default();
        let earlier = units
            .into_iter()
            .flat_map(|units| units.range(..place))
            .filter(|(_, counted)| !resubmitted.contains(&counted.unit))
            .map(|(_, counted)| (written.peer, counted.span));
        check_overlap(written.peer, written.span, earlier, &self.base.counters).is_err()
    }

    /// The units the unit at `place` re-submits whose content is byte for
    /// byte its own (units.md, 3.11 "Re-submission"), among `units`, the
    /// counted units of its peer: the unit its `resubmits` names, the one
    /// that unit's names, and so on. Units of the same content advance the
    /// same peer, so no other peer's need be looked at. The chain is
    /// followed at most once around, so a cycle of names ends.
    fn resubmitted(&self, place: Place, units: &BTreeMap<Place, Counted>) -> BTreeSet<EventId> {
        let mut found = BTreeSet::new();
        let Some(own) = units.get(&place) else {
            return found;
        };
        let mut next = self.resubmits.get(&own.unit);
        if next.is_none() {
            return found;
        }
        let by_unit: BTreeMap<EventId, &Counted> = units
            .values()
            .map(|counted| (counted.unit, counted))
            .collect_map();
        let mut seen = BTreeSet::from([own.unit]);
        while let Some(named) = next {
            if !seen.insert(*named) {
                break;
            }
            if by_unit
                .get(named)
                .is_some_and(|counted| counted.content == own.content)
            {
                found.insert(*named);
            }
            next = self.resubmits.get(named);
        }
        found
    }

    /// Step 7 on a target: held as a unit, as a unit of the base's cover,
    /// or in the base's key 3 or 4.
    fn held_target(&self, target: &EventId) -> bool {
        self.placed.contains(target)
            || self.covered.contains(target)
            || self.base.layer.contains_key(target)
    }

    /// The layer's suggestions: applied suggestions not refused at step 6,
    /// and the base's.
    fn layer_suggestions(&self) -> BTreeMap<EventId, &Suggestion> {
        let units = self
            .suggestions
            .iter()
            .filter(|(id, _)| !self.derived.overlapped.contains(*id))
            .map(|(id, (_, suggestion))| (*id, suggestion));
        let base = self.base.layer.iter().map(|(id, s)| (*id, s));
        base.chain(units).collect_map()
    }

    /// Accept wins over dismiss, whatever the order (section 3.4).
    fn standing(&self, id: &EventId) -> Standing {
        if self.derived.accepted.contains(id) {
            Standing::Accepted
        } else if self.derived.dismissed.contains(id) {
            Standing::Dismissed
        } else {
            Standing::Open
        }
    }

    /// Whether step 6 refuses a unit, as an applied edit or suggestion.
    fn refused_at_step_6(&self, id: &EventId) -> bool {
        self.edits
            .get(id)
            .is_some_and(|(place, written)| self.overlapped(*place, written))
            || self
                .suggestions
                .get(id)
                .is_some_and(|(place, suggestion)| self.overlapped(*place, &suggestion.written))
    }

    /// The applied edits and suggestions step 6 refuses, from every unit.
    fn overlapped_units(&self) -> BTreeSet<EventId> {
        self.edits
            .keys()
            .chain(self.suggestions.keys())
            .filter(|id| self.refused_at_step_6(id))
            .copied()
            .collect()
    }

    /// Whether the main document holds a unit's blob: an applied edit that
    /// step 6 does not refuse, or a suggestion of the layer that an
    /// effective accept names.
    fn wanted(&self, id: &EventId) -> bool {
        let refused = self.derived.overlapped.contains(id);
        (self.edits.contains_key(id) && !refused)
            || (self.derived.accepted.contains(id)
                && (self.base.layer.contains_key(id)
                    || (self.suggestions.contains_key(id) && !refused)))
    }

    /// Every unit whose blob the main document holds ([`Self::wanted`]).
    fn wanted_units(&self) -> BTreeSet<EventId> {
        let mut wanted: BTreeSet<EventId> = self
            .edits
            .keys()
            .filter(|id| !self.derived.overlapped.contains(*id))
            .copied()
            .collect();
        for (id, _) in self.layer_suggestions() {
            if self.derived.accepted.contains(&id) {
                wanted.insert(id);
            }
        }
        wanted
    }

    /// Derives the verdicts of steps 6 and 7 and the suggestions' standing
    /// from the units, then brings the main document to the base with every
    /// accepted blob imported.
    ///
    /// With [`Scope::Unit`], the verdicts of step 6 are derived only for the
    /// units the scope names, and the main document is looked at only for
    /// the units whose blob it may newly hold or no longer hold: the one
    /// handed over, those whose verdict at step 6 changed, and the
    /// suggestions an accept newly names or no longer names. Between
    /// refreshes the document holds every wanted blob it imports and no
    /// other, so no other unit asks anything of it.
    fn refresh(&mut self, scope: Scope) {
        #[cfg(test)]
        if self.from_every_unit {
            self.stale = false;
            self.refresh_from_every_unit();
            return;
        }
        let scope = if std::mem::take(&mut self.stale) {
            Scope::Whole
        } else {
            scope
        };
        // The units whose blob the document may newly hold or no longer
        // hold; `None` for any of them.
        let mut touched = match scope {
            Scope::Whole => {
                #[cfg(test)]
                JUDGED.with(|judged| {
                    judged.set(judged.get() + (self.edits.len() + self.suggestions.len()) as u64);
                });
                self.derived.overlapped = self.overlapped_units();
                None
            }
            Scope::Unit { id, counted } => {
                let mut units = vec![id];
                if let Some((peer, from)) = counted
                    && let Some(of_peer) = self.ledger.get(&peer)
                {
                    units.extend(
                        of_peer
                            .range(from..)
                            .map(|(_, counted)| counted.unit)
                            .filter(|unit| *unit != id),
                    );
                }
                #[cfg(test)]
                JUDGED.with(|judged| judged.set(judged.get() + units.len() as u64));
                let mut touched = BTreeSet::from([id]);
                for unit in units {
                    let refused = self.refused_at_step_6(&unit);
                    let changed = if refused {
                        self.derived.overlapped.insert(unit)
                    } else {
                        self.derived.overlapped.remove(&unit)
                    };
                    if changed {
                        touched.insert(unit);
                    }
                }
                Some(touched)
            }
        };
        let mut effective = BTreeSet::new();
        let mut accepted = BTreeSet::new();
        let mut dismissed = self.base.dismissed.clone();
        // Every accept and dismiss is read again, whatever the scope: what
        // step 7 holds and which accepts are short change with units of
        // any peer.
        for (id, closer) in &self.closers {
            if closer.targets.iter().all(|target| self.held_target(target))
                && !self.short(id, closer)
            {
                effective.insert(*id);
                let into = if closer.accept {
                    &mut accepted
                } else {
                    &mut dismissed
                };
                into.extend(closer.targets.iter().copied());
            }
        }
        if let Some(touched) = &mut touched {
            touched.extend(
                self.derived
                    .accepted
                    .symmetric_difference(&accepted)
                    .copied(),
            );
        }
        self.derived.effective = effective;
        self.derived.accepted = accepted;
        self.derived.dismissed = dismissed;

        // The blobs to look at, by ID only: each is read where it is kept
        // when it is imported, and those imported already are not copied.
        let mut look = match touched {
            Some(touched)
                if touched
                    .iter()
                    .all(|id| !self.imported.contains(id) || self.wanted(id)) =>
            {
                touched
                    .into_iter()
                    .filter(|id| self.wanted(id))
                    .collect::<BTreeSet<EventId>>()
            }
            Some(_) => {
                // A blob already imported is no longer accepted: build the
                // main document again without it.
                self.rebuild_doc();
                self.wanted_units()
            }
            None => {
                let wanted = self.wanted_units();
                if !self.imported.is_subset(&wanted) {
                    self.rebuild_doc();
                }
                wanted
            }
        };
        loop {
            let mut panicked = None;
            for id in &look {
                if self.imported.contains(id) || self.unimportable.contains(id) {
                    continue;
                }
                let blob = match self.edits.get(id) {
                    Some((_, written)) => &written.blob,
                    None => match self.suggestions.get(id) {
                        Some((_, suggestion)) => &suggestion.written.blob,
                        None => match self.base.layer.get(id) {
                            Some(suggestion) => &suggestion.written.blob,
                            None => continue,
                        },
                    },
                };
                match guard::import(&self.doc, blob) {
                    Import::Imported => {
                        self.imported.insert(*id);
                    }
                    Import::Refused => {
                        self.unimportable.insert(*id);
                    }
                    Import::Panicked => {
                        panicked = Some(*id);
                        break;
                    }
                }
            }
            let Some(id) = panicked else {
                break;
            };
            // Loro panicked part-way through an import: the blob is one it
            // does not import, and the document is built again without it.
            self.panicked
                .get_mut()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(id);
            guard::discard(std::mem::replace(&mut self.doc, empty_doc()));
            let mut unimportable = std::mem::take(&mut self.unimportable);
            unimportable.insert(id);
            self.rebuild_doc();
            self.unimportable = unimportable;
            look = self.wanted_units();
        }
        #[cfg(all(debug_assertions, any(test, feature = "oracle")))]
        self.check_from_every_unit();
    }

    /// Compares what the state keeps between refreshes with a derivation
    /// from every unit: the verdicts of step 6, and that the main document
    /// holds every wanted blob it imports and no other.
    #[cfg(all(debug_assertions, any(test, feature = "oracle")))]
    fn check_from_every_unit(&self) {
        assert_eq!(
            self.derived.overlapped,
            self.overlapped_units(),
            "the verdicts of step 6 differ from a derivation from every unit"
        );
        let wanted = self.wanted_units();
        assert!(
            self.imported.is_subset(&wanted),
            "the main document holds a blob that is not accepted"
        );
        assert!(
            wanted
                .iter()
                .all(|id| self.imported.contains(id) || self.unimportable.contains(id)),
            "the main document lacks an accepted blob it was not asked to import"
        );
    }

    /// Derives the verdicts of steps 6 and 7 and the suggestions' standing
    /// from every unit, each verdict of step 6 read again, then brings the
    /// main document to the base with every accepted blob imported, each
    /// one not yet imported looked at: what [`State::refresh`] gives,
    /// derived from nothing it kept.
    #[cfg(test)]
    fn refresh_from_every_unit(&mut self) {
        let mut derived = Derived {
            dismissed: self.base.dismissed.clone(),
            ..Derived::default()
        };
        for (id, (place, written)) in &self.edits {
            if self.overlapped(*place, written) {
                derived.overlapped.insert(*id);
            }
        }
        for (id, (place, suggestion)) in &self.suggestions {
            if self.overlapped(*place, &suggestion.written) {
                derived.overlapped.insert(*id);
            }
        }
        for (id, closer) in &self.closers {
            if closer.targets.iter().all(|target| self.held_target(target))
                && !self.short(id, closer)
            {
                derived.effective.insert(*id);
                let into = if closer.accept {
                    &mut derived.accepted
                } else {
                    &mut derived.dismissed
                };
                into.extend(closer.targets.iter().copied());
            }
        }
        self.derived = derived;

        // The blobs wanted, by ID only: each is read where it is kept when
        // it is imported, and those imported already are not copied.
        let mut wanted: BTreeSet<EventId> = self
            .edits
            .keys()
            .filter(|id| !self.derived.overlapped.contains(*id))
            .copied()
            .collect();
        for (id, _) in self.layer_suggestions() {
            if self.derived.accepted.contains(&id) {
                wanted.insert(id);
            }
        }
        if !self.imported.iter().all(|id| wanted.contains(id)) {
            // A blob already imported is no longer accepted: build the main
            // document again without it.
            self.rebuild_doc();
        }
        loop {
            let mut panicked = None;
            for id in &wanted {
                if self.imported.contains(id) || self.unimportable.contains(id) {
                    continue;
                }
                let blob = match self.edits.get(id) {
                    Some((_, written)) => &written.blob,
                    None => match self.suggestions.get(id) {
                        Some((_, suggestion)) => &suggestion.written.blob,
                        None => match self.base.layer.get(id) {
                            Some(suggestion) => &suggestion.written.blob,
                            None => continue,
                        },
                    },
                };
                match guard::import(&self.doc, blob) {
                    Import::Imported => {
                        self.imported.insert(*id);
                    }
                    Import::Refused => {
                        self.unimportable.insert(*id);
                    }
                    Import::Panicked => {
                        panicked = Some(*id);
                        break;
                    }
                }
            }
            let Some(id) = panicked else {
                break;
            };
            // Loro panicked part-way through an import: the blob is one it
            // does not import, and the document is built again without it.
            self.panicked
                .get_mut()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(id);
            guard::discard(std::mem::replace(&mut self.doc, empty_doc()));
            let mut unimportable = std::mem::take(&mut self.unimportable);
            unimportable.insert(id);
            self.rebuild_doc();
            self.unimportable = unimportable;
        }
    }

    /// A new main document with the base's `main` imported, and no blob.
    /// The blobs Loro panicked on stay unimportable.
    fn rebuild_doc(&mut self) {
        self.doc = empty_doc();
        self.generation = next_generation();
        if let Some(main) = &self.base.main {
            // `load` imported it once already.
            let _ = self.doc.import(main);
        }
        self.imported.clear();
        self.unimportable = self
            .panicked
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
    }

    /// Whether every operation of a blob is in the main document, not
    /// pending inside Loro.
    fn complete(&self, vv: &VersionVector, written: &Written) -> bool {
        vv.get(&written.peer).copied().unwrap_or(0) >= written.span.end
    }

    /// The peers whose operations, not yet in the main document, an
    /// imported unit's operations wait on, pending inside Loro. A writer
    /// begins no incarnation under one of them: its new operations would
    /// stand in for the awaited ones, and release operations made over
    /// something else.
    pub fn awaited_peers(&self) -> BTreeSet<PeerId> {
        let vv = self.doc.oplog_vv();
        let mut awaited = BTreeSet::new();
        for id in &self.imported {
            let Some(written) = self.written(id) else {
                continue;
            };
            if self.complete(&vv, written) {
                continue;
            }
            for op in &written.deps {
                if vv.get(&op.peer).copied().unwrap_or(0) <= op.counter {
                    awaited.insert(op.peer);
                }
            }
        }
        awaited
    }

    /// The imported units whose operations stay pending inside Loro because
    /// they depend, directly or through another such unit, on operations
    /// of a refused unit (`LoroDependsOnRefused`, section 3.3).
    pub fn depends_on_refused(&self) -> BTreeSet<EventId> {
        self.refused_roots().into_keys().collect()
    }

    /// Each imported unit whose operations stay pending because they
    /// depend, directly or through another such unit, on operations of a
    /// refused unit, with the refused units the chain ends at: those whose
    /// operations must all return before its own can be placed.
    fn refused_roots(&self) -> BTreeMap<EventId, BTreeSet<EventId>> {
        let vv = self.doc.oplog_vv();
        let accepted: BTreeSet<EventId> = self
            .edits
            .keys()
            .chain(self.suggestions.keys())
            .filter(|id| !self.derived.overlapped.contains(*id))
            .copied()
            .collect();
        let pending: Vec<(EventId, Vec<OpId>)> = self
            .imported
            .iter()
            .filter_map(|id| {
                let written = self.written(id)?;
                if self.complete(&vv, written) {
                    return None;
                }
                let mut deps = written.deps.clone();
                if written.span.start > 0 {
                    deps.push(OpId::new(written.peer, written.span.start - 1));
                }
                deps.retain(|op| vv.get(&op.peer).copied().unwrap_or(0) <= op.counter);
                Some((*id, deps))
            })
            .collect();
        // What holds each awaited operation: a refused unit, or another
        // pending unit, which waits in turn.
        let pending_ids: BTreeSet<EventId> = pending.iter().map(|(id, _)| *id).collect();
        let holders: BTreeMap<EventId, (BTreeSet<EventId>, Vec<EventId>)> = pending
            .iter()
            .map(|(id, deps)| {
                let mut refused = BTreeSet::new();
                let mut below = Vec::new();
                for op in deps {
                    let Some(units) = self.ledger.get(&op.peer) else {
                        continue;
                    };
                    for counted in units.values().filter(|c| c.span.contains(op.counter)) {
                        if !accepted.contains(&counted.unit) {
                            refused.insert(counted.unit);
                        } else if pending_ids.contains(&counted.unit) && counted.unit != *id {
                            below.push(counted.unit);
                        }
                    }
                }
                (*id, (refused, below))
            })
            .collect();
        // The refused units each pending unit's chain ends at, each unit
        // walked once, below before above; an empty set is a unit that
        // waits on nothing refused.
        let mut roots: BTreeMap<EventId, BTreeSet<EventId>> = BTreeMap::new();
        for start in holders.keys() {
            let mut stack: Vec<(EventId, bool)> = vec![(*start, false)];
            let mut open: BTreeSet<EventId> = BTreeSet::new();
            while let Some((id, below_done)) = stack.pop() {
                if roots.contains_key(&id) {
                    continue;
                }
                let Some((refused, below)) = holders.get(&id) else {
                    continue;
                };
                if below_done {
                    let mut found = refused.clone();
                    for unit in below {
                        if let Some(set) = roots.get(unit) {
                            found.extend(set.iter().copied());
                        }
                    }
                    open.remove(&id);
                    roots.insert(id, found);
                    continue;
                }
                open.insert(id);
                stack.push((id, true));
                for unit in below {
                    if !roots.contains_key(unit) && !open.contains(unit) {
                        stack.push((*unit, false));
                    }
                }
            }
        }
        roots.retain(|_, set| !set.is_empty());
        roots
    }

    /// The edits among [`depends_on_refused`](Self::depends_on_refused),
    /// each with its operations and the refused units the edit waits on,
    /// directly or through other waiting units, ascending by unit ID: what
    /// their writers may write again (section 3.3).
    pub fn waiting_edits(&self) -> Vec<WaitingEdit<'_>> {
        self.refused_roots()
            .into_iter()
            .filter_map(|(id, rests_on)| {
                self.edits.get(&id).map(|(_, written)| WaitingEdit {
                    id,
                    written,
                    rests_on,
                })
            })
            .collect()
    }

    /// Accepted units that wait: accepts and dismisses whose targets are not
    /// all held, and accepts of a suggestion the history-free base dropped
    /// (`TargetNotHeld`), and units whose operations wait on a
    /// refused unit's (`LoroDependsOnRefused`), ascending by unit ID.
    pub fn held(&self) -> Vec<(EventId, LoroClass)> {
        let mut held: Vec<(EventId, LoroClass)> = self
            .closers
            .keys()
            .filter(|id| !self.derived.effective.contains(*id))
            .map(|id| (*id, LoroClass::TargetNotHeld))
            .collect();
        held.extend(
            self.depends_on_refused()
                .into_iter()
                .map(|id| (id, LoroClass::LoroDependsOnRefused)),
        );
        held.sort_by_key(|(id, _)| *id);
        held
    }

    /// Compaction (section 3.5): the main document exported with its
    /// history, the open suggestions in key 3 and the dismissed ones in key
    /// 4; and the units of those applied since the state was loaded that
    /// the state includes.
    ///
    /// An accepted suggestion whose operations are still pending inside
    /// Loro is not in the exported document, so it stays in key 3, and the
    /// accepts that name it are left out of the state: a replica that uses
    /// the snapshot applies them again over it.
    pub fn compact(&self) -> (Vec<u8>, BTreeSet<EventId>) {
        let vv = self.doc.oplog_vv();
        let mut open = Vec::new();
        let mut dismissed = Vec::new();
        let mut pending_accepted = BTreeSet::new();
        for (id, suggestion) in self.layer_suggestions() {
            let row = LayerRow {
                unit: id,
                author: suggestion.author,
                incarnation: suggestion.written.incarnation,
                blob: suggestion.written.blob.clone(),
            };
            match self.standing(&id) {
                Standing::Accepted if self.complete(&vv, &suggestion.written) => {}
                Standing::Accepted => {
                    pending_accepted.insert(id);
                    open.push(row);
                }
                Standing::Dismissed => dismissed.push(row),
                Standing::Open => open.push(row),
            }
        }
        let state = SnapshotState {
            main: self
                .built()
                .export(ExportMode::Snapshot)
                .unwrap_or_default(),
            suggestions: open,
            dismissed,
        };
        let mut included: BTreeSet<EventId> = self
            .edits
            .iter()
            .filter(|(id, (_, written))| {
                !self.derived.overlapped.contains(*id) && self.complete(&vv, written)
            })
            .map(|(id, _)| *id)
            .collect();
        included.extend(
            self.suggestions
                .keys()
                .filter(|id| !self.derived.overlapped.contains(*id)),
        );
        included.extend(self.closers.iter().filter_map(|(id, closer)| {
            let effective = self.derived.effective.contains(id);
            let names_pending = closer.accept
                && closer
                    .targets
                    .iter()
                    .any(|target| pending_accepted.contains(target));
            (effective && !names_pending).then_some(*id)
        }));
        (state.encode(), included)
    }

    /// The history-free export (section 3.5): a shallow snapshot of the main
    /// document at its current frontiers, with no suggestion.
    ///
    /// # Errors
    ///
    /// `Malformed` when Loro does not export it, or when the checks of
    /// section 3.5, "Loading a state", refuse it, as past their limits: a
    /// replica would not load it.
    pub fn export_history_free(&self) -> Result<Vec<u8>, ErrorClass> {
        let doc = self.built();
        let main = doc
            .export(ExportMode::shallow_snapshot(&doc.oplog_frontiers()))
            .map_err(|_| ErrorClass::Malformed)?;
        let state = SnapshotState {
            main,
            suggestions: Vec::new(),
            dismissed: Vec::new(),
        }
        .encode();
        crate::snapshot::check(&state)?;
        Ok(state)
    }
}

/// The digest of an applied unit's content: its change's one encoding,
/// which is the content it was read from (section 2.2).
fn digest(change: &Change) -> Digest {
    sha256(&[&change.encode()])
}

/// What applying a change did, before the adapter interface's outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    Applied,
    Waiting(LoroClass),
    Refused(LoroClass),
}

/// A suggestion of the base's key 3 or 4. The state names no space or
/// stream, so the blob is checked to be an updates blob of exactly one
/// peer, whose operations it holds.
fn suggestion_of(row: &LayerRow) -> Result<Suggestion, ErrorClass> {
    let meta = BlobMeta::read(&row.blob).ok_or(ErrorClass::Malformed)?;
    if !meta.is_updates() {
        return Err(ErrorClass::Malformed);
    }
    let [(peer, span)] = meta.spans.iter().collect::<Vec<_>>()[..] else {
        return Err(ErrorClass::Malformed);
    };
    Ok(Suggestion {
        author: row.author,
        written: Written {
            incarnation: row.incarnation,
            blob: row.blob.clone(),
            peer: *peer,
            span: *span,
            deps: meta.deps,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crafted;
    use frasil_adapter::Role;

    fn context(id: u8) -> Context {
        Context::new(
            [0; 32],
            [1; 16],
            [id; 32],
            [2; 32],
            1,
            u64::from(id),
            Role::Log,
        )
    }

    /// An edit of `peer` that writes `text`: span 0..5.
    fn edit(peer: u64, text: &str) -> Written {
        let doc = LoroDoc::new();
        doc.set_peer_id(peer).unwrap();
        doc.get_text("t").insert(0, text).unwrap();
        doc.commit();
        Written {
            incarnation: 1,
            blob: doc.export(ExportMode::all_updates()).unwrap(),
            peer,
            span: Span::new(0, 5),
            deps: Vec::new(),
        }
    }

    /// An edit of peer 8 whose blob Loro panics on: step 4 refuses each,
    /// so only a state given it directly imports it.
    fn panicking_edits() -> [Written; 2] {
        [
            crafted::style_end_alone(),
            crafted::too_many_dependencies(8),
        ]
        .map(|blob| {
            assert!(BlobMeta::read(&blob).is_none());
            Written {
                incarnation: 1,
                blob,
                peer: 8,
                span: Span::new(0, 1),
                deps: Vec::new(),
            }
        })
    }

    thread_local! {
        /// Panics on this thread.
        static PANICS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// Counts the panics on each thread, then reports them as before.
    fn count_panics() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            let report = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                PANICS.with(|panics| panics.set(panics.get() + 1));
                report(info);
            }));
        });
    }

    /// A unit of author 2 at height `height`, writing under incarnation 1,
    /// with this `resubmits`.
    fn unit(id: u8, height: u64, resubmits: Option<u8>) -> Context {
        Context::new([0; 32], [1; 16], [id; 32], [2; 32], 1, height, Role::Log)
            .with_resubmits(resubmits.map(|named| [named; 32]))
    }

    /// Author 2's edit under incarnation 1 that writes `text` after
    /// `before`, and its content.
    fn own_edit(before: &str, text: &str) -> (Written, Vec<u8>) {
        let peer = crate::peer::peer(&[0; 32], &[1; 16], &[2; 32], 1);
        let doc = LoroDoc::new();
        doc.set_peer_id(peer).unwrap();
        doc.get_text("t").insert(0, before).unwrap();
        doc.commit();
        let from = doc.oplog_vv();
        doc.get_text("t").insert(0, text).unwrap();
        doc.commit();
        let blob = doc.export(ExportMode::updates(&from)).unwrap();
        let content = crate::content::Content::edit(1, blob).encode();
        let Ok(Change::Edit(written)) = crate::checks::check_content(
            &content,
            &unit(0, 0, None),
            &frasil_adapter::CapabilityChecks::new(),
            BlobMeta::read,
        ) else {
            panic!("an edit");
        };
        (written, content)
    }

    #[test]
    fn a_resubmission_does_not_count_the_unit_it_resubmits() {
        let (first, first_content) = own_edit("", "a");
        let (late, late_content) = own_edit("a", "b");
        // The same operations re-sent, and others over the same counters.
        let (other, other_content) = own_edit("a", "c");
        assert_eq!(late.span, other.span);
        for applied_late in [false, true] {
            let mut state = State::new();
            state.count(&unit(1, 1, None), &first_content);
            assert_eq!(
                state.apply(&unit(1, 1, None), &Change::Edit(first.clone())),
                Outcome::Applied
            );
            // The late unit is counted; a replica may also have applied it.
            state.count(&unit(2, 2, None), &late_content);
            if applied_late {
                state.apply(&unit(2, 2, None), &Change::Edit(late.clone()));
            }
            // Its re-submission names it: the same content is accepted.
            state.count(&unit(3, 3, Some(2)), &late_content);
            assert_eq!(
                state.apply(&unit(3, 3, Some(2)), &Change::Edit(late.clone())),
                Outcome::Applied
            );
            assert_eq!(state.doc().get_text("t").to_string(), "ba");
            // Other content naming it overlaps.
            state.count(&unit(4, 4, Some(2)), &other_content);
            assert_eq!(
                state.apply(&unit(4, 4, Some(2)), &Change::Edit(other.clone())),
                Outcome::Refused(LoroClass::LoroOverlap)
            );
            // The same content naming no unit overlaps.
            assert_eq!(
                state.apply(&unit(5, 5, None), &Change::Edit(late.clone())),
                Outcome::Refused(LoroClass::LoroOverlap)
            );
        }
    }

    #[test]
    fn a_resubmission_does_not_count_the_units_down_its_chain() {
        let (first, first_content) = own_edit("", "a");
        let (late, late_content) = own_edit("a", "b");
        let mut state = State::new();
        state.count(&unit(1, 1, None), &first_content);
        state.apply(&unit(1, 1, None), &Change::Edit(first));
        // Refused, re-submitted and refused again, then re-submitted once
        // more: neither earlier one counts.
        state.count(&unit(2, 2, None), &late_content);
        state.count(&unit(3, 3, Some(2)), &late_content);
        assert_eq!(
            state.apply(&unit(4, 4, Some(3)), &Change::Edit(late.clone())),
            Outcome::Applied
        );
        assert_eq!(state.doc().get_text("t").to_string(), "ba");
        // A cycle of names ends.
        let mut state = State::new();
        state.count(&unit(6, 1, Some(7)), &late_content);
        state.count(&unit(7, 2, Some(6)), &late_content);
        assert_eq!(
            state.apply(&unit(8, 3, Some(7)), &Change::Edit(late)),
            Outcome::Applied
        );
    }

    /// Unit `number` of author 2, at that `seq` and at height `height`.
    fn numbered(number: u32, height: u64) -> Context {
        let mut id = [0; 32];
        id[..4].copy_from_slice(&number.to_be_bytes());
        Context::new(
            [0; 32],
            [1; 16],
            id,
            [2; 32],
            u64::from(number),
            height,
            Role::Log,
        )
    }

    /// The content and change of the operations `doc` made since `from`,
    /// as author 2 writes them under `incarnation` in unit `number`.
    fn written_since(
        doc: &LoroDoc,
        from: &loro::VersionVector,
        incarnation: u64,
        number: u32,
    ) -> (Vec<u8>, Change) {
        let blob = doc.export(ExportMode::updates(from)).unwrap();
        let content = crate::content::Content::edit(incarnation, blob).encode();
        let change = crate::checks::check_content(
            &content,
            &numbered(number, 0),
            &frasil_adapter::CapabilityChecks::new(),
            BlobMeta::read,
        )
        .expect("an edit");
        (content, change)
    }

    /// `units` edits by author 2, numbered from `first`, each appending a
    /// letter to a text: each under an incarnation of its own, or all under
    /// incarnation `first`, as a lent document writes them.
    fn letters(first: u32, units: u32, one_incarnation: bool) -> Vec<(u32, Vec<u8>, Change)> {
        let doc = LoroDoc::new();
        doc.set_change_merge_interval(-1);
        (first..first + units)
            .map(|number| {
                let incarnation = u64::from(if one_incarnation { first } else { number });
                doc.set_peer_id(crate::peer::peer(&[0; 32], &[1; 16], &[2; 32], incarnation))
                    .unwrap();
                let from = doc.oplog_vv();
                let text = doc.get_text("t");
                text.insert(text.len_unicode(), "a").unwrap();
                doc.commit();
                let (content, change) = written_since(&doc, &from, incarnation, number);
                (number, content, change)
            })
            .collect()
    }

    /// Hands a unit over as a replica does: counted, then applied.
    fn receive(state: &mut State, context: &Context, content: &[u8], change: &Change) -> Outcome {
        state.count(context, content);
        state.apply(context, change)
    }

    /// adapter-loro.md, 3.2, step 6, reads only a unit's own peer: a unit
    /// handed over in canonical order has its own verdict derived, when it
    /// is counted and when it is applied, and no other unit's. Every
    /// refresh here is also compared with a derivation from every unit.
    #[test]
    fn a_unit_handed_over_in_order_has_only_its_own_step_6_derived() {
        const UNITS: u32 = 150;
        for one_incarnation in [false, true] {
            let mut state = State::new();
            JUDGED.with(|judged| judged.set(0));
            for (number, content, change) in letters(1, UNITS, one_incarnation) {
                let context = numbered(number, u64::from(number));
                assert_eq!(
                    receive(&mut state, &context, &content, &change),
                    Outcome::Applied
                );
            }
            assert_eq!(
                JUDGED.with(std::cell::Cell::get),
                2 * u64::from(UNITS),
                "one incarnation: {one_incarnation}"
            );
            assert!(state.refused().is_empty());
            assert_eq!(
                state.doc().get_text("t").len_unicode(),
                UNITS as usize,
                "one incarnation: {one_incarnation}"
            );
        }
    }

    /// The state is the same whatever the order units arrive in (units.md,
    /// 3.17 The adapter interface, "Order"), with units step 6 refuses
    /// among them: an incarnation's units, a second writing over the same
    /// counters at later places, and a third unit under each of the
    /// incarnations of the first. Arriving out of order, a unit applied
    /// first is refused once the earlier one arrives, and the document is
    /// built again without it.
    #[test]
    fn units_arriving_in_any_order_derive_what_canonical_order_derives() {
        const UNITS: u32 = 12;
        // Places 1 to 12, 13 to 24 and 25 to 36.
        let mut units: Vec<(Context, Vec<u8>, Change)> = Vec::new();
        for (round, one_incarnation) in [(0, true), (1, true), (2, false)] {
            for (at, (_, content, change)) in
                letters(1, UNITS, one_incarnation).into_iter().enumerate()
            {
                let number = round * UNITS + at as u32 + 1;
                // The incarnation is at most the unit's `seq`.
                let mut context = numbered(number, u64::from(number));
                context.seq = u64::from(UNITS);
                units.push((context, content, change));
            }
        }
        let build = |order: &[usize]| {
            let mut state = State::new();
            for at in order {
                let (context, content, change) = &units[*at];
                receive(&mut state, context, content, change);
            }
            state
        };
        let canonical: Vec<usize> = (0..units.len()).collect();
        let expected = build(&canonical);
        // The second round's units all overlap the first's; of the third's,
        // the one under the first incarnation does.
        assert_eq!(expected.refused().len(), UNITS as usize + 1);
        assert_eq!(
            expected.doc().get_text("t").len_unicode(),
            2 * UNITS as usize - 1
        );
        let reversed: Vec<usize> = canonical.iter().rev().copied().collect();
        // A fixed shuffle: every seventh unit, around.
        let stride: Vec<usize> = (0..units.len()).map(|n| (n * 7) % units.len()).collect();
        let interleaved: Vec<usize> = (0..UNITS as usize)
            .flat_map(|n| [2 * UNITS as usize + n, UNITS as usize + n, n])
            .collect();
        for order in [reversed, stride, interleaved] {
            let state = build(&order);
            assert_eq!(state.refused(), expected.refused());
            assert!(state.matches(&expected));
            assert_eq!(
                state.doc().get_text("t").to_string(),
                expected.doc().get_text("t").to_string()
            );
        }
    }

    /// The operations `doc` made since `before`, as `peer`'s edit of
    /// counters `start..end`.
    fn ops_since(doc: &LoroDoc, before: &loro::VersionVector, start: i32, end: i32) -> Written {
        Written {
            incarnation: 1,
            blob: doc.export(ExportMode::updates(before)).unwrap(),
            peer: doc.peer_id(),
            span: Span::new(start, end),
            deps: Vec::new(),
        }
    }

    /// A state loaded from `state`'s history-free export.
    fn history_free(state: &State) -> State {
        let loaded = State::load(&state.export_history_free().unwrap()).unwrap();
        assert!(loaded.is_history_free());
        loaded
    }

    /// units.md, 3.17 The adapter interface, item 5: an edit written
    /// beside a history-free export's cut is not imported over it, and the
    /// state is behind its base; a fresh export that holds it holds all the
    /// earlier state did, and an export that lacks it, or lacks an edit the
    /// earlier state shows, does not.
    #[test]
    fn a_state_behind_its_base_names_the_edit_and_takes_only_a_fresh_export_that_holds_it() {
        // Peer 1 writes `one`; peer 3, from there, writes `gus `; peer 1,
        // without it, writes ` two`.
        let alice = LoroDoc::new();
        alice.set_peer_id(1).unwrap();
        alice.get_text("t").insert(0, "one").unwrap();
        alice.commit();
        let one = ops_since(&alice, &Default::default(), 0, 3);
        let gus = LoroDoc::new();
        gus.set_peer_id(3).unwrap();
        gus.import(&one.blob).unwrap();
        let at_one = gus.oplog_vv();
        gus.get_text("t").insert(0, "gus ").unwrap();
        gus.commit();
        let gus = ops_since(&gus, &at_one, 0, 4);
        let at_one = alice.oplog_vv();
        alice.get_text("t").insert(3, " two").unwrap();
        alice.commit();
        let two = ops_since(&alice, &at_one, 3, 7);

        let mut sender = State::new();
        sender.apply(&context(1), &Change::Edit(one.clone()));
        sender.apply(&context(2), &Change::Edit(two.clone()));
        let mut short = history_free(&sender);
        assert_eq!(
            short.apply(&context(3), &Change::Edit(gus.clone())),
            Outcome::Applied
        );
        assert_eq!(short.doc().get_text("t").to_string(), "one two");
        assert_eq!(short.behind_base(), BTreeSet::from([[3; 32]]));
        // Over a base with history it is imported, and nothing is behind.
        let mut whole = State::new();
        for (id, written) in [(1, &one), (2, &two), (3, &gus)] {
            whole.apply(&context(id), &Change::Edit(written.clone()));
        }
        assert!(whole.behind_base().is_empty());
        assert_eq!(whole.doc().get_text("t").to_string(), "gus one two");

        let fresh = history_free(&whole);
        assert!(fresh.holds_all_of(&short, false));
        assert!(fresh.behind_base().is_empty());
        // The export the short state stands on lacks Gus's edit.
        assert!(!history_free(&sender).holds_all_of(&short, false));
        // An edit the short state shows, which the fresh export lacks.
        let bob = LoroDoc::new();
        bob.set_peer_id(4).unwrap();
        bob.import(&one.blob).unwrap();
        bob.import(&two.blob).unwrap();
        let at_two = bob.oplog_vv();
        bob.get_text("t").insert(7, " bob").unwrap();
        bob.commit();
        let bob = ops_since(&bob, &at_two, 0, 4);
        assert_eq!(
            short.apply(&context(4), &Change::Edit(bob.clone())),
            Outcome::Applied
        );
        assert_eq!(short.doc().get_text("t").to_string(), "one two bob");
        assert!(!fresh.holds_all_of(&short, false));
        assert!(!fresh.holds_all_of(&short, true));
        // Peer 1, holding Gus's edit, writes ` three`: an export cut after
        // it cannot take in peer 4's edit, written beside that cut. It
        // takes the earlier state's place only as an export taken again at
        // open, with that edit behind it.
        alice.import(&gus.blob).unwrap();
        let at_gus = alice.oplog_vv();
        alice.get_text("t").insert(11, " three").unwrap();
        alice.commit();
        let mut three = ops_since(&alice, &at_gus, 7, 13);
        three.deps = vec![OpId::new(3, 3)];
        whole.apply(&context(5), &Change::Edit(three.clone()));
        short.apply(&context(5), &Change::Edit(three));
        assert_eq!(short.behind_base(), BTreeSet::from([[3; 32], [5; 32]]));
        let mut again = history_free(&whole);
        again.apply(&context(4), &Change::Edit(bob));
        assert_eq!(again.behind_base(), BTreeSet::from([[4; 32]]));
        assert!(again.holds_all_of(&short, true));
        assert!(!again.holds_all_of(&short, false));
    }

    /// adapter-loro.md, 3.5 Compaction and history-free export: an accept,
    /// over a history-free export, of a suggestion that export dropped is
    /// not applied, and the state is behind its base with it and with the
    /// edits written over the suggestion; an export whose cover holds the
    /// accept takes its place. A dismiss of such a suggestion holds
    /// nothing back, and neither does an accept of a suggestion handed
    /// over, or one over a compaction.
    #[test]
    fn an_accept_of_a_suggestion_the_export_dropped_is_behind_its_base() {
        // Peer 1 writes `a`; peer 5 suggests `!` after it; peer 1, over the
        // accepted suggestion, writes `z`.
        let alice = LoroDoc::new();
        alice.set_peer_id(1).unwrap();
        alice.get_text("t").insert(0, "a").unwrap();
        alice.commit();
        let a = ops_since(&alice, &Default::default(), 0, 1);
        let carol = LoroDoc::new();
        carol.set_peer_id(5).unwrap();
        carol.import(&a.blob).unwrap();
        let at_a = carol.oplog_vv();
        carol.get_text("t").insert(1, "!").unwrap();
        carol.commit();
        let suggested = ops_since(&carol, &at_a, 0, 1);
        alice.import(&suggested.blob).unwrap();
        let at_accept = alice.oplog_vv();
        alice.get_text("t").insert(2, "z").unwrap();
        alice.commit();
        let mut z = ops_since(&alice, &at_accept, 1, 2);
        z.deps = vec![OpId::new(5, 0)];
        let accept = Change::Accept(vec![[2; 32]]);

        let mut sender = State::new();
        sender.apply(&context(1), &Change::Edit(a.clone()));
        sender.apply(&context(2), &Change::Suggestion(suggested.clone()));
        assert_eq!(sender.open(), vec![[2; 32]]);
        // A newcomer's state: the export, which keeps no suggestion, with
        // its cover held or, where the cover does not name the suggestion,
        // not held.
        let newcomer = |cover: &[u8]| {
            let mut state = history_free(&sender);
            state.hold(cover.iter().map(|id| [*id; 32]));
            state.loaded_from_export();
            assert!(state.layer().is_empty());
            state
        };
        for cover in [&[1, 2][..], &[1]] {
            let mut short = newcomer(cover);
            assert_eq!(
                short.apply(&context(3), &accept),
                Outcome::Waiting(LoroClass::TargetNotHeld)
            );
            assert_eq!(short.short_accepts(), BTreeSet::from([[3; 32]]));
            assert_eq!(short.behind_base(), BTreeSet::from([[3; 32]]));
            assert_eq!(
                short.apply(&context(4), &Change::Edit(z.clone())),
                Outcome::Applied
            );
            assert_eq!(short.doc().get_text("t").to_string(), "a");
            assert_eq!(short.behind_base(), BTreeSet::from([[3; 32], [4; 32]]));

            // Over a base with history the accept applies.
            let mut whole = State::new();
            whole.apply(&context(1), &Change::Edit(a.clone()));
            whole.apply(&context(2), &Change::Suggestion(suggested.clone()));
            assert_eq!(whole.apply(&context(3), &accept), Outcome::Applied);
            whole.apply(&context(4), &Change::Edit(z.clone()));
            assert!(whole.behind_base().is_empty());
            assert_eq!(whole.doc().get_text("t").to_string(), "a!z");

            // An export whose cover holds the accept takes the place.
            let mut fresh = history_free(&whole);
            fresh.hold((1..=4).map(|id| [id; 32]));
            fresh.loaded_from_export();
            assert!(fresh.behind_base().is_empty());
            assert!(fresh.holds_all_of(&short, false));
            assert!(fresh.holds_all_of(&short, true));
            assert_eq!(fresh.doc().get_text("t").to_string(), "a!z");
            // One cut before the accept, which is handed over again, does
            // not.
            let mut stale = newcomer(cover);
            stale.apply(&context(3), &accept);
            stale.apply(&context(4), &Change::Edit(z.clone()));
            assert!(!stale.holds_all_of(&short, false));
            assert!(!stale.holds_all_of(&short, true));
        }

        // A dismiss names no operations the state lacks.
        let mut dismissed = newcomer(&[1, 2]);
        assert_eq!(
            dismissed.apply(&context(3), &Change::Dismiss(vec![[2; 32]])),
            Outcome::Applied
        );
        assert!(dismissed.behind_base().is_empty());

        // A suggestion written after the export's cut is handed over, and
        // its accept applies.
        let mut before = State::new();
        before.apply(&context(1), &Change::Edit(a.clone()));
        let mut later = history_free(&before);
        later.hold([[1; 32]]);
        later.loaded_from_export();
        later.apply(&context(2), &Change::Suggestion(suggested.clone()));
        assert_eq!(later.apply(&context(3), &accept), Outcome::Applied);
        assert!(later.behind_base().is_empty());
        assert_eq!(later.doc().get_text("t").to_string(), "a!");
        later.apply(&context(4), &Change::Edit(z));
        assert_eq!(later.doc().get_text("t").to_string(), "a!z");

        // A second accept of the suggestion, over a history-free state
        // whose cover holds the first. A compaction made over a state that
        // held the suggestion keeps it in key 3 or 4 unless it was accepted
        // inside its cover, so the accept applies with nothing to bring in;
        // over an export it waits.
        let mut accepted = State::new();
        accepted.apply(&context(1), &Change::Edit(a));
        accepted.apply(&context(2), &Change::Suggestion(suggested));
        accepted.apply(&context(3), &accept);
        for export in [false, true] {
            let mut over = history_free(&accepted);
            over.hold((1..=3).map(|id| [id; 32]));
            if export {
                over.loaded_from_export();
            }
            let second = over.apply(&context(5), &accept);
            assert_eq!(over.doc().get_text("t").to_string(), "a!");
            if export {
                assert_eq!(second, Outcome::Waiting(LoroClass::TargetNotHeld));
                assert_eq!(over.behind_base(), BTreeSet::from([[5; 32]]));
            } else {
                assert_eq!(second, Outcome::Applied);
                assert!(over.behind_base().is_empty());
                assert!(over.held().is_empty());
            }
        }
    }

    /// adapter-loro.md, 3.5 Compaction and history-free export, "Behind
    /// its base": an accept of a target that is nowhere puts a state over
    /// an export behind its base, as its state cannot tell that target
    /// from a suggestion the export left out. An export whose cover holds
    /// the accept and excludes it, so that the accept is handed over
    /// again, settles it: it waited where that export was made, and waits
    /// over it at step 7 as there.
    #[test]
    fn an_accept_an_export_excludes_is_not_behind_it() {
        let alice = LoroDoc::new();
        alice.set_peer_id(1).unwrap();
        alice.get_text("t").insert(0, "a").unwrap();
        alice.commit();
        let a = ops_since(&alice, &Default::default(), 0, 1);
        let mut sender = State::new();
        sender.apply(&context(1), &Change::Edit(a));
        let stray = Change::Accept(vec![[9; 32]]);

        let mut short = history_free(&sender);
        short.hold([[1; 32]]);
        short.loaded_from_export();
        assert_eq!(
            short.apply(&context(3), &stray),
            Outcome::Waiting(LoroClass::TargetNotHeld)
        );
        assert_eq!(short.behind_base(), BTreeSet::from([[3; 32]]));

        // The sender holds the accept too, and its target no more.
        assert_eq!(
            sender.apply(&context(3), &stray),
            Outcome::Waiting(LoroClass::TargetNotHeld)
        );
        let mut fresh = history_free(&sender);
        fresh.hold([[1; 32], [3; 32]]);
        fresh.loaded_from_export();
        assert_eq!(
            fresh.apply(&context(3), &stray),
            Outcome::Waiting(LoroClass::TargetNotHeld)
        );
        assert!(fresh.short_accepts().is_empty());
        assert!(fresh.behind_base().is_empty());
        assert_eq!(fresh.held(), vec![([3; 32], LoroClass::TargetNotHeld)]);
        assert!(fresh.holds_all_of(&short, false));
        assert!(fresh.holds_all_of(&short, true));
        // An export whose cover does not hold the accept settles nothing.
        let mut stale = history_free(&sender);
        stale.hold([[1; 32]]);
        stale.loaded_from_export();
        stale.apply(&context(3), &stray);
        assert!(!stale.holds_all_of(&short, false));
    }

    #[test]
    fn a_blob_loro_panics_on_is_left_out_of_a_document_built_again() {
        for crafted in panicking_edits() {
            let mut state = State::new();
            let generation = state.generation();
            assert_eq!(
                state.apply(&context(1), &Change::Edit(crafted)),
                Outcome::Applied
            );
            assert_eq!(state.unimportable(), &BTreeSet::from([[1; 32]]));
            assert_ne!(state.generation(), generation);
            assert_eq!(
                state.apply(&context(2), &Change::Edit(edit(7, "hello"))),
                Outcome::Applied
            );
            assert_eq!(state.doc().get_text("t").to_string(), "hello");
        }
    }

    #[test]
    fn a_blob_loro_panicked_on_is_not_imported_again_when_the_document_is_rebuilt() {
        count_panics();
        for crafted in panicking_edits() {
            let before = PANICS.with(std::cell::Cell::get);
            let mut state = State::new();
            state.apply(&context(3), &Change::Edit(crafted));
            // One import, which may panic more than once as it unwinds.
            let after = PANICS.with(std::cell::Cell::get);
            assert!(after > before);
            assert_eq!(
                state.apply(&context(5), &Change::Edit(edit(7, "hello"))),
                Outcome::Applied
            );
            // An earlier unit of peer 7 overlaps the one at height 5, which
            // is refused: the main document is built again without it.
            let generation = state.generation();
            assert_eq!(
                state.apply(&context(4), &Change::Edit(edit(7, "world"))),
                Outcome::Applied
            );
            assert_ne!(state.generation(), generation);
            assert_eq!(state.refused(), vec![([5; 32], LoroClass::LoroOverlap)]);
            assert_eq!(state.doc().get_text("t").to_string(), "world");
            assert!(state.unimportable().contains(&[3; 32]));
            assert_eq!(PANICS.with(std::cell::Cell::get), after);
        }
    }

    /// SplitMix64, so that a generated history is the same on every run.
    struct Seeded(u64);

    impl Seeded {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        /// A number below `n`.
        fn below(&mut self, n: usize) -> usize {
            usize::try_from(self.next() % u64::try_from(n).unwrap()).unwrap()
        }

        /// True `percent` times in a hundred.
        fn percent(&mut self, percent: u64) -> bool {
            self.next() % 100 < percent
        }
    }

    const SPACE: [u8; 32] = [0; 32];
    const STREAM: [u8; 16] = [1; 16];

    /// A writer of a generated history, with its own copy of the document.
    struct Pen {
        author: Author,
        doc: LoroDoc,
        /// The `seq` of its last unit.
        seq: u64,
        /// The incarnation it continues, as a lent document does; `None`
        /// when each unit begins one of its own.
        lent: Option<u64>,
        /// Where its last edit's operations began, under which peer.
        last: Option<(PeerId, Counter)>,
    }

    /// A unit of a generated history.
    #[derive(Clone)]
    struct Made {
        context: Context,
        content: Vec<u8>,
        /// An edit, which a re-submission may name.
        edit: bool,
    }

    /// How often a generated history reached each case, so that the
    /// histories are seen to cover them.
    #[derive(Debug, Default)]
    struct Reached {
        lent_units: usize,
        refused_at_step_6: usize,
        refused_after_applied: usize,
        resubmitted_and_accepted: usize,
        accepted: usize,
        dismissed: usize,
        waiting: usize,
        applied_later: usize,
        rebuilds: usize,
        loaded: usize,
        snapshot_units_alone: usize,
        pending_in_loro: usize,
        loaded_from_export: usize,
        compacted_over_export: usize,
        short_accepts: usize,
        short_settled: usize,
        short_again: usize,
    }

    /// Writers making units: edits under an incarnation per unit or one
    /// incarnation for many, edits that overlap the one before, blobs sent
    /// again, re-submissions, suggestions, accepts and dismisses, snapshot
    /// units; heights that make some later units sort earlier.
    struct History {
        rng: Seeded,
        pens: Vec<Pen>,
        made: Vec<Made>,
        suggestions: Vec<EventId>,
        next_id: u32,
        height: u64,
        words: u32,
    }

    impl History {
        fn new(seed: u64) -> Self {
            let pens = (2..5)
                .map(|author| {
                    let doc = LoroDoc::new();
                    doc.set_change_merge_interval(-1);
                    Pen {
                        author: [author; 32],
                        doc,
                        seq: 0,
                        lent: None,
                        last: None,
                    }
                })
                .collect();
            Self {
                rng: Seeded(seed),
                pens,
                made: Vec::new(),
                suggestions: Vec::new(),
                next_id: 0,
                height: 0,
                words: 0,
            }
        }

        /// The context of `pen`'s next unit: a new ID and a height near the
        /// newest, so that units made one after the other may share a
        /// height, or sort the other way.
        fn context(&mut self, pen: usize, role: Role) -> Context {
            self.next_id += 1;
            let mut id = [0xd0; 32];
            id[..4].copy_from_slice(&self.next_id.to_be_bytes());
            self.height += 1;
            let height = self.height.saturating_sub(self.rng.below(6) as u64).max(1);
            let pen = &mut self.pens[pen];
            pen.seq += 1;
            Context::new(SPACE, STREAM, id, pen.author, pen.seq, height, role)
        }

        fn word(&mut self) -> String {
            self.words += 1;
            format!("{} ", self.words)
        }

        /// One step of a writer: a unit, or taking another writer's
        /// document in.
        fn step(&mut self) -> Option<Made> {
            let pen = self.rng.below(self.pens.len());
            let made = match self.rng.below(100) {
                0..45 => self.edit(pen, false),
                45..52 => self.edit(pen, true),
                52..57 => self.again(pen, false)?,
                57..64 => self.again(pen, true)?,
                64..74 => self.suggestion(pen),
                74..84 => self.closer(pen)?,
                84..87 => {
                    let context = self.context(pen, Role::Snapshot);
                    Made {
                        context,
                        content: Vec::new(),
                        edit: false,
                    }
                }
                87..93 => {
                    // Lent: one incarnation for the next units; or one each.
                    let seq = self.pens[pen].seq + 1;
                    let pen = &mut self.pens[pen];
                    pen.lent = if pen.lent.is_some() { None } else { Some(seq) };
                    return None;
                }
                _ => {
                    let from = self.rng.below(self.pens.len());
                    if from != pen {
                        let all = self.pens[from]
                            .doc
                            .export(ExportMode::all_updates())
                            .unwrap();
                        self.pens[pen].doc.import(&all).unwrap();
                    }
                    return None;
                }
            };
            self.made.push(made.clone());
            Some(made)
        }

        /// An edit inserting a word at a random place; with `overlap`, its
        /// blob begins where the incarnation's previous unit began.
        fn edit(&mut self, pen: usize, overlap: bool) -> Made {
            let word = self.word();
            let context = self.context(pen, Role::Log);
            let at = self
                .rng
                .below(1 + self.pens[pen].doc.get_text("t").len_unicode());
            let pen = &mut self.pens[pen];
            let incarnation = pen.lent.unwrap_or(context.seq);
            let peer = crate::peer::peer(&SPACE, &STREAM, &pen.author, incarnation);
            pen.doc.set_peer_id(peer).unwrap();
            let start = pen.doc.oplog_vv().get(&peer).copied().unwrap_or(0);
            pen.doc.get_text("t").insert(at, &word).unwrap();
            pen.doc.commit();
            let end = pen.doc.oplog_vv().get(&peer).copied().unwrap_or(0);
            let from = match pen.last {
                Some((last, began)) if overlap && last == peer => began,
                _ => start,
            };
            pen.last = Some((peer, start));
            let blob = pen
                .doc
                .export(ExportMode::updates_in_range(vec![loro::IdSpan::new(
                    peer, from, end,
                )]))
                .unwrap();
            Made {
                context,
                content: crate::content::Content::edit(incarnation, blob).encode(),
                edit: true,
            }
        }

        /// An earlier edit of `pen` sent again in a unit of its own: as a
        /// re-submission that names it, or a re-submission of that
        /// re-submission, with its content byte for byte, now and then
        /// another's; or, without `resubmits`, the same blob again.
        fn again(&mut self, pen: usize, resubmits: bool) -> Option<Made> {
            let author = self.pens[pen].author;
            let earlier: Vec<Made> = self
                .made
                .iter()
                .filter(|made| made.context.author == author && made.edit)
                .cloned()
                .collect();
            if earlier.is_empty() {
                return None;
            }
            // Often the newest, itself perhaps a re-submission: chains.
            let named = if self.rng.percent(40) {
                earlier[earlier.len() - 1].clone()
            } else {
                earlier[self.rng.below(earlier.len())].clone()
            };
            // Byte for byte the content of the unit named, of one down its
            // chain, or of another.
            let down: Vec<&Made> = std::iter::successors(Some(&named), |made| {
                let next = made.context.resubmits?;
                earlier.iter().find(|e| e.context.event_id == next)
            })
            .take(8)
            .collect();
            let content = if self.rng.percent(85) {
                down[self.rng.below(down.len())].content.clone()
            } else {
                earlier[self.rng.below(earlier.len())].content.clone()
            };
            let context = self
                .context(pen, Role::Log)
                .with_resubmits(resubmits.then_some(named.context.event_id));
            Some(Made {
                context,
                content,
                edit: true,
            })
        }

        /// A suggestion inserting a word, under the incarnation of its own
        /// `seq`, written in a copy of the writer's document.
        fn suggestion(&mut self, pen: usize) -> Made {
            let word = self.word();
            let context = self.context(pen, Role::Log);
            let at = self
                .rng
                .below(1 + self.pens[pen].doc.get_text("t").len_unicode());
            let pen = &self.pens[pen];
            let peer = crate::peer::peer(&SPACE, &STREAM, &pen.author, context.seq);
            let fork = pen.doc.fork();
            fork.set_peer_id(peer).unwrap();
            fork.get_text("t").insert(at, &word).unwrap();
            fork.commit();
            let end = fork.oplog_vv().get(&peer).copied().unwrap_or(0);
            let blob = fork
                .export(ExportMode::updates_in_range(vec![loro::IdSpan::new(
                    peer, 0, end,
                )]))
                .unwrap();
            self.suggestions.push(context.event_id);
            Made {
                content: crate::content::Content::suggestion(context.seq, blob).encode(),
                context,
                edit: false,
            }
        }

        /// An accept or a dismiss of one or two suggestions made so far,
        /// held or not.
        fn closer(&mut self, pen: usize) -> Option<Made> {
            if self.suggestions.is_empty() {
                return None;
            }
            let targets: Vec<EventId> = (0..1 + self.rng.below(2))
                .map(|_| self.suggestions[self.rng.below(self.suggestions.len())])
                .collect();
            let content = if self.rng.percent(60) {
                crate::content::Content::accept(targets)
            } else {
                crate::content::Content::dismiss(targets)
            };
            let context = self.context(pen, Role::Log);
            Some(Made {
                context,
                content: content.encode(),
                edit: false,
            })
        }
    }

    /// The units a replica holds of the stream, with their verdicts by the
    /// write rule, and the base it builds on: the same state built two
    /// ways, one deriving only what each unit handed over changes, the
    /// other everything from every unit at each refresh.
    struct Twins {
        new: State,
        old: State,
        held: BTreeMap<EventId, (Made, bool)>,
        base: Option<(Vec<u8>, BTreeSet<EventId>)>,
        /// The base is a history-free export, or a compaction made since
        /// one: both states are marked as loaded from an export.
        export: bool,
    }

    impl Twins {
        fn new() -> Self {
            let mut old = State::new();
            old.from_every_unit = true;
            Self {
                new: State::new(),
                old,
                held: BTreeMap::new(),
                base: None,
                export: false,
            }
        }

        /// Hands a unit over to both states as a replica does: counts it,
        /// and applies it when `valid` and its content decodes.
        fn receive(&mut self, made: &Made, valid: bool, step: &str) {
            let mut outcomes = Vec::new();
            for state in [&mut self.new, &mut self.old] {
                state.count(&made.context, &made.content);
                outcomes.push(valid.then(|| {
                    crate::checks::check_content(
                        &made.content,
                        &made.context,
                        &frasil_adapter::CapabilityChecks::new(),
                        BlobMeta::read,
                    )
                    .map(|change| state.apply(&made.context, &change))
                }));
            }
            assert_eq!(outcomes[0], outcomes[1], "{step}: the outcome");
        }

        /// Both states built again, over the base if there is one, with
        /// every unit held but those the base includes, in canonical order
        /// or in another.
        fn rebuild(&mut self, rng: &mut Seeded, step: &str) {
            let (new, mut old) = match &self.base {
                Some((bytes, included)) => {
                    let mut new = State::load(bytes).unwrap();
                    let mut old = State::load(bytes).unwrap();
                    old.from_every_unit = true;
                    // A replica marks the state before or after it holds
                    // the cover.
                    let mark_first = self.export && rng.percent(50);
                    for state in [&mut new, &mut old] {
                        if mark_first {
                            state.loaded_from_export();
                        }
                        state.hold(included.iter().copied());
                        if self.export && !mark_first {
                            state.loaded_from_export();
                        }
                    }
                    (new, old)
                }
                None => (State::new(), State::new()),
            };
            old.from_every_unit = true;
            old.refresh_from_every_unit();
            self.new = new;
            self.old = old;
            let included = self.base.as_ref().map(|(_, included)| included.clone());
            let mut units: Vec<(Made, bool)> = self
                .held
                .values()
                .filter(|(made, _)| {
                    !included
                        .as_ref()
                        .is_some_and(|included| included.contains(&made.context.event_id))
                })
                .cloned()
                .collect();
            units.sort_by_key(|(made, _)| made.context.canonical());
            if rng.percent(40) {
                for at in (1..units.len()).rev() {
                    units.swap(at, rng.below(at + 1));
                }
            }
            for (made, valid) in &units {
                self.receive(made, *valid, step);
            }
        }

        /// Both states match: every verdict, what each suggestion stands
        /// as, what waits, the blobs imported, and the document.
        fn same(&self, step: &str) {
            let (new, old) = (&self.new, &self.old);
            assert_eq!(new.derived, old.derived, "{step}: verdicts and standing");
            assert_eq!(new.refused(), old.refused(), "{step}: refused");
            assert_eq!(new.held(), old.held(), "{step}: waiting");
            assert_eq!(new.open(), old.open(), "{step}: open");
            assert_eq!(new.dismissed(), old.dismissed(), "{step}: dismissed");
            assert_eq!(new.accepted(), old.accepted(), "{step}: accepted");
            assert_eq!(new.imported, old.imported, "{step}: imported");
            assert_eq!(new.unimportable, old.unimportable, "{step}: unimportable");
            assert_eq!(new.awaited_peers(), old.awaited_peers(), "{step}: awaited");
            assert_eq!(
                new.depends_on_refused(),
                old.depends_on_refused(),
                "{step}: depends on refused"
            );
            assert_eq!(
                new.doc.oplog_vv(),
                old.doc.oplog_vv(),
                "{step}: the document's operations"
            );
            assert_eq!(
                new.doc.get_deep_value(),
                old.doc.get_deep_value(),
                "{step}: the document"
            );
            assert_eq!(
                new.short_accepts(),
                old.short_accepts(),
                "{step}: short accepts"
            );
            assert_eq!(new.behind_base(), old.behind_base(), "{step}: behind");
            for peer in new.ledger.keys().chain(old.ledger.keys()) {
                assert_eq!(new.committed_end(*peer), old.committed_end(*peer), "{step}");
                assert_eq!(new.applied_end(*peer), old.applied_end(*peer), "{step}");
            }
        }
    }

    /// Over generated histories, a state that derives, for each unit handed
    /// over, only the verdicts that unit can change holds, after every
    /// step, what a state that derives everything from every unit at each
    /// refresh holds: every verdict of steps 6 and 7, each suggestion's
    /// standing, the blobs imported and the document. The histories have
    /// several writers, units under an incarnation each and many under one,
    /// blobs that overlap or are sent again, re-submissions, suggestions
    /// with accepts and dismisses, units handed over in any order, refused
    /// by the write rule and later valid, made late, states built again,
    /// states loaded from a compaction, and states loaded from a
    /// history-free export and from compactions made since, with accepts
    /// of suggestions the export left out: their targets handed over
    /// before the accept, after it, or never, and made late once the
    /// accept applied.
    #[test]
    fn deriving_what_a_unit_changes_holds_what_deriving_everything_holds() {
        let mut reached = Reached::default();
        for round in 0..24u64 {
            let mut history = History::new(0x005e_ed0f_0e7d_1c75 ^ round);
            let mut rng = Seeded(0xd1ff_0000 + round);
            let mut twins = Twins::new();
            let mut waiting: Vec<Made> = Vec::new();
            for at in 0..300 {
                let step = format!("round {round}, step {at}");
                match rng.below(100) {
                    // Writers write; their units reach the replica later,
                    // in another order.
                    0..35 => {
                        if let Some(made) = history.step() {
                            reached.lent_units += usize::from(
                                made.edit && {
                                    let author = made.context.author;
                                    history
                                        .pens
                                        .iter()
                                        .any(|pen| pen.author == author && pen.lent.is_some())
                                },
                            );
                            waiting.push(made);
                        }
                    }
                    35..70 if !waiting.is_empty() => {
                        let made = waiting.swap_remove(rng.below(waiting.len()));
                        let valid = rng.percent(85);
                        let id = made.context.event_id;
                        let imported = twins.new.imported.clone();
                        let short = twins.new.short_accepts();
                        if made.context.role == Role::Snapshot && rng.percent(50) {
                            // Applied without being counted first.
                            reached.snapshot_units_alone += 1;
                            assert_eq!(
                                twins.new.apply(&made.context, &Change::Snapshot),
                                twins.old.apply(&made.context, &Change::Snapshot),
                            );
                        } else {
                            twins.receive(&made, valid, &step);
                        }
                        reached.refused_after_applied += imported
                            .iter()
                            .filter(|id| twins.new.derived.overlapped.contains(*id))
                            .count();
                        reached.short_settled += short
                            .iter()
                            .filter(|id| twins.new.derived.effective.contains(*id))
                            .count();
                        twins.held.insert(id, (made, valid));
                    }
                    // A unit refused by the write rule turns valid: applied
                    // to the state as it is, or the state built again.
                    70..78 => {
                        let refused: Vec<EventId> = twins
                            .held
                            .iter()
                            .filter(|(_, (_, valid))| !valid)
                            .map(|(id, _)| *id)
                            .collect();
                        if !refused.is_empty() {
                            let id = refused[rng.below(refused.len())];
                            let entry = twins.held.get_mut(&id).unwrap();
                            entry.1 = true;
                            let made = entry.0.clone();
                            if rng.percent(50) {
                                reached.applied_later += 1;
                                twins.receive(&made, true, &step);
                            } else {
                                reached.rebuilds += 1;
                                twins.rebuild(&mut rng, &step);
                            }
                        }
                    }
                    // A valid unit made late: the state is built again
                    // without it.
                    78..84 => {
                        let included = twins.base.as_ref().map(|(_, included)| included.clone());
                        let valid: Vec<EventId> = twins
                            .held
                            .iter()
                            .filter(|(id, (_, valid))| {
                                *valid
                                    && !included
                                        .as_ref()
                                        .is_some_and(|included| included.contains(*id))
                            })
                            .map(|(id, _)| *id)
                            .collect();
                        if !valid.is_empty() {
                            let id = valid[rng.below(valid.len())];
                            twins.held.get_mut(&id).unwrap().1 = false;
                            let effective = twins.new.derived.effective.clone();
                            reached.rebuilds += 1;
                            twins.rebuild(&mut rng, &step);
                            reached.short_again +=
                                twins.new.short_accepts().intersection(&effective).count();
                        }
                    }
                    // A unit handed over again, as a replica does when it
                    // settles what waited.
                    84..90 => {
                        let held: Vec<(Made, bool)> = twins.held.values().cloned().collect();
                        if !held.is_empty() {
                            let (made, valid) = held[rng.below(held.len())].clone();
                            twins.receive(&made, valid, &step);
                        }
                    }
                    // A compaction, which the states are built on from then.
                    90..92 => {
                        let (bytes, included) = twins.new.compact();
                        assert_eq!(twins.old.compact(), (bytes.clone(), included.clone()));
                        if crate::snapshot::check(&bytes).is_ok() {
                            let mut all = included;
                            if let Some((_, before)) = &twins.base {
                                all.extend(before.iter().copied());
                            }
                            twins.base = Some((bytes, all));
                            reached.loaded += 1;
                            reached.compacted_over_export += usize::from(twins.export);
                            twins.rebuild(&mut rng, &step);
                        }
                    }
                    // A history-free export, which the states are built on
                    // from then, marked as loaded from one, as at a
                    // replica that started from a space snapshot; its
                    // cover is what a compaction would include, and holds
                    // the suggestions it leaves out.
                    92..94 => {
                        let bytes = twins.new.export_history_free();
                        assert_eq!(twins.old.export_history_free(), bytes);
                        if let Ok(bytes) = bytes {
                            let (_, included) = twins.new.compact();
                            let mut all = included;
                            if let Some((_, before)) = &twins.base {
                                all.extend(before.iter().copied());
                            }
                            twins.base = Some((bytes, all));
                            twins.export = true;
                            reached.loaded_from_export += 1;
                            twins.rebuild(&mut rng, &step);
                        }
                    }
                    _ => {
                        reached.rebuilds += 1;
                        twins.rebuild(&mut rng, &step);
                    }
                }
                twins.same(&step);
                let state = &twins.new;
                reached.refused_at_step_6 += state.derived.overlapped.len();
                // A re-submission accepted that the unit it names, counted
                // earlier in canonical order, would otherwise overlap.
                reached.resubmitted_and_accepted += state
                    .resubmits
                    .iter()
                    .filter(|(id, named)| {
                        state.imported.contains(*id)
                            && state.edits.get(*id).is_some_and(|(place, written)| {
                                state.ledger.get(&written.peer).is_some_and(|units| {
                                    units
                                        .range(..*place)
                                        .any(|(_, counted)| counted.unit == **named)
                                })
                            })
                    })
                    .count();
                reached.accepted += twins.new.derived.accepted.len();
                reached.dismissed += twins.new.dismissed().len();
                reached.waiting += twins.new.held().len();
                reached.pending_in_loro += twins.new.awaited_peers().len();
                reached.short_accepts += twins.new.short_accepts().len();
            }
        }
        for (case, count) in [
            ("units of a lent document", reached.lent_units),
            ("units refused at step 6", reached.refused_at_step_6),
            ("a unit refused once applied", reached.refused_after_applied),
            ("re-submissions applied", reached.resubmitted_and_accepted),
            ("accepted suggestions", reached.accepted),
            ("dismissed suggestions", reached.dismissed),
            ("accepts and dismisses waiting", reached.waiting),
            ("units applied later", reached.applied_later),
            ("states built again", reached.rebuilds),
            ("states loaded", reached.loaded),
            ("snapshot units not counted", reached.snapshot_units_alone),
            ("operations pending in Loro", reached.pending_in_loro),
            ("states loaded from an export", reached.loaded_from_export),
            (
                "compactions made over an export",
                reached.compacted_over_export,
            ),
            ("accepts short over an export", reached.short_accepts),
            (
                "short accepts settled by a unit handed over",
                reached.short_settled,
            ),
            (
                "accepts short again once their target turned late",
                reached.short_again,
            ),
        ] {
            assert!(count > 0, "no {case}: {reached:?}");
        }
    }
    /// A snapshot unit applied without being counted adds its `resubmits`
    /// and derives nothing, here one the replica held already
    /// ([`State::hold`]). The next unit handed over derives every verdict:
    /// a re-submission whose chain passes through the snapshot unit no
    /// longer counts the unit the chain reaches.
    #[test]
    fn a_link_of_a_snapshot_unit_applied_alone_is_read_with_the_next_unit() {
        let (first, first_content) = own_edit("", "a");
        let (late, late_content) = own_edit("a", "b");
        let snapshot = Context::new([0; 32], [1; 16], [3; 32], [2; 32], 1, 3, Role::Snapshot)
            .with_resubmits(Some([2; 32]));
        let mut state = State::new();
        state.count(&unit(1, 1, None), &first_content);
        state.apply(&unit(1, 1, None), &Change::Edit(first));
        state.hold([[3; 32]]);
        // Unit 2 is counted. Unit 4 re-submits it through unit 3, whose
        // `resubmits` is not held yet.
        state.count(&unit(2, 2, None), &late_content);
        state.count(&unit(4, 4, Some(3)), &late_content);
        assert_eq!(
            state.apply(&unit(4, 4, Some(3)), &Change::Edit(late)),
            Outcome::Refused(LoroClass::LoroOverlap)
        );
        assert_eq!(state.apply(&snapshot, &Change::Snapshot), Outcome::Applied);
        // A unit of another peer: nothing of unit 4's peer is newly counted.
        assert_eq!(
            state.apply(&context(9), &Change::Edit(edit(7, "hello"))),
            Outcome::Applied
        );
        assert!(state.refused().is_empty());
        assert_eq!(state.doc().get_text("t").len_unicode(), 7);
    }

    /// A unit applied without being counted is first counted, and its
    /// `resubmits` first held, when it is applied: applied at an earlier
    /// place, it refuses the later unit it overlaps; adding the link that
    /// completes a chain, it accepts the unit whose chain that is.
    #[test]
    fn a_unit_applied_without_being_counted_changes_the_verdicts_a_counted_one_changes() {
        let (first, _) = own_edit("", "a");
        let (late, late_content) = own_edit("a", "b");
        let (other, _) = own_edit("a", "c");
        let mut state = State::new();
        assert_eq!(
            state.apply(&unit(3, 3, None), &Change::Edit(other)),
            Outcome::Applied
        );
        assert_eq!(
            state.apply(&unit(2, 2, None), &Change::Edit(late.clone())),
            Outcome::Applied
        );
        assert_eq!(state.refused(), vec![([3; 32], LoroClass::LoroOverlap)]);

        let mut state = State::new();
        state.apply(&unit(1, 1, None), &Change::Edit(first));
        state.count(&unit(2, 2, None), &late_content);
        // Unit 4 names unit 5, which is not held: unit 2 counts.
        assert_eq!(
            state.apply(&unit(4, 4, Some(5)), &Change::Edit(late.clone())),
            Outcome::Refused(LoroClass::LoroOverlap)
        );
        // Unit 5 names unit 2: unit 4's chain reaches it. Unit 5 itself
        // overlaps unit 4, which it does not re-submit.
        assert_eq!(
            state.apply(&unit(5, 5, Some(2)), &Change::Edit(late)),
            Outcome::Refused(LoroClass::LoroOverlap)
        );
        assert_eq!(state.refused(), vec![([5; 32], LoroClass::LoroOverlap)]);
        assert_eq!(state.doc().get_text("t").to_string(), "ba");
    }

    /// A unit that step 6 does not count, here an accept, still adds its
    /// `resubmits` when it is counted, and every verdict is derived: the
    /// unit whose chain passes through it no longer counts the unit the
    /// chain reaches.
    #[test]
    fn a_link_of_a_unit_step_6_does_not_count_is_read_when_the_unit_is_counted() {
        let (first, first_content) = own_edit("", "a");
        let (late, late_content) = own_edit("a", "b");
        let mut state = State::new();
        state.count(&unit(1, 1, None), &first_content);
        state.apply(&unit(1, 1, None), &Change::Edit(first));
        state.count(&unit(2, 2, None), &late_content);
        state.count(&unit(4, 4, Some(3)), &late_content);
        assert_eq!(
            state.apply(&unit(4, 4, Some(3)), &Change::Edit(late)),
            Outcome::Refused(LoroClass::LoroOverlap)
        );
        let accept = crate::content::Content::accept([[9; 32]]).encode();
        state.count(&unit(3, 3, Some(2)), &accept);
        assert!(state.refused().is_empty());
        assert_eq!(state.doc().get_text("t").to_string(), "ba");
    }

    /// Blobs the pinned Loro panics on, as edits and as suggestions that
    /// are accepted or previewed, among edits that overlap, in any order:
    /// a state that derives what each unit changes holds, after every
    /// unit, what a state that derives everything from every unit holds,
    /// and builds its document again at the same units.
    #[test]
    fn blobs_loro_panics_on_leave_what_deriving_everything_leaves() {
        let crafted = panicking_edits();
        let mut panicked = 0;
        let mut imported_again = 0;
        for round in 0..300u64 {
            let mut rng = Seeded(0x0bad_b10b_0000 + round);
            let mut new = State::new();
            let mut old = State::new();
            old.from_every_unit = true;
            let mut order: Vec<u8> = (1..=14).collect();
            for at in (1..order.len()).rev() {
                order.swap(at, rng.below(at + 1));
            }
            let kinds: Vec<usize> = (0..=14).map(|_| rng.below(10)).collect();
            for id in order {
                let step = format!("round {round}, unit {id}");
                let change = match kinds[usize::from(id)] {
                    0..5 => Change::Edit(edit([7, 9, 11][usize::from(id % 3)], "hello")),
                    5 | 6 => Change::Edit(crafted[usize::from(id % 2)].clone()),
                    7 => Change::Suggestion(crafted[usize::from(id % 2)].clone()),
                    8 => Change::Suggestion(edit(20 + u64::from(id), "sugg.")),
                    _ => Change::Accept(vec![[1 + rng.below(14) as u8; 32]]),
                };
                if rng.percent(30) {
                    for target in 1..=14u8 {
                        assert_eq!(
                            new.preview(&[target; 32]).is_some(),
                            old.preview(&[target; 32]).is_some(),
                            "{step}: the preview of {target}"
                        );
                    }
                }
                let generations = (new.generation(), old.generation());
                let before = new.panicked.lock().unwrap().len();
                assert_eq!(
                    new.apply(&context(id), &change),
                    old.apply(&context(id), &change),
                    "{step}: the outcome"
                );
                assert_eq!(
                    new.generation() != generations.0,
                    old.generation() != generations.1,
                    "{step}: the document built again"
                );
                let after = new.panicked.lock().unwrap().len();
                panicked += after - before;
                imported_again += usize::from(after != before && !new.imported.is_empty());
                assert_eq!(new.derived, old.derived, "{step}: verdicts and standing");
                assert_eq!(new.imported, old.imported, "{step}: imported");
                assert_eq!(new.unimportable, old.unimportable, "{step}: unimportable");
                assert_eq!(
                    *new.panicked.lock().unwrap(),
                    *old.panicked.lock().unwrap(),
                    "{step}: panicked"
                );
                assert_eq!(
                    new.doc.oplog_vv(),
                    old.doc.oplog_vv(),
                    "{step}: the document's operations"
                );
                assert_eq!(
                    new.doc.get_deep_value(),
                    old.doc.get_deep_value(),
                    "{step}: the document"
                );
            }
        }
        assert!(panicked > 100, "{panicked} imports panicked");
        assert!(
            imported_again > 20,
            "{imported_again} documents imported other blobs again after a panic"
        );
    }
}
