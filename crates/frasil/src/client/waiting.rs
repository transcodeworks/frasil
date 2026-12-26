//! A device's own edits that wait on a refused unit that cannot return,
//! written again (adapter-loro.md, 3.3 Merge and rebuild, "Written
//! again").
//!
//! An edit a writer made over another writer's operations rests on them:
//! when that writer's unit is refused, or late under a checkpoint, the
//! edit stays accepted and its operations wait inside Loro, out of the
//! document, at every replica (`LoroDependsOnRefused`). They come back
//! only if the refused unit's operations do, re-submitted by its author.
//!
//! While that author can still re-submit it, being a member that writes in
//! the space as this device judges it, the edits wait for it, and the
//! history reports them as waiting. Once the author of one of the units an
//! edit waits on, directly or through other waiting edits, cannot, the
//! device that wrote the edit writes it again, once: its own
//! operations, replayed in the order they were written onto the document
//! as it is now ([`super::rebase`]) under a fresh incarnation, and nothing
//! of any other writer. Just before, in the same commit, it writes a
//! **withdrawal** of the waiting incarnations: an edit made over them that
//! deletes what they inserted. A withdrawal waits on the edits it
//! withdraws, so that if the refused unit's operations ever return (its
//! author granted again, or its refusal voided), the waiting edits and
//! their withdrawal apply together, and the text reads once, as it was
//! written again. One withdrawal covers every waiting incarnation that
//! waits on the same refused units, which apply together.
//!
//! A lent document's holder expresses the lent incarnation itself
//! ([`super::lent`]); this pass leaves that incarnation alone.

use super::rebase::{Mapping, element_of, replay_own_runs};
use crate::device::{Engine, UnitParts};
use crate::documents::{edit_contents, expressed_again_record, loro_state, text_incarnations};
use crate::error::{Error, Result};
use crate::replica::Replica;
use frasil_adapter::Adapter as _;
use frasil_adapter_loro::write::Writer;
use frasil_adapter_loro::{Change, Counter, Incarnation, Loro, PeerId};
use frasil_events::EventId;
use frasil_space::Level;
use frasil_units::runtime::Stream;
use frasil_units::stream::StreamId;
use loro::cursor::{Cursor, Side};
use loro::event::{Diff, ListDiffItem};
use loro::{
    ContainerID, ContainerType, Frontiers, ID, IdLp, LoroDoc, TextDelta, TreeExternalDiff, TreeID,
    TreeParentId,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// One incarnation of this device whose edits wait in a stream: its peer,
/// the counters of the waiting operations, and the refused units they
/// wait on, directly or through other waiting units.
#[derive(Debug, Clone)]
struct Waiting {
    incarnation: u64,
    peer: PeerId,
    from: Counter,
    end: Counter,
    rests_on: BTreeSet<[u8; 32]>,
}

/// What writes a stream's waiting incarnations again: the documents that
/// hold the withdrawals and the document that holds the replays, each
/// with its writer, in the order their units are written.
struct Again {
    docs: Vec<(LoroDoc, Writer)>,
    /// The incarnations written again: those a withdrawal or a replay
    /// holds an operation of.
    expressed: Vec<u64>,
    /// The incarnations that hold nothing to write, or that cannot be
    /// read as one change after another.
    nothing: Vec<u64>,
    /// What had no place in the document as it is now.
    left_out: Vec<String>,
}

fn adapter(error: impl core::fmt::Display) -> Error {
    Error::Adapter(error.to_string())
}

/// Whether a refused unit may still return: its author can re-submit it,
/// being a member that writes in the space as the replica judges it now
/// (units.md, 3.11, "Re-submission"). A unit the replica does not hold is
/// taken to.
fn may_return(replica: &Replica, unit: &[u8; 32]) -> bool {
    replica
        .event(EventId(*unit))
        .is_none_or(|event| replica.level_of(event.author()) >= Some(Level::Write))
}

impl Engine {
    /// Writes again this device's own edits that wait on a refused unit's
    /// operations that cannot return, in every Loro document of the space,
    /// each document under a lock of its own. In one commit per document:
    /// a withdrawal of what the waiting incarnations inserted, one for
    /// each set of refused units they wait on, then the same changes, in
    /// the order they were written, replayed onto the document as it is
    /// now under one fresh incarnation, with the record that the
    /// incarnations were expressed again (at-rest.md, the `state` record's
    /// key 8). Returns the units written, and one line for each thing that
    /// had no place in the document as it is now and for each document
    /// whose edits could not be written again.
    ///
    /// An incarnation waits while every refused unit it waits on may still
    /// be re-submitted by its author. It is written again once. One whose
    /// operations the device cannot read, as when it dropped the body of
    /// the late unit they rest on, stays waiting, and so does a withdrawal;
    /// so do the edits of a document whose writing failed: they are set
    /// aside, reported, and tried again once the device is opened again.
    ///
    /// A document whose edits cannot be written again is reported in the
    /// lines returned, and the pass goes on to the next; while the device
    /// may not write in the space, nothing is written.
    pub(crate) async fn write_waiting_edits_again(
        &self,
        space: EventId,
    ) -> (Vec<EventId>, Vec<String>) {
        let me = self.device_id();
        let mut written = Vec::new();
        let mut left_out = Vec::new();
        let streams: Vec<StreamId> = {
            let state = self.lock().await;
            if Self::check_may_write_units(&state, &space).is_err() {
                return (written, left_out);
            }
            match state.replicas.get(&space) {
                Some(replica) if replica.level_of(&me) >= Some(Level::Write) => replica
                    .streams()
                    .filter(|(_, type_)| *type_ == frasil_adapter_loro::TYPE)
                    .map(|(stream, _)| *stream)
                    .collect(),
                _ => return (written, left_out),
            }
        };
        for stream in streams {
            let mut state = self.lock_to_write().await;
            if Self::check_may_write_units(&state, &space).is_err() {
                break;
            }
            let Some(replica) = state.replicas.get(&space) else {
                break;
            };
            let waiting: Vec<Waiting> = waiting_incarnations(&state, replica, space, stream, me.0)
                .into_iter()
                .filter(|waits| !waits.rests_on.iter().all(|unit| may_return(replica, unit)))
                .collect();
            if waiting.is_empty() {
                continue;
            }
            let Some(opening) = replica.opening_of(&stream) else {
                continue;
            };
            let (seq, _) = Self::next(&state, &space, &me);
            let set_aside = |state: &mut crate::device::State| {
                state.nothing_to_write_again.extend(
                    waiting
                        .iter()
                        .map(|waits| (space, stream, waits.incarnation)),
                );
            };
            let again = match again(replica, space, stream, me.0, seq, &waiting) {
                Ok(Some(again)) => again,
                Ok(None) => continue,
                Err(error) => {
                    set_aside(&mut state);
                    left_out.push(format!(
                        "edits waiting in stream {} are not written again: {error}",
                        hex(&stream)
                    ));
                    continue;
                }
            };
            state.nothing_to_write_again.extend(
                again
                    .nothing
                    .iter()
                    .map(|incarnation| (space, stream, *incarnation)),
            );
            if again.docs.is_empty() {
                left_out.extend(again.left_out);
                continue;
            }
            // At rest in the commit of the first unit that writes the
            // incarnations again, never before.
            let keys: Vec<(EventId, StreamId, u64)> = again
                .expressed
                .iter()
                .map(|incarnation| (space, stream, *incarnation))
                .collect();
            state.expressed_again.extend(keys.iter().copied());
            let units = match expressed_again_record(&mut state, space).await {
                Ok(record) => {
                    let type_ = opening.type_.clone();
                    let docs = again.docs;
                    self.write_chain(
                        &mut state,
                        space,
                        stream,
                        Some(opening),
                        &type_,
                        |_, _, _, measure| {
                            let mut records: Vec<_> = record.into_iter().collect();
                            let mut parts = Vec::new();
                            for (doc, mut writer) in docs {
                                for content in edit_contents(&doc, &mut writer, measure)? {
                                    parts.push(UnitParts {
                                        content,
                                        records: std::mem::take(&mut records),
                                        ..UnitParts::default()
                                    });
                                }
                            }
                            Ok(parts)
                        },
                    )
                    .await
                }
                Err(error) => Err(error),
            };
            match units {
                Ok(units) => {
                    written.extend(units);
                    left_out.extend(again.left_out);
                }
                Err(error) => {
                    for key in &keys {
                        state.expressed_again.remove(key);
                    }
                    // Nothing in this space is written now: the next
                    // upkeep tries again.
                    if matches!(
                        error,
                        Error::NotAllowed(_)
                            | Error::Class(_)
                            | Error::SyncBeforeWriting
                            | Error::RotationDue
                    ) {
                        break;
                    }
                    set_aside(&mut state);
                    left_out.push(format!(
                        "edits waiting in stream {} are not written again: {error}",
                        hex(&stream)
                    ));
                }
            }
        }
        (written, left_out)
    }
}

fn hex(stream: &StreamId) -> String {
    stream.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// This device's incarnations whose edits wait on a refused unit in a
/// stream, ascending: the order in which they were begun, each with the
/// refused units it waits on. Left out: the incarnation lent now, whose
/// holder expresses it; one expressed again already; one set aside; and an
/// edit that rests directly on an operation of an incarnation expressed
/// again, which is that one's withdrawal.
fn waiting_incarnations(
    state: &crate::device::State,
    replica: &Replica,
    space: EventId,
    stream: StreamId,
    author: [u8; 32],
) -> Vec<Waiting> {
    let Some(loro) = loro_state(replica, &stream) else {
        return Vec::new();
    };
    let peer_of = |incarnation: u64| {
        Incarnation {
            space: space.0,
            stream,
            author,
            incarnation,
        }
        .peer()
    };
    let lent = state
        .lent
        .get(&(space, stream))
        .map(|entry| entry.incarnation.incarnation);
    let expressed: BTreeSet<PeerId> = state
        .expressed_again
        .iter()
        .filter(|(s, t, _)| *s == space && *t == stream)
        .map(|(_, _, incarnation)| peer_of(*incarnation))
        .collect();
    let mut found: BTreeMap<u64, Waiting> = BTreeMap::new();
    for waiting in loro.waiting_edits() {
        let edit = waiting.written;
        let key = (space, stream, edit.incarnation);
        if peer_of(edit.incarnation) != edit.peer
            || lent == Some(edit.incarnation)
            || expressed.contains(&edit.peer)
            || state.nothing_to_write_again.contains(&key)
            || edit.deps.iter().any(|op| expressed.contains(&op.peer))
        {
            continue;
        }
        let entry = found.entry(edit.incarnation).or_insert(Waiting {
            incarnation: edit.incarnation,
            peer: edit.peer,
            from: edit.span.start,
            end: edit.span.end,
            rests_on: BTreeSet::new(),
        });
        entry.from = entry.from.min(edit.span.start);
        entry.end = entry.end.max(edit.span.end);
        entry.rests_on.extend(waiting.rests_on);
    }
    found.into_values().collect()
}

/// What writes a stream's waiting incarnations again; `None` when the
/// replica does not read the stream.
fn again(
    replica: &Replica,
    space: EventId,
    stream: StreamId,
    author: [u8; 32],
    seq: u64,
    waiting: &[Waiting],
) -> Result<Option<Again>> {
    let Some(runtime) = replica
        .stream(&stream)
        .and_then(|runtime| runtime.as_any().downcast_ref::<Stream<Loro>>())
    else {
        return Ok(None);
    };
    let Some(loro) = loro_state(replica, &stream) else {
        return Ok(None);
    };
    // The document with every edit the replica holds of the stream: the
    // refused ones, and the accepted ones that wait on them. Only this
    // device's own operations are read from it.
    let old = loro.doc().fork();
    let held: BTreeSet<[u8; 32]> = loro
        .waiting_edits()
        .into_iter()
        .map(|edit| edit.id)
        .collect();
    for unit in runtime.units() {
        if unit.valid && !held.contains(&unit.context.event_id) {
            continue;
        }
        if let Ok(Change::Edit(edit)) = runtime.adapter().decode(&unit.content, &unit.context) {
            let _ = old.import(&edit.blob);
        }
    }
    let mut again = Again {
        docs: Vec::new(),
        expressed: Vec::new(),
        nothing: Vec::new(),
        left_out: Vec::new(),
    };
    // The document as it is now, which takes the changes written again.
    // A copy holds none of the operations that wait, nor their containers.
    let target = loro.doc().fork();
    // What each incarnation inserted, read before any peer is chosen: an
    // incarnation the device cannot read stays waiting. `old` is checked
    // out at each one's version just after it, then back to its latest.
    let mut plans: Vec<(Waiting, Withdrawal)> = Vec::new();
    for waits in waiting {
        if old.oplog_vv().get(&waits.peer).copied().unwrap_or(0) < waits.end {
            // Not read again at each upkeep: the document is copied to
            // read it.
            again.nothing.push(waits.incarnation);
            continue;
        }
        match withdrawal(&old, waits) {
            Some(mut plan) => {
                plan.keep_placed(&target, waiting);
                plans.push((waits.clone(), plan));
            }
            None => again.nothing.push(waits.incarnation),
        }
    }
    old.checkout_to_latest();
    if plans.is_empty() {
        return Ok(Some(again));
    }
    // One withdrawal for the incarnations that wait on the same refused
    // units: they apply together, and so does it.
    let mut groups: BTreeMap<&BTreeSet<[u8; 32]>, Vec<usize>> = BTreeMap::new();
    for (at, (waits, plan)) in plans.iter().enumerate() {
        if !plan.is_empty() {
            groups.entry(&waits.rests_on).or_default().push(at);
        }
    }
    // An incarnation for each withdrawal and one for the replays, each at
    // or below the `seq` of the unit that begins it (adapter-loro.md,
    // section 3.2, step 3).
    let mut fresh =
        text_incarnations(Some(loro), space, stream, author, seq, groups.len() + 1)?.into_iter();
    let mut next = || {
        fresh
            .next()
            .ok_or(Error::Invalid("an edit has an incarnation"))
    };
    let mut withdrawn: BTreeSet<u64> = BTreeSet::new();
    for members in groups.values() {
        // Made at the version just after the waiting operations: it rests
        // on them, and on nothing written since.
        let after: Vec<ID> = members
            .iter()
            .map(|at| {
                let waits = &plans[*at].0;
                ID::new(waits.peer, waits.end - 1)
            })
            .collect();
        let doc = old.fork_at(&Frontiers::from(after)).map_err(adapter)?;
        let incarnation = next()?;
        let writer = Writer::new(&doc, incarnation).map_err(adapter)?;
        let mut cache = HashMap::new();
        for at in members {
            plans[*at].1.apply(&doc, &mut cache).map_err(adapter)?;
        }
        doc.commit();
        if doc.oplog_vv().get(&incarnation.peer()).copied() > Some(0) {
            withdrawn.extend(members.iter().map(|at| plans[*at].0.incarnation));
            again.docs.push((doc, writer));
        }
    }
    // The same changes on the document as it is now, in the order they
    // were written, under one incarnation: a later one finds what an
    // earlier one wrote.
    let incarnation = next()?;
    target.set_record_timestamp(true);
    let writer = Writer::new(&target, incarnation).map_err(adapter)?;
    let runs: Vec<(u64, Counter)> = plans
        .iter()
        .map(|(waits, _)| (waits.peer, waits.from))
        .collect();
    let mut map = Mapping::default();
    let replayed = replay_own_runs(&old, &target, &runs, &mut map);
    let mut end = 0;
    for ((waits, _), (lines, now)) in plans.iter().zip(replayed) {
        again.left_out.extend(lines);
        if now > end || withdrawn.contains(&waits.incarnation) {
            again.expressed.push(waits.incarnation);
        } else {
            again.nothing.push(waits.incarnation);
        }
        end = now;
    }
    if end > 0 {
        again.docs.push((target, writer));
    }
    Ok(Some(again))
}

/// What a waiting change inserted, named by Loro's IDs, to delete at the
/// version just after it and the other waiting changes withdrawn with it.
#[derive(Default)]
struct Withdrawal {
    /// Characters of a text and items of a list the change inserted, by
    /// container.
    elements: Vec<(ContainerID, Vec<ID>)>,
    /// Items of a movable list the change created, by element, by
    /// container.
    items: Vec<(ContainerID, HashSet<IdLp>)>,
    /// Tree nodes the change created, each with the parent it was created
    /// under.
    nodes: Vec<(ContainerID, TreeID, TreeParentId)>,
    /// The steps the change added to counters.
    counters: Vec<(ContainerID, f64)>,
}

impl Withdrawal {
    /// Whether the change inserted nothing.
    fn is_empty(&self) -> bool {
        self.elements.iter().all(|(_, ids)| ids.is_empty())
            && self.items.iter().all(|(_, items)| items.is_empty())
            && self.nodes.is_empty()
            && self.counters.is_empty()
    }

    /// Keeps what the change written again has a place for in `now`, the
    /// document as it is: what the change inserted in a container, or
    /// under a tree node, that `now` holds or that one of the `waiting`
    /// incarnations made, which the change written again makes again.
    /// What it inserted in a container or under a node that only another
    /// writer's waiting or refused operation made is left out of the
    /// change written again, so it is not withdrawn either: it waits, and
    /// enters the document if that operation does.
    fn keep_placed(&mut self, now: &LoroDoc, waiting: &[Waiting]) {
        let own = |peer: PeerId, counter: Counter| {
            waiting
                .iter()
                .any(|waits| waits.peer == peer && (waits.from..waits.end).contains(&counter))
        };
        let placed = |id: &ContainerID| match id {
            ContainerID::Root { .. } => true,
            ContainerID::Normal { peer, counter, .. } => {
                own(*peer, *counter) || now.has_container(id)
            }
        };
        self.elements.retain(|(id, _)| placed(id));
        self.items.retain(|(id, _)| placed(id));
        self.counters
            .retain(|(id, step)| placed(id) && *step != 0.0);
        self.nodes.retain(|(id, _, parent)| {
            placed(id)
                && match parent {
                    TreeParentId::Root => true,
                    TreeParentId::Node(node) => {
                        let tree = now.get_tree(id.clone());
                        own(node.peer, node.counter)
                            || (tree.contains(*node) && !tree.is_node_deleted(node).unwrap_or(true))
                    }
                    _ => false,
                }
        });
    }

    /// Deletes in `doc` what the change inserted that `doc` still shows:
    /// the characters and list items, from the last to the first, the tree
    /// nodes, and each counter's step. What the change set (a map key, a
    /// mark, a move, an item's value) and what it deleted need none:
    /// deleting twice deletes once, and a value set returns with the
    /// waiting edit as Loro orders it.
    fn apply(&self, doc: &LoroDoc, cache: &mut HashMap<ID, IdLp>) -> loro::LoroResult<()> {
        for (id, elements) in &self.elements {
            let mut shown: Vec<usize> = elements
                .iter()
                .filter_map(|element| {
                    let cursor = Cursor::new(Some(*element), id.clone(), Side::Middle, 0);
                    let pos = doc.get_cursor_pos(&cursor).ok()?.current.pos;
                    (element_at(doc, id, pos) == Some(*element)).then_some(pos)
                })
                .collect();
            shown.sort_unstable();
            shown.dedup();
            for (at, len) in runs(&shown).into_iter().rev() {
                match id.container_type() {
                    ContainerType::Text => doc.get_text(id.clone()).delete(at, len)?,
                    ContainerType::List => doc.get_list(id.clone()).delete(at, len)?,
                    _ => {}
                }
            }
        }
        for (id, items) in &self.items {
            let list = doc.get_movable_list(id.clone());
            for at in (0..list.len()).rev() {
                let item = list
                    .get_cursor(at, Side::Middle)
                    .and_then(|cursor| cursor.id)
                    .and_then(|slot| element_of(doc, cache, slot));
                if item.is_some_and(|item| items.contains(&item)) {
                    list.delete(at, 1)?;
                }
            }
        }
        for (id, node, _) in &self.nodes {
            let tree = doc.get_tree(id.clone());
            if tree.contains(*node) && !tree.is_node_deleted(node).unwrap_or(true) {
                tree.delete(*node)?;
            }
        }
        for (id, step) in &self.counters {
            doc.get_counter(id.clone()).decrement(*step)?;
        }
        Ok(())
    }
}

/// The ID of the element at `pos` of a text or a list in `doc`.
fn element_at(doc: &LoroDoc, id: &ContainerID, pos: usize) -> Option<ID> {
    match id.container_type() {
        ContainerType::Text => doc
            .get_text(id.clone())
            .get_cursor(pos, Side::Middle)
            .and_then(|cursor| cursor.id),
        ContainerType::List => doc.get_list(id.clone()).get_id_at(pos),
        _ => None,
    }
}

/// Ascending positions, as runs: where each starts and how long it is.
fn runs(positions: &[usize]) -> Vec<(usize, usize)> {
    let mut runs: Vec<(usize, usize)> = Vec::new();
    for pos in positions {
        match runs.last_mut() {
            Some((at, len)) if *at + *len == *pos => *len += 1,
            _ => runs.push((*pos, 1)),
        }
    }
    runs
}

/// Reads what the waiting operations of one incarnation inserted, in
/// `old`, which holds them, and leaves `old` checked out just after them.
/// `None` when they are not one change after another of that incarnation
/// alone, so that the version just after them is not the version before
/// them with them applied; or when Loro does not read them.
fn withdrawal(old: &LoroDoc, waits: &Waiting) -> Option<Withdrawal> {
    let peer = waits.peer;
    let first = old.get_change(ID::new(peer, waits.from))?;
    let parent = if first.id.counter < waits.from {
        Frontiers::from(ID::new(peer, waits.from - 1))
    } else {
        first.deps.clone()
    };
    let mut at = first.id.counter + Counter::try_from(first.len).ok()?;
    while at < waits.end {
        let change = old.get_change(ID::new(peer, at))?;
        if change.deps != Frontiers::from(ID::new(peer, at - 1)) {
            return None;
        }
        at = change.id.counter + Counter::try_from(change.len).ok()?;
    }
    let after = Frontiers::from(ID::new(peer, waits.end - 1));
    let batch = old.diff(&parent, &after).ok()?;
    old.checkout(&after).ok()?;
    let mut withdrawal = Withdrawal::default();
    let mut cache = HashMap::new();
    for (id, diff) in batch.iter() {
        // A container the change created goes with what holds it, or is
        // the value of a key the change written again sets later.
        if let ContainerID::Normal {
            peer: by, counter, ..
        } = id
            && *by == peer
            && (waits.from..waits.end).contains(counter)
        {
            continue;
        }
        match diff {
            Diff::Text(delta) => {
                let mut ids = Vec::new();
                let mut pos = 0usize;
                for step in delta {
                    match step {
                        TextDelta::Retain { retain, .. } => pos += retain,
                        TextDelta::Insert { insert, .. } => {
                            let len = insert.chars().count();
                            ids.extend(
                                (pos..pos + len)
                                    .filter_map(|at| element_at(old, id, at))
                                    .filter(|element| element.peer == peer),
                            );
                            pos += len;
                        }
                        TextDelta::Delete { .. } => {}
                    }
                }
                withdrawal.elements.push((id.clone(), ids));
            }
            Diff::List(items) => {
                // A movable list's item that the change set reads as an
                // insertion where the item is: only an item the change
                // created is one it inserted.
                let movable = id.container_type() == ContainerType::MovableList;
                let list = movable.then(|| old.get_movable_list(id.clone()));
                let mut ids = Vec::new();
                let mut created = HashSet::new();
                let mut pos = 0usize;
                for item in items {
                    match item {
                        ListDiffItem::Retain { retain } => pos += retain,
                        ListDiffItem::Insert { insert, is_move } => {
                            match &list {
                                _ if *is_move => {}
                                None => ids.extend(
                                    (pos..pos + insert.len())
                                        .filter_map(|at| element_at(old, id, at))
                                        .filter(|element| element.peer == peer),
                                ),
                                Some(list) => created.extend(
                                    (pos..pos + insert.len())
                                        .filter(|at| list.get_creator_at(*at) == Some(peer))
                                        .filter_map(|at| {
                                            list.get_cursor(at, Side::Middle)
                                                .and_then(|cursor| cursor.id)
                                                .and_then(|slot| element_of(old, &mut cache, slot))
                                        }),
                                ),
                            }
                            pos += insert.len();
                        }
                        ListDiffItem::Delete { .. } => {}
                    }
                }
                if movable {
                    withdrawal.items.push((id.clone(), created));
                } else {
                    withdrawal.elements.push((id.clone(), ids));
                }
            }
            Diff::Tree(tree) => {
                for item in &tree.diff {
                    if let TreeExternalDiff::Create { parent, .. } = item.action {
                        withdrawal.nodes.push((id.clone(), item.target, parent));
                    }
                }
            }
            Diff::Counter(step) => withdrawal.counters.push((id.clone(), *step)),
            Diff::Map(_) | Diff::Unknown => {}
        }
    }
    Some(withdrawal)
}
