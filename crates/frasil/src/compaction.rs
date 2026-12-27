//! Compaction at a device (units.md, "Snapshot units and stream snapshots",
//! "Compacting", "Checking, using and settling a snapshot").
//!
//! [`Engine::compact`] writes a snapshot unit of one stream:
//!
//! 1. **The cut** is the unit's parents, the device's heads; `covers` is
//!    each writer's stream frontier in their past.
//! 2. **The cover**, every unit of the stream past, valid or not. The
//!    adapter compacts the state built over the snapshot in use and the
//!    cover alone; every unit of the cover the state does not include is
//!    listed in `excluded`.
//! 3. **Boundary stubs:** each unit of the cover an event outside it names
//!    as a parent, the snapshot unit included, and the earlier snapshots'
//!    stubs still so named.
//! 4. **The stream snapshot object**, sealed under the current state and
//!    named by the unit, beside every object the state still references.
//!
//! A replica checks a snapshot unit whose stream past it holds: `covers`
//! must be exactly the writers' frontiers of that past (`BadCompaction`
//! otherwise, and the snapshot is never used). A replica that holds no unit
//! of a snapshot's cover, as when a peer collected them, places against the
//! unit's signed stubs and loads the snapshot's state in place of the
//! cover. Either uses a snapshot only while its unit is valid and its
//! stream's adapter accepted its content, a suggester's being refused.

use crate::device::{Engine, UnitParts};
use crate::error::{Error, Result};
use crate::objects::parts_of;
use frasil_base::collect::CollectMap;
use frasil_crypto::device::DeviceId;
use frasil_events::{EventId, kind};
use frasil_units::Unit;
use frasil_units::body::Compacts;
use frasil_units::compaction::{boundary_stubs, cover_set, covers};
use frasil_units::limits::MAX_SUPERSESSIONS;
use frasil_units::objects::seal_object;
use frasil_units::snapshot::StreamSnapshot;
use frasil_units::stream::StreamId;
use std::collections::{BTreeMap, BTreeSet};

#[cfg(test)]
thread_local! {
    /// Units a test's compaction builds its state without, as a compactor
    /// that did not apply them would: the snapshot lists them in
    /// `excluded` while its cover holds them.
    pub(crate) static COMPACTED_WITHOUT: std::cell::RefCell<BTreeSet<EventId>> =
        const { std::cell::RefCell::new(BTreeSet::new()) };
    /// Stubs a test's compaction lists beside its boundary stubs, as a
    /// compactor that names units nobody holds would.
    pub(crate) static COMPACTED_WITH_STUBS: std::cell::RefCell<Vec<frasil_units::Stub>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

impl Engine {
    /// Compacts a stream (units.md, "Compacting"): writes a snapshot unit
    /// whose cut is this device's heads, and keeps its stream snapshot
    /// object. Returns the snapshot unit.
    ///
    /// # Errors
    ///
    /// [`Error::NotAllowed`] for a stream the device does not hold, or with
    /// nothing to cover, or while the space snapshot the replica started
    /// from is not yet attributed to a sender that reaches the space, whose
    /// state a compaction would sign under this device's name (units.md,
    /// "The space snapshot", "Using it"), or once the device no longer
    /// finds that snapshot ([`Replica::snapshot_missing`](crate::advanced::Replica::snapshot_missing)),
    /// or while the document is behind its base
    /// ([`Replica::behind_their_base`](crate::advanced::Replica::behind_their_base)),
    /// or while it lacks units of the stream that a snapshot unit it judged
    /// valid before and holds void now stood for, and some other device of
    /// the space has not yet answered that it lacks them too (units.md, 3.7
    /// Collecting, "A snapshot that turns void"); as [`Engine::write_unit`].
    pub async fn compact(&self, space: EventId, stream: StreamId) -> Result<EventId> {
        let mut state = self.lock_to_write().await;
        // Its own removals beside a waiting checkpoint go before anything it
        // seals in the space, which a member they remove must not open
        // (roster.md, 3.15.7, "Work concurrent with a checkpoint").
        Box::pin(self.resign_beside_locked(&mut state, space)).await?;
        let (reference, key) = self.sealing(&state, &space)?;
        let replica = state.replicas.get(&space).ok_or(Error::UnknownSpace)?;
        if replica.snapshot_unconfirmed() {
            return Err(Error::NotAllowed(
                "the space snapshot this replica started from is not yet attributed",
            ));
        }
        if replica.snapshot_missing() {
            return Err(Error::NotAllowed(
                "the space snapshot this replica started from is missing",
            ));
        }
        let runtime = replica
            .stream(&stream)
            .ok_or(Error::NotAllowed("the device holds no such stream"))?;
        // Nor a document behind its base: its state lacks a unit the
        // replica accepts (units.md, 3.8 Rebuilds).
        if !runtime.behind_base().is_empty() {
            return Err(Error::NotAllowed("the document is behind its base"));
        }
        if replica.lacks_stood_for(&stream, &self.device_id()) {
            return Err(Error::NotAllowed(
                "the device fetches units of the stream that a snapshot no longer stands for",
            ));
        }
        let type_ = runtime.adapter_type().to_owned();
        // The snapshot object is sealed and kept before the unit that
        // names it.
        let prepared = {
            let log = replica.log().ok_or(Error::UnknownSpace)?;
            let (_, prev) = Self::next(&state, &space, &self.device_id());
            let parents = replica.parents(prev);
            let stream_of = |id: EventId| stream_of(log, id);
            let pairs = covers(log, stream_of, &parents, &stream);
            if pairs.is_empty() {
                return Err(Error::NotAllowed("nothing to compact"));
            }
            let cover = cover_set(log, stream_of, &pairs, &stream);
            let cover_bytes: BTreeSet<[u8; 32]> = cover.iter().map(|id| id.0).collect();
            #[cfg(test)]
            let cover_bytes: BTreeSet<[u8; 32]> = COMPACTED_WITHOUT.with(|left| {
                let left = left.borrow();
                cover_bytes
                    .into_iter()
                    .filter(|id| !left.contains(&EventId(*id)))
                    .collect()
            });
            let compaction = runtime
                .compact(&cover_bytes)
                .ok_or(Error::NotAllowed("the adapter cannot compact this stream"))?;
            // adapter-loro.md, section 3.1: a state that the checks of
            // section 3.5 refuse is not written; the stream goes on by units.
            #[cfg(feature = "adapter-loro")]
            if type_ == frasil_adapter_loro::TYPE
                && frasil_adapter_loro::snapshot::check(&compaction.state).is_err()
            {
                return Err(Error::NotAllowed(
                    "the document's state is over the Loro adapter's snapshot limits",
                ));
            }
            let base = runtime.base_cover();
            let mut excluded: Vec<EventId> = cover
                .iter()
                .copied()
                .filter(|id| !compaction.included.contains(&id.0) && !base.contains(&id.0))
                .collect();
            // Units of the cover it lacks, which a void snapshot unit
            // stood for and no other device serves: the state does not
            // include them (units.md, 3.7 Collecting, "A snapshot that
            // turns void").
            let lacked = replica.lacked_of_cover(&stream);
            if excluded.len() + lacked.len() <= frasil_units::limits::MAX_EXCLUDED {
                excluded.extend(lacked);
                excluded.sort_unstable();
                excluded.dedup();
            }
            // The stubs of earlier snapshot units in the cover.
            let earlier: Vec<frasil_units::Stub> = cover
                .iter()
                .filter_map(|id| log.event(*id))
                .filter_map(|event| Unit::from_event(event.clone()).ok())
                .filter_map(|unit| unit.body.compacts)
                .flat_map(|compacts| compacts.stubs)
                .collect();
            // A stub stands only for a unit that hands down every cut it
            // declares; a unit left without one is kept as an event, and the
            // parents of the cover it names are stubbed in its place
            // (units.md, 2.10 Stubs, and 3.5, item 3).
            let reader = replica.checkpoint_reader();
            let stubs = standing_stubs(log, &cover, &parents, &earlier, |event| {
                reader.hands_down_all(log, event) == Some(true)
            });
            #[cfg(test)]
            let stubs = COMPACTED_WITH_STUBS.with(|more| {
                let mut stubs = stubs;
                stubs.extend(more.borrow().iter().cloned());
                stubs.sort_by_key(|stub| stub.id);
                stubs
            });
            let plaintext = StreamSnapshot {
                type_: type_.clone(),
                stream,
                history_free: false,
                state: compaction.state.clone(),
                moved: None,
            }
            .encode();
            let object = seal_object(&space, &key, &reference, &plaintext).map_err(Error::class)?;
            let mut objects: Vec<_> = compaction.objects.iter().copied().collect();
            objects.push(object.locator);
            // Past the limit a unit carries none: an absent key 8 passes
            // (ext-file-versions.md, section 3.5), and old versions stay.
            let supersedes = if compaction.supersedes.len() > MAX_SUPERSESSIONS {
                Vec::new()
            } else {
                compaction.supersedes.clone()
            };
            (
                Compacts {
                    object: object.locator,
                    covers: pairs,
                    stubs,
                },
                compaction.metadata,
                excluded,
                objects,
                object,
                supersedes,
            )
        };
        let (compacts, metadata, excluded, objects, object, supersedes) = prepared;
        // The snapshot's object is kept in the unit's commit.
        let parts = parts_of(&object.locator, &object.bytes)?;
        let opening = state
            .replicas
            .get(&space)
            .and_then(|replica| replica.opening_of(&stream));
        self.write_parts(&mut state, space, stream, opening, &type_, |_, _, _| {
            Ok(UnitParts {
                content: metadata,
                objects,
                compacts: Some(compacts),
                supersedes,
                excluded,
                #[cfg(feature = "ext-restricted-spaces")]
                copied_from: None,
                stored: parts,
                records: Vec::new(),
            })
        })
        .await
    }
}

#[cfg(feature = "ext-file-versions")]
impl Engine {
    /// Compacts each Blobs stream that section 3.11 of ext-file-versions.md
    /// finds due, for a device that may write there. Returns the snapshot
    /// units written.
    pub async fn compact_versions(&self, interval: u64) -> Vec<EventId> {
        let due = {
            let mut state = self.lock().await;
            let Ok(now) = self.read_timeline(&mut state).await else {
                return Vec::new();
            };
            let mut due = Vec::new();
            for (space, replica) in &state.replicas {
                if replica.level_of(&self.device_id()) < Some(frasil_space::Level::Write) {
                    continue;
                }
                for stream in replica.supersession_streams() {
                    let first = replica.first_supersession(&stream);
                    if frasil_adapter_blobs::versions::compaction_due(
                        first.as_ref(),
                        &now,
                        interval,
                    ) {
                        due.push((*space, stream));
                    }
                }
            }
            due
        };
        let mut written = Vec::new();
        for (space, stream) in due {
            if let Ok(id) = self.compact(space, stream).await {
                written.push(id);
            }
        }
        written
    }
}

impl Engine {
    /// Settles, uses and collects the space's snapshots at this replica
    /// (units.md, "Checking, using and settling a snapshot", "Collecting"):
    /// a checked snapshot whose cover the replica holds is used once it is
    /// settled, stable or `gap_key_timeout` past its first sight, and then
    /// the units of its cover are collected from the store, except a
    /// refused unit of this device's own, a unit of this device's own that
    /// carries `copied_from` (ext-restricted-spaces.md, "Re-applying a late
    /// write"), a unit of a forked device, a unit the snapshot's state
    /// leaves out whose content the replica applies or holds waiting, a
    /// unit still waiting in the outbox, a unit that an event outside the
    /// cover names as a parent while the replica holds no signed stub of
    /// it, and a unit that a space event outside the cover names as a
    /// parent ("Parents of space events"): the replica
    /// places that event only against the unit in full or a confirmed stub
    /// ("Confirming heights"). Returns the units collected.
    ///
    /// Nor is this device's own last event collected while the replica
    /// holds no signed stub of it: the next event it signs names it as
    /// `prev`.
    ///
    /// # Errors
    ///
    /// The store's.
    pub async fn collect(&self, space: EventId) -> Result<Vec<EventId>> {
        let me = self.device_id();
        let mut state = self.lock().await;
        let now = self.read_timeline(&mut state).await?;
        if !state.replicas.contains_key(&space) {
            return Ok(Vec::new());
        }
        // A refresh first: the snapshots checked at the last one are judged
        // for stability at this one.
        Box::pin(self.settle_one(&mut state, space, Vec::new(), now)).await?;
        let outbox: BTreeSet<EventId> = state
            .outboxes
            .get(&space)
            .map(|o| o.pending().map(|(_, id)| *id).collect())
            .unwrap_or_default();
        let Some(replica) = state.replicas.get_mut(&space) else {
            return Ok(Vec::new());
        };
        let timeout = replica.policy().gap_key_timeout;
        let settled = |replica: &crate::replica::Replica, id: &EventId| {
            let first = replica.first_sight(id).copied().unwrap_or(now);
            replica
                .status(id)
                .is_some_and(frasil_space::Status::is_valid)
                && !matches!(
                    replica.content_outcome(id),
                    Some(crate::adapters::ContentOutcome::Refused(_))
                )
                && frasil_units::decisions::settled(
                    replica.is_stable_snapshot(id),
                    &first,
                    &now,
                    timeout,
                )
        };
        // Settled checked snapshots are used in place of their cover.
        let ready: Vec<EventId> = replica
            .checked_snapshots()
            .copied()
            .filter(|id| settled(replica, id))
            .collect();
        for id in &ready {
            replica.use_checked_snapshot(*id);
        }
        // A snapshot object whose chunks are in the store is read back,
        // and its snapshot used then.
        if Self::fill_wanted(&mut state, &space).await? {
            let Some(replica) = state.replicas.get_mut(&space) else {
                return Ok(Vec::new());
            };
            for id in &ready {
                replica.use_checked_snapshot(*id);
            }
            replica.release_chunks();
        }
        let takes_in_forgotten = self.takes_in_forgotten();
        let keeps_own_last = !self.collects_own_last();
        let Some(replica) = state.replicas.get_mut(&space) else {
            return Ok(Vec::new());
        };
        replica.set_takes_in_forgotten(takes_in_forgotten);
        let Some(log) = replica.log() else {
            return Ok(Vec::new());
        };
        // A snapshot used without a check stands for what is gone, and
        // nothing more is collected by it (units.md, 3.6 "Using").
        let by: Vec<EventId> = replica
            .used_snapshots()
            .iter()
            .copied()
            .filter(|id| settled(replica, id) && !replica.unchecked_snapshots().contains(id))
            .collect();
        let collected = collectable(replica, log, &by, Some(&me), &outbox, keeps_own_last);
        if collected.is_empty() {
            return Ok(Vec::new());
        }
        let mut batch = crate::at_rest::Batch::default();
        for id in &collected {
            state
                .vault
                .delete(&mut batch, &space.0, frasil_store::Table::Event, &id.0);
        }
        state.vault.commit(batch).await?;
        if let Some(replica) = state.replicas.get_mut(&space) {
            replica.note_collected(collected.iter().copied());
        }
        Ok(collected.into_iter().collect())
    }

    /// Stores a restore that names each snapshot unit this replica reports
    /// `BadCompaction` for, or finds refused (units.md, "Checking, using
    /// and settling a snapshot"; peers.md, "Release and restore"): a writer
    /// request that cancels the snapshot's collection at every peer. Once
    /// for each snapshot. Returns the restores.
    ///
    /// # Errors
    ///
    /// As [`Engine::write_unit`].
    pub async fn restore_compactions(&self, space: EventId) -> Result<Vec<EventId>> {
        let me = self.device_id();
        let mut state = self.lock().await;
        let due: Vec<EventId> = {
            let Some(replica) = state.replicas.get(&space) else {
                return Ok(Vec::new());
            };
            if replica.level_of(&me) < Some(frasil_space::Level::Write) {
                return Ok(Vec::new());
            }
            let Some(log) = replica.log() else {
                return Ok(Vec::new());
            };
            // The snapshots this device has restored already.
            let restored: BTreeSet<[u8; 32]> = log
                .chain(&me)
                .into_iter()
                .filter_map(|id| log.event(id))
                .filter(|e| e.kind() == kind::STORAGE)
                // This device's own events.
                .filter_map(|e| frasil_peers::body::StorageBody::read(e.unverified_body()).ok())
                .filter_map(|body| match body {
                    frasil_peers::body::StorageBody::Restore(
                        frasil_peers::body::Restored::Snapshot(id),
                    ) => Some(id),
                    _ => None,
                })
                .collect();
            let refused_snapshots = log.events().filter(|e| {
                e.kind() == kind::UNIT
                    && Unit::from_event((*e).clone()).is_ok_and(|u| u.body.compacts.is_some())
                    && (replica.status(&e.id()).is_some_and(|s| {
                        s.class().is_some_and(|c| {
                            frasil_base::errors::Class::sort(c) == frasil_base::errors::Sort::Final
                        })
                    }) || matches!(
                        replica.content_outcome(&e.id()),
                        Some(crate::adapters::ContentOutcome::Refused(_))
                    ))
            });
            replica
                .bad_compactions()
                .iter()
                .copied()
                .chain(refused_snapshots.map(frasil_events::Event::id))
                .filter(|id| !restored.contains(&id.0))
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect()
        };
        let mut out = Vec::new();
        let restored = due.clone();
        for snapshot in due {
            Self::check_may_write_units(&state, &space)?;
            // Its own removals beside a waiting checkpoint before this
            // restore, which may be its vote (roster.md, 3.15.7).
            Box::pin(self.resign_beside_locked(&mut state, space)).await?;
            let replica = state.replicas.get(&space).ok_or(Error::UnknownSpace)?;
            let (seq, prev) = Self::next(&state, &space, &me);
            let mut parents = replica.parents(prev);
            parents.extend(prev);
            parents.sort_unstable();
            parents.dedup();
            let cuts = replica.cuts_for(&parents)?;
            let event = frasil_events::Envelope {
                kind: kind::STORAGE,
                log: Some(space),
                ed: *self.signer().identity_key(),
                kc: *self.signer().kc(),
                seq,
                prev,
                parents,
                cuts,
                body: frasil_peers::body::StorageBody::Restore(
                    frasil_peers::body::Restored::Snapshot(snapshot.0),
                )
                .encode(),
                scheme: frasil_crypto::schemes::Scheme::Hybrid,
            };
            let signed = event.sign(self.signer());
            out.push(self.commit_own(&mut state, space, &signed, None).await?);
        }
        Self::offer_covers(&mut state, space, &restored).await?;
        Ok(out)
    }

    /// The cover of each restored snapshot returns at the peers (units.md,
    /// 3.6 "Checking"): the restore cancels its collection, and this device
    /// offers again, in its outbox, every unit of the cover it holds, so
    /// that a peer that collected them stores them again. Each leaves the
    /// outbox as an own event does, once a peer acknowledges it.
    async fn offer_covers(
        state: &mut crate::device::State,
        space: EventId,
        restored: &[EventId],
    ) -> Result<()> {
        let crate::device::State {
            vault,
            replicas,
            outboxes,
            ..
        } = state;
        let Some(log) = replicas.get(&space).and_then(|r| r.log()) else {
            return Ok(());
        };
        let mut offered: BTreeSet<EventId> = BTreeSet::new();
        for snapshot in restored {
            let Some(unit) = log
                .event(*snapshot)
                .and_then(|e| Unit::from_event(e.clone()).ok())
            else {
                continue;
            };
            let Some(compacts) = unit.body.compacts.as_ref() else {
                continue;
            };
            let stream = unit.body.stream;
            offered.extend(
                cover_set(log, |id| stream_of(log, id), &compacts.covers, &stream)
                    .into_iter()
                    .filter(|id| log.contains(*id)),
            );
        }
        if offered.is_empty() {
            return Ok(());
        }
        let outbox = outboxes.entry(space).or_default();
        let mut batch = crate::at_rest::Batch::default();
        for id in offered {
            let Some(event) = log.event(id) else {
                continue;
            };
            if outbox.holds(&id) {
                continue;
            }
            outbox.add(*event.author(), event.seq(), id);
            let mut item = event.author().0.to_vec();
            item.extend_from_slice(&event.seq().to_be_bytes());
            if vault.has_log(&space.0) {
                vault.put(
                    &mut batch,
                    &space.0,
                    frasil_store::Table::Outbox,
                    &item,
                    &frasil_store::TableValue::Outbox(id.0),
                )?;
            }
        }
        vault.commit(batch).await?;
        Ok(())
    }

    /// Checks a peer's `StreamHeads` for completeness (units.md, "Sync", by
    /// stream): every unit it names, and every unit reached from one by
    /// `stream_prev` back to the writer's pair in the latest snapshot's
    /// `covers`, that this device lacks, to ask for by ID; and whether the
    /// peer served less than this device holds: a writer it leaves out, or
    /// an older unit than one of that writer this device holds outside the
    /// past of the latest snapshot unit and has not just written
    /// (`Withheld`).
    pub async fn stream_heads_check(
        &self,
        space: EventId,
        stream: StreamId,
        latest: Option<EventId>,
        writers: &[frasil_units::messages::StreamWriter],
    ) -> (Vec<EventId>, bool) {
        let state = self.lock().await;
        let outbox: BTreeSet<EventId> = state
            .outboxes
            .get(&space)
            .map(|o| o.pending().map(|(_, id)| *id).collect())
            .unwrap_or_default();
        let Some(log) = state.replicas.get(&space).and_then(|r| r.log()) else {
            return (Vec::new(), false);
        };
        let unit_of = |id: EventId| {
            log.event(id)
                .and_then(|e| Unit::from_event(e.clone()).ok())
                .filter(|u| u.body.stream == stream)
        };
        let covers: Vec<frasil_units::body::Cover> = latest
            .and_then(unit_of)
            .and_then(|u| u.body.compacts.map(|c| c.covers))
            .unwrap_or_default();
        let mut missing = Vec::new();
        if let Some(latest) = latest
            && !log.contains(latest)
        {
            missing.push(latest);
        }
        for listed in writers {
            let floor = covers
                .iter()
                .find(|c| c.writer == listed.writer)
                .map(|c| c.unit);
            let mut next = Some(listed.unit);
            while let Some(id) = next {
                if Some(id) == floor {
                    break;
                }
                match unit_of(id) {
                    Some(unit) => next = unit.body.stream_prev,
                    None => {
                        if !log.contains(id) {
                            missing.push(id);
                        }
                        break;
                    }
                }
            }
        }
        // What this device holds of the stream after the latest snapshot,
        // by writer: its greatest `seq`, its own units not yet durable
        // aside. A unit in the past of the latest snapshot unit is in its
        // cover or before it, and a peer lists no writer for it; every
        // other unit counts, a covered writer's included (units.md, 3.14
        // "By stream").
        let before: BTreeSet<EventId> = latest
            .filter(|_| !covers.is_empty())
            .filter(|id| log.contains(*id))
            .map(|id| log.past(id))
            .unwrap_or_default();
        let mut held: std::collections::BTreeMap<DeviceId, u64> = std::collections::BTreeMap::new();
        for event in log.events() {
            if event.kind() != kind::UNIT
                || outbox.contains(&event.id())
                || before.contains(&event.id())
            {
                continue;
            }
            if unit_of(event.id()).is_some() {
                let seq = held.entry(*event.author()).or_default();
                *seq = (*seq).max(event.seq());
            }
        }
        let withheld = held.iter().any(|(writer, seq)| {
            writers
                .iter()
                .find(|w| &w.writer == writer)
                .is_none_or(|w| w.seq < *seq)
        });
        (missing, withheld)
    }
}

/// A placed unit's stream.
pub(crate) fn stream_of(log: &frasil_events::Log, id: EventId) -> Option<StreamId> {
    log.event(id)
        .filter(|event| event.kind() == kind::UNIT)
        .and_then(|event| Unit::from_event(event.clone()).ok())
        .map(|unit| unit.body.stream)
}

/// The units the replica holds of the covers of `snapshots` that collecting
/// by them takes (units.md, 3.7 "At a replica"): every unit of a cover it
/// holds, except a refused unit of its own (`me`), a unit of its own that
/// carries `copied_from`, a unit of a forked device, a unit that is one of
/// two events it holds of one author at one `seq`, a unit in `outbox`, a unit whose content the replica applies or
/// holds waiting and that the state its stream uses does not include, a
/// unit that an event outside the cover names as a parent while no signed
/// stub stands for it, and a unit that a space event outside the cover
/// names as a parent ("Parents of space events");
/// with `keeps_own_last`, the last event of its own (`me`), which its next
/// event names as `prev`, unless a signed stub it keeps stands for it;
/// and, along the parents, every unit that an event it keeps rests on,
/// unless a signed stub it keeps stands for it, and every snapshot unit
/// whose stub stands for such a parent it collected already, so that what
/// it keeps it can still place after opening again and serve to a device
/// that syncs from it. Units it collected since it loaded count as gone.
pub(crate) fn collectable(
    replica: &crate::replica::Replica,
    log: &frasil_events::Log,
    snapshots: &[EventId],
    me: Option<&DeviceId>,
    outbox: &BTreeSet<EventId>,
    keeps_own_last: bool,
) -> BTreeSet<EventId> {
    let mut collected: BTreeSet<EventId> = BTreeSet::new();
    let mut covers: BTreeSet<EventId> = BTreeSet::new();
    // Two events of one author at one `seq` are evidence of a fork,
    // whatever their verdicts: neither is collected.
    let mut at_seq: BTreeMap<(DeviceId, u64), usize> = BTreeMap::new();
    for event in log.events() {
        *at_seq.entry((*event.author(), event.seq())).or_default() += 1;
    }
    for snapshot in snapshots {
        let Some(unit) = log
            .event(*snapshot)
            .and_then(|e| Unit::from_event(e.clone()).ok())
        else {
            continue;
        };
        let Some(compacts) = unit.body.compacts.as_ref() else {
            continue;
        };
        let stream = unit.body.stream;
        let cover: BTreeSet<EventId> =
            cover_set(log, |id| stream_of(log, id), &compacts.covers, &stream)
                .into_iter()
                .collect();
        let stubbed: BTreeSet<EventId> = compacts.stubs.iter().map(|s| s.id).collect();
        // What the state the stream uses now includes, which may be another
        // snapshot's than this one.
        let in_use = replica
            .stream(&stream)
            .map(|runtime| runtime.base_cover())
            .unwrap_or_default();
        // A valid unit of a past the replica forgot is collected only
        // under a snapshot unit of that past, whose verdict is frozen with
        // it: one after the kept checkpoint may still turn void, and the
        // unit, fetched again, would have no place to be judged at. Nothing
        // is collected by such a snapshot while its cover holds such a
        // unit, so that the replica holds the cover whole and reads the
        // stream from it (units.md, 3.7 Collecting, "At a replica").
        if !replica.takes_in_forgotten()
            && replica.forgot_some()
            && !replica.kept_frozen(log, snapshot)
            && cover.iter().any(|id| {
                log.event(*id).is_some()
                    && !replica.gone(id)
                    && replica.kept_frozen(log, id)
                    && replica
                        .status(id)
                        .is_some_and(frasil_space::Status::is_valid)
            })
        {
            covers.extend(cover);
            continue;
        }
        for id in &cover {
            let Some(event) = log.event(*id).filter(|_| !replica.gone(id)) else {
                continue;
            };
            let refused = replica.status(id).is_some_and(|s| !s.is_valid());
            // A unit the state in use does not include is handed to the
            // adapter over it, whatever this snapshot or another made of
            // it: one whose content the replica applies, or holds waiting,
            // is gone once its bytes are. One refused, by the write rule or
            // as content, is collected.
            let left_out = !in_use.contains(&id.0)
                && matches!(
                    replica.content_outcome(id),
                    Some(
                        crate::adapters::ContentOutcome::Applied
                            | crate::adapters::ContentOutcome::Waiting(_)
                    )
                );
            // Its own unit that re-applies a late write: the author reads
            // which late writes it re-applied from the units it holds, and
            // neither a stub nor a snapshot unit carries `copied_from`
            // (ext-restricted-spaces.md, "Re-applying a late write").
            #[cfg(feature = "ext-restricted-spaces")]
            let own_copy = Some(event.author()) == me && replica.carries_copied_from(id);
            #[cfg(not(feature = "ext-restricted-spaces"))]
            let own_copy = false;
            if (Some(event.author()) == me && refused)
                || own_copy
                || replica.forked(event.author())
                || at_seq.get(&(*event.author(), event.seq())).copied() > Some(1)
                || left_out
                || outbox.contains(id)
            {
                continue;
            }
            let named_outside = log
                .events()
                .filter(|other| {
                    !cover.contains(&other.id())
                        && other.parents().contains(id)
                        && !replica.gone(&other.id())
                })
                .map(frasil_events::Event::kind)
                .collect::<BTreeSet<u8>>();
            if !named_outside.is_empty() && !stubbed.contains(id) && log.stub(*id).is_none() {
                continue;
            }
            if named_outside.contains(&kind::SPACE) {
                continue;
            }
            collected.insert(*id);
        }
        covers.extend(cover);
    }
    // What the replica keeps it can still place, opened again or at a
    // device that syncs from it (units.md, 3.7 "At a replica"): a unit
    // that an event it keeps names as a parent stays, unless a signed stub
    // it keeps stands for it, and so on along the parents. The stubs it
    // keeps are those of its base and of the snapshot units that stay; a
    // stub placed from a snapshot unit it collects is gone once it opens
    // again. A parent gone already places on the stub of a snapshot unit
    // that stays: the snapshot unit whose stub stands for it stays too.
    let mut sources: BTreeMap<EventId, Vec<EventId>> = BTreeMap::new();
    for event in log.events().filter(|e| e.kind() == kind::UNIT) {
        let Some(compacts) = Unit::from_event(event.clone())
            .ok()
            .and_then(|unit| unit.body.compacts)
        else {
            continue;
        };
        for stub in compacts.stubs {
            sources.entry(stub.id).or_default().push(event.id());
        }
    }
    let stubbed: BTreeSet<EventId> = sources
        .iter()
        .filter(|(_, from)| {
            from.iter()
                .any(|id| !collected.contains(id) && !replica.gone(id))
        })
        .map(|(id, _)| *id)
        .chain(
            log.stubs()
                .map(|stub| stub.id)
                .filter(|id| replica.base_stubs(id)),
        )
        .collect();
    let mut kept: Vec<EventId> = log
        .events()
        .chain(log.pending())
        .map(frasil_events::Event::id)
        .filter(|id| !collected.contains(id) && !replica.gone(id))
        .collect();
    // This device's own last event is the `prev` of the next event it
    // signs, which names it as a parent: it stays as a parent of a kept
    // event does, unless a signed stub the replica keeps stands for it
    // (units.md, 3.7 "At a replica"). Without it the device, opened again,
    // could neither read the cuts its next event declares (events.md,
    // 3.11 Cuts) nor place that event, nor serve the unit to a member
    // that asks for the parents of that event.
    if let Some(last) = me.filter(|_| keeps_own_last).and_then(|me| log.latest(me))
        && !stubbed.contains(&last)
    {
        if collected.remove(&last) {
            kept.push(last);
        } else if replica.gone(&last) {
            for source in sources.get(&last).into_iter().flatten() {
                if collected.remove(source) {
                    kept.push(*source);
                }
            }
        }
    }
    while let Some(id) = kept.pop() {
        let Some(event) = log.event(id).or_else(|| log.pending_event(id)) else {
            continue;
        };
        for parent in event.parents() {
            if stubbed.contains(parent) {
                continue;
            }
            if collected.remove(parent) {
                kept.push(*parent);
            } else if replica.gone(parent) {
                for source in sources.get(parent).into_iter().flatten() {
                    if collected.remove(source) {
                        kept.push(*source);
                    }
                }
            }
        }
    }
    collected
}

/// The `seq` of an event the log holds, placed or pending, or of one that a
/// stub the log holds, or one of `stubs`, stands for.
pub(crate) fn seq_of(
    log: &frasil_events::Log,
    id: EventId,
    stubs: &[frasil_units::Stub],
) -> Option<u64> {
    log.event(id)
        .or_else(|| log.pending_event(id))
        .map(frasil_events::Event::seq)
        .or_else(|| log.stub(id).map(|stub| stub.seq))
        .or_else(|| stubs.iter().find(|stub| stub.id == id).map(|stub| stub.seq))
}

/// Whether a compaction declaration's cover holds the unit of `writer` at
/// `seq` in its stream (units.md, "Snapshot units and stream snapshots"):
/// a pair names the writer at that `seq` or a greater one. `None` when the
/// `seq` of the writer's pair is not known here.
pub(crate) fn reaches(
    log: &frasil_events::Log,
    compacts: &Compacts,
    writer: &DeviceId,
    seq: u64,
) -> Option<bool> {
    let Some(pair) = compacts.covers.iter().find(|pair| pair.writer == *writer) else {
        return Some(false);
    };
    seq_of(log, pair.unit, &compacts.stubs).map(|limit| seq <= limit)
}

/// Whether the replica holds every unit of a snapshot's cover that the
/// state in use does not stand for (units.md, 3.6 "Using"): from each pair
/// back along the writer's `stream_prev` links, every unit is placed, until
/// one that `based` names or that the declaration `base` reaches.
pub(crate) fn holds_cover(
    log: &frasil_events::Log,
    stream: &StreamId,
    compacts: &Compacts,
    base: Option<&Compacts>,
    based: &BTreeSet<[u8; 32]>,
) -> bool {
    let stands_for = |id: EventId, writer: &DeviceId| {
        based.contains(&id.0)
            || base.is_some_and(|base| {
                seq_of(log, id, &compacts.stubs)
                    .and_then(|seq| reaches(log, base, writer, seq))
                    .unwrap_or(false)
            })
    };
    for pair in &compacts.covers {
        let mut next = Some(pair.unit);
        while let Some(id) = next {
            if stands_for(id, &pair.writer) {
                break;
            }
            let Some(unit) = log
                .event(id)
                .and_then(|event| Unit::from_event(event.clone()).ok())
            else {
                return false;
            };
            if unit.body.stream != *stream {
                break;
            }
            next = unit.body.stream_prev;
        }
    }
    true
}

/// The boundary stubs a compactor lists (units.md, 3.5, item 3): every unit
/// of the cover that is a parent of an event outside it, `outside_parents`
/// included, and every stub of an earlier snapshot unit of the cover that
/// is still such a parent, as [`boundary_stubs`] has them; but a unit the
/// compactor holds that does not stand (`stands`: it hands down every cut
/// it declares, units.md, 2.10 Stubs) gets no stub, and each unit of the
/// cover it names as a parent is such a parent in turn. A stub of an event
/// the compactor does not hold is listed as the earlier snapshot unit has
/// it.
pub(crate) fn standing_stubs(
    log: &frasil_events::Log,
    cover: &BTreeSet<EventId>,
    outside_parents: &[EventId],
    earlier: &[frasil_units::Stub],
    stands: impl Fn(&frasil_events::Event) -> bool,
) -> Vec<frasil_units::Stub> {
    let mut stubs: BTreeMap<EventId, frasil_units::Stub> =
        boundary_stubs(log, cover, outside_parents, earlier)
            .into_iter()
            .map(|stub| (stub.id, stub))
            .collect_map();
    let mut todo: Vec<EventId> = stubs.keys().copied().collect();
    let mut seen: BTreeSet<EventId> = todo.iter().copied().collect();
    while let Some(id) = todo.pop() {
        let Some(event) = log.event(id) else {
            continue;
        };
        if stands(event) {
            continue;
        }
        stubs.remove(&id);
        for &parent in event.parents() {
            if !seen.insert(parent) {
                continue;
            }
            let stub = if cover.contains(&parent) {
                frasil_units::compaction::stub_of(log, parent)
            } else {
                earlier
                    .iter()
                    .find(|stub| stub.id == parent)
                    .map(|stub| frasil_units::Stub {
                        stream: None,
                        ..*stub
                    })
            };
            if let Some(stub) = stub {
                stubs.insert(parent, stub);
                todo.push(parent);
            }
        }
    }
    stubs.into_values().collect()
}

/// What a replica's check of a snapshot unit found ([`check`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Checked {
    /// The covers and every stub hold.
    Passed,
    /// The covers, or a stub, do not.
    Failed,
    /// Nothing failed, but whether a stubbed unit hands down what it
    /// declares waits: the replica cannot check the unit yet, and collects
    /// nothing by it.
    Waits,
}

/// Checks a snapshot unit against the stream past the replica holds
/// (units.md, 3.6, "Checking"): `covers` is exactly the writers' stream
/// frontiers of its parents' past, each stub matches the event it stands
/// for, and each event a stub stands for hands down every cut it declares
/// (2.10 Stubs), as `checkpoints` reads which space events are checkpoints
/// ([`crate::replica::Replica::checkpoint_reader`]). `None` when the
/// replica does not hold that past.
pub(crate) fn check(
    log: &frasil_events::Log,
    checkpoints: &crate::checkpoints::ReplicaCheckpoints,
    unit: &Unit,
    parents: &[EventId],
) -> Option<Checked> {
    let compacts = unit.body.compacts.as_ref()?;
    if parents.iter().any(|parent| log.event(*parent).is_none()) {
        return None;
    }
    // The whole past, every event of it held: a past the replica holds
    // only stubs of, as after it collected a cover, it does not check.
    let mut past: BTreeSet<EventId> = parents.iter().copied().collect();
    for parent in parents {
        past.extend(log.past(*parent));
    }
    if past.iter().any(|id| {
        log.event(*id)
            .is_none_or(|event| event.parents().iter().any(|p| log.event(*p).is_none()))
    }) {
        return None;
    }
    let stream = unit.body.stream;
    let expected = covers(log, |id| stream_of(log, id), parents, &stream);
    if expected != compacts.covers {
        return Some(Checked::Failed);
    }
    if !compacts
        .stubs
        .iter()
        .all(|stub| frasil_units::compaction::check_stub(log, stub).is_ok())
    {
        return Some(Checked::Failed);
    }
    let mut waits = false;
    for stub in &compacts.stubs {
        let Some(event) = log.event(stub.id) else {
            continue;
        };
        if event.cuts().is_empty() {
            continue;
        }
        match checkpoints.hands_down(log, stub.id) {
            Ok(handed) if handed.is_empty() => return Some(Checked::Failed),
            Ok(_) => {}
            Err(_) => waits = true,
        }
    }
    Some(if waits {
        Checked::Waits
    } else {
        Checked::Passed
    })
}

/// Seeds: no public call writes one but a document's move, so these tests
/// write it as a writer's engine would.
#[cfg(all(test, feature = "adapter-loro"))]
mod seed_tests {
    use super::*;
    use crate::advanced::{AdapterRegistry, Platform};
    use frasil_space::{HistoryMode, Level, MemberRef, Via};
    use frasil_units::stream::Opening;

    async fn device() -> Engine {
        Engine::create(
            Platform::memory(),
            &[7; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .expect("a device")
        .0
    }

    async fn grant(alice: &Engine, space: EventId, other: &Engine) {
        alice
            .grant_device(
                space,
                other.public_keys().clone(),
                Level::Write,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
    }

    async fn write(engine: &Engine, space: EventId, doc: &Opening, words: &[&str]) {
        for word in words {
            engine
                .edit_document(space, doc, |d| {
                    let body = d.get_text("body");
                    body.insert(body.len_unicode(), word).unwrap();
                })
                .await
                .unwrap();
        }
    }

    async fn text(engine: &Engine, space: EventId, doc: &Opening) -> String {
        engine
            .document(&space, &doc.stream())
            .await
            .unwrap()
            .get_text("body")
            .to_string()
    }

    /// A seed of `doc`'s stream, empty `covers` and `stubs`, whose stream
    /// snapshot carries the state `writer` holds of `from`.
    async fn write_seed(writer: &Engine, space: EventId, doc: &Opening, from: &Opening) -> EventId {
        let mut state = writer.lock().await;
        let replica = state.replicas.get(&space).unwrap();
        let snapshot = replica
            .stream(&from.stream())
            .unwrap()
            .export_history_free()
            .expect("the document exports");
        let (reference, key) = writer.sealing(&state, &space).unwrap();
        let plaintext = StreamSnapshot {
            type_: doc.type_.clone(),
            stream: doc.stream(),
            history_free: true,
            state: snapshot,
            moved: None,
        }
        .encode();
        let object = seal_object(&space, &key, &reference, &plaintext).unwrap();
        let parts = parts_of(&object.locator, &object.bytes).unwrap();
        writer
            .write_parts(
                &mut state,
                space,
                doc.stream(),
                Some(doc.clone()),
                &doc.type_,
                |_, _, _| {
                    Ok(UnitParts {
                        objects: vec![object.locator],
                        compacts: Some(Compacts {
                            object: object.locator,
                            covers: Vec::new(),
                            stubs: Vec::new(),
                        }),
                        stored: parts,
                        ..UnitParts::default()
                    })
                },
            )
            .await
            .unwrap()
    }

    /// The locator of a snapshot unit's stream snapshot object.
    async fn seed_object(
        writer: &Engine,
        space: EventId,
        seed: EventId,
    ) -> frasil_adapter::Locator {
        writer
            .read(&space, |r| {
                r.event(seed)
                    .and_then(|e| Unit::from_event(e.clone()).ok())
                    .and_then(|u| u.body.compacts.map(|c| c.object))
            })
            .await
            .unwrap()
            .unwrap()
    }

    /// A seed is a snapshot unit, and a suggester writes none (units.md,
    /// 3.17 "`suggest`"): a suggester's seed of a new stream is valid and
    /// checks, its cover being empty, but its content is refused, so no
    /// replica loads its state (3.6 "Using").
    #[tokio::test]
    async fn a_suggesters_seed_is_not_used() {
        let alice = device().await;
        let carol = device().await;
        let space = alice.create_space().await.unwrap();
        grant(&alice, space, &carol).await;
        alice
            .set_suggester(space, MemberRef::device(carol.device_id()), true)
            .await
            .unwrap()
            .expect("Carol becomes a suggester");
        let other = alice.new_document().unwrap();
        write(&alice, space, &other, &["forged"]).await;
        carol.follow(space).await;
        carol
            .ingest(space, alice.events(&space).await)
            .await
            .unwrap();
        // Carol starts a stream from a copy of another document's state.
        let fresh = carol.new_document().unwrap();
        let seed = write_seed(&carol, space, &fresh, &other).await;
        let locator = seed_object(&carol, space, seed).await;
        let stored = carol.stored_object(&space, &locator).await.unwrap();
        alice
            .receive_object(space, &locator, &stored)
            .await
            .unwrap();
        alice
            .ingest(space, carol.events(&space).await)
            .await
            .unwrap();
        let (status, outcome, used, bad) = alice
            .read(&space, |r| {
                (
                    r.status(&seed).copied(),
                    r.content_outcome(&seed),
                    r.used_snapshots().clone(),
                    r.bad_compactions().clone(),
                )
            })
            .await
            .unwrap();
        assert!(
            matches!(status, Some(frasil_space::Status::Valid(_))),
            "{status:?}"
        );
        assert!(
            matches!(
                outcome,
                Some(crate::adapters::ContentOutcome::Refused(
                    "CapabilityRefused"
                ))
            ),
            "{outcome:?}"
        );
        assert!(!bad.contains(&seed), "the seed checks: {bad:?}");
        assert!(!used.contains(&seed), "{used:?}");
        assert_eq!(text(&alice, space, &fresh).await, "");
    }

    /// A seed covers nothing, so its state stands in for no unit: a replica
    /// whose stream uses a snapshot with a non-empty cover keeps it when an
    /// accepted seed of the stream arrives (units.md, 3.6 "Using").
    #[tokio::test]
    async fn a_seed_does_not_replace_a_base_with_a_cover() {
        let alice = device().await;
        let bob = device().await;
        let dave = device().await;
        let space = alice.create_space().await.unwrap();
        grant(&alice, space, &bob).await;
        grant(&alice, space, &dave).await;
        let doc = alice.new_document().unwrap();
        let other = alice.new_document().unwrap();
        write(&alice, space, &other, &["forged"]).await;
        write(&alice, space, &doc, &["one", " two", " three"]).await;
        let cover: BTreeSet<EventId> = {
            let state = alice.lock().await;
            let replica = state.replicas.get(&space).unwrap();
            let log = replica.log().unwrap();
            log.events()
                .filter(|e| stream_of(log, e.id()) == Some(doc.stream()))
                .map(frasil_events::Event::id)
                .collect()
        };
        let snapshot = alice.compact(space, doc.stream()).await.unwrap();
        let locator = seed_object(&alice, space, snapshot).await;
        let stored = alice.stored_object(&space, &locator).await.unwrap();
        // Dave holds none of the cover: he uses the snapshot.
        let without_cover = |signed: Vec<Vec<u8>>| -> Vec<Vec<u8>> {
            signed
                .into_iter()
                .filter(|s| frasil_events::decode(s).is_ok_and(|e| !cover.contains(&e.id())))
                .collect()
        };
        dave.follow(space).await;
        dave.receive_object(space, &locator, &stored).await.unwrap();
        dave.ingest(space, without_cover(alice.events(&space).await))
            .await
            .unwrap();
        assert!(
            dave.read(&space, |r| r.used_snapshots().contains(&snapshot))
                .await
                .unwrap()
        );
        assert_eq!(text(&dave, space, &doc).await, "one two three");
        // Bob, a writer, seeds the stream with another document's state.
        bob.follow(space).await;
        bob.ingest(space, alice.events(&space).await).await.unwrap();
        let seed = write_seed(&bob, space, &doc, &other).await;
        let locator = seed_object(&bob, space, seed).await;
        let stored = bob.stored_object(&space, &locator).await.unwrap();
        dave.receive_object(space, &locator, &stored).await.unwrap();
        dave.ingest(space, without_cover(bob.events(&space).await))
            .await
            .unwrap();
        let (outcome, used, base) = dave
            .read(&space, |r| {
                (
                    r.content_outcome(&seed),
                    r.used_snapshots().clone(),
                    r.stream(&doc.stream()).map(|s| s.base_cover().len()),
                )
            })
            .await
            .unwrap();
        assert!(
            matches!(outcome, Some(crate::adapters::ContentOutcome::Applied)),
            "{outcome:?}"
        );
        assert!(
            used.contains(&snapshot) && !used.contains(&seed),
            "{used:?}"
        );
        assert!(base.is_some_and(|len| len > 0), "{base:?}");
        assert_eq!(text(&dave, space, &doc).await, "one two three");
    }
}

/// A snapshot a replica used without checking it, as one that holds none of
/// its cover does, is checked once the cover arrives (units.md, 3.6
/// "Checking"). No public call writes a false compaction, so these tests
/// write it as a writer's engine would.
#[cfg(all(test, feature = "adapter-loro"))]
mod unchecked_tests {
    use super::*;
    use crate::advanced::{AdapterRegistry, Platform};
    use frasil_space::{HistoryMode, Level, Via};
    use frasil_units::stream::Opening;

    async fn device() -> Engine {
        Engine::create(
            Platform::memory(),
            &[7; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .expect("a device")
        .0
    }

    async fn write(engine: &Engine, space: EventId, doc: &Opening, words: &[&str]) -> Vec<EventId> {
        let mut units = Vec::new();
        for word in words {
            units.push(
                engine
                    .edit_document(space, doc, |d| {
                        let body = d.get_text("body");
                        body.insert(body.len_unicode(), word).unwrap();
                    })
                    .await
                    .unwrap(),
            );
        }
        units
    }

    async fn text(engine: &Engine, space: EventId, doc: &Opening) -> String {
        engine
            .document(&space, &doc.stream())
            .await
            .unwrap()
            .get_text("body")
            .to_string()
    }

    /// A snapshot unit of `doc` whose state is `from`'s, whose `covers`
    /// names `last` for its writer, and whose stub of `last` gives it a
    /// height greater than its own.
    async fn write_snapshot(
        writer: &Engine,
        space: EventId,
        doc: &Opening,
        from: &Opening,
        last: EventId,
    ) -> EventId {
        let mut state = writer.lock().await;
        let replica = state.replicas.get(&space).unwrap();
        let log = replica.log().unwrap();
        let mut stub = frasil_units::compaction::stub_of(log, last).unwrap();
        stub.height += 3;
        let units: BTreeSet<[u8; 32]> = log
            .events()
            .filter(|e| stream_of(log, e.id()) == Some(from.stream()))
            .map(|e| e.id().0)
            .collect();
        let snapshot = replica
            .stream(&from.stream())
            .unwrap()
            .compact(&units)
            .expect("the document compacts");
        let (reference, key) = writer.sealing(&state, &space).unwrap();
        let plaintext = StreamSnapshot {
            type_: doc.type_.clone(),
            stream: doc.stream(),
            history_free: false,
            state: snapshot.state,
            moved: None,
        }
        .encode();
        let object = seal_object(&space, &key, &reference, &plaintext).unwrap();
        let parts = parts_of(&object.locator, &object.bytes).unwrap();
        let me = writer.device_id();
        writer
            .write_parts(
                &mut state,
                space,
                doc.stream(),
                Some(doc.clone()),
                &doc.type_,
                |_, _, _| {
                    Ok(UnitParts {
                        content: snapshot.metadata,
                        objects: vec![object.locator],
                        compacts: Some(Compacts {
                            object: object.locator,
                            covers: vec![frasil_units::body::Cover {
                                writer: me,
                                unit: last,
                            }],
                            stubs: vec![stub],
                        }),
                        stored: parts,
                        ..UnitParts::default()
                    })
                },
            )
            .await
            .unwrap()
    }

    /// Dave holds none of the cover and uses the snapshot's state. Returns
    /// him and the cover's units, which he has yet to receive.
    async fn dave_takes(
        alice: &Engine,
        space: EventId,
        snapshot: EventId,
        cover: &[EventId],
    ) -> (Engine, Vec<Vec<u8>>) {
        let dave = device().await;
        alice
            .grant_device(
                space,
                dave.public_keys().clone(),
                Level::Write,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
        dave.follow(space).await;
        let locator = alice
            .read(&space, |r| {
                r.event(snapshot)
                    .and_then(|e| Unit::from_event(e.clone()).ok())
                    .and_then(|u| u.body.compacts.map(|c| c.object))
            })
            .await
            .unwrap()
            .unwrap();
        let stored = alice.stored_object(&space, &locator).await.unwrap();
        dave.receive_object(space, &locator, &stored).await.unwrap();
        let signed = alice.events(&space).await;
        let (units, rest): (Vec<_>, Vec<_>) = signed
            .into_iter()
            .partition(|s| frasil_events::decode(s).is_ok_and(|e| cover.contains(&e.id())));
        dave.ingest(space, rest).await.unwrap();
        assert!(
            dave.read(&space, |r| r.used_snapshots().contains(&snapshot))
                .await
                .unwrap()
        );
        (dave, units)
    }

    /// A false snapshot: its state is another document's, and its stub of
    /// the last unit lies about its height. A device that used it while it
    /// held none of the cover finds the check failing once the cover
    /// arrives, reports `BadCompaction`, drops the state and rebuilds from
    /// the units.
    #[tokio::test]
    async fn a_snapshot_used_unchecked_that_fails_its_check_is_dropped() {
        let alice = device().await;
        let space = alice.create_space().await.unwrap();
        let doc = alice.new_document().unwrap();
        let other = alice.new_document().unwrap();
        write(&alice, space, &other, &["forged"]).await;
        let units = write(&alice, space, &doc, &["one", " two", " three"]).await;
        let snapshot = write_snapshot(&alice, space, &doc, &other, units[2]).await;
        let (dave, cover) = dave_takes(&alice, space, snapshot, &units).await;
        assert_eq!(text(&dave, space, &doc).await, "forged");
        dave.ingest(space, cover).await.unwrap();
        let (used, bad) = dave
            .read(&space, |r| {
                (
                    r.used_snapshots().contains(&snapshot),
                    r.bad_compactions().contains(&snapshot),
                )
            })
            .await
            .unwrap();
        assert!(!used && bad, "used {used}, bad {bad}");
        assert_eq!(text(&dave, space, &doc).await, "one two three");
        assert!(dave.collect(space).await.unwrap().is_empty());
    }

    /// A true snapshot used unchecked passes its check once the cover
    /// arrives, and its cover is collected then.
    #[tokio::test]
    async fn a_snapshot_used_unchecked_that_passes_its_check_collects() {
        let alice = device().await;
        let space = alice.create_space().await.unwrap();
        let doc = alice.new_document().unwrap();
        let units = write(&alice, space, &doc, &["one", " two", " three"]).await;
        let snapshot = alice.compact(space, doc.stream()).await.unwrap();
        let (dave, cover) = dave_takes(&alice, space, snapshot, &units).await;
        assert_eq!(dave.collect(space).await.unwrap().len(), 0);
        dave.ingest(space, cover).await.unwrap();
        assert_eq!(text(&dave, space, &doc).await, "one two three");
        assert_eq!(dave.collect(space).await.unwrap().len(), 3);
    }
}

/// A snapshot whose compactor withheld a unit of its cover: a device that
/// holds every other unit cannot check it, uses it once it settles, and
/// collects nothing by it (units.md, 3.6 "Using"). No public call withholds
/// a unit, so these tests write the snapshot as a writer's engine would.
#[cfg(all(test, feature = "adapter-loro"))]
mod withheld_tests {
    use super::*;
    use crate::advanced::{Acknowledger, AdapterRegistry, Clock, ManualClock, Platform};
    use frasil_space::{HistoryMode, Level, Via};
    use frasil_units::stream::Opening;
    use std::sync::Arc;

    const WEEK: u64 = 8 * 86_400;

    async fn device(clock: &Arc<ManualClock>) -> Engine {
        Engine::create(
            Platform::memory().with_clock(clock.clone() as Arc<dyn Clock>),
            &[7; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .expect("a device")
        .0
    }

    async fn write(engine: &Engine, space: EventId, doc: &Opening, word: &str) -> EventId {
        engine
            .edit_document(space, doc, |d| {
                let body = d.get_text("body");
                body.insert(body.len_unicode(), word).unwrap();
            })
            .await
            .unwrap()
    }

    async fn text(engine: &Engine, space: EventId, doc: &Opening) -> String {
        engine
            .document(&space, &doc.stream())
            .await
            .unwrap()
            .get_text("body")
            .to_string()
    }

    /// Every event `from` holds but `without`, and the objects `to` lacks.
    async fn hand(from: &Engine, to: &Engine, space: EventId, without: &[EventId]) {
        let signed: Vec<Vec<u8>> = from
            .events(&space)
            .await
            .into_iter()
            .filter(|s| frasil_events::decode(s).is_ok_and(|e| !without.contains(&e.id())))
            .collect();
        to.ingest(space, signed).await.unwrap();
        for locator in to.missing_objects(&space).await {
            if let Some(stored) = from.stored_object(&space, &locator).await {
                to.receive_object(space, &locator, &stored).await.unwrap();
            }
        }
    }

    async fn holds(engine: &Engine, space: EventId, units: &[EventId]) -> bool {
        let held: BTreeSet<EventId> = engine
            .events(&space)
            .await
            .iter()
            .filter_map(|s| frasil_events::decode(s).ok())
            .map(|e| e.id())
            .collect();
        units.iter().all(|unit| held.contains(unit))
    }

    /// A snapshot unit of `doc` over `writer`'s heads, its cover and stubs
    /// as a compactor's, whose state is `from`'s units `state`.
    async fn write_snapshot(
        writer: &Engine,
        space: EventId,
        doc: &Opening,
        from: &Opening,
        state: &[EventId],
    ) -> EventId {
        let mut locked = writer.lock().await;
        let replica = locked.replicas.get(&space).unwrap();
        let log = replica.log().unwrap();
        let (_, prev) = Engine::next(&locked, &space, &writer.device_id());
        let parents = replica.parents(prev);
        let pairs = covers(log, |id| stream_of(log, id), &parents, &doc.stream());
        let cover = cover_set(log, |id| stream_of(log, id), &pairs, &doc.stream());
        let stubs = boundary_stubs(log, &cover, &parents, &[]);
        let units: BTreeSet<[u8; 32]> = state.iter().map(|id| id.0).collect();
        let compaction = replica
            .stream(&from.stream())
            .unwrap()
            .compact(&units)
            .expect("the document compacts");
        let (reference, key) = writer.sealing(&locked, &space).unwrap();
        let plaintext = StreamSnapshot {
            type_: doc.type_.clone(),
            stream: doc.stream(),
            history_free: false,
            state: compaction.state,
            moved: None,
        }
        .encode();
        let object = seal_object(&space, &key, &reference, &plaintext).unwrap();
        let parts = parts_of(&object.locator, &object.bytes).unwrap();
        writer
            .write_parts(
                &mut locked,
                space,
                doc.stream(),
                Some(doc.clone()),
                &doc.type_,
                |_, _, _| {
                    Ok(UnitParts {
                        content: compaction.metadata,
                        objects: vec![object.locator],
                        compacts: Some(Compacts {
                            object: object.locator,
                            covers: pairs,
                            stubs,
                        }),
                        stored: parts,
                        ..UnitParts::default()
                    })
                },
            )
            .await
            .unwrap()
    }

    /// Alice writes a document and Bob holds it. Returns them, the space,
    /// the document and Alice's units.
    async fn written(clock: &Arc<ManualClock>) -> (Engine, Engine, EventId, Opening, Vec<EventId>) {
        let (alice, bob) = (device(clock).await, device(clock).await);
        let space = alice.create_space().await.unwrap();
        alice
            .grant_device(
                space,
                bob.public_keys().clone(),
                Level::Write,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
        bob.follow(space).await;
        let doc = alice.new_document().unwrap();
        let mut units = Vec::new();
        for word in ["one", " two", " three"] {
            units.push(write(&alice, space, &doc, word).await);
        }
        hand(&alice, &bob, space, &[]).await;
        let sent = alice.outbox(&space).await;
        alice
            .acknowledge(space, Acknowledger::Peer([1; 32]), &sent)
            .await
            .unwrap();
        (alice, bob, space, doc, units)
    }

    /// Bob writes a unit he never sends and a snapshot over it whose state
    /// is another document's. Alice holds every other unit: once the
    /// snapshot settles she uses its state unchecked, and she collects
    /// nothing by it, nor by a snapshot she writes over it, so the units she
    /// holds stay in her store.
    #[tokio::test]
    async fn a_device_that_holds_the_rest_of_a_withheld_cover_keeps_its_units() {
        let clock = Arc::new(ManualClock::new(100, Some(1_800_000_000)));
        let (alice, bob, space, doc, units) = written(&clock).await;
        let other = bob.new_document().unwrap();
        let state = write(&bob, space, &other, "other").await;
        let withheld = write(&bob, space, &doc, " four").await;
        let snapshot = write_snapshot(&bob, space, &doc, &other, &[state]).await;
        hand(&bob, &alice, space, &[withheld]).await;
        assert_eq!(text(&alice, space, &doc).await, "one two three");
        clock.advance(WEEK);
        assert!(alice.collect(space).await.unwrap().is_empty());
        let (used, unchecked) = alice
            .read(&space, |r| {
                (
                    r.used_snapshots().contains(&snapshot),
                    r.unchecked_snapshots().contains(&snapshot),
                )
            })
            .await
            .unwrap();
        assert!(used && unchecked, "used {used}, unchecked {unchecked}");
        assert!(holds(&alice, space, &units).await);
        write(&alice, space, &doc, " five").await;
        alice.compact(space, doc.stream()).await.unwrap();
        clock.advance(WEEK);
        assert!(alice.collect(space).await.unwrap().is_empty());
        assert!(holds(&alice, space, &units).await);
    }

    /// A true snapshot whose compactor's last unit is late: Alice uses it
    /// unchecked once it settles, and collects nothing by it; once the unit
    /// arrives the snapshot passes its check, and she collects by it.
    #[tokio::test]
    async fn a_snapshot_used_unchecked_over_a_cover_held_in_part_collects_once_checked() {
        let clock = Arc::new(ManualClock::new(100, Some(1_800_000_000)));
        let (alice, bob, space, doc, units) = written(&clock).await;
        let late = write(&bob, space, &doc, " four").await;
        let mut state = units.clone();
        state.push(late);
        let snapshot = write_snapshot(&bob, space, &doc, &doc, &state).await;
        hand(&bob, &alice, space, &[late]).await;
        clock.advance(WEEK);
        assert!(alice.collect(space).await.unwrap().is_empty());
        assert_eq!(text(&alice, space, &doc).await, "one two three four");
        hand(&bob, &alice, space, &[]).await;
        let (used, unchecked) = alice
            .read(&space, |r| {
                (
                    r.used_snapshots().contains(&snapshot),
                    r.unchecked_snapshots().contains(&snapshot),
                )
            })
            .await
            .unwrap();
        assert!(used && !unchecked, "used {used}, unchecked {unchecked}");
        assert_eq!(alice.collect(space).await.unwrap().len(), 4);
        assert_eq!(text(&alice, space, &doc).await, "one two three four");
    }
}
