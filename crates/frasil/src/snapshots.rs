//! The newcomer's snapshot (admission.md, "The newcomer's snapshot";
//! units.md, "The space snapshot").
//!
//! A member admitted "from now on" starts from a space snapshot under its
//! sender's scheme-2 signature:
//!
//! - **the base and its stubs:** the sender's heads, and a stub of every
//!   unit the newcomer will not hold in full that an event it will hold
//!   names as a parent, as the sender holds it in full or as a stub of its
//!   own base;
//! - **body keys** of every space event the sender opened that the newcomer
//!   cannot open with the keys it will hold, its admitting event's past;
//! - **documents:** a stream entry per stream, naming a history-free
//!   stream snapshot object sealed under the current state, which holds the
//!   break.
//!
//! The newcomer judges only events after its base, and space events, which
//! it holds in full and opens with the handed body keys, provisionally.

use crate::at_rest::Batch;
use crate::device::Engine;
use crate::error::{Error, Result};
use frasil_adapter::Locator;
use frasil_events::{EventId, kind};
use frasil_keys::RotationSet;
use frasil_store::tables::{BodyKey, KeyKind as StoredKeyKind, KeyValue, LogKind, LogState};
use frasil_store::{Table, TableValue};
use frasil_units::compaction::{cover_set, covers};
use frasil_units::objects::{SealedObject, seal_object};
use frasil_units::snapshot::{LogEntry, SpaceSnapshot, StreamEntry, StreamSnapshot};
use frasil_units::{Stub, Unit};
use std::collections::BTreeSet;

/// A space snapshot and the stream snapshot objects it names.
#[derive(Debug, Clone)]
pub struct NewcomerSnapshot {
    /// The signed space snapshot.
    pub signed: Vec<u8>,
    /// The objects its stream entries name.
    pub objects: Vec<SealedObject>,
}

/// One part of an object as it travels: `ObjectChunks`'s fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectPart {
    /// The object's locator.
    pub locator: Locator,
    /// The header's bytes, with the first chunk.
    pub header: Option<Vec<u8>>,
    /// The chunk's index.
    pub index: u64,
    /// The sealed chunk.
    pub chunk: Vec<u8>,
}

impl NewcomerSnapshot {
    /// Each object's parts, as `ObjectChunks` messages carry them.
    pub fn parts(&self) -> Vec<ObjectPart> {
        let mut out = Vec::new();
        for object in &self.objects {
            for chunk in &object.chunks {
                out.push(ObjectPart {
                    locator: object.locator,
                    header: (chunk.index == 0).then(|| object.header.clone()),
                    index: chunk.index,
                    chunk: chunk.sealed.clone(),
                });
            }
        }
        out
    }
}

/// The refusal of a member's space snapshot whose second signature the
/// device cannot check yet, for want of what it rests on.
pub(crate) const NOT_YET_ATTRIBUTED: &str = "the snapshot is not yet attributed";

impl Engine {
    /// The snapshot a newcomer admitted "from now on" by `admitting` starts
    /// from (admission.md, "The newcomer's snapshot"), at this device's
    /// current heads.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSpace`]; [`Error::NotAllowed`] while the device holds
    /// no current state, or when a document's adapter refuses its
    /// history-free export, as past the limits of what a replica loads, or
    /// while the replica misses the space snapshot it started from
    /// ([`Replica::snapshot_missing`](crate::advanced::Replica::snapshot_missing)),
    /// or while a document is behind its base
    /// ([`Replica::behind_their_base`](crate::advanced::Replica::behind_their_base)).
    pub async fn newcomer_snapshot(
        &self,
        space: &EventId,
        admitting: EventId,
    ) -> Result<NewcomerSnapshot> {
        self.make_newcomer_snapshot(space, admitting, None).await
    }

    /// Makes a restored snapshot under exactly the state its welcome delivers.
    #[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
    pub(crate) async fn returning_member_snapshot(
        &self,
        space: &EventId,
        admitting: EventId,
        under: &RotationSet,
    ) -> Result<NewcomerSnapshot> {
        self.make_newcomer_snapshot(space, admitting, Some(under))
            .await
    }

    async fn make_newcomer_snapshot(
        &self,
        space: &EventId,
        admitting: EventId,
        under: Option<&RotationSet>,
    ) -> Result<NewcomerSnapshot> {
        // A lent document's operations reach a unit before the export.
        #[cfg(feature = "adapter-loro")]
        self.flush_lent_in(*space).await?;
        let mut state = self.lock_to_write().await;
        // Its own removals beside a waiting checkpoint go before anything it
        // seals in the space, which a member they remove must not open
        // (roster.md, 3.15.7, "Work concurrent with a checkpoint").
        Box::pin(self.resign_beside_locked(&mut state, *space)).await?;
        let replica = state.replicas.get(space).ok_or(Error::UnknownSpace)?;
        // What a snapshot not yet attributed handed is not passed on under
        // this device's name (units.md, "The space snapshot", "Using it").
        if replica.snapshot_unconfirmed() {
            return Err(Error::NotAllowed(
                "the space snapshot this replica started from is not yet attributed",
            ));
        }
        // Nor an incomplete state.
        if replica.snapshot_missing() {
            return Err(Error::NotAllowed(
                "the space snapshot this replica started from is missing",
            ));
        }
        // Nor a document behind its base, whose state lacks a unit the
        // replica accepts (units.md, 3.8 Rebuilds).
        if !replica.behind_their_base().is_empty() {
            return Err(Error::NotAllowed("a document is behind its base"));
        }
        let log = replica.log().ok_or(Error::UnknownSpace)?;
        let system = replica
            .system_stream()
            .ok_or(Error::NotAllowed("the genesis is not opened"))?;
        let mut base = log.heads();
        base.sort_unstable();
        base.truncate(frasil_units::limits::MAX_HEADS);
        let unit = |id: EventId| {
            log.event(id)
                .filter(|e| e.kind() == kind::UNIT)
                .and_then(|e| Unit::from_event(e.clone()).ok())
        };
        // A unit this device holds only as a stub of its own base, which
        // its snapshot carries as it holds it.
        let passed_on = |id: EventId| replica.base_stub_to_pass_on(&id);
        // Stubs: every unit an event names as a parent, and every unit of
        // the base; the newcomer holds no unit from before its base.
        let mut stubbed: BTreeSet<EventId> = BTreeSet::new();
        for event in log.events() {
            stubbed.extend(
                event
                    .parents()
                    .iter()
                    .copied()
                    .filter(|p| unit(*p).is_some() || passed_on(*p).is_some()),
            );
        }
        stubbed.extend(
            base.iter()
                .copied()
                .filter(|h| unit(*h).is_some() || passed_on(*h).is_some()),
        );
        // Each stub of a unit it holds carries the cuts the unit hands down,
        // all it declares or none; it stubs no unit whose reading waits
        // (units.md, 3.10, "The base and its stubs").
        let reader = replica.checkpoint_reader();
        let stubs: Vec<Stub> = stubbed
            .into_iter()
            .filter_map(|id| {
                let Some(event) = log.event(id) else {
                    return passed_on(id).copied();
                };
                Some(Stub {
                    id,
                    author: *event.author(),
                    seq: event.seq(),
                    height: log.height(id)?,
                    kind: kind::UNIT,
                    stream: unit(id).map(|u| u.body.stream),
                    cuts: base_stub_cuts(&reader, log, event)?,
                })
            })
            .collect();
        // Body keys of the space events from before the break.
        let body_keys: Vec<(EventId, [u8; 32])> = log
            .canonical()
            .into_iter()
            .filter(|id| *id != admitting && !log.precedes(admitting, *id))
            .filter(|id| log.event(*id).is_some_and(|e| e.kind() == kind::SPACE))
            .filter_map(|id| replica.body_key(&id).map(|key| (id, *key)))
            .collect();
        // Documents: history-free states under the current state (in a
        // restricted space, k_F and its reference).
        let (reference, key) = self.sealing_under(&state, space, under)?;
        let stream_of = |id: EventId| unit(id).map(|u| u.body.stream);
        let mut streams = Vec::new();
        let mut objects = Vec::new();
        for (stream, type_) in replica.streams() {
            if *stream == system {
                continue;
            }
            let Some(runtime) = replica.stream(stream) else {
                continue;
            };
            // The opening, so that the newcomer writes into the stream
            // before any unit of it reaches it.
            let Some(opening) = replica.opening_of(stream) else {
                continue;
            };
            let plaintext = StreamSnapshot {
                type_: type_.to_owned(),
                stream: *stream,
                history_free: true,
                state: runtime.export_history_free().ok_or(Error::NotAllowed(
                    "a document's adapter refuses its history-free export",
                ))?,
                moved: None,
            }
            .encode();
            let object = seal_object(space, &key, &reference, &plaintext).map_err(Error::class)?;
            let stream_covers = covers(log, stream_of, &base, stream);
            // A unit the state the stream stands on includes, as one a
            // fresh history-free state brought in, is in the export too.
            let in_base = runtime.base_cover();
            let excluded: Vec<EventId> = cover_set(log, stream_of, &stream_covers, stream)
                .into_iter()
                .filter(|id| {
                    !in_base.contains(&id.0)
                        && !matches!(
                            replica.content_outcome(id),
                            Some(crate::adapters::ContentOutcome::Applied)
                        )
                })
                .collect();
            // ext-file-versions.md, 3.3 The supersession set: past the
            // limit the entry carries none, and old versions stay.
            let mut supersedes = runtime.export_supersedes();
            if supersedes.len() > frasil_units::limits::MAX_SUPERSESSIONS {
                supersedes.clear();
            }
            streams.push(StreamEntry {
                stream: *stream,
                opening,
                object: object.locator,
                key: reference.clone(),
                covers: stream_covers,
                excluded,
                supersedes,
            });
            objects.push(object);
        }
        let logs = grant_path_logs(&state, replica);
        let lists = named_lists(&state, replica, &logs, &base);
        // Keys 12 to 14: the checkpoint in effect at the base, its record's
        // object key and its cut chain; the newcomer holds the frame only
        // from it on (units.md, "The space snapshot").
        let checkpoint = snapshot_checkpoint(replica, log);
        let at_base = replica.lists_at_base(&base);
        let placed = lists
            .iter()
            .filter_map(|signed| frasil_events::decode(signed).ok())
            .map(|event| event.id())
            .filter(|id| at_base.contains(id))
            .collect();
        let snapshot = SpaceSnapshot {
            space: *space,
            sender: self.signer().signatory(),
            base,
            stubs,
            body_keys,
            lists,
            placed,
            logs,
            streams,
            proofs: Vec::new(),
            system_stream: system,
            checkpoint,
        };
        let signed = snapshot.sign(self.signer()).map_err(Error::class)?;
        Ok(NewcomerSnapshot { signed, objects })
    }

    /// Publishes `made`, the snapshot of a newcomer admitted "from now on"
    /// by `admitting` (admission.md, "The newcomer's snapshot"): the space
    /// snapshot as an object sealed under the admission's state, beside the
    /// stream snapshot objects it names, and a `frasil:body-keys` unit
    /// sealed under that state that carries the snapshot's body keys (the
    /// first 1,024) and lists every one of those objects, so that peers
    /// keep them. The device uploads the objects before the unit. Returns
    /// the snapshot's locator, which the welcome or the drop names, and the
    /// unit: once a peer holds it, the snapshot is there.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSpace`]; [`Error::NotAllowed`] without the
    /// admission's key, or for a snapshot with no body key; as
    /// [`Engine::write_system`].
    pub async fn publish_newcomer_snapshot(
        &self,
        space: &EventId,
        admitting: EventId,
        made: &NewcomerSnapshot,
    ) -> Result<(Locator, EventId)> {
        self.publish_snapshot_for(space, admitting, made, None)
            .await
    }

    /// Publishes a restored member's snapshot only while it remains a member.
    #[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
    pub(crate) async fn publish_returning_snapshot(
        &self,
        space: &EventId,
        admitting: EventId,
        made: &NewcomerSnapshot,
        recipient: frasil_crypto::device::DeviceId,
        under: &RotationSet,
    ) -> Result<(Locator, EventId)> {
        self.publish_snapshot_for(space, admitting, made, Some((recipient, under)))
            .await
    }

    async fn publish_snapshot_for(
        &self,
        space: &EventId,
        admitting: EventId,
        made: &NewcomerSnapshot,
        recipient: Option<(frasil_crypto::device::DeviceId, &RotationSet)>,
    ) -> Result<(Locator, EventId)> {
        // The device's own snapshot: its ML-DSA-65 half is not checked here.
        let snapshot = SpaceSnapshot::read(&made.signed, space, &())
            .map_err(Error::class)?
            .into_unverified();
        let mut pairs = snapshot.body_keys;
        pairs.truncate(frasil_units::limits::MAX_BODY_KEYS);
        if pairs.is_empty() {
            return Err(Error::NotAllowed("the snapshot carries no body key"));
        }
        let admission = RotationSet::single(admitting);
        let mut state = self.lock_to_write().await;
        // Its own removals beside a waiting checkpoint go before anything it
        // seals in the space, which a member they remove must not open
        // (roster.md, 3.15.7, "Work concurrent with a checkpoint").
        Box::pin(self.resign_beside_locked(&mut state, *space)).await?;
        let replica = state.replicas.get(space).ok_or(Error::UnknownSpace)?;
        if let Some((recipient, under)) = recipient
            && (replica.level_of(&recipient).is_none()
                || replica.level_of(&self.device_id()) != Some(frasil_space::Level::Administer)
                || replica.current() != Some(under))
        {
            return Err(Error::NotAllowed(
                "a restored snapshot needs a current member, administrator, and delivered state",
            ));
        }
        let system = replica
            .system_stream()
            .ok_or(Error::NotAllowed("the genesis is not opened"))?;
        let (reference, key) = self
            .sealing_under(
                &state,
                space,
                Some(recipient.map_or(&admission, |(_, under)| under)),
            )
            .map_err(|_| Error::NotAllowed("the device lacks the admission's key"))?;
        let sealed = seal_object(space, &key, &reference, &made.signed).map_err(Error::class)?;
        let mut parts = crate::objects::parts_of(&sealed.locator, &sealed.bytes)?;
        let mut objects = vec![sealed.locator];
        for object in &made.objects {
            parts.extend(crate::objects::parts_of(&object.locator, &object.bytes)?);
            objects.push(object.locator);
        }
        Self::keep_parts_in(&mut state, *space, &parts.iter().collect::<Vec<_>>()).await?;
        let content = frasil_units::own::body_keys_content(&pairs);
        let unit = self
            .write_parts(
                &mut state,
                *space,
                system,
                None,
                frasil_units::types::BODY_KEYS,
                |_, _, _| {
                    Ok(crate::device::UnitParts {
                        content,
                        objects,
                        ..crate::device::UnitParts::default()
                    })
                },
            )
            .await?;
        Ok((sealed.locator, unit))
    }

    /// Takes a space snapshot as a newcomer (units.md, "The space
    /// snapshot", "Using it", steps 1 to 3 and the base), with the parts
    /// of the objects it names, before the space's events are placed. A
    /// replica that already placed the log, and opened none of it, as a
    /// device the space reaches through a granted space that admitted it
    /// "from now on", holds the base's stubs in place of the units in its
    /// past and judges what it holds again (admission.md, 3.11 The
    /// newcomer's snapshot). A base that may still give way to another
    /// snapshot is discarded first.
    ///
    /// # Errors
    ///
    /// `Malformed`, `UnsupportedVersion`, `WrongSpace` or `BadSignature`;
    /// the store's.
    pub async fn adopt_snapshot(
        &self,
        space: EventId,
        signed: &[u8],
        parts: Vec<ObjectPart>,
    ) -> Result<()> {
        SpaceSnapshot::read(signed, &space, &()).map_err(Error::class)?;
        self.follow(space).await;
        let mut state = self.lock().await;
        // A base that may still give way to another snapshot does so, once
        // this one reads (admission.md, 3.11 The newcomer's snapshot): the
        // earlier base is discarded first, and the units it stood for are
        // placed again.
        let me = self.device_id();
        let replacing = state
            .replicas
            .get(&space)
            .is_some_and(|replica| replica.base_replaceable(&me));
        if replacing {
            SpaceSnapshot::read(signed, &space, &state.keys()).map_err(Error::class)?;
            // The new base is stored in its place below.
            if let Some(replica) = state.replicas.get_mut(&space) {
                replica.discard_base();
                replica.take_base_discarded();
            }
        }
        let placed = replacing
            || state.replicas.get(&space).is_some_and(|replica| {
                !replica.has_base() && replica.system_stream().is_none() && replica.log().is_some()
            });
        let adopted = Self::adopt_in(&mut state, space, signed, parts).await?;
        // A snapshot that came as a message, not as an object, is kept as
        // one, so that the device finds its stream entries again when it
        // opens (at-rest.md, "Held objects": Frasil's own objects).
        if let Some(replica) = state.replicas.get_mut(&space) {
            replica.keep_snapshot_until_sealed(signed.to_vec());
        }
        self.adopt_granted(&mut state, adopted).await?;
        if placed {
            let reading = self.read_timeline(&mut state).await?;
            Box::pin(self.settle(&mut state, space, Vec::new(), reading)).await?;
        }
        self.keep_adopted_snapshot(&mut state, space).await
    }

    /// Takes, from a member's space snapshot, a fresh history-free state of
    /// each document behind its base
    /// ([`Replica::behind_their_base`](crate::advanced::Replica::behind_their_base)),
    /// for a replica that started from a snapshot whose base is in use
    /// (units.md, 3.8 Rebuilds, "A document behind its base").
    /// The snapshot's signature verifies, both halves, and its sender is a
    /// member at `write` or above in this device's view. Of what it
    /// carries, only the stream entries of those documents are taken, and
    /// of those only each whose cover holds a unit the document cannot
    /// take in that it does not exclude; the base, stubs, body keys, lists
    /// and grant path are left alone. An entry loads once its object is
    /// held, and only when the state built over it, with the units held
    /// after its cover, holds everything the document holds and the
    /// content of such a unit; otherwise the document stays as it was and
    /// the entry's object is dropped, unless the replica held it before.
    /// Once one of its entries loads, the snapshot is stored as the
    /// device's own object, and its entries are taken again at each open.
    /// Returns how many entries it took.
    ///
    /// # Errors
    ///
    /// `Malformed`, `UnsupportedVersion`, `WrongSpace` or `BadSignature`;
    /// [`Error::UnknownSpace`]; [`Error::NotAllowed`] for a snapshot whose
    /// second signature the device cannot check yet, or whose sender the
    /// view does not grant `write`; the store's.
    pub async fn take_fresh_states(
        &self,
        space: EventId,
        signed: &[u8],
        parts: Vec<ObjectPart>,
    ) -> Result<usize> {
        self.take_fresh_states_in(space, signed, parts, false).await
    }

    /// [`Engine::take_fresh_states`], with whether the snapshot answers
    /// this device's ask on a sync session: a member whose answer loads
    /// nothing is not asked again while the device runs (units.md, 3.8
    /// Rebuilds, "A document behind its base").
    pub(crate) async fn take_fresh_states_in(
        &self,
        space: EventId,
        signed: &[u8],
        parts: Vec<ObjectPart>,
        answer: bool,
    ) -> Result<usize> {
        let me = self.device_id();
        let mut state = self.lock().await;
        let read = SpaceSnapshot::read(signed, &space, &state.keys()).map_err(Error::class)?;
        if read.is_provisional() {
            return Err(Error::NotAllowed(NOT_YET_ATTRIBUTED));
        }
        let snapshot = read.into_unverified();
        let replica = state.replicas.get_mut(&space).ok_or(Error::UnknownSpace)?;
        let sender = snapshot.sender.device_id();
        match replica.level_of(&sender) {
            None => return Err(Error::NotAllowed("the snapshot's sender is no member")),
            // Only a writer's state stands in for the units its cover
            // names (units.md, 3.8 Rebuilds, "A document behind its base").
            Some(level) if level < frasil_space::Level::Write => {
                return Err(Error::NotAllowed("the snapshot's sender does not write"));
            }
            Some(_) => {}
        }
        let offer = crate::replica::FreshOffer {
            signed: signed.to_vec(),
            sender: sender.0,
            answer,
        };
        let taken = replica.keep_fresh_entries(&me, &sender, snapshot.streams, Some(offer));
        if taken == 0 {
            return Ok(0);
        }
        for part in &parts {
            replica.keep_object(
                part.locator,
                part.header.clone(),
                Some((part.index, part.chunk.clone())),
            );
        }
        Self::keep_parts_in(&mut state, space, &parts.iter().collect::<Vec<_>>()).await?;
        let reading = self.read_timeline(&mut state).await?;
        Box::pin(self.settle(&mut state, space, Vec::new(), reading)).await?;
        Ok(taken)
    }

    /// At open, for each document behind its base once the state the
    /// adopted snapshot hands is loaded: takes again the fresh state of it
    /// that a space snapshot the device stored itself carries
    /// ([`Engine::take_fresh_states`]), on the same terms. A candidate is
    /// a space snapshot the store holds whole that no unit names, not taken
    /// at the replica's base, whose sender the view grants or granted when
    /// it signed an event the replica holds valid. Whether an entry was
    /// taken.
    ///
    /// # Errors
    ///
    /// The store's.
    pub(crate) async fn recover_fresh_states(
        state: &mut crate::device::State,
        space: EventId,
        me: &frasil_crypto::device::DeviceId,
    ) -> Result<bool> {
        let Some(replica) = state.replicas.get(&space) else {
            return Ok(false);
        };
        if replica.wants_fresh_states(me).is_empty() {
            return Ok(false);
        }
        let (named, _) = published_objects(replica);
        let candidates: Vec<Locator> = replica
            .stored_whole()
            .into_iter()
            .map(|(locator, _)| locator)
            .filter(|locator| !named.contains(&object_id(locator)))
            .collect();
        let mut found = false;
        for locator in candidates {
            let Some((locator, snapshot)) = Self::stored_snapshot(state, space, &locator).await?
            else {
                continue;
            };
            let Some(replica) = state.replicas.get_mut(&space) else {
                return Ok(false);
            };
            if replica.is_base(&snapshot.base)
                || !replica.reaches_or_reached(&snapshot.sender.device_id())
            {
                continue;
            }
            let sender = snapshot.sender.device_id();
            if replica.keep_fresh_entries(me, &sender, snapshot.streams, None) > 0 {
                replica.add_fresh_snapshot(locator);
                found = true;
            }
        }
        Ok(found)
    }

    /// Stores each member's space snapshot of which a fresh state of a
    /// document behind its base loaded, sealed as an object under the
    /// space's current state, so that it is found again at open (at-rest.md,
    /// "Held objects"); until the device holds that state's key, the
    /// replica keeps them.
    ///
    /// # Errors
    ///
    /// The store's.
    pub(crate) async fn keep_fresh_snapshots(
        &self,
        state: &mut crate::device::State,
        space: EventId,
    ) -> Result<()> {
        let Some(signed) = state
            .replicas
            .get(&space)
            .map(|replica| replica.fresh_to_store().to_vec())
            .filter(|signed| !signed.is_empty())
        else {
            return Ok(());
        };
        let Ok((reference, key)) = self.sealing(state, &space) else {
            return Ok(());
        };
        let mut locators = Vec::with_capacity(signed.len());
        for signed in &signed {
            let sealed = seal_object(&space, &key, &reference, signed).map_err(Error::class)?;
            let parts = crate::objects::parts_of(&sealed.locator, &sealed.bytes)?;
            Self::keep_parts_in(state, space, &parts.iter().collect::<Vec<_>>()).await?;
            locators.push(sealed.locator);
        }
        if let Some(replica) = state.replicas.get_mut(&space) {
            replica.fresh_stored(locators);
        }
        Ok(())
    }

    /// Stores the space snapshot a replica adopted from a message, sealed
    /// as an object under the space's current state, once the device holds
    /// that state's key; until then the replica keeps it.
    ///
    /// # Errors
    ///
    /// The store's.
    pub(crate) async fn keep_adopted_snapshot(
        &self,
        state: &mut crate::device::State,
        space: EventId,
    ) -> Result<()> {
        let Some(signed) = state
            .replicas
            .get(&space)
            .and_then(|replica| replica.snapshot_to_keep())
            .map(<[u8]>::to_vec)
        else {
            return Ok(());
        };
        let Ok((reference, key)) = self.sealing(state, &space) else {
            return Ok(());
        };
        let sealed = seal_object(&space, &key, &reference, &signed).map_err(Error::class)?;
        let parts = crate::objects::parts_of(&sealed.locator, &sealed.bytes)?;
        Self::keep_parts_in(state, space, &parts.iter().collect::<Vec<_>>()).await?;
        if let Some(replica) = state.replicas.get_mut(&space) {
            replica.snapshot_kept();
            replica.set_adopted_snapshot(sealed.locator);
        }
        Ok(())
    }

    /// At open, finds the space snapshot a replica that started from one
    /// adopted, among the objects the store holds whole, and takes its
    /// stream entries and system stream again (units.md, "The space
    /// snapshot", "Using it", step 6): only the snapshot names how each
    /// stream's history-free state loads. Whether one was found. The device
    /// looks again after each refresh while one is not found, and marks
    /// the replica as missing it once it gives up
    /// ([`Replica::miss_snapshot`](crate::replica::Replica::miss_snapshot)).
    ///
    /// A snapshot qualifies when it was taken at the replica's base, under
    /// the signature of the sender the `key` records of kind 3 name for
    /// each body key it handed (at-rest.md, "Tables"), which the device
    /// wrote as it adopted it. Whether a unit names the object does not
    /// matter: one that came through a peer is named by the unit that
    /// published it. A snapshot another member signed, at the same base or
    /// not, never qualifies. One that hands no body key qualifies only
    /// when no unit names it: the device stored it itself.
    ///
    /// The base and the sender do not tell apart two snapshots one sender
    /// signed at the same base, so among those that qualify the device
    /// takes the copy it stored itself, which no unit names, smallest
    /// first. Else, among those a unit of their sender published, the one
    /// whose stream entries name the most stream snapshot objects the
    /// store holds whole under a key the replica holds, then the one the
    /// sender's earliest unit names (at-rest.md, 2.8 Held objects).
    ///
    /// # Errors
    ///
    /// The store's.
    pub(crate) async fn recover_snapshot(
        state: &mut crate::device::State,
        space: EventId,
    ) -> Result<bool> {
        let Some(replica) = state.replicas.get(&space) else {
            return Ok(false);
        };
        if !replica.has_base() {
            return Ok(false);
        }
        let (named, published) = published_objects(replica);
        let candidates: Vec<(Locator, u64)> = replica.stored_whole();
        // Who handed each body key a snapshot handed.
        let mut handed: std::collections::BTreeMap<[u8; 32], [u8; 32]> =
            std::collections::BTreeMap::new();
        for (item, value) in state.vault.scan(&space.0, Table::Key).await? {
            if let TableValue::Key(KeyValue::BodyKey(body)) = value
                && item.first() == Some(&StoredKeyKind::BodyKey.code())
                && let Ok(id) = <[u8; 32]>::try_from(&item[1..])
                && let Some(by) = body.handed_by
            {
                handed.insert(id, by);
            }
        }
        // The copy the device stored itself, smallest first.
        for (locator, _) in candidates
            .iter()
            .filter(|(locator, _)| !named.contains(&object_id(locator)))
        {
            if let Some((locator, snapshot)) = Self::stored_snapshot(state, space, locator).await?
                && Self::is_adopted(state, space, &snapshot, &handed, false)
            {
                Self::take_again(state, space, locator, snapshot);
                return Ok(true);
            }
        }
        // Else, of those a sender a kind 3 record names published, the one
        // whose stream states the device holds and opens most of, then the
        // one its earliest unit names.
        let senders: BTreeSet<[u8; 32]> = handed.values().copied().collect();
        let stored: std::collections::BTreeMap<[u8; 32], (u64, Locator)> = candidates
            .into_iter()
            .map(|(locator, size)| (object_id(&locator), (size, locator)))
            .collect();
        let mut best: Option<((std::cmp::Reverse<usize>, u64), Locator, SpaceSnapshot)> = None;
        for (author, seq, objects) in published {
            if !senders.contains(&author.0) {
                continue;
            }
            // The unit names one space snapshot, with the stream snapshot
            // objects it names: smallest first, the first that reads as one.
            let mut held: Vec<(u64, Locator)> = objects
                .into_iter()
                .filter_map(|id| stored.get(&id).copied())
                .collect();
            held.sort_unstable();
            for (_, locator) in held {
                let Some((locator, snapshot)) =
                    Self::stored_snapshot(state, space, &locator).await?
                else {
                    continue;
                };
                if snapshot.sender.device_id() == author
                    && Self::is_adopted(state, space, &snapshot, &handed, true)
                {
                    let loadable = state
                        .replicas
                        .get(&space)
                        .map_or(0, |replica| replica.loadable_entries(&snapshot.streams));
                    let rank = (std::cmp::Reverse(loadable), seq);
                    if best.as_ref().is_none_or(|(kept, ..)| rank < *kept) {
                        best = Some((rank, locator, snapshot));
                    }
                }
                break;
            }
        }
        let Some((_, locator, snapshot)) = best else {
            return Ok(false);
        };
        Self::take_again(state, space, locator, snapshot);
        Ok(true)
    }

    /// A space snapshot the store holds whole under this locator, or this
    /// object ID padded with zeros, opened and read; `None` for an object
    /// that does not open, or is not one.
    async fn stored_snapshot(
        state: &mut crate::device::State,
        space: EventId,
        locator: &Locator,
    ) -> Result<Option<(Locator, SpaceSnapshot)>> {
        let Some((locator, bytes)) =
            crate::device::Engine::stored_located(state, &space, locator).await?
        else {
            return Ok(None);
        };
        let Some(replica) = state.replicas.get(&space) else {
            return Ok(None);
        };
        let Ok(plaintext) = crate::objects::open_stored(replica, &space, &locator, &bytes) else {
            return Ok(None);
        };
        // Read again at load, as it was adopted: only what it hands is
        // used, and was used provisionally then.
        Ok(SpaceSnapshot::read(&plaintext, &space, &())
            .ok()
            .map(|read| (locator, read.into_unverified())))
    }

    /// Whether `snapshot` qualifies as the one the replica adopted
    /// ([`Engine::recover_snapshot`]).
    fn is_adopted(
        state: &crate::device::State,
        space: EventId,
        snapshot: &SpaceSnapshot,
        handed: &std::collections::BTreeMap<[u8; 32], [u8; 32]>,
        named: bool,
    ) -> bool {
        state
            .replicas
            .get(&space)
            .is_some_and(|replica| replica.is_base(&snapshot.base))
            && adopted_here(snapshot, handed, named)
    }

    /// Takes the adopted snapshot's system stream, lists and stream
    /// entries again.
    fn take_again(
        state: &mut crate::device::State,
        space: EventId,
        locator: Locator,
        snapshot: SpaceSnapshot,
    ) {
        if let Some(replica) = state.replicas.get_mut(&space) {
            replica.set_system_stream(snapshot.system_stream);
            replica.set_base_lists(&snapshot.placed);
            replica.keep_stream_entries(snapshot.streams);
            replica.set_adopted_snapshot(locator);
            replica.found_snapshot();
        }
    }

    /// Takes what a space snapshot carries besides its space (admission.md,
    /// "The newcomer's snapshot"): the device lists of the persons its
    /// rosters name, and the logs along the grant path, each a log this
    /// device follows from then on, from the space events, storage events
    /// and anchors the snapshot carries, with their body keys and the stubs
    /// of the units they name. A log the device holds already keeps its
    /// base, and takes of the entry only the events that show a stub of
    /// that base false: events of another kind than a unit whose ID such a
    /// stub names (units.md, 3.9 "A base"). While the space is followed
    /// only to check a welcome, and not
    /// to restore it after the device's erasure, each log along the grant
    /// path is followed under the same check (admission.md, 3.10 Welcomes,
    /// "Taking a welcome"): its `log` record goes as kind 3 in a commit of
    /// its own, it is no space of the device's until the check keeps the
    /// space, and it is forgotten with the space; a log a route of the
    /// device's own is taking up is left to that route. No log is followed
    /// for a snapshot whose space is itself a log another snapshot carried
    /// under a check, nor once the check of its space ended as the lists
    /// it carries arrived.
    ///
    /// # Errors
    ///
    /// The store's.
    pub(crate) async fn adopt_granted(
        &self,
        state: &mut crate::device::State,
        adopted: Adopted,
    ) -> Result<()> {
        // The check the space is followed under, read before the lists: a
        // list for the space's ID ends that check as it arrives.
        let before = state
            .checking
            .get(&adopted.space)
            .filter(|checking| !checking.restoring())
            .map(crate::received::Checking::token);
        if !adopted.lists.is_empty() {
            self.keep_lists(state, adopted.lists).await?;
        }
        let under = match before {
            None => None,
            Some(token) => match state.checking.get(&adopted.space) {
                Some(checking) if checking.token() == token && !checking.is_carried() => {
                    Some(checking.clone())
                }
                // The check ended as the lists arrived, or the space is
                // itself a log another space's snapshot carried under its
                // check: the snapshot's logs are followed neither under a
                // check nor as spaces.
                _ => return Ok(()),
            },
        };
        let reading = self.read_timeline(state).await?;
        for entry in adopted.logs {
            let granted = entry.space;
            if let Some(replica) = state.replicas.get_mut(&granted) {
                // Under a check, nothing changes in a log the device
                // follows.
                if under.is_some() {
                    continue;
                }
                let events: Vec<frasil_events::Event> = entry
                    .events
                    .iter()
                    .filter_map(|signed| crate::intake::read_event(signed).ok())
                    .filter(|event| {
                        event.log_id() == granted
                            && event.kind() != kind::UNIT
                            && replica.base_stub_belied(event.id())
                    })
                    .collect();
                if events.is_empty() {
                    continue;
                }
                let ids: Vec<EventId> = events.iter().map(frasil_events::Event::id).collect();
                replica.place(events);
                // As at any intake: every space that reads this log is
                // judged again with it, before the device signs there.
                Box::pin(self.settle(state, granted, ids, reading)).await?;
                continue;
            }
            // A log the device keeps as another kind, or holds at rest with
            // no replica, a check does not take over, nor one a route of the
            // device's own is taking up, which that route follows.
            if state
                .vault
                .log_kind(&granted.0)
                .is_some_and(|kind| kind != LogKind::Space)
                || (under.is_some()
                    && (state.vault.has_log(&granted.0)
                        || self
                            .taking_up()
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .contains_key(&granted)))
            {
                continue;
            }
            let ids = self
                .carry_log(state, adopted.space, adopted.sender, entry, under.as_ref())
                .await?;
            Box::pin(self.settle_one(state, granted, ids, reading)).await?;
        }
        Ok(())
    }

    /// Follows a log along the grant path of `of` that the device does not
    /// hold, from one log entry handed by `sender`: the replica starts from
    /// a base whose heads are those of the entry's events of that log and
    /// whose stubs are the entry's, places the events and keeps the body
    /// keys, each stored with `sender` as the hand that gave it (units.md,
    /// 3.9 "A base"; admission.md, "The newcomer's snapshot"). Under
    /// `under`, the log is followed under that check. Returns the events
    /// to settle the new replica with, which the caller does.
    ///
    /// # Errors
    ///
    /// The store's.
    pub(crate) async fn carry_log(
        &self,
        state: &mut crate::device::State,
        of: EventId,
        sender: [u8; 32],
        entry: LogEntry,
        under: Option<&crate::received::Checking>,
    ) -> Result<Vec<EventId>> {
        let granted = entry.space;
        let events: Vec<frasil_events::Event> = entry
            .events
            .iter()
            .filter_map(|signed| crate::intake::read_event(signed).ok())
            .filter(|event| event.log_id() == granted)
            .collect();
        let cited: BTreeSet<EventId> = events
            .iter()
            .flat_map(|e| e.parents().iter().copied())
            .collect();
        let mut heads: Vec<EventId> = events
            .iter()
            .map(frasil_events::Event::id)
            .filter(|id| !cited.contains(id))
            .collect();
        heads.sort_unstable();
        heads.truncate(frasil_units::limits::MAX_HEADS);
        // A log along the grant path of a space kept in memory only is
        // kept in memory only too: it is part of what the device holds
        // of that space (ext-guests.md, "Nothing at rest").
        #[cfg(feature = "ext-guests")]
        if state.vault.is_memory_only(&of.0) && !state.vault.has_log(&granted.0) {
            state.vault.keep_in_memory(&granted.0).await?;
        }
        let mut replica = crate::replica::Replica::new(granted);
        #[cfg(feature = "partial-replicas")]
        if self.is_partial() {
            replica.make_partial();
        }
        replica.set_chunks_at_rest(!state.vault.is_memory_only(&granted.0));
        replica.set_base(heads.clone(), entry.stubs.clone());
        let ids: Vec<EventId> = events.iter().map(frasil_events::Event::id).collect();
        replica.place(events);
        replica.keep_bodies(&entry.body_keys);
        // The stubs the base kept: none an event of the entry belies
        // (units.md, 3.9 "A base"). Stored below.
        let base_stubs: Vec<Vec<u8>> = entry
            .stubs
            .iter()
            .filter(|stub| replica.base_stubs(&stub.id))
            .map(|stub| stub.to_value().encode())
            .collect();
        let _ = replica.take_base_voided();
        if let Some(checking) = under {
            let at_rest = checking.at_rest() && !state.vault.is_memory_only(&granted.0);
            if at_rest {
                let mut batch = Batch::default();
                state
                    .vault
                    .add_log(&mut batch, &granted.0, LogKind::Checking)?;
                state.vault.commit(batch).await?;
            }
            state
                .checking
                .insert(granted, checking.carried(of, at_rest));
            if let Some(checking) = state.checking.get_mut(&of) {
                checking.adopt(granted);
            }
        }
        state.replicas.insert(granted, replica);
        state.outboxes.entry(granted).or_default();
        let mut batch = Batch::default();
        if !state.vault.has_log(&granted.0) {
            state
                .vault
                .add_log(&mut batch, &granted.0, LogKind::Space)?;
        }
        if !heads.is_empty() {
            let log_state = crate::device::log_state(&state.vault, &granted.0).await?;
            state.vault.put(
                &mut batch,
                &granted.0,
                Table::State,
                &[],
                &TableValue::State(LogState {
                    erasing: None,
                    base_heads: Some(heads.iter().map(|id| id.0).collect()),
                    base_stubs: Some(base_stubs),
                    ..log_state
                }),
            )?;
        }
        for (id, key) in &entry.body_keys {
            put_body_key(&state.vault, &mut batch, &granted, id, key, sender)?;
        }
        state.vault.commit(batch).await?;
        Ok(ids)
    }

    /// [`Engine::adopt_snapshot`], on the device's state, for a space it
    /// follows.
    pub(crate) async fn adopt_in(
        state: &mut crate::device::State,
        space: EventId,
        signed: &[u8],
        parts: Vec<ObjectPart>,
    ) -> Result<Adopted> {
        let read = SpaceSnapshot::read(signed, &space, &state.keys()).map_err(Error::class)?;
        let provisional = read.is_provisional();
        // Used provisionally either way (units.md, "The space snapshot",
        // "Using it"): the replica keeps the signed bytes of a provisional
        // one to verify again, and nothing it handed goes out under this
        // device's name until it is attributed.
        let snapshot = read.into_unverified();
        let adopted = Adopted {
            space,
            sender: snapshot.sender.device_id().0,
            logs: snapshot.logs.clone(),
            lists: snapshot.lists.clone(),
        };
        let crate::device::State {
            vault, replicas, ..
        } = state;
        let replica = replicas.get_mut(&space).ok_or(Error::UnknownSpace)?;
        // A replica that held the log before it knew to ask for a snapshot,
        // and opened none of it (admission.md, 3.11 The newcomer's
        // snapshot), holds the base's stubs in place of the units it placed.
        let placed_unopened =
            !replica.has_base() && replica.system_stream().is_none() && replica.log().is_some();
        // Until the device holds keys that hash to the sender's `kc`, the
        // snapshot is provisional: its ML-DSA-65 half is checked again when
        // the device's keys grow (units.md, "The space snapshot", "Using
        // it", step 3).
        replica.set_provisional_snapshot(provisional.then(|| signed.to_vec()));
        // Its sender must reach the space once the view grants this
        // device; until then, nothing it handed goes out under this
        // device's name (units.md, "The space snapshot", "Using it").
        replica.set_snapshot_sender(Some(snapshot.sender.device_id()));
        replica.set_system_stream(snapshot.system_stream);
        replica.set_base(snapshot.base.clone(), snapshot.stubs.clone());
        if placed_unopened {
            replica.stand_in_base_stubs();
        }
        replica.set_base_lists(&snapshot.placed);
        replica.keep_bodies(&snapshot.body_keys);
        replica.keep_stream_entries(snapshot.streams.clone());
        // A checkpoint in effect at the base: the newcomer starts from it,
        // and never fetches the frame before it (roster.md, 3.15.6).
        if let Some(checkpoint) = &snapshot.checkpoint
            && let Ok(envelopes) = checkpoint.kept_envelopes(&space)
        {
            replica.start_from_checkpoint(
                checkpoint.checkpoint,
                checkpoint.record_key,
                envelopes.into_values().collect(),
            );
        }
        replica.set_chunks_at_rest(!vault.is_memory_only(&space.0));
        for part in &parts {
            replica.keep_object(
                part.locator,
                part.header.clone(),
                Some((part.index, part.chunk.clone())),
            );
        }
        let mut batch = Batch::default();
        if !vault.has_log(&space.0) {
            vault.add_log(&mut batch, &space.0, LogKind::Space)?;
        }
        // The base and its stubs, with whatever else the record holds: a
        // claim begun in this log stays named until it is signed.
        let log_state = crate::device::log_state(vault, &space.0).await?;
        vault.put(
            &mut batch,
            &space.0,
            Table::State,
            &[],
            &TableValue::State(LogState {
                // A snapshot replaces the keyless residue's state; key 9
                // never shares a record with the replica's base.
                erasing: None,
                base_heads: Some(snapshot.base.iter().map(|id| id.0).collect()),
                // The snapshot's stubs the base took: none of an event the
                // replica holds as another kind (units.md, 3.9 "A base").
                base_stubs: Some(
                    snapshot
                        .stubs
                        .iter()
                        .filter(|s| replica.base_stubs(&s.id))
                        .map(|s| s.to_value().encode())
                        .collect(),
                ),
                // A newcomer that starts from a checkpoint commits key 7, its
                // kept checkpoint, before it judges anything after it
                // (at-rest.md, "Starting from a checkpoint").
                kept_checkpoint: snapshot
                    .checkpoint
                    .as_ref()
                    .map(|checkpoint| checkpoint.checkpoint.0)
                    .or(log_state.kept_checkpoint),
                ..log_state
            }),
        )?;
        // What the log keeps of its checkpoints, in records of their own
        // (at-rest.md, "Starting from a checkpoint").
        for (table, item, value) in replica.checkpoint_state().records() {
            vault.put(&mut batch, &space.0, table, &item, &value)?;
        }
        // What an earlier snapshot handed it that it lets go of.
        let released = replica.released_envelopes();
        crate::device::delete_released_envelopes(vault, &mut batch, &space.0, &released).await?;
        for (id, key) in &snapshot.body_keys {
            put_body_key(vault, &mut batch, &space, id, key, adopted.sender)?;
        }
        for part in &parts {
            let mut item = part.locator[..32].to_vec();
            if let Some(header) = &part.header {
                let mut header_item = item.clone();
                header_item.extend_from_slice(&0u32.to_be_bytes());
                vault.put(
                    &mut batch,
                    &space.0,
                    Table::Object,
                    &header_item,
                    &TableValue::Object(header.clone()),
                )?;
            }
            let index = crate::objects::chunk_part(part.index)?;
            item.extend_from_slice(&index.to_be_bytes());
            vault.put(
                &mut batch,
                &space.0,
                Table::Object,
                &item,
                &TableValue::Object(part.chunk.clone()),
            )?;
        }
        vault.commit(batch).await?;
        Ok(adopted)
    }

    /// Writes a `frasil:body-keys` unit in the system stream (units.md,
    /// "Frasil's own units"; admission.md, "Top-ups"): the body keys of
    /// these space events, which this device opened.
    ///
    /// # Errors
    ///
    /// [`Error::NotAllowed`] when the device holds none of them;
    /// [`Error::SyncBeforeWriting`] while its view of the space is not
    /// current, as the unit hands keys to whoever holds its state
    /// (roster.md, 3.18 Handing out keys while an event waits); as
    /// [`Engine::write_system`].
    pub async fn publish_body_keys(&self, space: EventId, events: &[EventId]) -> Result<EventId> {
        if self.view_waits(&space).await {
            return Err(Error::SyncBeforeWriting);
        }
        let pairs: Vec<(EventId, [u8; 32])> = self
            .read(&space, |replica| {
                let mut pairs: Vec<(EventId, [u8; 32])> = events
                    .iter()
                    .filter_map(|id| replica.body_key(id).map(|key| (*id, *key)))
                    .collect();
                pairs.sort_unstable_by_key(|(id, _)| *id);
                pairs.dedup_by_key(|(id, _)| *id);
                pairs
            })
            .await?;
        if pairs.is_empty() {
            return Err(Error::NotAllowed(
                "the device holds none of these body keys",
            ));
        }
        let content = frasil_units::own::body_keys_content(&pairs);
        self.write_system(space, frasil_units::types::BODY_KEYS, content)
            .await
    }
}

/// What a space snapshot carries besides its space, for
/// [`Engine::adopt_granted`].
#[derive(Debug)]
pub(crate) struct Adopted {
    /// The space whose snapshot it is.
    space: EventId,
    /// The snapshot's sender, which handed the body keys.
    sender: [u8; 32],
    /// The logs along the grant path.
    logs: Vec<LogEntry>,
    /// Signed device-list events.
    lists: Vec<Vec<u8>>,
}

#[cfg(test)]
impl Adopted {
    /// What `signed`, a snapshot of `of`, carries along its grant path, as
    /// a snapshot of `space` that carries `lists` would: what a forger can
    /// sign for any ID. For tests.
    pub(crate) fn carried_as(
        space: EventId,
        of: EventId,
        signed: &[u8],
        lists: Vec<Vec<u8>>,
    ) -> Self {
        let snapshot = SpaceSnapshot::read(signed, &of, &())
            .expect("a snapshot")
            .into_unverified();
        Self {
            space,
            sender: snapshot.sender.device_id().0,
            logs: snapshot.logs,
            lists,
        }
    }
}

/// The logs along a space's grant path that this device holds (admission.md,
/// "The newcomer's snapshot"): for every space it grants, transitively, its
/// space events and storage events, and the anchors among their parents, in
/// canonical order, with their body keys, and stubs of the units they name
/// as parents.
fn grant_path_logs(
    state: &crate::device::State,
    replica: &crate::replica::Replica,
) -> Vec<LogEntry> {
    let granted_by = |r: &crate::replica::Replica| -> Vec<EventId> {
        r.roster()
            .members_in()
            .filter(|(m, _)| m.kind == frasil_space::MemberType::Space)
            .map(|(m, _)| EventId(m.id))
            .collect()
    };
    let mut seen: BTreeSet<EventId> = BTreeSet::from([replica.space()]);
    let mut queue = granted_by(replica);
    let mut out = Vec::new();
    while let Some(granted) = queue.pop() {
        if !seen.insert(granted) {
            continue;
        }
        let Some(held) = state.replicas.get(&granted) else {
            continue;
        };
        let Some(log) = held.log() else {
            continue;
        };
        queue.extend(granted_by(held));
        let frame: BTreeSet<EventId> = log
            .canonical()
            .into_iter()
            .filter(|id| {
                log.event(*id)
                    .is_some_and(|e| matches!(e.kind(), kind::SPACE | kind::STORAGE))
            })
            .collect();
        let mut included = frame.clone();
        for id in &frame {
            if let Some(event) = log.event(*id) {
                included.extend(
                    event
                        .parents()
                        .iter()
                        .copied()
                        .filter(|p| log.event(*p).is_some_and(|e| e.kind() == kind::ANCHOR)),
                );
                if event.is_genesis() {
                    included.insert(*id);
                }
            }
        }
        let events: Vec<Vec<u8>> = log
            .canonical()
            .into_iter()
            .filter(|id| included.contains(id))
            .filter_map(|id| log.event(id).map(frasil_events::Event::signed))
            .collect();
        let mut stubbed: BTreeSet<EventId> = BTreeSet::new();
        for id in &included {
            if let Some(event) = log.event(*id) {
                stubbed.extend(
                    event
                        .parents()
                        .iter()
                        .copied()
                        .filter(|p| log.event(*p).is_some_and(|e| e.kind() == kind::UNIT)),
                );
            }
        }
        let reader = held.checkpoint_reader();
        let stubs: Vec<Stub> = stubbed
            .into_iter()
            .filter_map(|id| {
                let event = log.event(id)?;
                let unit = Unit::from_event(event.clone()).ok()?;
                Some(Stub {
                    id,
                    author: *event.author(),
                    seq: event.seq(),
                    height: log.height(id)?,
                    kind: kind::UNIT,
                    stream: Some(unit.body.stream),
                    cuts: base_stub_cuts(&reader, log, event)?,
                })
            })
            .collect();
        let body_keys: Vec<(EventId, [u8; 32])> = frame
            .iter()
            .filter(|id| log.event(**id).is_some_and(|e| e.kind() == kind::SPACE))
            .filter_map(|id| held.body_key(id).map(|key| (*id, *key)))
            .collect();
        out.push(LogEntry {
            space: granted,
            events,
            stubs,
            body_keys,
            proofs: Vec::new(),
        });
    }
    out.sort_by_key(|entry| entry.space);
    out
}

/// The cuts a space snapshot's stub of a unit the sender holds carries
/// (units.md, 3.10, "The base and its stubs"): the cuts the unit hands
/// down, all it declares or none. `None` while that reading waits: the
/// sender then lists no stub of the unit.
fn base_stub_cuts(
    reader: &crate::checkpoints::ReplicaCheckpoints,
    log: &frasil_events::Log,
    event: &frasil_events::Event,
) -> Option<frasil_events::Cuts> {
    match reader.hands_down_all(log, event)? {
        true => Some(frasil_events::Cuts::of(event)),
        false => Some(frasil_events::Cuts::NONE),
    }
}

/// Every event this device holds of the list of every person a roster of
/// the snapshot names (admission.md, "The newcomer's snapshot").
fn named_lists(
    state: &crate::device::State,
    replica: &crate::replica::Replica,
    logs: &[LogEntry],
    _base: &[EventId],
) -> Vec<Vec<u8>> {
    let mut persons: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut rosters = vec![replica];
    rosters.extend(logs.iter().filter_map(|e| state.replicas.get(&e.space)));
    for held in rosters {
        persons.extend(
            held.roster()
                .iter()
                .filter(|(m, _)| m.kind == frasil_space::MemberType::Person)
                .map(|(m, _)| m.id),
        );
    }
    let copied = replica.copied_list_events();
    persons
        .iter()
        .filter_map(|person| state.lists.get(person))
        .flat_map(|list| {
            let held = list.held();
            let mut seen = BTreeSet::new();
            copied
                .iter()
                .filter(|event| event.log_id().0 == list.person_id())
                .cloned()
                .chain(
                    list.signed_events()
                        .iter()
                        .filter_map(|signed| frasil_events::decode(signed).ok()),
                )
                .filter(|event| held.holds(event.id()))
                .filter(|event| seen.insert(event.id()))
                .map(|event| event.signed())
                .collect::<Vec<_>>()
        })
        .collect()
}

/// An object's ID: its locator's first 32 bytes.
fn object_id(locator: &Locator) -> [u8; 32] {
    let mut id = [0; 32];
    id.copy_from_slice(&locator[..32]);
    id
}

/// The objects the log's units name, by object ID; and the objects each
/// unit names, with the unit's author and `seq`, in the order of `seq`:
/// a unit that publishes a space snapshot names it with the stream
/// snapshot objects it names (units.md, "The space snapshot"). Once the
/// system stream is known, only its units publish one.
#[allow(clippy::type_complexity)]
fn published_objects(
    replica: &crate::replica::Replica,
) -> (
    BTreeSet<[u8; 32]>,
    Vec<(frasil_crypto::device::DeviceId, u64, Vec<[u8; 32]>)>,
) {
    let mut named = BTreeSet::new();
    let mut published = Vec::new();
    let Some(log) = replica.log() else {
        return (named, published);
    };
    let system = replica.system_stream();
    for event in log.events() {
        if event.kind() != kind::UNIT {
            continue;
        }
        let Ok(unit) = Unit::from_event(event.clone()) else {
            continue;
        };
        let ids: Vec<[u8; 32]> = unit.body.objects.iter().map(object_id).collect();
        named.extend(ids.iter().copied());
        if !ids.is_empty() && system.is_none_or(|system| system == unit.body.stream) {
            published.push((*event.author(), event.seq(), ids));
        }
    }
    published.sort_by_key(|a| (a.1, a.0.0));
    (named, published)
}

/// Whether `snapshot`, taken at the replica's base, is the one the device
/// adopted: its sender handed every body key it carries, as the `key`
/// records the device wrote at adoption say (`handed`, each body key's
/// event ID to who handed it); or, with no body key, the device stored it
/// itself, so no unit names it.
fn adopted_here(
    snapshot: &SpaceSnapshot,
    handed: &std::collections::BTreeMap<[u8; 32], [u8; 32]>,
    named: bool,
) -> bool {
    let sender = snapshot.sender.device_id().0;
    if snapshot.body_keys.is_empty() {
        return !named && (handed.is_empty() || handed.values().any(|by| *by == sender));
    }
    snapshot
        .body_keys
        .iter()
        .all(|(event, _)| handed.get(&event.0) == Some(&sender))
}

/// Puts a body key handed over as a `key` record of kind 3. A key a space
/// snapshot handed names its sender where at-rest.md's record names the
/// unit that handed it.
pub(crate) fn put_body_key(
    vault: &crate::at_rest::Vault,
    batch: &mut Batch,
    space: &EventId,
    event: &EventId,
    key: &[u8; 32],
    handed_by: [u8; 32],
) -> Result<()> {
    let mut item = vec![StoredKeyKind::BodyKey.code()];
    item.extend_from_slice(&event.0);
    vault.put(
        batch,
        &space.0,
        Table::Key,
        &item,
        &TableValue::Key(KeyValue::BodyKey(BodyKey {
            key: frasil_store::tables::Secret::new(*key),
            handed_by: Some(handed_by),
        })),
    )
}

/// Keys 12 to 14 of a space snapshot this replica sends (units.md, "The
/// space snapshot"): the last checkpoint in effect, its record's object
/// key, from the checkpoint's own content key or the one a snapshot handed
/// this device, and the envelopes of the checkpoints its cuts reach and of
/// those of its past that an event or a stub it holds declares, or that
/// such an envelope declares in turn
/// ([`frasil_admission::snapshot::cut_chain`]). `None` with no checkpoint in
/// effect, or while the replica lacks one its cuts reach.
fn snapshot_checkpoint(
    replica: &crate::replica::Replica,
    log: &frasil_events::Log,
) -> Option<frasil_units::snapshot::SnapshotCheckpoint> {
    let facts = replica.checkpoint_facts();
    let checkpoint = facts.last()?;
    let part = facts.parts.get(&checkpoint)?;
    let content = replica
        .secrets_of(&checkpoint)
        .and_then(|secrets| secrets.content.clone());
    let key = match &content {
        Some(content) => frasil_admission::snapshot::RecordKeySource::Content(content),
        None => frasil_admission::snapshot::RecordKeySource::Object(
            replica.checkpoints.object_keys.get(&checkpoint)?,
        ),
    };
    frasil_admission::snapshot::snapshot_checkpoint(
        log,
        &replica.known_checkpoints(),
        checkpoint,
        part,
        key,
    )
}
