//! Guests at a device (ext-guests.md, feature `ext-guests`).
//!
//! - **Admitting** ("Admitting a guest"): an administering device grants a
//!   guest by the guest preset, through an admission code's offer
//!   ([`frasil_admission::ext_guests::guest_offer`]) or directly
//!   ([`Engine::grant_guest`]).
//! - **Ending a session** ("Ending a session"): [`Engine::end_session`]
//!   removes every guest of a session in one roster event per 256. Each
//!   administering device also decides `session_expiry` for every guest
//!   grant in force that carries `expires_at`, and removes the guests that
//!   are due once its rank delay has passed from its first sight of the
//!   grant ([`Engine::act_on_leave_requests`]).
//! - **Leaving**: a guest leaves by admission.md's leave request, which is
//!   core (`crate::leave_requests`); the guests due by their expiry are
//!   removed in the same roster event as the members whose leave requests
//!   are due.
//! - **The writer's decision** ("The writer's decision"): before it seals
//!   anything in a space, the device decides `Left` (admission.md, 3.17
//!   Leave requests), `SessionEnded`, `WindowElapsed`, `NotOnline` or may
//!   write ([`Engine::writer_check`]).
//!   `followed` is read from the space's valid events, and `last_sync` is
//!   kept as `state` key 3 once a sync with a peer completes.
//! - **Heartbeats** ("The writer's decision", "Heartbeats"): under a
//!   bounded window, [`Engine::heartbeat`] signs an anchor when the
//!   device has signed nothing for half the window, or holds another
//!   member's anchor none of its events follows.
//! - **Nothing at rest** ("Nothing at rest"): a guest whose grant carries
//!   `frasil.nothing-at-rest` keeps the space in memory only, and forgets
//!   it at once when it leaves.

use crate::device::{Engine, State};
use crate::error::{Error, Result};
use crate::leave_requests::{administering, ranked};
use crate::replica::Replica;
use frasil_base::collect::CollectMap;
use frasil_base::time::Reading;
use frasil_crypto::device::DeviceId;
use frasil_crypto::schemes::Scheme;
use frasil_events::Envelope;
use frasil_events::EventId;
use frasil_space::ext_guests::{
    Preset, SESSION_BYTES, earliest_expiry, followed, grant_expiries, guest_due, is_guest,
    nothing_at_rest,
};
use frasil_space::leave::rank_delay;
use frasil_space::{DeviceKeys, MemberRef, MemberType, Space};
use frasil_store::tables::Table;
use frasil_units::ext_guests::{Heartbeat, WriterState, heartbeat, may_seal};
use std::collections::{BTreeMap, BTreeSet};

/// What a replica's last resolution says of guests.
#[derive(Debug, Clone, Default)]
pub(crate) struct GuestFacts {
    /// The earliest `expires_at` of this device's grants in force.
    pub my_expiry: Option<u64>,
    /// This device's earliest grant in force: its admission.
    pub admitted: Option<EventId>,
    /// `followed`, when this device has an admission it has seen and the
    /// space's policy bounds the window.
    pub followed: Option<Reading>,
    /// Whether this device's grant carries `frasil.nothing-at-rest`.
    pub nothing_at_rest: bool,
    /// Each guest in force, with the `expires_at` of each of its grants.
    pub guests: Vec<(MemberRef, BTreeMap<EventId, Option<u64>>)>,
}

/// The guests due by their session's expiry at this device `me`, an
/// administering device of `space` (ext-guests.md, "Ending a session"):
/// each guest one of whose grants in force gives `Remove`, once this
/// device's rank delay has passed from its first sight of that grant.
pub(crate) fn guests_due(
    replica: &Replica,
    space: &EventId,
    me: &DeviceId,
    now: &Reading,
) -> Vec<MemberRef> {
    let admins = administering(replica);
    let step = crate::maintenance::rotation_step();
    let mut due = Vec::new();
    for (member, grants) in &replica.guest_facts().guests {
        let sighted: Vec<(Option<u64>, Reading)> = grants
            .iter()
            .map(|(grant, expires)| {
                (
                    *expires,
                    replica.first_sight(grant).copied().unwrap_or(*now),
                )
            })
            .collect();
        if !guest_due(&sighted, now) {
            continue;
        }
        // The trigger: the first grant that gives Remove.
        let Some((grant, first)) = grants.keys().find_map(|grant| {
            let first = replica.first_sight(grant).copied().unwrap_or(*now);
            guest_due(&[(grants[grant], first)], now).then_some((grant, first))
        }) else {
            continue;
        };
        if let Some((position, _)) = rank_delay(space, &grant.0, &ranked(&admins), &me.0, step)
            && frasil_space::keygraph::rank::due(&first, now, position, step)
        {
            due.push(*member);
        }
    }
    due
}

/// The guest facts of a resolved space, for this device `me`, with the
/// first sight of each event this device holds.
pub(crate) fn facts(
    space: &Space<'_>,
    me: &DeviceId,
    first_sight: &BTreeMap<EventId, Reading>,
) -> GuestFacts {
    let mine = MemberRef::device(*me);
    let state = space.roster().state(&mine);
    let admitted = state.and_then(|s| s.grants.iter().next().copied());
    // `followed` counts only under a bounded window (ext-guests.md, the
    // writer's decision, step 3), and finding it walks the view.
    let followed = admitted
        .filter(|_| space.policy().bounded_window.is_some())
        .and_then(|grant| first_sight.get(&grant).copied())
        .map(|admitted_at| {
            let log = space.log();
            let signed_at: BTreeMap<EventId, Reading> = first_sight
                .iter()
                .filter(|(id, _)| log.event(**id).is_some_and(|e| e.author() == me))
                .map(|(id, reading)| (*id, *reading))
                .collect_map();
            followed(space, &me.0, &signed_at, admitted_at)
        });
    let guests = space
        .roster()
        .members_in()
        .filter(|(_, s)| is_guest(s))
        .map(|(member, _)| (*member, grant_expiries(space, member)))
        .collect();
    GuestFacts {
        my_expiry: earliest_expiry(space, &mine),
        admitted,
        followed,
        nothing_at_rest: state.is_some_and(nothing_at_rest),
        guests,
    }
}

/// What a device keeps of guests besides its replicas.
#[derive(Debug, Default)]
pub(crate) struct GuestState {
    /// The last completed sync with a peer, by space (`state` key 3).
    pub last_sync: BTreeMap<EventId, Reading>,
    /// This device's last heartbeat, by space, while it runs.
    pub heartbeats: BTreeMap<EventId, Reading>,
}

impl Replica {
    /// What the last resolution says of guests.
    pub(crate) fn guest_facts(&self) -> &GuestFacts {
        &self.guests
    }
}

impl Engine {
    /// The writer's decision for this device in a space (ext-guests.md,
    /// "The writer's decision"), before it seals anything there.
    ///
    /// # Errors
    ///
    /// `Left`, `SessionEnded`, `WindowElapsed` or `NotOnline`, as
    /// [`Error::Class`].
    pub(crate) async fn writer_check(&self, state: &mut State, space: &EventId) -> Result<()> {
        // Left: a grant of it in force is among those a sent request named
        // (admission.md, 3.17 Leave requests).
        let left = Self::has_left(state, space, &self.device_id());
        self.writer_decision(state, space, left).await
    }

    /// The writer's decision with `left` as its first input: false for a
    /// leaver that asks again, which the rest of the decision still
    /// refuses as it refuses a first request (admission.md, 3.17 Leave
    /// requests, "How the leaver sends").
    ///
    /// # Errors
    ///
    /// As [`Engine::writer_check`].
    pub(crate) async fn writer_decision(
        &self,
        state: &mut State,
        space: &EventId,
        left: bool,
    ) -> Result<()> {
        let now = self.read_timeline(state).await?;
        Self::writer_decides(state, space, left, &now)
    }

    /// [`writer_decision`](Self::writer_decision) at the reading `now`,
    /// with nothing kept at rest: what a write decides after it has read
    /// the timeline, and what a read of the write state decides.
    ///
    /// # Errors
    ///
    /// As [`Engine::writer_check`].
    pub(crate) fn writer_decides(
        state: &State,
        space: &EventId,
        left: bool,
        now: &Reading,
    ) -> Result<()> {
        let Some(replica) = state.replicas.get(space) else {
            return Ok(());
        };
        let facts = replica.guest_facts();
        let admitted = facts
            .admitted
            .and_then(|grant| replica.first_sight(&grant).copied())
            .unwrap_or(*now);
        let mut writer = WriterState::new(replica.policy(), admitted);
        writer.left = left;
        writer.session_expires_at = facts.my_expiry;
        writer.followed = facts.followed;
        writer.last_sync = state.guests.last_sync.get(space).copied();
        may_seal(&writer, now).map_err(Error::class)
    }

    /// Grants a guest by the preset (ext-guests.md, "The guest preset"):
    /// the device and its keys, with `session`, with history unless the
    /// preset says from now on. The preset is granted as given. In a
    /// carve-out (ext-restricted-spaces.md, 3.6 Carve-out administration
    /// and the guest), the guest is granted from now on: granted with
    /// history, it is no member of the parent, never receives the
    /// parent's roster, and holds every unit of a writer that reaches the
    /// carve-out through the parent.
    ///
    /// # Errors
    ///
    /// As [`Engine::sign_roster`].
    pub async fn grant_guest(
        &self,
        space: EventId,
        keys: DeviceKeys,
        preset: &Preset,
    ) -> Result<EventId> {
        self.sign_roster(space, vec![preset.grant(keys)]).await
    }

    /// Ends a session (ext-guests.md, "Ending a session"): every guest of
    /// it removed, one roster event for each 256. Returns the events.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when no guest of the session is in; as
    /// [`Engine::sign_roster`].
    pub async fn end_session(
        &self,
        space: EventId,
        session: &[u8; SESSION_BYTES],
    ) -> Result<Vec<EventId>> {
        let batches = self
            .read(&space, |replica| {
                frasil_space::ext_guests::end_session(replica.roster(), session)
            })
            .await?;
        if batches.is_empty() {
            return Err(Error::Invalid("no guest of this session is in the space"));
        }
        let mut out = Vec::new();
        for changes in batches {
            out.push(self.sign_roster(space, changes).await?);
        }
        Ok(out)
    }

    /// A heartbeat under a bounded window (ext-guests.md, "The writer's
    /// decision", "Heartbeats"): an anchor (crypto.md, "Anchors and
    /// coverage") that keeps the space's other members able to follow this
    /// device, signed when `heartbeat` says so. An anchor seals nothing, so
    /// a device that may not write still signs it, an administrator whose
    /// removals beside a waiting checkpoint wait for an elapsed window
    /// included (roster.md, 3.15.7, "Work concurrent with a checkpoint").
    /// Returns the anchor.
    ///
    /// # Errors
    ///
    /// The store's; as [`Engine::resign_beside_waiting`], but for an
    /// elapsed window.
    pub async fn heartbeat(&self, space: EventId) -> Result<Option<EventId>> {
        let me = self.device_id();
        let mut state = self.lock().await;
        let now = self.read_timeline(&mut state).await?;
        if Self::has_left(&state, &space, &me)
            || Self::check_may_write_units(&state, &space).is_err()
        {
            return Ok(None);
        }
        let Some(replica) = state.replicas.get(&space) else {
            return Ok(None);
        };
        let Some(window) = replica.policy().bounded_window else {
            return Ok(None);
        };
        let Some(log) = replica.log() else {
            return Ok(None);
        };
        if replica.level_of(&me).is_none() {
            return Ok(None);
        }
        let latest = log.latest(&me);
        // Before it has signed anything, the window runs from its first
        // sight of its own admission.
        let last_signed = latest
            .and_then(|id| replica.first_sight(&id).copied())
            .or_else(|| {
                replica
                    .guest_facts()
                    .admitted
                    .and_then(|grant| replica.first_sight(&grant).copied())
            })
            .unwrap_or(now);
        // Another member's anchor that none of this device's events
        // follows.
        let unanswered = log.events().any(|event| {
            event.kind() == frasil_events::kind::ANCHOR
                && event.author() != &me
                && replica.accepted(&event.id())
                && latest.is_none_or(|own| !log.precedes(event.id(), own))
        });
        let decision = heartbeat(
            &last_signed,
            state.guests.heartbeats.get(&space),
            &now,
            window,
            unanswered,
        );
        if decision != Heartbeat::Heartbeat {
            return Ok(None);
        }
        // Its own removals beside a waiting checkpoint before this anchor,
        // which may be its vote (roster.md, 3.15.7). An elapsed window
        // holds them back and opens again only once another member follows
        // an anchor of this device: this one goes out all the same, and
        // they go first once the window is open.
        match Box::pin(self.resign_beside_locked(&mut state, space)).await {
            Ok(_) | Err(Error::Class("WindowElapsed")) => {}
            // They wait for a space event this device cannot judge yet,
            // and so does this anchor.
            Err(Error::SyncBeforeWriting) => return Ok(None),
            Err(error) => return Err(error),
        }
        let (seq, prev) = Self::next(&state, &space, &me);
        let replica = state.replicas.get(&space).ok_or(Error::UnknownSpace)?;
        let parents = replica.parents(prev);
        let cuts = replica.cuts_for(&parents)?;
        let anchor = Envelope {
            kind: frasil_events::kind::ANCHOR,
            log: Some(space),
            ed: *self.signer().identity_key(),
            kc: *self.signer().kc(),
            seq,
            prev,
            parents,
            cuts,
            body: Vec::new(),
            scheme: Scheme::Hybrid,
        };
        let signed = anchor.sign(self.signer());
        let id = self.commit_own(&mut state, space, &signed, None).await?;
        state.guests.heartbeats.insert(space, now);
        Ok(Some(id))
    }

    /// Records a completed sync with an always-on peer (ext-guests.md, "A
    /// completed sync"): `last_sync`, kept as `state` key 3.
    ///
    /// # Errors
    ///
    /// The store's.
    pub(crate) async fn record_sync(&self, space: &EventId) -> Result<()> {
        let mut state = self.lock().await;
        let now = self.read_timeline(&mut state).await?;
        state.guests.last_sync.insert(*space, now);
        if !state.vault.has_log(&space.0) {
            return Ok(());
        }
        let held = Self::held_log_state(&state.vault, space).await?;
        let value = frasil_store::ext_guests::with_last_sync(held.as_ref(), now);
        let mut batch = crate::at_rest::Batch::default();
        state
            .vault
            .put(&mut batch, &space.0, Table::State, &[], &value)?;
        state.vault.commit(batch).await
    }

    /// Keeps a space this device's grant asks to keep nothing of at rest
    /// in memory only, from its first resolution that says so. A space the
    /// offer that admitted this device already said so of is kept in memory
    /// only from the offer on ([`Engine::keep_in_memory`]), and stays so
    /// whatever the roster later says: never weaker than the device was
    /// first told.
    pub(crate) async fn keep_guest_in_memory(state: &mut State, space: &EventId) -> Result<()> {
        let nothing = state
            .replicas
            .get(space)
            .is_some_and(|r| r.guest_facts().nothing_at_rest);
        if nothing {
            Self::keep_space_in_memory(state, space).await?;
        }
        Ok(())
    }

    /// Keeps a space in memory only from now on, before anything of it is
    /// adopted or placed, as the offer or welcome that admits this device
    /// says its grant carries `frasil.nothing-at-rest` (ext-guests.md,
    /// "Nothing at rest"; at-rest.md, "A memory-only log").
    ///
    /// # Errors
    ///
    /// The store's.
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    pub(crate) async fn keep_in_memory(&self, space: &EventId) -> Result<()> {
        let mut state = self.lock().await;
        Self::keep_space_in_memory(&mut state, space).await
    }

    /// Whether this device forgets a memory-only space now (ext-guests.md,
    /// "Nothing at rest"): at `SessionEnded`, and once it learns of its
    /// removal. A space kept at rest is never forgotten here.
    pub(crate) async fn memory_only_ended(&self, space: &EventId) -> bool {
        let me = self.device_id();
        let mut state = self.lock().await;
        if !state.vault.is_memory_only(&space.0) {
            return false;
        }
        let removed = state
            .replicas
            .get(space)
            .is_some_and(|r| r.was_member() && r.level_of(&me).is_none());
        removed
            || matches!(
                self.writer_check(&mut state, space).await,
                Err(Error::Class("SessionEnded"))
            )
    }

    /// Forgets every memory-only space whose session ended or that removed
    /// this device ([`Engine::memory_only_ended`]), with the memory-only
    /// logs along its grant path. The spaces forgotten.
    ///
    /// # Errors
    ///
    /// The store's.
    pub async fn forget_ended_memory_only(&self) -> Result<Vec<EventId>> {
        let mut forgotten = Vec::new();
        for space in self.spaces().await {
            if self.memory_only_ended(&space).await {
                forgotten.extend(self.forget_with_grant_path(&space).await?);
            }
        }
        Ok(forgotten)
    }

    /// Forgets a space, then the logs along its grant path that are kept in
    /// memory only and that this device is no member of: what a newcomer's
    /// snapshot of a memory-only space brought (ext-guests.md, "Nothing at
    /// rest"). The spaces forgotten.
    ///
    /// # Errors
    ///
    /// The store's.
    pub(crate) async fn forget_with_grant_path(&self, space: &EventId) -> Result<Vec<EventId>> {
        let path: Vec<EventId> = {
            let state = self.lock().await;
            let mut seen = BTreeSet::new();
            let mut todo = vec![*space];
            while let Some(next) = todo.pop() {
                let Some(replica) = state.replicas.get(&next) else {
                    continue;
                };
                for (member, _) in replica.roster().members_in() {
                    if member.kind == MemberType::Space && seen.insert(EventId(member.id)) {
                        todo.push(EventId(member.id));
                    }
                }
            }
            seen.into_iter()
                .filter(|id| {
                    id != space
                        && state.vault.is_memory_only(&id.0)
                        && state.replicas.get(id).is_some_and(|r| !r.was_member())
                })
                .collect()
        };
        self.forget_space(space).await?;
        for id in &path {
            self.forget_space(id).await?;
        }
        let mut forgotten = vec![*space];
        forgotten.extend(path);
        Ok(forgotten)
    }

    /// Forgets every space kept in memory only, as when the application
    /// closes them (ext-guests.md, "Nothing at rest"); the spaces
    /// forgotten.
    ///
    /// # Errors
    ///
    /// The store's.
    pub async fn forget_memory_only(&self) -> Result<Vec<EventId>> {
        let mut forgotten = Vec::new();
        for space in self.spaces().await {
            if self.lock().await.vault.is_memory_only(&space.0) {
                self.forget_space(&space).await?;
                forgotten.push(space);
            }
        }
        Ok(forgotten)
    }

    /// Keeps a space in memory only, and forgets what the store holds of
    /// it, its stored chunks read back into memory first.
    async fn keep_space_in_memory(state: &mut State, space: &EventId) -> Result<()> {
        if !state.vault.is_memory_only(&space.0) {
            // The chunks in the store come back into memory first.
            let stored = state
                .replicas
                .get(space)
                .map(crate::replica::Replica::stored_chunks)
                .unwrap_or_default();
            for (locator, indices) in stored {
                let chunks =
                    crate::objects::read_chunks(&state.vault, space, &locator, &indices).await?;
                if let (Some(chunks), Some(replica)) = (chunks, state.replicas.get_mut(space)) {
                    replica.fill_chunks(&locator, chunks);
                }
            }
            if let Some(replica) = state.replicas.get_mut(space) {
                replica.unstore_chunks();
            }
            state.vault.keep_in_memory(&space.0).await?;
        }
        Ok(())
    }
}
