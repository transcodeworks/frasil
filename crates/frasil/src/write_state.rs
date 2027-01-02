//! Whether an edit in a space goes through now, and if not, why: the
//! answer of [`Space::write_state`](crate::Space::write_state), from which
//! [`Space::is_write_ready`](crate::Space::is_write_ready) is derived.
//!
//! The engine asks the questions the write of a unit asks, in the order
//! below, without writing: the refusals that waiting does not change first,
//! so that a device that is both restored and refused is told it is
//! refused; then what ends by itself once the device has synced or the
//! space has moved on. Each question is answered by the same check the
//! write makes, so that the two cannot drift apart. What concerns one
//! document alone, as a released document or one that lacks its past, is
//! not asked: the document's own errors tell it.

use crate::device::{Engine, State};
use crate::error::{Error, Result};
use crate::replica::Replica;
use frasil_events::EventId;
use frasil_space::Level;

/// Whether an edit in a space goes through now, from
/// [`Space::write_state`](crate::Space::write_state).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum WriteState {
    /// An edit goes through.
    Ready,
    /// An edit fails now, and will go through by itself once the device
    /// has synced or the space has moved on.
    Waiting(WriteWait),
    /// An edit fails, and waiting does not change that.
    Refused(WriteRefusal),
}

impl WriteState {
    /// Whether an edit waits for something that ends by itself:
    /// [`Space::is_write_ready`](crate::Space::is_write_ready) is `false`
    /// exactly then.
    #[must_use]
    pub const fn is_waiting(self) -> bool {
        matches!(self, Self::Waiting(_))
    }

    /// Its name in the browser package: `"ready"`, `"waiting"` or
    /// `"refused"`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Waiting(_) => "waiting",
            Self::Refused(_) => "refused",
        }
    }
}

/// What an edit waits for, under [`WriteState::Waiting`]. Each ends by
/// itself, once the device has synced the space with a peer or a member
/// that holds what it lacks, or once the space has moved on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum WriteWait {
    /// The device has to sync the space first: it was opened as restored
    /// and has not synced the space since (at-rest.md, 3.6 "After a
    /// restore"), or, with ext-guests.md, its last sync is too old or no
    /// other member has followed its events within the space's window.
    /// Edits fail with [`Error::SyncBeforeWriting`], or the guest's class.
    SyncFirst,
    /// The device lacks events it signed there itself, so that it would
    /// not keep the next one (events.md, 3.8 "Restored devices sync before
    /// writing"), or cannot tell which checkpoints the next one follows
    /// (units.md, 3.7 Collecting, "A device's own last event"). Edits fail
    /// with [`Error::SyncBeforeWriting`], or with [`Error::NotAllowed`] in
    /// the second case. It ends once a peer or a member hands them over;
    /// where none holds them, it never does.
    OwnChanges,
    /// The device cannot open the space yet: it waits for the space's keys,
    /// or for a member's snapshot of a space it reaches from now on
    /// (admission.md, 3.11 The newcomer's snapshot). Edits fail with
    /// [`Error::NotAllowed`]. Where no member ever answers, it lasts.
    Opening,
    /// The space owes a rotation for a member it lost, and the device
    /// writes nothing there until it has rotated (keys.md, 3.10 Cascades,
    /// "Before the cascade"). Edits fail with [`Error::RotationDue`], or
    /// [`Error::SyncBeforeWriting`] while the device's view is not current.
    RotationDue,
    /// The next edit would build on a checkpoint the device does not accept
    /// yet, as one whose record it has not agreed with (roster.md, section
    /// 4; 3.15.7), or the device cannot tell yet which checkpoints it
    /// would follow, while it waits for a checkpoint's envelope or body
    /// (events.md, 3.11 Cuts). Edits fail with [`Error::NotAllowed`]. A
    /// device that writes as this crate does cites around a checkpoint it
    /// does not accept, so it seldom waits here.
    Checkpoint,
}

impl WriteWait {
    /// Its name in the browser package: `"syncFirst"`, `"ownChanges"`,
    /// `"opening"`, `"rotationDue"` or `"checkpoint"`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SyncFirst => "syncFirst",
            Self::OwnChanges => "ownChanges",
            Self::Opening => "opening",
            Self::RotationDue => "rotationDue",
            Self::Checkpoint => "checkpoint",
        }
    }
}

/// Why an edit is refused, under [`WriteState::Refused`]. Waiting does not
/// change any of these: each has its own call or event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum WriteRefusal {
    /// The device's level is below `write` ([`Space::level`](crate::Space::level)).
    /// Edits fail with [`Error::NotAllowed`].
    ReadOnly,
    /// The device is no member of the space in its own view, as after its
    /// removal ([`Event::Removed`](crate::Event::Removed)), or, with
    /// ext-guests.md, its guest session ended. Edits fail with
    /// [`Error::NotAllowed`], or `SessionEnded`.
    NotMember,
    /// The device sent a leave request for its membership and seals
    /// nothing more there (admission.md, 3.17 Leave requests). Edits fail
    /// with `Left`.
    Left,
    /// The space needs a later version of Frasil than this build
    /// ([`Space::needs_later_version`](crate::Space::needs_later_version)).
    /// Edits fail with [`Error::NeedsLaterVersion`].
    UpdateRequired,
}

impl WriteRefusal {
    /// Its name in the browser package: `"readOnly"`, `"notMember"`,
    /// `"left"` or `"updateRequired"`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ReadOnly => "readOnly",
            Self::NotMember => "notMember",
            Self::Left => "left",
            Self::UpdateRequired => "updateRequired",
        }
    }
}

/// Whether an event of this device with these parents would build on a
/// checkpoint the device does not accept (roster.md, section 4; 3.15.7). A
/// parent held as a stub counts by the cuts its stub carries.
pub(crate) fn builds_on_avoided(replica: &Replica, parents: &[EventId]) -> bool {
    replica.log().is_some_and(|log| {
        crate::checkpoints::reaches_avoided(log, &replica.checkpoint_facts().avoided(), parents)
            .is_some()
    })
}

impl Engine {
    /// Whether an edit in a space goes through now, and if not, why.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSpace`] for a space the device does not hold, or
    /// follows only to check a welcome.
    pub(crate) async fn write_state(&self, space: &EventId) -> Result<WriteState> {
        let mut state = self.lock().await;
        self.write_state_in(&mut state, space)
    }

    /// [`write_state`](Self::write_state) under the engine's lock. It asks
    /// what the write of a unit checks, with the same checks: the space
    /// needs a later version (`commit_own_events`); the device left, or
    /// with ext-guests.md the rest of the writer's decision
    /// ([`seal_check`](Self::seal_check), at a reading it does not keep,
    /// so that the read writes nothing); it was restored and has not
    /// synced, or lacks its own events
    /// ([`check_may_write_units`](Self::check_may_write_units)); it cannot
    /// open the genesis, which every edit's list copies need; its level; it
    /// lacks the current state or its key ([`sealing`](Self::sealing)); a
    /// rotation is owed ([`cascade_waits`](Self::cascade_waits)); the next
    /// unit would build on a checkpoint it does not accept
    /// ([`builds_on_avoided`]), or the cuts it would declare wait
    /// (`Replica::cuts_for`). The genesis comes before the level, so that
    /// a device that cannot judge the roster yet is told it waits, not that
    /// it is no member.
    pub(crate) fn write_state_in(&self, state: &mut State, space: &EventId) -> Result<WriteState> {
        if state.hidden(space) || !state.replicas.contains_key(space) {
            return Err(Error::UnknownSpace);
        }
        let later = state
            .replicas
            .get(space)
            .is_some_and(Replica::needs_later_version);
        if later && !self.signs_later() {
            return Ok(WriteState::Refused(WriteRefusal::UpdateRequired));
        }
        match self.seal_check_unkept(state, space) {
            Ok(()) => {}
            Err(Error::Class("Left")) => return Ok(WriteState::Refused(WriteRefusal::Left)),
            Err(Error::Class("SessionEnded")) => {
                return Ok(WriteState::Refused(WriteRefusal::NotMember));
            }
            Err(Error::Class("NotOnline" | "WindowElapsed")) => {
                return Ok(WriteState::Waiting(WriteWait::SyncFirst));
            }
            Err(error) => return Err(error),
        }
        match Self::check_may_write_units(state, space) {
            Ok(()) => {}
            Err(Error::SyncBeforeWriting) if !state.vault.head().may_sign(&space.0) => {
                return Ok(WriteState::Waiting(WriteWait::SyncFirst));
            }
            Err(Error::SyncBeforeWriting) => {
                return Ok(WriteState::Waiting(WriteWait::OwnChanges));
            }
            Err(error) => return Err(error),
        }
        let me = self.device_id();
        let replica = state.replicas.get(space).ok_or(Error::UnknownSpace)?;
        if replica.system_stream().is_none() {
            return Ok(WriteState::Waiting(WriteWait::Opening));
        }
        match replica.level_of(&me) {
            _ if crate::device::signs_unchecked() => {}
            None => return Ok(WriteState::Refused(WriteRefusal::NotMember)),
            Some(level) if level < Level::Write => {
                return Ok(WriteState::Refused(WriteRefusal::ReadOnly));
            }
            Some(_) => {}
        }
        if self.sealing(state, space).is_err() {
            return Ok(WriteState::Waiting(WriteWait::Opening));
        }
        if self.cascade_waits(state, space) {
            return Ok(WriteState::Waiting(WriteWait::RotationDue));
        }
        let (_, prev) = Self::next(state, space, &me);
        let parents = replica.parents(prev);
        if builds_on_avoided(replica, &parents) {
            return Ok(WriteState::Waiting(WriteWait::Checkpoint));
        }
        // The cuts the unit would declare wait: for this device's own last
        // event, which it names as `prev` and holds in no form, or for a
        // checkpoint's envelope or body.
        if replica.cuts_for(&parents).is_err() {
            let own = prev.is_some_and(|prev| replica.lacks(prev));
            return Ok(WriteState::Waiting(if own {
                WriteWait::OwnChanges
            } else {
                WriteWait::Checkpoint
            }));
        }
        Ok(WriteState::Ready)
    }
}
