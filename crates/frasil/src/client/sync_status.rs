//! Where a space stands with the sources this device syncs it with, for an
//! application to show and to wait on: [`Space::sync_status`],
//! [`Space::wait_caught_up`], [`Space::observe_sync`] and
//! [`Event::SyncChanged`](super::Event::SyncChanged).
//!
//! When a connection starts to sync a space, the other side lists what it
//! holds (`Heads`, units.md, 3.14 "The exchange"). Once this device holds
//! all of that, and the other side stays connected, it pushes what it
//! stores from then on. So the device is **caught up** with a source when,
//! on the source's current connection, the source has listed what it
//! holds and the device holds every event it named, in order: placed,
//! not only waiting for a parent. A source is an always-on peer that
//! granted the space with the fetch right on a connection now, while the
//! space's sync with peers is not paused, or a member's device on a member
//! connection whose attach of the space both sides admitted.
//!
//! What it cannot tell: that the source itself holds everything (a peer
//! another device has not reached yet, a member that was offline), that
//! nobody else has changes still to send, or that events in flight have
//! landed. [`SyncStatus::sources`] names the sources, so that an
//! application can say with whom. It covers events, not file bytes, which
//! arrive as they are read or kept, and not an index, which the
//! application's own task brings up to date.

use super::Space;
use crate::error::{Error, Result};
use crate::outbox::Acknowledger;
pub use crate::sync_state::SyncState;
use crate::sync_state::{SourceKey, Standing};
use std::time::Duration;

/// A source a space syncs with.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SyncSource {
    /// An always-on peer, by its URL as given to the
    /// [`Device::connect`](super::Device::connect) that opened the
    /// connection, as [`Peer::url`](super::Peer::url) gives it.
    Peer(String),
    /// A member's device, over a member connection.
    Member(super::MemberId),
}

/// Where a space stands with one source.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SyncSourceStatus {
    /// The source.
    pub source: SyncSource,
    /// Whether it has listed what it holds on its current connection.
    pub listed: bool,
    /// Whether this device holds everything it listed.
    pub caught_up: bool,
}

/// Where a space stands with the sources this device syncs it with, and
/// what of its own it has still to send ([`Space::sync_status`]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SyncStatus {
    /// Where it stands.
    pub state: SyncState,
    /// Every source connected for the space now, and where the space
    /// stands with each. A browser has no member connections: its sources
    /// are peers.
    pub sources: Vec<SyncSourceStatus>,
    /// When the device last became caught up in the space since it opened,
    /// while it is [`SyncState::CaughtUp`]; once it is no longer, when it
    /// stopped being so: seconds since 1970-01-01T00:00:00Z on the
    /// platform's wall clock, `None` when that clock is not known or the
    /// device has not been caught up since it opened. In memory only: it
    /// starts as `None` each time the device opens.
    pub caught_up_at: Option<u64>,
    /// The sources it was caught up with then, or is now.
    pub caught_up_with: Vec<SyncSource>,
    /// This device's changes in the space not yet durable, as
    /// [`Space::pending_authored_changes`] counts them: what it has still
    /// to send. It is no part of [`state`](Self::state).
    pub pending_changes: u64,
    /// Whether the application paused the space's sync with peers
    /// ([`Space::pause_sync`](super::Space::pause_sync)): its peers are
    /// then no source.
    pub paused: bool,
}

impl SyncStatus {
    /// Whether the space is [`SyncState::CaughtUp`].
    pub fn is_caught_up(&self) -> bool {
        self.state == SyncState::CaughtUp
    }

    /// Whether the device is caught up with an always-on peer in the space
    /// now: one of [`sources`](Self::sources) is a peer it holds everything
    /// of.
    pub fn caught_up_with_peer(&self) -> bool {
        self.sources
            .iter()
            .any(|source| source.caught_up && matches!(source.source, SyncSource::Peer(_)))
    }

    /// The status of a space with nothing to go on: not yet.
    fn not_yet(pending_changes: u64, paused: bool) -> Self {
        Self {
            state: SyncState::NotYet,
            sources: Vec::new(),
            caught_up_at: None,
            caught_up_with: Vec::new(),
            pending_changes,
            paused,
        }
    }
}

impl Space {
    /// Where the space stands with the sources this device syncs it with:
    /// [`SyncState::CaughtUp`] once the device holds everything a
    /// connected source listed when its sync began, and no connected source
    /// has listed anything it lacks. See [`SyncState`] for each state, and
    /// [`SyncStatus::sources`] for the sources.
    ///
    /// It says nothing of the source itself: a peer that another device has
    /// not reached yet, or a member that was offline, may lack what others
    /// wrote, and nobody may have sent all they hold. It covers events, not
    /// file bytes (fetched when read or kept), nor an index, which
    /// `Index::refresh` brings up to date after [`Space::wait_caught_up`].
    pub async fn sync_status(&self) -> SyncStatus {
        let engine = self.device.engine();
        let space = self.id().event();
        let pending_changes = self.pending_authored_changes().await;
        let standing = engine.sync_standing(&space);
        // Nothing of a space that is not the device's own yet, followed
        // only to check a welcome or held for the application.
        if engine.is_hidden(&space).await {
            return SyncStatus::not_yet(pending_changes, standing.paused);
        }
        self.status_of(standing, pending_changes)
    }

    /// Whether the space is caught up now: [`SyncStatus::is_caught_up`] of
    /// [`Space::sync_status`].
    pub async fn is_caught_up(&self) -> bool {
        self.sync_status().await.is_caught_up()
    }

    /// Waits until the space is caught up, as [`Space::is_caught_up`] says,
    /// for at most `within`, and returns its status as soon as it is; at
    /// once when it already is. It opens no connection: the device's
    /// connections, and their redials, are what bring it there.
    ///
    /// # Errors
    ///
    /// [`Error::Timeout`] when `within` passes first, as with a source that
    /// is never reachable; [`Error::NotAllowed`] at once when the device
    /// closes, and when it was closed; [`Error::UnknownSpace`] for a space
    /// the device does not hold, or forgot meanwhile.
    pub async fn wait_caught_up(&self, within: Duration) -> Result<SyncStatus> {
        self.wait_sync(within, SyncStatus::is_caught_up).await
    }

    /// Waits, as [`Space::wait_caught_up`] does, until the device is caught
    /// up with an always-on peer in the space
    /// ([`SyncStatus::caught_up_with_peer`]): for an application that wants
    /// a peer's word, not a member's.
    ///
    /// # Errors
    ///
    /// As [`Space::wait_caught_up`].
    pub async fn wait_caught_up_with_peer(&self, within: Duration) -> Result<SyncStatus> {
        self.wait_sync(within, SyncStatus::caught_up_with_peer)
            .await
    }

    /// Observes [`Space::sync_status`]: it reads again as the space's
    /// sources change, as events arrive, and as the count of changes to
    /// send moves, and tells its observers each time the status differs.
    /// Every observer of the space shares one reader.
    pub fn observe_sync(&self) -> super::Observed<SyncStatus> {
        self.device.observed(
            Some(super::observe::key(self, &[0; 16], "sync", &[])),
            self,
            super::observe::Scope::every(self),
            |space| async move { Ok(space.sync_status().await) },
        )
    }

    /// Waits until `holds` says so of the space's status, for at most
    /// `within`. It takes the table's changes before it reads, so that no
    /// change falls between a read and the wait that follows it.
    async fn wait_sync(
        &self,
        within: Duration,
        holds: fn(&SyncStatus) -> bool,
    ) -> Result<SyncStatus> {
        let engine = self.device.engine();
        let mut changes = engine.sync_changes();
        let deadline = self.device.sleep(within);
        tokio::pin!(deadline);
        loop {
            if engine.sync_closed() {
                return Err(Error::NotAllowed("the device is closed"));
            }
            self.read(|_| ()).await?;
            let status = self.sync_status().await;
            if holds(&status) {
                return Ok(status);
            }
            #[cfg(test)]
            {
                use crate::sync_state::hooks;
                let id = engine.device_id();
                if hooks::has(&hooks::HOLD_AFTER_READ, &id) {
                    hooks::set(&hooks::HELD_AFTER_READ, id, true);
                    while hooks::has(&hooks::HOLD_AFTER_READ, &id) {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    hooks::set(&hooks::HELD_AFTER_READ, id, false);
                }
            }
            tokio::select! {
                changed = changes.changed() => {
                    if changed.is_err() {
                        return Err(Error::NotAllowed("the device is closed"));
                    }
                }
                () = &mut deadline => {
                    self.read(|_| ()).await?;
                    return Err(Error::Timeout);
                }
            }
        }
    }

    /// The application's status of a space from the engine's standing.
    fn status_of(&self, standing: Standing, pending_changes: u64) -> SyncStatus {
        let engine = self.device.engine();
        // A peer connection that ended is named as the space kept it.
        let name = |key: &SourceKey| match key.by {
            Acknowledger::Member(id) => SyncSource::Member(super::MemberId::from_bytes(id)),
            Acknowledger::Peer(_) => SyncSource::Peer(
                engine
                    .source_name(key.link)
                    .or_else(|| standing.ended_names.get(&key.link).cloned())
                    .unwrap_or_default(),
            ),
        };
        SyncStatus {
            state: standing.state,
            sources: standing
                .sources
                .iter()
                .map(|source| SyncSourceStatus {
                    source: name(&source.key),
                    listed: source.listed,
                    caught_up: source.caught_up,
                })
                .collect(),
            caught_up_at: standing.caught_up_at,
            caught_up_with: standing.caught_up_with.iter().map(name).collect(),
            pending_changes,
            paused: standing.paused,
        }
    }
}
