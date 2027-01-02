//! Where each space stands with the sources this device syncs it with: the
//! always-on peers and the members' devices whose connections carry the
//! space now, whether each has listed what it holds on its connection
//! (`Heads`, units.md, 3.14 "The exchange"), and which of the heads it
//! listed this device does not hold yet.
//!
//! The drivers write the table where they learn it. A peer connection's
//! source counts once the peer granted the space with the fetch right and
//! the device subscribed to live delivery, and lists when the peer's
//! `Heads` arrive under them; a member connection's attach counts once
//! both sides admitted it, and lists with the other side's `Heads`. Each
//! entry lives while the connection's hold of the space does ([`Source`]):
//! a lost transport, a redial, a space the peer moved, an attach that ends
//! and a connection that closes each drop it, so that only a new exchange
//! lists again. Pausing a space's sync with peers drops its peers'
//! entries, and none is written for it until it resumes. Every settle of
//! the replicas takes out of each entry the heads the device now holds,
//! whichever route brought them ([`Engine::recheck_sources`]).
//!
//! A head counts as held when it is placed, a stub of the replica's base,
//! or witnessed in a partial replica: the test of units.md, 3.14 step 5,
//! without its gates on sending. A head held only pending does not: the
//! application cannot read it yet.
//!
//! Nothing here is kept at rest: a device that opens again starts with
//! every space [`SyncState::NotYet`].

use crate::device::{Engine, Notice, State, WeakEngine};
use crate::outbox::Acknowledger;
use crate::replica::Replica;
use frasil_events::EventId;
use frasil_units::decisions::HeldAs;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use tokio::sync::{broadcast, watch};

/// Where a space stands with the sources this device syncs it with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum SyncState {
    /// Since the device opened, it has not been caught up with any source
    /// in the space, and no source is connected for it now.
    #[default]
    NotYet,
    /// A source is connected for the space, and either this device is not
    /// caught up with any source yet, or a connected source has listed
    /// something this device does not hold.
    CatchingUp,
    /// This device holds everything that at least one connected source
    /// listed, and no connected source has listed anything it lacks.
    CaughtUp,
    /// This device was caught up since it opened, and no source is
    /// connected for the space now.
    Away,
}

/// A source of a space: who it is, and which connection of the device's
/// reaches it. A peer connection keeps its number across its transports;
/// each attach of a member connection has its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct SourceKey {
    /// The peer's or the member's acknowledger.
    pub(crate) by: Acknowledger,
    /// The connection's number ([`Engine::next_source_link`]).
    pub(crate) link: u64,
}

impl SourceKey {
    fn is_peer(&self) -> bool {
        matches!(self.by, Acknowledger::Peer(_))
    }
}

/// What a source listed on its current connection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Listing {
    /// Whether it sent `Heads` for the space on this connection.
    listed: bool,
    /// The heads it listed that this device does not hold yet.
    lacking: BTreeSet<EventId>,
}

impl Listing {
    fn caught_up(&self) -> bool {
        self.listed && self.lacking.is_empty()
    }

    fn behind(&self) -> bool {
        self.listed && !self.lacking.is_empty()
    }
}

/// Where one space stands.
#[derive(Debug, Clone, Default)]
struct Space {
    /// Its sources connected now.
    sources: BTreeMap<SourceKey, Listing>,
    /// Its state as last told.
    state: SyncState,
    /// Whether it was caught up since the device opened.
    ever: bool,
    /// When it last became caught up, or stopped being so.
    caught_up_at: Option<u64>,
    /// The sources it was caught up with then, or is now.
    caught_up_with: Vec<SourceKey>,
    /// The URL of each peer connection among `caught_up_with` that ended
    /// since: how the application names it from then on.
    ended_names: BTreeMap<u64, String>,
}

impl Space {
    /// The state its sources give now: [`SyncState`]'s rule.
    fn compute(&self) -> SyncState {
        if self.sources.is_empty() {
            return if self.ever {
                SyncState::Away
            } else {
                SyncState::NotYet
            };
        }
        if self.sources.values().any(Listing::behind) {
            SyncState::CatchingUp
        } else if self.sources.values().any(Listing::caught_up) {
            SyncState::CaughtUp
        } else {
            SyncState::CatchingUp
        }
    }

    /// Takes in a change of its sources, at `now` on the wall clock: its
    /// new state, if that changed.
    fn settle(&mut self, now: Option<u64>) -> Option<SyncState> {
        let next = self.compute();
        if next == SyncState::CaughtUp {
            self.caught_up_with = self
                .sources
                .iter()
                .filter(|(_, listing)| listing.caught_up())
                .map(|(key, _)| *key)
                .collect();
            let with = &self.caught_up_with;
            self.ended_names
                .retain(|link, _| with.iter().any(|key| key.link == *link));
        }
        if next == self.state {
            return None;
        }
        if next == SyncState::CaughtUp || self.state == SyncState::CaughtUp {
            self.caught_up_at = now;
        }
        self.ever |= next == SyncState::CaughtUp;
        self.state = next;
        Some(next)
    }

    fn standing(&self, paused: bool) -> Standing {
        Standing {
            state: self.state,
            sources: self
                .sources
                .iter()
                .map(|(key, listing)| SourceStanding {
                    key: *key,
                    listed: listing.listed,
                    caught_up: listing.caught_up(),
                })
                .collect(),
            caught_up_at: self.caught_up_at,
            caught_up_with: self.caught_up_with.clone(),
            ended_names: self.ended_names.clone(),
            paused,
        }
    }
}

/// A source's standing in a space, as [`Standing`] lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SourceStanding {
    /// The source.
    pub(crate) key: SourceKey,
    /// Whether it has listed what it holds on this connection.
    pub(crate) listed: bool,
    /// Whether this device holds all it listed.
    pub(crate) caught_up: bool,
}

/// Where a space stands with its sources now.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Standing {
    /// Its state.
    pub(crate) state: SyncState,
    /// Every source connected for it now.
    pub(crate) sources: Vec<SourceStanding>,
    /// When it last became caught up, or stopped being so, since the
    /// device opened: seconds on the wall clock, when known.
    pub(crate) caught_up_at: Option<u64>,
    /// The sources it was caught up with then, or is now.
    pub(crate) caught_up_with: Vec<SourceKey>,
    /// The URL of each peer connection among `caught_up_with` that ended
    /// since, by its number.
    pub(crate) ended_names: BTreeMap<u64, String>,
    /// Whether its sync with peers is paused.
    pub(crate) paused: bool,
}

#[cfg(test)]
impl Standing {
    /// Whether a peer source is caught up with now.
    pub(crate) fn caught_up_with_peer(&self) -> bool {
        self.sources
            .iter()
            .any(|source| source.caught_up && source.key.is_peer())
    }
}

#[derive(Default)]
struct Inner {
    spaces: BTreeMap<EventId, Space>,
    /// The URL each peer connection was opened by, by its number, while it
    /// runs: how the application names a peer source.
    names: BTreeMap<u64, String>,
    /// Spaces whose sync with peers is paused: no peer source is written.
    paused: BTreeSet<EventId>,
    /// Set once the device closes: nothing more is told.
    closed: bool,
}

/// The engine's table of sources, in its shared state.
pub(crate) struct Table {
    inner: Mutex<Inner>,
    /// Each change of a space's state, while the device is open.
    news: broadcast::Sender<(EventId, SyncState)>,
    /// Counts every change of the table, and the close: what a wait
    /// subscribes to before it reads.
    changed: watch::Sender<u64>,
    /// The next connection number.
    links: AtomicU64,
}

impl Default for Table {
    fn default() -> Self {
        Self {
            inner: Mutex::default(),
            news: broadcast::channel(256).0,
            changed: watch::Sender::new(0),
            links: AtomicU64::new(1),
        }
    }
}

impl Table {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Whether the replica holds `id` as a source's listing counts it: placed,
/// a stub of its base, or witnessed.
fn holds(replica: &Replica, id: EventId) -> bool {
    matches!(
        replica.held_as(id),
        HeldAs::Placed | HeldAs::BaseStub | HeldAs::Witnessed
    )
}

impl Engine {
    fn sources(&self) -> &Table {
        self.sync_table()
    }

    /// A fresh number for a connection, or an attach, whose sources the
    /// table keeps.
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    pub(crate) fn next_source_link(&self) -> u64 {
        self.sources().links.fetch_add(1, Ordering::Relaxed)
    }

    /// Where `space` stands with its sources now.
    pub(crate) fn sync_standing(&self, space: &EventId) -> Standing {
        let inner = self.sources().lock();
        let paused = inner.paused.contains(space);
        inner
            .spaces
            .get(space)
            .map(|of| of.standing(paused))
            .unwrap_or(Standing {
                paused,
                ..Standing::default()
            })
    }

    /// Where every space that had a source since the device opened stands
    /// now.
    pub(crate) fn sync_states(&self) -> Vec<(EventId, SyncState)> {
        let inner = self.sources().lock();
        inner
            .spaces
            .iter()
            .map(|(space, of)| (*space, of.state))
            .collect()
    }

    /// Each change of a space's state from now on, while the device is open.
    pub(crate) fn sync_news(&self) -> broadcast::Receiver<(EventId, SyncState)> {
        self.sources().news.subscribe()
    }

    /// Changes of the table from now on, and the close: a receiver that
    /// saw none yet.
    pub(crate) fn sync_changes(&self) -> watch::Receiver<u64> {
        self.sources().changed.subscribe()
    }

    /// Whether the device closed, as far as the table goes.
    pub(crate) fn sync_closed(&self) -> bool {
        self.sources().lock().closed
    }

    /// Nothing more is told from now on; every wait wakes.
    pub(crate) fn close_sync(&self) {
        self.sources().lock().closed = true;
        self.sources()
            .changed
            .send_modify(|n| *n = n.wrapping_add(1));
    }

    /// Changes `space`'s entry with `change`, which says whether it
    /// changed anything, then tells what changed: the new state to holders
    /// of [`Engine::sync_news`], and a change to waits and observers. Told
    /// under the table's lock, so that two changes are told in the order
    /// made.
    fn change_sources(&self, space: EventId, change: impl FnOnce(&mut Inner) -> bool) {
        let table = self.sources();
        let mut inner = table.lock();
        if !change(&mut inner) {
            return;
        }
        let now = self.wall_clock();
        let state = inner.spaces.get_mut(&space).and_then(|of| of.settle(now));
        if inner.closed {
            return;
        }
        if let Some(state) = state {
            let _ = table.news.send((space, state));
        }
        table.changed.send_modify(|n| *n = n.wrapping_add(1));
        // Observers of the space read again: every notice wakes them.
        let _ = self.notices().send(Notice {
            space,
            placed: Vec::new(),
            withdrawn: Vec::new(),
            wanted: Vec::new(),
        });
    }

    /// A source is connected for `space` and will list what it holds. A
    /// peer's is not while the space's sync with peers is paused.
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    pub(crate) fn source_connected(&self, space: EventId, key: SourceKey) {
        self.change_sources(space, |inner| {
            if key.is_peer() && inner.paused.contains(&space) {
                return false;
            }
            let of = inner.spaces.entry(space).or_default();
            if of.sources.contains_key(&key) {
                return false;
            }
            of.sources.insert(key, Listing::default());
            true
        });
    }

    /// A source listed `heads` for `space` on its connection: the entry
    /// keeps those the replica does not hold now. Under the engine's lock,
    /// so that no placement falls between the look and the write. A peer's
    /// listing is not kept while the space's sync with peers is paused.
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    pub(crate) async fn source_listed(&self, space: EventId, key: SourceKey, heads: &[EventId]) {
        let state = self.lock().await;
        let Some(replica) = state.replicas.get(&space) else {
            return;
        };
        let lacking: BTreeSet<EventId> = heads
            .iter()
            .copied()
            .filter(|id| !holds(replica, *id))
            .collect();
        self.change_sources(space, |inner| {
            if key.is_peer() && inner.paused.contains(&space) {
                return false;
            }
            let listing = Listing {
                listed: true,
                lacking,
            };
            let of = inner.spaces.entry(space).or_default();
            if of.sources.get(&key) == Some(&listing) {
                return false;
            }
            of.sources.insert(key, listing);
            true
        });
        drop(state);
    }

    /// A source no longer carries `space`: its entry goes.
    pub(crate) fn source_gone(&self, space: EventId, key: SourceKey) {
        self.change_sources(space, |inner| {
            inner
                .spaces
                .get_mut(&space)
                .is_some_and(|of| of.sources.remove(&key).is_some())
        });
    }

    /// Pauses `space`'s sync with always-on peers: its peers' entries go,
    /// and none is written until [`Engine::resume_peer_sync`].
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    pub(crate) fn pause_peer_sync(&self, space: EventId) {
        self.links().pause(space);
        self.change_sources(space, |inner| {
            let newly = inner.paused.insert(space);
            let Some(of) = inner.spaces.get_mut(&space) else {
                return newly;
            };
            let before = of.sources.len();
            of.sources.retain(|key, _| !key.is_peer());
            newly || of.sources.len() != before
        });
    }

    /// Resumes `space`'s sync with always-on peers: whether it was paused.
    /// Each peer connection lists it again once it resumes there.
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    pub(crate) fn resume_peer_sync(&self, space: &EventId) -> bool {
        self.change_sources(*space, |inner| inner.paused.remove(space));
        self.links().resume(space)
    }

    /// Names the peer connection `link` by the URL it was opened by.
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    pub(crate) fn name_source(&self, link: u64, url: &str) {
        self.sources().lock().names.insert(link, url.to_owned());
    }

    /// The URL the peer connection `link` was opened by, while it runs.
    pub(crate) fn source_name(&self, link: u64) -> Option<String> {
        self.sources().lock().names.get(&link).cloned()
    }

    /// The peer connection `link` ended: its name goes, but for the spaces
    /// that were last caught up with it, which keep it to tell with whom.
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    pub(crate) fn source_link_ended(&self, link: u64) {
        let mut inner = self.sources().lock();
        let Some(name) = inner.names.remove(&link) else {
            return;
        };
        for of in inner.spaces.values_mut() {
            if of.caught_up_with.iter().any(|key| key.link == link) {
                of.ended_names.insert(link, name.clone());
            }
        }
    }

    /// Takes out of every source's listing the heads the replicas now
    /// hold, whichever route brought them: after each settle, under the
    /// engine's lock. Only what is still lacking is looked up.
    pub(crate) fn recheck_sources(&self, state: &State) {
        let due: Vec<EventId> = {
            let inner = self.sources().lock();
            inner
                .spaces
                .iter()
                .filter(|(_, of)| of.sources.values().any(Listing::behind))
                .map(|(space, _)| *space)
                .collect()
        };
        for space in due {
            let Some(replica) = state.replicas.get(&space) else {
                continue;
            };
            self.change_sources(space, |inner| {
                let Some(of) = inner.spaces.get_mut(&space) else {
                    return false;
                };
                let mut changed = false;
                for listing in of.sources.values_mut() {
                    let before = listing.lacking.len();
                    listing.lacking.retain(|id| !holds(replica, *id));
                    changed |= listing.lacking.len() != before;
                }
                changed
            });
        }
    }
}

/// A connection's hold of a space as a source: the entry it writes in the
/// engine's table, which goes when the hold is dropped.
pub(crate) struct Source {
    engine: WeakEngine,
    space: EventId,
    key: SourceKey,
}

#[cfg_attr(
    not(any(feature = "server", feature = "iroh", feature = "server-socket")),
    allow(dead_code)
)]
impl Source {
    /// The hold of `space` by the connection `link` to `by`, which writes
    /// nothing yet.
    pub(crate) fn new(engine: &Engine, space: EventId, by: Acknowledger, link: u64) -> Self {
        Self {
            engine: engine.downgrade(),
            space,
            key: SourceKey { by, link },
        }
    }

    /// The source is connected for the space and will list.
    pub(crate) fn connect(&self) {
        if let Some(engine) = self.engine.upgrade() {
            engine.source_connected(self.space, self.key);
        }
    }

    /// The source listed `heads`.
    pub(crate) async fn listed(&self, heads: &[EventId]) {
        if let Some(engine) = self.engine.upgrade() {
            engine.source_listed(self.space, self.key, heads).await;
        }
    }

    /// The source stops counting, as when it is dropped, though the hold
    /// stays.
    pub(crate) fn disconnect(&self) {
        if let Some(engine) = self.engine.upgrade() {
            engine.source_gone(self.space, self.key);
        }
    }
}

impl Drop for Source {
    fn drop(&mut self) {
        self.disconnect();
    }
}

/// A hook a test sets on a device's waits for where a space stands, to fix
/// where a change falls. It names devices by ID, so that tests running at
/// once do not meet.
#[cfg(test)]
pub(crate) mod hooks {
    use frasil_crypto::device::DeviceId;
    use std::collections::BTreeSet;
    use std::sync::Mutex;

    /// Devices whose waits, once they read a status that does not satisfy
    /// them, stay until the device leaves this set before they wait for a
    /// change, noting in [`HELD_AFTER_READ`] that they did.
    pub(crate) static HOLD_AFTER_READ: Mutex<BTreeSet<DeviceId>> = Mutex::new(BTreeSet::new());

    /// Devices with a wait held by [`HOLD_AFTER_READ`].
    pub(crate) static HELD_AFTER_READ: Mutex<BTreeSet<DeviceId>> = Mutex::new(BTreeSet::new());

    /// Whether `set` names `device`.
    pub(crate) fn has(set: &Mutex<BTreeSet<DeviceId>>, device: &DeviceId) -> bool {
        set.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(device)
    }

    /// Adds or removes `device` of `set`.
    pub(crate) fn set(set: &Mutex<BTreeSet<DeviceId>>, device: DeviceId, named: bool) {
        let mut set = set
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if named {
            set.insert(device);
        } else {
            set.remove(&device);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Listing, SourceKey, Space, SyncState};
    use crate::outbox::Acknowledger;
    use frasil_events::EventId;

    fn key(n: u8) -> SourceKey {
        SourceKey {
            by: Acknowledger::Peer([n; 32]),
            link: u64::from(n),
        }
    }

    fn listing(lacking: &[u8]) -> Listing {
        Listing {
            listed: true,
            lacking: lacking.iter().map(|n| EventId([*n; 32])).collect(),
        }
    }

    /// The states follow the rule for combining sources: one caught-up
    /// source is enough unless a connected source listed something the
    /// device lacks, and a source that has not listed yet undoes nothing.
    #[test]
    fn states_combine_sources_by_the_rule() {
        let mut space = Space::default();
        assert_eq!(space.compute(), SyncState::NotYet);

        space.sources.insert(key(1), Listing::default());
        assert_eq!(space.settle(Some(10)), Some(SyncState::CatchingUp));
        space.sources.insert(key(1), listing(&[7]));
        assert_eq!(space.settle(Some(11)), None, "still catching up");
        space.sources.insert(key(1), listing(&[]));
        assert_eq!(space.settle(Some(12)), Some(SyncState::CaughtUp));
        assert_eq!(space.caught_up_at, Some(12));
        assert_eq!(space.caught_up_with, vec![key(1)]);

        // A second source that has not listed undoes nothing.
        space.sources.insert(key(2), Listing::default());
        assert_eq!(space.settle(Some(13)), None);
        // It lists something the device lacks: catching up again.
        space.sources.insert(key(2), listing(&[8]));
        assert_eq!(space.settle(Some(14)), Some(SyncState::CatchingUp));
        assert_eq!(space.caught_up_at, Some(14), "when it stopped");
        space.sources.insert(key(2), listing(&[]));
        assert_eq!(space.settle(Some(15)), Some(SyncState::CaughtUp));
        assert_eq!(space.caught_up_with, vec![key(1), key(2)]);

        // Every source gone: away, with when and with whom.
        space.sources.clear();
        assert_eq!(space.settle(Some(16)), Some(SyncState::Away));
        assert_eq!(space.caught_up_at, Some(16));
        assert_eq!(space.caught_up_with, vec![key(1), key(2)]);
        // Back, not listed yet: catching up, not caught up.
        space.sources.insert(key(1), Listing::default());
        assert_eq!(space.settle(Some(17)), Some(SyncState::CatchingUp));
    }

    /// A space whose sources all went before any was caught up with is not
    /// away: it never was caught up.
    #[test]
    fn a_space_never_caught_up_is_not_away() {
        let mut space = Space::default();
        space.sources.insert(key(1), listing(&[1]));
        assert_eq!(space.settle(None), Some(SyncState::CatchingUp));
        space.sources.clear();
        assert_eq!(space.settle(None), Some(SyncState::NotYet));
        assert_eq!(space.caught_up_at, None);
        assert!(space.caught_up_with.is_empty());
    }
}
