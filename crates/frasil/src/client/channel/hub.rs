//! What a device's live channels share: the values it has set, sent at
//! most 30 frames a second each and kept alive every 15 seconds; and, of
//! other devices' values, when each was last heard and what lingers after
//! its connection was lost.
//!
//! A value taken again after a close, from the frame this device held
//! before (ext-ephemeral.md, 3.2 "Open again after a close"), is as old as
//! that frame: it is shown with the time the frame was last heard before
//! the close, kept for [`TIMEOUT`] after it, and is not shown at all once
//! that time is unknown, until a newer frame of its sender comes. A time
//! this device assumed when it missed changes is not such a time: it is
//! not kept across a close. So a value is shown no longer than [`TIMEOUT`]
//! after its sender's last frame was heard, however often it is taken
//! again.
//!
//! Nothing runs until the application uses a channel. The device's held
//! values are followed from the first read or watch on; the throttle runs
//! while a value is being set faster than it may leave; the keep-alive
//! runs while the device keeps a value, and stops when it keeps none.

use super::{Sender, sender};
use crate::client::{Device, Inner};
use crate::device::Engine;
use crate::ephemeral::{ChangeCause, EphemeralChange, EphemeralSlot};
use crate::error::{Error, Result};
use frasil_crypto::device::DeviceId;
use frasil_events::EventId;
use frasil_space::{Level, MemberType};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;
use tokio::sync::broadcast::{self, error::RecvError};

/// Each value this device has set is sent again this often.
pub(super) const KEEP_ALIVE: Duration = Duration::from_secs(15);
/// A value not heard for this long is no longer shown.
pub(super) const TIMEOUT: Duration = Duration::from_secs(75);
/// How long a value is still shown after the connection that delivered it
/// is lost, while another path may carry its sender.
pub(super) const LINGER: Duration = Duration::from_secs(17);
/// The least time between two frames of one value this device sets: 30
/// frames a second.
pub(super) const SET_INTERVAL: Duration = Duration::from_nanos(1_000_000_000 / 30);
/// The most values the application keeps per space on this device: the
/// 32 live slots a sender keeps (ext-ephemeral.md, 2.6 "Limits"), less
/// Frasil's own `frasil/nonce`.
pub(super) const MAX_VALUES: usize = frasil_ephemeral::limits::LIVE_SLOTS_PER_SENDER - 1;

/// A channel's space, name and stream.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Key {
    pub(super) space: EventId,
    pub(super) name: String,
    pub(super) stream: Option<[u8; 16]>,
}

impl Key {
    fn of(space: EventId, slot: &EphemeralSlot) -> Self {
        Self {
            space,
            name: slot.name.clone(),
            stream: slot.stream,
        }
    }
}

/// What watchers hear of a change.
#[derive(Debug, Clone)]
pub(super) enum Note {
    /// The values of one channel changed.
    Key(Key),
    /// Any channel's values may have changed.
    All,
    /// The device is gone.
    Gone,
}

/// Another device's value as shown now.
pub(super) struct Held {
    pub(super) from: Sender,
    pub(super) data: Vec<u8>,
    pub(super) age: Duration,
}

/// The values of a channel as shown now, and when one of them stops being
/// shown, on the hub's clock.
pub(super) struct HeldList {
    pub(super) values: Vec<Held>,
    pub(super) deadline: Option<Duration>,
}

/// The device's live channels' shared state.
pub(crate) struct Hub {
    device: Weak<Inner>,
    clock: Clock,
    state: Mutex<State>,
    /// Held while one of this device's values is sent, so that a value and
    /// its clear leave in the order they were made.
    sending: tokio::sync::Mutex<()>,
    notes: broadcast::Sender<Note>,
    /// Set once the device's held values are followed.
    receiving: tokio::sync::OnceCell<()>,
}

#[derive(Default)]
struct State {
    /// When each value of another device was last heard.
    heard: BTreeMap<(Key, DeviceId), Duration>,
    /// Values whose connection was lost, still shown for a while.
    lingering: BTreeMap<(Key, DeviceId), Linger>,
    /// When each value dropped with its connection was last heard, until
    /// that is [`TIMEOUT`] ago: the age of the value if the same frame is
    /// taken again.
    departed: BTreeMap<(Key, DeviceId), Duration>,
    /// Values held from a frame taken again: their `heard` is the time the
    /// frame was last heard before the close, and one with none is not
    /// shown.
    again: BTreeSet<(Key, DeviceId)>,
    /// Values whose `heard` is the time changes were missed, not the time
    /// of a frame: a close does not keep such a time for the value taken
    /// again.
    assumed: BTreeSet<(Key, DeviceId)>,
    /// The data of each value last read, for the linger.
    shown: BTreeMap<Key, BTreeMap<DeviceId, Vec<u8>>>,
    /// The person each sender belongs to, as last found.
    persons: BTreeMap<(EventId, DeviceId), Option<[u8; 32]>>,
    /// This device's values.
    own: BTreeMap<Key, Own>,
    /// Clears that could not be sent yet.
    clearing: BTreeSet<Key>,
    /// Whether the keep-alive runs.
    keeping_alive: bool,
    /// The number of the last change to the held values taken.
    seen: u64,
}

struct Linger {
    until: Duration,
    heard: Duration,
    /// Whether `heard` is the time changes were missed.
    assumed: bool,
    data: Vec<u8>,
}

/// One of this device's values.
#[derive(Default)]
struct Own {
    /// The value; `None` once cleared while a send of it waits.
    data: Option<Vec<u8>>,
    /// Whether a frame of it left less than [`SET_INTERVAL`] ago.
    busy: bool,
    /// Whether a newer value waits for the interval to end.
    pending: bool,
}

/// The hub's clock: tokio's natively, so that tests move it, and the
/// platform's monotonic clock in a browser.
struct Clock {
    #[cfg(not(target_arch = "wasm32"))]
    origin: tokio::time::Instant,
    #[cfg(target_arch = "wasm32")]
    clock: Arc<dyn crate::platform::Clock>,
}

impl Clock {
    #[cfg_attr(not(target_arch = "wasm32"), allow(unused_variables))]
    fn new(engine: &Engine) -> Self {
        Self {
            #[cfg(not(target_arch = "wasm32"))]
            origin: tokio::time::Instant::now(),
            #[cfg(target_arch = "wasm32")]
            clock: engine.platform().clock.clone(),
        }
    }

    fn now(&self) -> Duration {
        #[cfg(not(target_arch = "wasm32"))]
        return self.origin.elapsed();
        #[cfg(target_arch = "wasm32")]
        return Duration::from_secs(self.clock.monotonic());
    }
}

/// Whether a name is the application's, not one of Frasil's own.
fn app(name: &str) -> bool {
    !name.starts_with(frasil_ephemeral::names::RESERVED_PREFIX)
}

/// What the throttle does when its interval ends.
enum Next {
    Send,
    Rest,
    Forget,
}

impl Hub {
    pub(super) fn new(inner: &Arc<Inner>) -> Self {
        Self {
            device: Arc::downgrade(inner),
            clock: Clock::new(&inner.engine),
            state: Mutex::default(),
            sending: tokio::sync::Mutex::new(()),
            notes: broadcast::channel(256).0,
            receiving: tokio::sync::OnceCell::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The hub's clock.
    pub(super) fn now(&self) -> Duration {
        self.clock.now()
    }

    /// Watchers' changes.
    pub(super) fn notes(&self) -> broadcast::Receiver<Note> {
        self.notes.subscribe()
    }

    /// Follows the device's held values, once.
    ///
    /// # Errors
    ///
    /// The store's, on the channel's first use.
    pub(super) async fn start(self: &Arc<Self>, device: &Device) -> Result<()> {
        self.receiving
            .get_or_try_init(|| async {
                let changes = device.engine().subscribe_held().await?;
                device.spawn(Box::pin(self.clone().receive(changes)));
                Ok::<(), Error>(())
            })
            .await
            .map(drop)
    }

    /// Takes each change to the held values, until the device is gone.
    async fn receive(self: Arc<Self>, mut changes: broadcast::Receiver<EphemeralChange>) {
        loop {
            match changes.recv().await {
                Ok(change) => {
                    let mut carried = BTreeSet::new();
                    if matches!(change.cause, ChangeCause::Closed | ChangeCause::Gone) {
                        let senders: BTreeSet<DeviceId> = change
                            .dropped
                            .iter()
                            .filter(|slot| app(&slot.name))
                            .map(|slot| slot.sender)
                            .collect();
                        if !senders.is_empty() {
                            let Some(inner) = self.device.upgrade() else {
                                return;
                            };
                            for sender in senders {
                                let paths =
                                    inner.engine.ephemeral_paths(change.space, sender).await;
                                // A `Gone` came on a relaying connection that
                                // stays open; a closed connection is no path
                                // any more.
                                let other = if change.cause == ChangeCause::Gone {
                                    paths.direct > 0 || paths.relays > 1
                                } else {
                                    paths.direct + paths.relays > 0
                                };
                                if other {
                                    carried.insert(sender);
                                }
                            }
                        }
                    }
                    self.take(&change, &carried);
                }
                Err(RecvError::Lagged(_)) => self.lagged(),
                Err(RecvError::Closed) => {
                    let _ = self.notes.send(Note::Gone);
                    return;
                }
            }
        }
    }

    /// A change to the held values: each value set is heard now; each one
    /// let go lingers if its connection was lost while another path may
    /// carry its sender, and goes otherwise.
    fn take(&self, change: &EphemeralChange, carried: &BTreeSet<DeviceId>) {
        let now = self.now();
        let mut touched = BTreeSet::new();
        {
            let mut state = self.lock();
            let state = &mut *state;
            let space = change.space;
            state.seen = state.seen.max(change.seq);
            if change.cause == ChangeCause::Forgotten {
                state.heard.retain(|(key, _), _| key.space != space);
                state.lingering.retain(|(key, _), _| key.space != space);
                state.departed.retain(|(key, _), _| key.space != space);
                state.again.retain(|(key, _)| key.space != space);
                state.assumed.retain(|(key, _)| key.space != space);
                state.shown.retain(|key, _| key.space != space);
                state.persons.retain(|(of, _), _| *of != space);
                let _ = self.notes.send(Note::All);
                return;
            }
            if change.cause == ChangeCause::Roster {
                state.persons.retain(|(of, _), _| *of != space);
            }
            // A dropped value whose frame was last heard TIMEOUT ago would
            // not be shown if taken again.
            state
                .departed
                .retain(|_, heard| now.saturating_sub(*heard) < TIMEOUT);
            for slot in change.set.iter().filter(|slot| app(&slot.name)) {
                let key = Key::of(space, slot);
                let at = (key.clone(), slot.sender);
                state.assumed.remove(&at);
                let lingered = state
                    .lingering
                    .remove(&at)
                    .filter(|linger| !linger.assumed)
                    .map(|linger| linger.heard);
                let departed = state.departed.remove(&at);
                if change.retaken.contains(slot) {
                    // The same frame as before the close: as old as it was,
                    // unless a read already found it so.
                    if !state.again.contains(&at) {
                        match departed.or(lingered) {
                            Some(heard) => state.heard.insert(at.clone(), heard),
                            None => state.heard.remove(&at),
                        };
                        state.again.insert(at);
                    }
                } else {
                    state.again.remove(&at);
                    state.heard.insert(at, now);
                }
                touched.insert(key);
            }
            let lost = matches!(change.cause, ChangeCause::Closed | ChangeCause::Gone);
            if lost {
                // What lingered to its end goes, also where nobody reads.
                state.lingering.retain(|_, linger| linger.until > now);
            }
            for slot in change.dropped.iter().filter(|slot| app(&slot.name)) {
                let key = Key::of(space, slot);
                let at = (key.clone(), slot.sender);
                let heard = state.heard.remove(&at);
                state.again.remove(&at);
                let assumed = state.assumed.remove(&at);
                // Only a close leaves the slot open again for the same
                // frame, and only a time a frame gave is its age.
                match heard {
                    Some(heard) if change.cause == ChangeCause::Closed && !assumed => {
                        state.departed.insert(at.clone(), heard);
                    }
                    _ => {
                        state.departed.remove(&at);
                    }
                }
                let data = state
                    .shown
                    .get_mut(&key)
                    .and_then(|shown| shown.remove(&slot.sender));
                if state.shown.get(&key).is_some_and(BTreeMap::is_empty) {
                    state.shown.remove(&key);
                }
                match data {
                    Some(data) if lost && carried.contains(&slot.sender) => {
                        let linger = Linger {
                            until: now + LINGER,
                            heard: heard.unwrap_or(now),
                            assumed,
                            data,
                        };
                        state.lingering.insert(at, linger);
                    }
                    _ => {
                        state.lingering.remove(&at);
                    }
                }
                state.persons.remove(&(space, slot.sender));
                touched.insert(key);
            }
        }
        for key in touched {
            let _ = self.notes.send(Note::Key(key));
        }
    }

    /// Changes were missed: every value held counts as heard now, but one
    /// taken again after a close, which keeps its frame's time; the data
    /// last read is forgotten, since a value let go meanwhile is not taken
    /// from it, and every watcher reads again. A value taken again in a
    /// change missed here is found so at the next read, and the time
    /// assumed here is not its age: a close does not keep it.
    pub(super) fn lagged(&self) {
        let now = self.now();
        {
            let mut state = self.lock();
            let state = &mut *state;
            for (at, heard) in &mut state.heard {
                if !state.again.contains(at) {
                    *heard = now;
                    state.assumed.insert(at.clone());
                }
            }
            state.shown.clear();
            state.persons.clear();
        }
        let _ = self.notes.send(Note::All);
    }

    /// The other devices' values of a channel as shown now: those held and
    /// heard within [`TIMEOUT`], and those lingering, in device ID order.
    ///
    /// A value the device let go whose change is not taken yet is still
    /// shown, from the data last read: the change says whether it lingers
    /// or goes, and notes the watchers.
    pub(super) async fn values(&self, device: &Device, key: &Key) -> HeldList {
        let mut shown_now: Vec<(DeviceId, Vec<u8>, Duration)> = Vec::new();
        let mut deadline: Option<Duration> = None;
        loop {
            let (held, taken_again) = device
                .engine()
                .ephemeral_values_again(key.space, &key.name, key.stream)
                .await;
            let now = self.now();
            let mut earliest = |at: Duration| {
                deadline = Some(deadline.map_or(at, |was: Duration| was.min(at)));
            };
            let mut state = self.lock();
            let state = &mut *state;
            // A read older than a change already taken would bring back
            // what that change let go: read again.
            if held.seq < state.seen {
                continue;
            }
            let shown = state.shown.entry(key.clone()).or_default();
            let mut present = BTreeSet::new();
            for value in held.values {
                let at = (key.clone(), value.sender);
                state.lingering.remove(&at);
                present.insert(value.sender);
                let heard = if taken_again.contains(&value.sender) {
                    // Taken again after a close: as old as its frame. One
                    // whose change was missed takes the time kept at the
                    // close, and one with none is not shown.
                    if !state.again.contains(&at) {
                        state.heard.remove(&at);
                        state.assumed.remove(&at);
                        if let Some(heard) = state.departed.remove(&at) {
                            state.heard.insert(at.clone(), heard);
                        }
                        state.again.insert(at.clone());
                    }
                    state.heard.get(&at).copied()
                } else if state.again.remove(&at) {
                    // A newer frame took the place of the one taken again,
                    // and its change is not taken yet, or was missed: the
                    // old frame's time is not this one's.
                    state.heard.insert(at, now);
                    Some(now)
                } else {
                    Some(*state.heard.entry(at).or_insert(now))
                };
                let Some(heard) = heard else {
                    shown.remove(&value.sender);
                    continue;
                };
                let age = now.saturating_sub(heard);
                if age < TIMEOUT {
                    shown_now.push((value.sender, value.data.clone(), age));
                    earliest(heard + TIMEOUT);
                }
                shown.insert(value.sender, value.data);
            }
            for (sender, data) in shown.iter() {
                if present.contains(sender) {
                    continue;
                }
                let heard = state.heard.get(&(key.clone(), *sender)).copied();
                let age = now.saturating_sub(heard.unwrap_or(now));
                if age < TIMEOUT {
                    shown_now.push((*sender, data.clone(), age));
                }
            }
            if shown.is_empty() {
                state.shown.remove(key);
            }
            state.lingering.retain(|(of, sender), linger| {
                if of != key {
                    return true;
                }
                let age = now.saturating_sub(linger.heard);
                if linger.until <= now || age >= TIMEOUT {
                    return false;
                }
                shown_now.push((*sender, linger.data.clone(), age));
                earliest(linger.until.min(linger.heard + TIMEOUT));
                true
            });
            break;
        }
        shown_now.sort_by_key(|(sender, _, _)| *sender);
        let devices: Vec<DeviceId> = shown_now.iter().map(|(sender, _, _)| *sender).collect();
        let senders = self.senders(device, key.space, &devices).await;
        HeldList {
            values: shown_now
                .into_iter()
                .zip(senders)
                .map(|((_, data, age), from)| Held { from, data, age })
                .collect(),
            deadline,
        }
    }

    /// Who each device is in a space: its level now, and the person the
    /// space grants whose list holds it, as last found.
    pub(super) async fn senders(
        &self,
        device: &Device,
        space: EventId,
        devices: &[DeviceId],
    ) -> Vec<Sender> {
        let known: BTreeMap<DeviceId, Option<[u8; 32]>> = {
            let state = self.lock();
            devices
                .iter()
                .filter_map(|of| {
                    state
                        .persons
                        .get(&(space, *of))
                        .map(|person| (*of, *person))
                })
                .collect()
        };
        let (levels, found) = {
            let state = device.engine().lock().await;
            let replica = state.replicas.get(&space);
            let levels: Vec<Option<Level>> = devices
                .iter()
                .map(|of| replica.and_then(|replica| replica.level_of(of)))
                .collect();
            let mut left: BTreeSet<DeviceId> = devices
                .iter()
                .filter(|of| !known.contains_key(of))
                .copied()
                .collect();
            let mut found: BTreeMap<DeviceId, Option<[u8; 32]>> = BTreeMap::new();
            if let Some(replica) = replica {
                for (member, _) in replica.roster().members_in() {
                    if left.is_empty() {
                        break;
                    }
                    if member.kind != MemberType::Person {
                        continue;
                    }
                    let Some(list) = state.lists.get(&member.id) else {
                        continue;
                    };
                    for listed in list.merge().recipients() {
                        if left.remove(&listed) {
                            found.insert(listed, Some(member.id));
                        }
                    }
                }
            }
            for of in left {
                found.insert(of, None);
            }
            (levels, found)
        };
        if !found.is_empty() {
            let mut state = self.lock();
            for (of, person) in &found {
                state.persons.insert((space, *of), *person);
            }
        }
        devices
            .iter()
            .zip(levels)
            .map(|(of, level)| {
                let person = known.get(of).or_else(|| found.get(of)).copied().flatten();
                sender(*of, person, level)
            })
            .collect()
    }

    /// Sets this device's value of a channel: sent now, or once the
    /// throttle's interval ends, the latest value winning.
    ///
    /// # Errors
    ///
    /// `TooLarge` past [`MAX_VALUES`] in the space; [`Error::UnknownSpace`].
    pub(super) async fn set(
        self: &Arc<Self>,
        device: &Device,
        key: &Key,
        data: Vec<u8>,
    ) -> Result<()> {
        device.engine().read(&key.space, |_| ()).await?;
        {
            let mut state = self.lock();
            let new = state.own.get(key).is_none_or(|own| own.data.is_none());
            let kept = state
                .own
                .iter()
                .filter(|(of, own)| of.space == key.space && own.data.is_some())
                .count();
            if new && kept >= MAX_VALUES {
                return Err(Error::Class("TooLarge"));
            }
            state.clearing.remove(key);
            let own = state.own.entry(key.clone()).or_default();
            own.data = Some(data);
            if own.busy {
                own.pending = true;
                return Ok(());
            }
            own.busy = true;
        }
        self.send_own(device.engine(), key).await;
        self.flush_later(device, key.clone());
        self.keep_alive(device);
        Ok(())
    }

    /// Sends this device's value of a channel as it is now. A send that
    /// fails is not reported: the keep-alive sends it again.
    async fn send_own(&self, engine: &Engine, key: &Key) {
        let _sending = self.sending.lock().await;
        let data = self.lock().own.get(key).and_then(|own| own.data.clone());
        if let Some(data) = data {
            let _ = engine
                .send_ephemeral(key.space, &key.name, key.stream, &data, true)
                .await;
        }
    }

    /// Ends the throttle's interval for a value, and sends the value that
    /// waited for it, until none waits.
    fn flush_later(self: &Arc<Self>, device: &Device, key: Key) {
        let hub = self.clone();
        let tasks = device.inner.tasks.clone();
        device.spawn(Box::pin(async move {
            loop {
                tasks.sleep(SET_INTERVAL).await;
                let next = {
                    let mut state = hub.lock();
                    let next = match state.own.get_mut(&key) {
                        Some(own) if own.data.is_none() => Next::Forget,
                        Some(own) if own.pending => {
                            own.pending = false;
                            Next::Send
                        }
                        Some(own) => {
                            own.busy = false;
                            Next::Rest
                        }
                        None => Next::Rest,
                    };
                    if matches!(next, Next::Forget) {
                        state.own.remove(&key);
                    }
                    next
                };
                if !matches!(next, Next::Send) {
                    return;
                }
                let Some(inner) = hub.device.upgrade() else {
                    return;
                };
                hub.send_own(&inner.engine, &key).await;
            }
        }));
    }

    /// Clears this device's value of a channel, at once. A clear that
    /// cannot be sent now is sent by the keep-alive.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSpace`].
    pub(super) async fn clear(self: &Arc<Self>, device: &Device, key: &Key) -> Result<()> {
        let engine = device.engine();
        engine.read(&key.space, |_| ()).await?;
        let sent = {
            let _sending = self.sending.lock().await;
            {
                let mut state = self.lock();
                match state.own.get_mut(key) {
                    Some(own) if own.busy => {
                        own.data = None;
                        own.pending = false;
                    }
                    Some(_) => {
                        state.own.remove(key);
                    }
                    None => {}
                }
            }
            engine
                .send_ephemeral(key.space, &key.name, key.stream, &[], true)
                .await
                .is_ok()
        };
        let mut state = self.lock();
        if sent {
            state.clearing.remove(key);
        } else {
            state.clearing.insert(key.clone());
            drop(state);
            self.keep_alive(device);
        }
        Ok(())
    }

    /// This device's own value of a channel.
    pub(super) fn mine(&self, key: &Key) -> Option<Vec<u8>> {
        self.lock().own.get(key).and_then(|own| own.data.clone())
    }

    /// Sends each value this device keeps again every [`KEEP_ALIVE`], and
    /// each clear that could not be sent, while there is any.
    fn keep_alive(self: &Arc<Self>, device: &Device) {
        {
            let mut state = self.lock();
            if state.keeping_alive {
                return;
            }
            state.keeping_alive = true;
        }
        let hub = self.clone();
        let tasks = device.inner.tasks.clone();
        device.spawn(Box::pin(async move {
            loop {
                tasks.sleep(KEEP_ALIVE).await;
                let Some(inner) = hub.device.upgrade() else {
                    return;
                };
                let _sending = hub.sending.lock().await;
                let (values, clearing) = {
                    let mut state = hub.lock();
                    let idle = state.own.values().all(|own| own.data.is_none())
                        && state.clearing.is_empty();
                    if idle || inner.closed.load(Ordering::SeqCst) {
                        state.keeping_alive = false;
                        return;
                    }
                    // A value whose throttle runs is being sent already.
                    let values: Vec<(Key, Vec<u8>)> = state
                        .own
                        .iter()
                        .filter(|(_, own)| !own.busy)
                        .filter_map(|(key, own)| Some((key.clone(), own.data.clone()?)))
                        .collect();
                    let clearing: Vec<Key> = state.clearing.iter().cloned().collect();
                    (values, clearing)
                };
                // A space the device holds no more keeps no value.
                let mut gone = BTreeSet::new();
                for (key, data) in values {
                    let sent = inner
                        .engine
                        .send_ephemeral(key.space, &key.name, key.stream, &data, true)
                        .await;
                    if matches!(sent, Err(Error::UnknownSpace)) {
                        gone.insert(key.space);
                    }
                }
                for key in clearing {
                    let sent = inner
                        .engine
                        .send_ephemeral(key.space, &key.name, key.stream, &[], true)
                        .await;
                    match sent {
                        Ok(()) => {
                            hub.lock().clearing.remove(&key);
                        }
                        Err(Error::UnknownSpace) => {
                            gone.insert(key.space);
                        }
                        Err(_) => {}
                    }
                }
                if !gone.is_empty() {
                    let mut state = hub.lock();
                    state.own.retain(|key, _| !gone.contains(&key.space));
                    state.clearing.retain(|key| !gone.contains(&key.space));
                }
            }
        }));
    }
}
