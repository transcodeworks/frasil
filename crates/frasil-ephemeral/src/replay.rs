//! A receiver's replay state (ext-ephemeral.md, "Epoch, counter and
//! replay").
//!
//! - **Ephemeral messages.** Per space and sender, the highest epoch, the
//!   highest counter in it, and which of the 64 counters below that have
//!   been accepted. A higher epoch is accepted; in the same epoch, a higher
//!   counter, or one within 64 below that not yet accepted. Else
//!   `Replayed`.
//! - **Ephemeral slots.** A value is accepted only if its `(epoch,
//!   counter)` is greater than that of the value held for the same
//!   `(sender, name, stream)`, a cleared one included. A cleared value is
//!   dropped and its `(epoch, counter)` kept.
//! - **Open again after a close.** A value dropped because the connection
//!   that delivered it closed ([`ReplayState::drop_connection`]) leaves its
//!   slot open again: the same frame, at the kept `(epoch, counter)` and
//!   with a byte-for-byte equal core, is accepted once more
//!   ([`ReplayState::slot_again`]). Accepting any value for the slot, or a
//!   `frasil/leave` of its sender, ends it. A value cleared, one that went
//!   with a `Gone`, and one forgotten never leave a slot open again. The
//!   receiver keeps the SHA-256 of each held value's core for this, given
//!   with [`ReplayState::accept_slot_core`].
//! - **Bounds.** At most 32 ephemeral slots per space and sender, and 2,048
//!   per space, cleared ones included. Past the first count the sender's
//!   own cleared slot with the lowest mark is forgotten, or with none
//!   cleared its lowest; past the second, one of the sender that holds the
//!   most in the space, the lowest device ID of those.
//! - **The floor.** Per space and sender, the highest mark forgotten: a
//!   value for an ephemeral slot not held is accepted only above it, so a
//!   forgotten value never returns.
//! - **Forgetting.** A frame accepted under a higher epoch than any before
//!   from its sender forgets the sender's slots of lower epochs and raises
//!   its floor to `(epoch, 0)`; a sender whose membership ends
//!   ([`ReplayState::drop_sender`]) and a space no longer followed
//!   ([`ReplayState::drop_space`]) are forgotten.
//!
//! The state is updated only for a frame accepted, or as those rules say.
//! A window MAY be kept in at-rest.md's `replay` table
//! ([`Window::to_record`]); ephemeral slot marks, cores and floors stay in
//! memory.
//!
//! Every call that lets a held value go returns the keys of the values it
//! let go, in key order, so that a receiver can tell what it no longer
//! holds. A slot already cleared, forgotten with its mark, is not among
//! them.

use crate::limits::{
    ORIGIN_BYTES, RECEIVER_SLOTS_PER_SENDER, RECEIVER_SLOTS_PER_SPACE, REPLAY_WINDOW,
};
use frasil_crypto::device::DeviceId;
use frasil_crypto::primitives::sha256;
use std::collections::HashMap;

/// A sender's window in one space.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Window {
    /// The highest epoch accepted.
    pub epoch: u64,
    /// The highest counter accepted in it.
    pub counter: u64,
    /// Which of the counters at and below `counter` were accepted: bit `i`
    /// is `counter − i`, for `i` below 64.
    pub accepted: u64,
}

impl Window {
    /// The window after a first accepted `(epoch, counter)`.
    pub fn new(epoch: u64, counter: u64) -> Self {
        Self {
            epoch,
            counter,
            accepted: 1,
        }
    }

    /// Whether the window accepts `(epoch, counter)`.
    pub fn accepts(&self, epoch: u64, counter: u64) -> bool {
        if epoch != self.epoch {
            return epoch > self.epoch;
        }
        if counter > self.counter {
            return true;
        }
        let below = self.counter - counter;
        below < REPLAY_WINDOW && self.accepted & (1 << below) == 0
    }

    /// The window after accepting `(epoch, counter)`, which
    /// [`accepts`](Self::accepts) allowed.
    pub fn accept(&mut self, epoch: u64, counter: u64) {
        if epoch > self.epoch {
            *self = Self::new(epoch, counter);
        } else if counter > self.counter {
            let shift = counter - self.counter;
            self.accepted = if shift >= REPLAY_WINDOW {
                1
            } else {
                (self.accepted << shift) | 1
            };
            self.counter = counter;
        } else {
            self.accepted |= 1 << (self.counter - counter);
        }
    }

    /// The `replay` record's value (at-rest.md): `(epoch, counter,
    /// window)`, each `u64be`.
    pub fn to_record(&self) -> (u64, u64, u64) {
        (self.epoch, self.counter, self.accepted)
    }

    /// A window from its `replay` record's value.
    pub fn from_record(epoch: u64, counter: u64, window: u64) -> Self {
        Self {
            epoch,
            counter,
            accepted: window,
        }
    }
}

/// What identifies an ephemeral slot at a receiver: the space, the sender,
/// the name and the stream.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SlotKey {
    /// The space ID.
    pub space: [u8; 32],
    /// The sender's device ID.
    pub sender: DeviceId,
    /// The name.
    pub name: String,
    /// The stream, if the slot is narrowed to one.
    pub stream: Option<[u8; 16]>,
}

/// Where a held ephemeral slot value came from: the connection that
/// delivered it, numbered by the receiver, and, through an always-on peer,
/// the sender's origin there (ext-ephemeral.md, "Relaying").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Delivery {
    /// The receiver's number for the connection.
    pub connection: u64,
    /// The origin a relaying peer added, if any.
    pub origin: Option<[u8; ORIGIN_BYTES]>,
}

/// An ephemeral slot as a receiver keeps it: the mark of the last value
/// accepted, and that value unless it was cleared or dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldSlot {
    /// The `(epoch, counter)` of the last value accepted.
    pub mark: (u64, u64),
    /// The value held; `None` once cleared or dropped.
    pub value: Option<Vec<u8>>,
    /// The connection that delivered the value, once the receiver names
    /// it ([`ReplayState::set_delivery`]).
    pub delivery: Option<Delivery>,
}

/// The core of the frame an ephemeral slot's value came in, as its
/// SHA-256 (ext-ephemeral.md, 2.5 "The signature and the seal"), and where
/// the slot stands with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Core {
    digest: [u8; 32],
    state: CoreState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CoreState {
    /// The value is held, first accepted from this frame.
    Held,
    /// The value is held, taken again from this frame after a close.
    TakenAgain,
    /// The value went with its connection: the slot is open again for
    /// this frame.
    OpenAgain,
}

/// One sender's state in one space.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct SenderState {
    /// Its ephemeral message window.
    window: Option<Window>,
    /// The highest epoch of a frame accepted from it, of either kind.
    epoch: u64,
    /// The highest mark of an ephemeral slot forgotten.
    floor: (u64, u64),
    /// Its ephemeral slots held, cleared ones included.
    slots: HashMap<SlotKey, HeldSlot>,
    /// The core of each held value that came with one, kept when its
    /// connection closes: only slots in `slots` have one.
    cores: HashMap<SlotKey, Core>,
}

/// One space's state at the receiver.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct SpaceState {
    senders: HashMap<DeviceId, SenderState>,
    /// The ephemeral slots held in the space, every sender's together.
    held: usize,
}

/// Of one sender's ephemeral slots, the one the bounds forget: the cleared
/// one with the lowest mark, or, with none cleared, the one with the lowest;
/// of equal marks, the lowest name by its bytes, then stream, absent first.
fn victim(slots: &HashMap<SlotKey, HeldSlot>) -> Option<SlotKey> {
    slots
        .iter()
        .min_by(|(a, held_a), (b, held_b)| {
            (
                held_a.value.is_some(),
                held_a.mark,
                a.name.as_bytes(),
                a.stream,
            )
                .cmp(&(
                    held_b.value.is_some(),
                    held_b.mark,
                    b.name.as_bytes(),
                    b.stream,
                ))
        })
        .map(|(key, _)| key.clone())
}

impl SpaceState {
    /// A frame of `sender` accepted under `epoch`: under a higher one than
    /// any before, its ephemeral slots of lower epochs are forgotten and its
    /// floor raised to at least `(epoch, 0)`. Returns the keys of the values
    /// forgotten.
    fn accepted_epoch(&mut self, sender: &DeviceId, epoch: u64) -> Vec<SlotKey> {
        let mut dropped = Vec::new();
        let state = self.senders.entry(*sender).or_default();
        if epoch <= state.epoch {
            return dropped;
        }
        state.epoch = epoch;
        let before = state.slots.len();
        state.slots.retain(|key, held| {
            let keep = held.mark.0 >= epoch;
            if !keep && held.value.is_some() {
                dropped.push(key.clone());
            }
            keep
        });
        let slots = &state.slots;
        state.cores.retain(|key, _| slots.contains_key(key));
        self.held -= before - state.slots.len();
        state.floor = state.floor.max((epoch, 0));
        dropped
    }

    /// Forgets one ephemeral slot of a sender, raising its floor. Returns
    /// its key if it held a value.
    fn forget(&mut self, sender: &DeviceId, key: &SlotKey) -> Option<SlotKey> {
        let state = self.senders.get_mut(sender)?;
        let held = state.slots.remove(key)?;
        state.cores.remove(key);
        state.floor = state.floor.max(held.mark);
        self.held -= 1;
        held.value.is_some().then(|| key.clone())
    }

    /// The sender that holds the most ephemeral slots, the lowest device ID
    /// of those.
    fn holds_most(&self) -> Option<DeviceId> {
        self.senders
            .iter()
            .filter(|(_, state)| !state.slots.is_empty())
            .max_by(|(a, state_a), (b, state_b)| {
                state_a.slots.len().cmp(&state_b.slots.len()).then(b.cmp(a))
            })
            .map(|(sender, _)| *sender)
    }

    /// Makes room for one more ephemeral slot of `sender`: past its own
    /// count, one of its own is forgotten; past the space's, one of the
    /// sender that holds the most. Returns the keys of the values
    /// forgotten.
    fn make_room(&mut self, sender: &DeviceId) -> Vec<SlotKey> {
        let mut dropped = Vec::new();
        if let Some(state) = self.senders.get(sender)
            && state.slots.len() >= RECEIVER_SLOTS_PER_SENDER
            && let Some(key) = victim(&state.slots)
        {
            dropped.extend(self.forget(sender, &key));
        }
        if self.held >= RECEIVER_SLOTS_PER_SPACE
            && let Some(most) = self.holds_most()
            && let Some(key) = self.senders.get(&most).and_then(|s| victim(&s.slots))
        {
            dropped.extend(self.forget(&most, &key));
        }
        dropped
    }

    /// The keys of the values held in the space, in key order.
    fn held_values(&self) -> Vec<SlotKey> {
        let mut keys: Vec<SlotKey> = self
            .senders
            .values()
            .flat_map(|sender| sender.slots.iter())
            .filter(|(_, held)| held.value.is_some())
            .map(|(key, _)| key.clone())
            .collect();
        keys.sort_unstable();
        keys
    }
}

/// One receiver's replay state, in memory.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReplayState {
    spaces: HashMap<[u8; 32], SpaceState>,
}

impl ReplayState {
    /// An empty state: after a restart without a kept window.
    pub fn new() -> Self {
        Self::default()
    }

    fn sender(&self, space: &[u8; 32], sender: &DeviceId) -> Option<&SenderState> {
        self.spaces.get(space)?.senders.get(sender)
    }

    /// The window of a sender in a space, if any.
    pub fn window(&self, space: &[u8; 32], sender: &DeviceId) -> Option<&Window> {
        self.sender(space, sender)?.window.as_ref()
    }

    /// Every window held: the space, the sender and the window, to keep in
    /// the `replay` table.
    pub fn windows(&self) -> impl Iterator<Item = (&[u8; 32], &DeviceId, &Window)> {
        self.spaces.iter().flat_map(|(space, state)| {
            state.senders.iter().filter_map(move |(sender, held)| {
                held.window.as_ref().map(|window| (space, sender, window))
            })
        })
    }

    /// Sets a sender's window, as read from the `replay` table.
    pub fn restore_window(&mut self, space: &[u8; 32], sender: &DeviceId, window: Window) {
        self.spaces
            .entry(*space)
            .or_default()
            .senders
            .entry(*sender)
            .or_default()
            .window = Some(window);
    }

    /// Whether the window accepts an ephemeral message.
    pub fn message_ok(
        &self,
        space: &[u8; 32],
        sender: &DeviceId,
        epoch: u64,
        counter: u64,
    ) -> bool {
        self.window(space, sender)
            .is_none_or(|window| window.accepts(epoch, counter))
    }

    /// Records an accepted ephemeral message. Under a higher epoch than any
    /// before from its sender, the sender's ephemeral slots of lower epochs
    /// are forgotten. Returns the keys of the values forgotten.
    pub fn accept_message(
        &mut self,
        space: &[u8; 32],
        sender: &DeviceId,
        epoch: u64,
        counter: u64,
    ) -> Vec<SlotKey> {
        let state = self.spaces.entry(*space).or_default();
        let mut dropped = state.accepted_epoch(sender, epoch);
        let held = state.senders.entry(*sender).or_default();
        match held.window.as_mut() {
            Some(window) => window.accept(epoch, counter),
            None => held.window = Some(Window::new(epoch, counter)),
        }
        dropped.sort_unstable();
        dropped
    }

    /// The ephemeral slot held under a key, if any.
    pub fn slot(&self, key: &SlotKey) -> Option<&HeldSlot> {
        self.sender(&key.space, &key.sender)?.slots.get(key)
    }

    /// Every ephemeral slot held with a value.
    pub fn values(&self) -> impl Iterator<Item = (&SlotKey, &[u8])> {
        self.spaces
            .values()
            .flat_map(|space| space.senders.values())
            .flat_map(|sender| sender.slots.iter())
            .filter_map(|(key, held)| Some((key, held.value.as_deref()?)))
    }

    /// The values held in a space under one name and stream, one per
    /// sender, in no order: what a reader of that name sees now. A slot
    /// narrowed to a stream and one that is not are apart.
    pub fn values_named<'a>(
        &'a self,
        space: &[u8; 32],
        name: &'a str,
        stream: Option<[u8; 16]>,
    ) -> impl Iterator<Item = (&'a DeviceId, &'a [u8])> + 'a {
        self.spaces
            .get(space)
            .into_iter()
            .flat_map(|state| state.senders.iter())
            .flat_map(move |(sender, state)| {
                state
                    .slots
                    .iter()
                    .filter(move |(key, _)| key.name == name && key.stream == stream)
                    .filter_map(move |(_, held)| Some((sender, held.value.as_deref()?)))
            })
    }

    /// Every sender that holds an ephemeral slot in a space, a cleared one
    /// included, with the space: those whose membership a receiver judges
    /// again when its view changes.
    pub fn holders(&self) -> impl Iterator<Item = (&[u8; 32], &DeviceId)> {
        self.spaces.iter().flat_map(|(space, state)| {
            state
                .senders
                .iter()
                .filter(|(_, sender)| !sender.slots.is_empty())
                .map(move |(sender, _)| (space, sender))
        })
    }

    /// The ephemeral slots held of a sender in a space, cleared ones
    /// included: at most 32.
    pub fn held_by(&self, space: &[u8; 32], sender: &DeviceId) -> usize {
        self.sender(space, sender)
            .map_or(0, |state| state.slots.len())
    }

    /// The ephemeral slots held in a space, cleared ones included: at most
    /// 2,048.
    pub fn held_in(&self, space: &[u8; 32]) -> usize {
        self.spaces.get(space).map_or(0, |state| state.held)
    }

    /// A sender's floor in a space: the highest mark of its ephemeral
    /// slots forgotten, `(0, 0)` at first.
    pub fn floor(&self, space: &[u8; 32], sender: &DeviceId) -> (u64, u64) {
        self.sender(space, sender)
            .map_or((0, 0), |state| state.floor)
    }

    /// Whether an ephemeral slot value is newer than the one held, or, for
    /// one not held, than the sender's floor.
    pub fn slot_ok(&self, key: &SlotKey, epoch: u64, counter: u64) -> bool {
        let Some(state) = self.sender(&key.space, &key.sender) else {
            return true;
        };
        match state.slots.get(key) {
            Some(held) => (epoch, counter) > held.mark,
            None => (epoch, counter) > state.floor,
        }
    }

    /// Whether the slot is open again for this frame (ext-ephemeral.md,
    /// 3.2 "Open again after a close"): its value went with the connection
    /// that delivered it, nothing has been accepted for it since, and the
    /// frame is at the kept `(epoch, counter)` with a core byte for byte
    /// the dropped value's. `core` is the frame's core, section 2.5's CBOR
    /// array of the inner map and the signature, as it came out of the
    /// padding.
    pub fn slot_again(&self, key: &SlotKey, epoch: u64, counter: u64, core: &[u8]) -> bool {
        let Some(state) = self.sender(&key.space, &key.sender) else {
            return false;
        };
        let (Some(held), Some(kept)) = (state.slots.get(key), state.cores.get(key)) else {
            return false;
        };
        kept.state == CoreState::OpenAgain
            && held.value.is_none()
            && held.mark == (epoch, counter)
            && kept.digest == sha256(&[core])
    }

    /// Whether the value held under a key was taken again after a close
    /// ([`slot_again`](Self::slot_again)), rather than first accepted from
    /// its frame. It stays so until another value is accepted for the slot.
    pub fn taken_again(&self, key: &SlotKey) -> bool {
        self.sender(&key.space, &key.sender)
            .and_then(|state| state.cores.get(key))
            .is_some_and(|kept| kept.state == CoreState::TakenAgain)
    }

    /// [`accept_slot`](Self::accept_slot) for a frame whose core the
    /// receiver read: the core's digest is kept with the value, so that
    /// the slot is open again for this frame if its connection closes. A
    /// frame the slot was open again for is held as taken again.
    pub fn accept_slot_core(
        &mut self,
        key: SlotKey,
        epoch: u64,
        counter: u64,
        data: &[u8],
        core: &[u8],
    ) -> Vec<SlotKey> {
        let again = self.slot_again(&key, epoch, counter, core);
        let space = key.space;
        let sender = key.sender;
        let dropped = self.accept_slot(key.clone(), epoch, counter, data);
        if !data.is_empty()
            && let Some(held) = self
                .spaces
                .get_mut(&space)
                .and_then(|state| state.senders.get_mut(&sender))
        {
            let state = if again {
                CoreState::TakenAgain
            } else {
                CoreState::Held
            };
            held.cores.insert(
                key,
                Core {
                    digest: sha256(&[core]),
                    state,
                },
            );
        }
        dropped
    }

    /// Records an accepted ephemeral slot value; empty data clears it, and
    /// its mark is kept. A slot not held yet takes room by the bounds. The
    /// slot is no longer open again, and keeps no core: a value recorded
    /// here is never taken again after a close; one recorded with
    /// [`accept_slot_core`](Self::accept_slot_core) may be.
    /// Returns the keys of the values let go: those forgotten under a lower
    /// epoch or for room, and the slot's own when empty data clears a
    /// value.
    pub fn accept_slot(
        &mut self,
        key: SlotKey,
        epoch: u64,
        counter: u64,
        data: &[u8],
    ) -> Vec<SlotKey> {
        let space = self.spaces.entry(key.space).or_default();
        let mut dropped = space.accepted_epoch(&key.sender, epoch);
        let held = space
            .senders
            .get(&key.sender)
            .and_then(|state| state.slots.get(&key));
        let holds = held.is_some();
        if data.is_empty() && held.is_some_and(|held| held.value.is_some()) {
            dropped.push(key.clone());
        }
        if !holds {
            dropped.extend(space.make_room(&key.sender));
            space.held += 1;
        }
        dropped.sort_unstable();
        let value = (!data.is_empty()).then(|| data.to_vec());
        let state = space.senders.entry(key.sender).or_default();
        state.cores.remove(&key);
        state.slots.insert(
            key,
            HeldSlot {
                mark: (epoch, counter),
                value,
                delivery: None,
            },
        );
        dropped
    }

    /// A `frasil/leave`: clears each held ephemeral slot of its sender as if
    /// with the leave's `(epoch, counter)`. A newer value stays. No slot of
    /// the sender stays open again, a newer one included. Returns the keys
    /// of the values cleared.
    pub fn clear_sender(
        &mut self,
        space: &[u8; 32],
        sender: &DeviceId,
        epoch: u64,
        counter: u64,
    ) -> Vec<SlotKey> {
        let mut dropped = Vec::new();
        let Some(state) = self
            .spaces
            .get_mut(space)
            .and_then(|state| state.senders.get_mut(sender))
        else {
            return dropped;
        };
        for (key, held) in &mut state.slots {
            if (epoch, counter) > held.mark {
                if held.value.is_some() {
                    dropped.push(key.clone());
                }
                *held = HeldSlot {
                    mark: (epoch, counter),
                    value: None,
                    delivery: None,
                };
                state.cores.remove(key);
            }
        }
        state
            .cores
            .retain(|_, kept| kept.state != CoreState::OpenAgain);
        dropped.sort_unstable();
        dropped
    }

    /// Names the connection that delivered an ephemeral slot's value, so
    /// that the value goes when that connection closes or a `Gone` there
    /// names its origin.
    pub fn set_delivery(&mut self, key: &SlotKey, delivery: Delivery) {
        if let Some(held) = self
            .spaces
            .get_mut(&key.space)
            .and_then(|state| state.senders.get_mut(&key.sender))
            .and_then(|state| state.slots.get_mut(key))
            && held.value.is_some()
        {
            held.delivery = Some(delivery);
        }
    }

    /// Drops the value of one ephemeral slot, keeping its mark: when the
    /// connection that delivered it closes, or a `Gone` there names its
    /// origin. The slot is not open again: a receiver that knows the
    /// connection closed calls [`drop_connection`](Self::drop_connection).
    /// Returns whether it held a value.
    pub fn drop_value(&mut self, key: &SlotKey) -> bool {
        let Some(state) = self
            .spaces
            .get_mut(&key.space)
            .and_then(|state| state.senders.get_mut(&key.sender))
        else {
            return false;
        };
        let Some(held) = state.slots.get_mut(key) else {
            return false;
        };
        state.cores.remove(key);
        held.delivery = None;
        held.value.take().is_some()
    }

    /// A `Gone` on a connection names an origin: the values it delivered
    /// with that origin in the space are dropped, their marks kept. Their
    /// slots are not open again. Returns their keys.
    pub fn drop_gone(
        &mut self,
        space: &[u8; 32],
        connection: u64,
        origin: [u8; ORIGIN_BYTES],
    ) -> Vec<SlotKey> {
        let gone = Delivery {
            connection,
            origin: Some(origin),
        };
        let Some(state) = self.spaces.get_mut(space) else {
            return Vec::new();
        };
        drop_delivered(state, false, |delivery| *delivery == gone)
    }

    /// A connection closed: every value it delivered, in every space, is
    /// dropped, their marks kept, and each slot whose value came with a
    /// core is open again for that frame. Returns their keys.
    pub fn drop_connection(&mut self, connection: u64) -> Vec<SlotKey> {
        let mut dropped: Vec<SlotKey> = self
            .spaces
            .values_mut()
            .flat_map(|state| {
                drop_delivered(state, true, |delivery| delivery.connection == connection)
            })
            .collect();
        dropped.sort_unstable();
        dropped
    }

    /// Forgets every ephemeral slot of a sender in a space, raising its
    /// floor to the highest mark forgotten: when its membership ends in the
    /// receiver's view, or the re-check detaches it (section 3.6). Returns
    /// the keys of the values it held.
    pub fn drop_sender(&mut self, space: &[u8; 32], sender: &DeviceId) -> Vec<SlotKey> {
        let Some(state) = self.spaces.get_mut(space) else {
            return Vec::new();
        };
        let Some(held) = state.senders.get_mut(sender) else {
            return Vec::new();
        };
        if let Some(top) = held.slots.values().map(|slot| slot.mark).max() {
            held.floor = held.floor.max(top);
        }
        state.held -= held.slots.len();
        held.cores.clear();
        let mut dropped: Vec<SlotKey> = held
            .slots
            .drain()
            .filter(|(_, slot)| slot.value.is_some())
            .map(|(key, _)| key)
            .collect();
        dropped.sort_unstable();
        dropped
    }

    /// Forgets a space the receiver no longer follows: its windows, floors
    /// and ephemeral slots. Returns the keys of the values it held there.
    pub fn drop_space(&mut self, space: &[u8; 32]) -> Vec<SlotKey> {
        self.spaces
            .remove(space)
            .map(|state| state.held_values())
            .unwrap_or_default()
    }
}

/// Drops the values whose delivery matches, keeping their marks; with
/// `open_again`, each slot whose value came with a core is open again for
/// that frame, and otherwise keeps no core. Returns their keys, in key
/// order.
fn drop_delivered(
    state: &mut SpaceState,
    open_again: bool,
    matches: impl Fn(&Delivery) -> bool,
) -> Vec<SlotKey> {
    let mut dropped = Vec::new();
    for sender in state.senders.values_mut() {
        for (key, held) in &mut sender.slots {
            if held.delivery.as_ref().is_some_and(&matches) {
                held.value = None;
                held.delivery = None;
                match sender.cores.get_mut(key) {
                    Some(kept) if open_again => kept.state = CoreState::OpenAgain,
                    Some(_) => {
                        sender.cores.remove(key);
                    }
                    None => {}
                }
                dropped.push(key.clone());
            }
        }
    }
    dropped.sort_unstable();
    dropped
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPACE: [u8; 32] = [7; 32];

    fn sender(i: u8) -> DeviceId {
        DeviceId([i; 32])
    }

    fn key(from: u8, name: &str) -> SlotKey {
        SlotKey {
            space: SPACE,
            sender: sender(from),
            name: name.to_owned(),
            stream: None,
        }
    }

    /// Offers a slot value; accepts it if it passes. Returns whether it did.
    fn offer(state: &mut ReplayState, key: SlotKey, epoch: u64, counter: u64, data: &[u8]) -> bool {
        let ok = state.slot_ok(&key, epoch, counter);
        if ok {
            state.accept_slot(key, epoch, counter, data);
        }
        ok
    }

    #[test]
    fn a_sender_holds_at_most_32_and_a_forgotten_value_stays_out() {
        let mut state = ReplayState::new();
        for i in 0..1_000u64 {
            assert!(offer(&mut state, key(1, &format!("n{i}")), 1, i + 1, b"v"));
            assert!(state.held_by(&SPACE, &sender(1)) <= RECEIVER_SLOTS_PER_SENDER);
        }
        assert_eq!(state.held_by(&SPACE, &sender(1)), RECEIVER_SLOTS_PER_SENDER);
        assert_eq!(state.held_in(&SPACE), RECEIVER_SLOTS_PER_SENDER);
        // The newest 32 stay; the floor is the mark of the last forgotten.
        assert_eq!(state.floor(&SPACE, &sender(1)), (1, 968));
        assert!(state.slot(&key(1, "n999")).is_some());
        assert!(state.slot(&key(1, "n967")).is_none());
        // A forgotten value, replayed, is below the floor.
        assert!(!offer(&mut state, key(1, "n0"), 1, 1, b"v"));
        assert!(!offer(&mut state, key(1, "n967"), 1, 968, b"v"));
    }

    #[test]
    fn a_cleared_slot_is_forgotten_before_a_live_one() {
        let mut state = ReplayState::new();
        for i in 0..32u64 {
            assert!(offer(
                &mut state,
                key(1, &format!("n{i:02}")),
                1,
                i + 1,
                b"v"
            ));
        }
        // n10 cleared, then a 33rd name: the cleared n10 goes, not n00.
        assert!(offer(&mut state, key(1, "n10"), 1, 40, b""));
        assert!(offer(&mut state, key(1, "new"), 1, 41, b"v"));
        assert!(state.slot(&key(1, "n10")).is_none());
        assert!(state.slot(&key(1, "n00")).is_some());
        assert_eq!(state.floor(&SPACE, &sender(1)), (1, 40));
        // An older value of n10 never returns.
        assert!(!offer(&mut state, key(1, "n10"), 1, 39, b"old"));
    }

    #[test]
    fn a_space_holds_at_most_2048_and_the_largest_sender_gives_way() {
        let mut state = ReplayState::new();
        let senders = (RECEIVER_SLOTS_PER_SPACE / RECEIVER_SLOTS_PER_SENDER) as u8;
        for s in 1..=senders {
            for i in 0..RECEIVER_SLOTS_PER_SENDER as u64 {
                assert!(offer(
                    &mut state,
                    key(s, &format!("n{i:02}")),
                    1,
                    i + 1,
                    b"v"
                ));
            }
        }
        assert_eq!(state.held_in(&SPACE), RECEIVER_SLOTS_PER_SPACE);
        // Many new senders, each with a few names: the space stays bounded.
        for s in senders + 1..=senders + 100 {
            for i in 0..4u64 {
                assert!(offer(&mut state, key(s, &format!("m{i}")), 1, i + 1, b"v"));
                assert!(state.held_in(&SPACE) <= RECEIVER_SLOTS_PER_SPACE);
            }
        }
        assert_eq!(state.held_in(&SPACE), RECEIVER_SLOTS_PER_SPACE);
        // The first new sender's first value forgot sender 1's lowest.
        assert!(state.slot(&key(1, "n00")).is_none());
        assert!(!offer(&mut state, key(1, "n00"), 1, 1, b"v"));
        let total: usize = (1..=senders + 100)
            .map(|s| state.held_by(&SPACE, &sender(s)))
            .sum();
        assert_eq!(total, state.held_in(&SPACE));
    }

    #[test]
    fn a_new_epoch_forgets_the_older_runs_slots() {
        let mut state = ReplayState::new();
        assert!(offer(&mut state, key(1, "a"), 1, 5, b"x"));
        assert!(offer(&mut state, key(1, "b"), 1, 6, b"y"));
        assert!(offer(&mut state, key(2, "a"), 1, 1, b"z"));
        // An ephemeral message of sender 1's next run.
        assert!(state.message_ok(&SPACE, &sender(1), 2, 1));
        state.accept_message(&SPACE, &sender(1), 2, 1);
        assert_eq!(state.held_by(&SPACE, &sender(1)), 0);
        assert_eq!(state.held_by(&SPACE, &sender(2)), 1);
        assert_eq!(state.held_in(&SPACE), 1);
        assert_eq!(state.floor(&SPACE, &sender(1)), (2, 0));
        // An older run's value is below the floor; the new run's is not.
        assert!(!offer(&mut state, key(1, "c"), 1, 99, b"old"));
        assert!(offer(&mut state, key(1, "a"), 2, 2, b"new"));
    }

    #[test]
    fn an_ended_sender_is_forgotten_and_its_values_stay_out() {
        let mut state = ReplayState::new();
        assert!(offer(&mut state, key(1, "a"), 1, 5, b"x"));
        assert!(offer(&mut state, key(1, "b"), 1, 9, b""));
        assert!(offer(&mut state, key(2, "a"), 1, 1, b"z"));
        state.drop_sender(&SPACE, &sender(1));
        assert_eq!(state.held_by(&SPACE, &sender(1)), 0);
        assert_eq!(state.held_in(&SPACE), 1);
        assert_eq!(state.floor(&SPACE, &sender(1)), (1, 9));
        assert!(!offer(&mut state, key(1, "a"), 1, 5, b"x"));
        state.drop_space(&SPACE);
        assert_eq!(state.held_in(&SPACE), 0);
        assert_eq!(state.values().count(), 0);
    }

    #[test]
    fn a_gone_or_a_close_drops_what_that_connection_delivered() {
        let mut state = ReplayState::new();
        let origin = [9; ORIGIN_BYTES];
        for (from, connection, via) in [
            (1, 1, Some(origin)),
            (2, 1, Some([8; ORIGIN_BYTES])),
            (3, 2, None),
        ] {
            assert!(offer(&mut state, key(from, "a"), 1, 1, b"v"));
            state.set_delivery(
                &key(from, "a"),
                Delivery {
                    connection,
                    origin: via,
                },
            );
        }
        assert_eq!(state.drop_gone(&SPACE, 1, origin), vec![key(1, "a")]);
        assert_eq!(state.slot(&key(1, "a")).unwrap().value, None);
        assert_eq!(state.slot(&key(1, "a")).unwrap().mark, (1, 1));
        assert!(state.slot(&key(2, "a")).unwrap().value.is_some());
        assert_eq!(state.drop_connection(2), vec![key(3, "a")]);
        assert_eq!(state.slot(&key(3, "a")).unwrap().value, None);
        assert_eq!(state.values().count(), 1);
        // A dropped value is not offered again below its mark.
        assert!(!offer(&mut state, key(1, "a"), 1, 1, b"v"));
    }

    const CORE: &[u8] = b"the core of v at (1, 5)";

    /// Offers a slot frame with its core, as a receiver's step 15 does:
    /// accepted if newer, or if the slot is open again for it. Returns
    /// whether it was.
    fn offer_core(
        state: &mut ReplayState,
        key: SlotKey,
        (epoch, counter): (u64, u64),
        data: &[u8],
        core: &[u8],
    ) -> bool {
        let ok =
            state.slot_ok(&key, epoch, counter) || state.slot_again(&key, epoch, counter, core);
        if ok {
            state.accept_slot_core(key, epoch, counter, data, core);
        }
        ok
    }

    /// Sender 1's `a` held at (1, 5) with [`CORE`], delivered on connection
    /// 1 through origin 9, and connection 1 then closed.
    fn dropped_with_its_connection() -> ReplayState {
        let mut state = ReplayState::new();
        assert!(offer_core(&mut state, key(1, "a"), (1, 5), b"v", CORE));
        let via = Delivery {
            connection: 1,
            origin: Some([9; ORIGIN_BYTES]),
        };
        state.set_delivery(&key(1, "a"), via);
        assert_eq!(state.drop_connection(1), vec![key(1, "a")]);
        assert_eq!(state.slot(&key(1, "a")).unwrap().value, None);
        state
    }

    #[test]
    fn after_a_close_the_same_frame_is_held_again() {
        let mut state = dropped_with_its_connection();
        assert!(state.slot_again(&key(1, "a"), 1, 5, CORE));
        assert!(offer_core(&mut state, key(1, "a"), (1, 5), b"v", CORE));
        assert_eq!(
            state.slot(&key(1, "a")).unwrap().value.as_deref(),
            Some(&b"v"[..])
        );
        assert_eq!(state.slot(&key(1, "a")).unwrap().mark, (1, 5));
        assert!(state.taken_again(&key(1, "a")));
        // Held, it is refused like any value at its own mark.
        assert!(!offer_core(&mut state, key(1, "a"), (1, 5), b"v", CORE));
        // A second close leaves it open again, and it is held again.
        state.set_delivery(
            &key(1, "a"),
            Delivery {
                connection: 2,
                origin: None,
            },
        );
        assert_eq!(state.drop_connection(2), vec![key(1, "a")]);
        assert!(offer_core(&mut state, key(1, "a"), (1, 5), b"v", CORE));
        // A newer frame is first accepted, not taken again.
        assert!(offer_core(
            &mut state,
            key(1, "a"),
            (1, 6),
            b"w",
            b"core of w"
        ));
        assert!(!state.taken_again(&key(1, "a")));
    }

    #[test]
    fn after_a_close_a_lower_mark_or_another_core_is_refused() {
        let mut state = dropped_with_its_connection();
        assert!(!offer_core(&mut state, key(1, "a"), (1, 4), b"v", CORE));
        assert!(!offer_core(
            &mut state,
            key(1, "a"),
            (1, 5),
            b"x",
            b"another core"
        ));
        // A refused frame changes nothing: the same frame still comes back.
        assert!(offer_core(&mut state, key(1, "a"), (1, 5), b"v", CORE));
    }

    #[test]
    fn the_rule_as_it_stood_refuses_the_same_frame_after_a_close() {
        // The rule of the published versions is `slot_ok` alone: a frame at
        // the kept mark is refused after a close, as before.
        let mut state = dropped_with_its_connection();
        assert!(!state.slot_ok(&key(1, "a"), 1, 5));
        assert!(state.slot_ok(&key(1, "a"), 1, 6));
        // And a value accepted without its core is never open again.
        let mut plain = ReplayState::new();
        assert!(offer(&mut plain, key(1, "a"), 1, 5, b"v"));
        plain.set_delivery(
            &key(1, "a"),
            Delivery {
                connection: 1,
                origin: None,
            },
        );
        plain.drop_connection(1);
        assert!(!plain.slot_again(&key(1, "a"), 1, 5, CORE));
        state = plain;
        assert!(!offer_core(&mut state, key(1, "a"), (1, 5), b"v", CORE));
    }

    #[test]
    fn a_newer_value_after_a_close_is_accepted_and_the_old_frame_is_not() {
        let mut state = dropped_with_its_connection();
        assert!(offer_core(
            &mut state,
            key(1, "a"),
            (1, 6),
            b"w",
            b"core of w"
        ));
        assert!(!offer_core(&mut state, key(1, "a"), (1, 5), b"v", CORE));
    }

    #[test]
    fn a_cleared_value_does_not_come_back() {
        // Cleared before the close: nothing goes with the connection, and
        // neither the clear nor the value returns.
        let mut state = ReplayState::new();
        assert!(offer_core(&mut state, key(1, "a"), (1, 5), b"v", CORE));
        state.set_delivery(
            &key(1, "a"),
            Delivery {
                connection: 1,
                origin: None,
            },
        );
        assert!(offer_core(
            &mut state,
            key(1, "a"),
            (1, 6),
            b"",
            b"core of the clear"
        ));
        assert_eq!(state.drop_connection(1), vec![]);
        assert!(!offer_core(
            &mut state,
            key(1, "a"),
            (1, 6),
            b"",
            b"core of the clear"
        ));
        assert!(!offer_core(&mut state, key(1, "a"), (1, 5), b"v", CORE));
        // Cleared after the close.
        let mut state = dropped_with_its_connection();
        assert!(offer_core(
            &mut state,
            key(1, "a"),
            (1, 6),
            b"",
            b"core of the clear"
        ));
        assert!(!offer_core(&mut state, key(1, "a"), (1, 5), b"v", CORE));
    }

    #[test]
    fn a_value_that_went_with_a_gone_does_not_come_back() {
        let mut state = ReplayState::new();
        let origin = [9; ORIGIN_BYTES];
        assert!(offer_core(&mut state, key(1, "a"), (1, 5), b"v", CORE));
        state.set_delivery(
            &key(1, "a"),
            Delivery {
                connection: 1,
                origin: Some(origin),
            },
        );
        assert_eq!(state.drop_gone(&SPACE, 1, origin), vec![key(1, "a")]);
        assert!(!offer_core(&mut state, key(1, "a"), (1, 5), b"v", CORE));
        // Nor one dropped without naming why.
        let mut state = ReplayState::new();
        assert!(offer_core(&mut state, key(1, "a"), (1, 5), b"v", CORE));
        assert!(state.drop_value(&key(1, "a")));
        assert!(!offer_core(&mut state, key(1, "a"), (1, 5), b"v", CORE));
    }

    #[test]
    fn a_leave_after_a_close_ends_it_whatever_its_mark() {
        for leave in [7, 4] {
            let mut state = dropped_with_its_connection();
            assert!(state.message_ok(&SPACE, &sender(1), 1, leave));
            state.accept_message(&SPACE, &sender(1), 1, leave);
            state.clear_sender(&SPACE, &sender(1), 1, leave);
            assert!(
                !offer_core(&mut state, key(1, "a"), (1, 5), b"v", CORE),
                "a leave at (1, {leave})"
            );
        }
    }

    #[test]
    fn a_forgotten_slot_does_not_come_back() {
        // A new epoch.
        let mut state = dropped_with_its_connection();
        state.accept_message(&SPACE, &sender(1), 2, 1);
        assert!(!offer_core(&mut state, key(1, "a"), (1, 5), b"v", CORE));
        // An ended membership.
        let mut state = dropped_with_its_connection();
        state.drop_sender(&SPACE, &sender(1));
        assert!(!offer_core(&mut state, key(1, "a"), (1, 5), b"v", CORE));
        // The bounds: a dropped slot has no value, and goes first.
        let mut state = dropped_with_its_connection();
        for i in 0..RECEIVER_SLOTS_PER_SENDER as u64 {
            let name = format!("f{i:02}");
            assert!(offer_core(
                &mut state,
                key(1, &name),
                (1, 10 + i),
                b"f",
                name.as_bytes()
            ));
        }
        assert!(state.slot(&key(1, "a")).is_none());
        assert_eq!(state.floor(&SPACE, &sender(1)), (1, 5));
        assert!(!offer_core(&mut state, key(1, "a"), (1, 5), b"v", CORE));
        // A space no longer followed.
        let mut state = dropped_with_its_connection();
        state.drop_space(&SPACE);
        assert!(!state.slot_again(&key(1, "a"), 1, 5, CORE));
    }

    #[test]
    fn only_the_close_of_the_connection_that_delivered_a_value_opens_its_slot() {
        let mut state = ReplayState::new();
        assert!(offer_core(&mut state, key(1, "a"), (1, 5), b"v", CORE));
        // No connection is named yet: no close lets the value go.
        assert_eq!(state.drop_connection(1), vec![]);
        state.set_delivery(
            &key(1, "a"),
            Delivery {
                connection: 1,
                origin: None,
            },
        );
        // A connection that delivered nothing closes: the value stays, and
        // its own frame is a replay.
        assert_eq!(state.drop_connection(2), vec![]);
        assert!(state.slot(&key(1, "a")).unwrap().value.is_some());
        assert!(!state.slot_again(&key(1, "a"), 1, 5, CORE));
        assert!(!offer_core(&mut state, key(1, "a"), (1, 5), b"v", CORE));
        // Its own closes: the slot is open again, and stays so when that
        // number or another closes once more.
        assert_eq!(state.drop_connection(1), vec![key(1, "a")]);
        assert_eq!(state.drop_connection(1), vec![]);
        assert_eq!(state.drop_connection(2), vec![]);
        assert!(state.slot_again(&key(1, "a"), 1, 5, CORE));
        // Held again, the value is delivered by the connection named next,
        // not by the one that closed.
        assert!(offer_core(&mut state, key(1, "a"), (1, 5), b"v", CORE));
        assert_eq!(state.slot(&key(1, "a")).unwrap().delivery, None);
        assert_eq!(state.drop_connection(1), vec![]);
        assert!(state.taken_again(&key(1, "a")));
    }

    #[test]
    fn a_slot_is_open_again_for_its_own_frame_only() {
        let mut state = dropped_with_its_connection();
        // Another name, stream, sender or space, at the same mark with the
        // same core.
        let mut stream = key(1, "a");
        stream.stream = Some([1; 16]);
        let mut space = key(1, "a");
        space.space = [8; 32];
        for other in [key(1, "b"), stream, key(2, "a"), space] {
            assert!(!state.slot_again(&other, 1, 5, CORE), "{other:?}");
        }
        // The same core at a higher mark is not that frame.
        assert!(!state.slot_again(&key(1, "a"), 1, 6, CORE));
        assert!(!state.slot_again(&key(1, "a"), 2, 5, CORE));
        // A newer value, then its close: the slot is open again for the
        // newer frame, and the older one stays out.
        assert!(offer_core(
            &mut state,
            key(1, "a"),
            (1, 6),
            b"w",
            b"core of w"
        ));
        state.set_delivery(
            &key(1, "a"),
            Delivery {
                connection: 2,
                origin: None,
            },
        );
        assert_eq!(state.drop_connection(2), vec![key(1, "a")]);
        assert!(!offer_core(&mut state, key(1, "a"), (1, 5), b"v", CORE));
        assert!(!offer_core(&mut state, key(1, "a"), (1, 6), b"w", CORE));
        assert!(offer_core(
            &mut state,
            key(1, "a"),
            (1, 6),
            b"w",
            b"core of w"
        ));
        assert!(state.taken_again(&key(1, "a")));
    }

    #[test]
    fn a_leave_ends_only_what_is_open_again_when_it_comes() {
        let via = |connection| Delivery {
            connection,
            origin: None,
        };
        // The sender leaves and sets a value again: after a close the newer
        // frame comes back, and the one the leave cleared does not.
        let mut state = ReplayState::new();
        assert!(offer_core(&mut state, key(1, "a"), (1, 5), b"v", CORE));
        state.accept_message(&SPACE, &sender(1), 1, 6);
        assert_eq!(
            state.clear_sender(&SPACE, &sender(1), 1, 6),
            vec![key(1, "a")]
        );
        assert!(offer_core(
            &mut state,
            key(1, "a"),
            (1, 7),
            b"w",
            b"core of w"
        ));
        state.set_delivery(&key(1, "a"), via(1));
        assert_eq!(state.drop_connection(1), vec![key(1, "a")]);
        assert!(!offer_core(&mut state, key(1, "a"), (1, 5), b"v", CORE));
        assert!(offer_core(
            &mut state,
            key(1, "a"),
            (1, 7),
            b"w",
            b"core of w"
        ));
        // A leave older than a value held, arriving late, clears nothing
        // and ends nothing: the slot was not open again. A later close
        // opens it.
        state.set_delivery(&key(1, "a"), via(2));
        assert!(state.message_ok(&SPACE, &sender(1), 1, 4));
        state.accept_message(&SPACE, &sender(1), 1, 4);
        assert_eq!(state.clear_sender(&SPACE, &sender(1), 1, 4), vec![]);
        assert!(state.slot(&key(1, "a")).unwrap().value.is_some());
        assert_eq!(state.drop_connection(2), vec![key(1, "a")]);
        assert!(offer_core(
            &mut state,
            key(1, "a"),
            (1, 7),
            b"w",
            b"core of w"
        ));
    }

    /// Every core kept is of a slot held, and a slot is open again exactly
    /// where its core is kept and it holds no value.
    fn cores_follow_slots(state: &ReplayState) {
        for space in state.spaces.values() {
            for held in space.senders.values() {
                assert!(held.slots.len() <= RECEIVER_SLOTS_PER_SENDER);
                assert!(held.cores.len() <= held.slots.len());
                for (key, kept) in &held.cores {
                    let slot = held.slots.get(key).expect("a core of a slot held");
                    assert_eq!(slot.value.is_none(), kept.state == CoreState::OpenAgain);
                }
            }
        }
    }

    #[test]
    fn the_cores_kept_stay_within_the_slots_held() {
        // Three senders over 40 names each, with values, clears, closes,
        // a `Gone`, leaves, an ended membership and new epochs, in an
        // order drawn from a fixed seed.
        let mut state = ReplayState::new();
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut draw = |below: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % below
        };
        let mut epoch = [1u64; 3];
        let mut counter = [0u64; 3];
        let origin = [9; ORIGIN_BYTES];
        for step in 0..4_000u64 {
            let from = draw(3) as usize;
            let name = format!("n{:02}", draw(40));
            let slot = key(from as u8 + 1, &name);
            counter[from] += 1;
            let mark = (epoch[from], counter[from]);
            match draw(16) {
                0 => {
                    assert!(offer_core(&mut state, slot, mark, b"", b"a clear"));
                }
                1 => {
                    state.drop_connection(draw(4));
                }
                2 => {
                    state.drop_gone(&SPACE, draw(4), origin);
                }
                3 => {
                    state.accept_message(&SPACE, &slot.sender, mark.0, mark.1);
                    state.clear_sender(&SPACE, &slot.sender, mark.0, mark.1);
                }
                4 if step % 97 == 0 => {
                    state.drop_sender(&SPACE, &slot.sender);
                }
                5 if step % 89 == 0 => {
                    epoch[from] += 1;
                    counter[from] = 1;
                    state.accept_message(&SPACE, &slot.sender, epoch[from], 1);
                }
                6 => {
                    state.drop_value(&slot);
                }
                _ => {
                    let core = format!("{name} at {mark:?}");
                    if offer_core(&mut state, slot.clone(), mark, b"v", core.as_bytes()) {
                        state.set_delivery(
                            &slot,
                            Delivery {
                                connection: draw(4),
                                origin: Some(origin),
                            },
                        );
                    }
                }
            }
            cores_follow_slots(&state);
        }
        assert!(state.held_in(&SPACE) <= 3 * RECEIVER_SLOTS_PER_SENDER);
    }

    /// Holds `name` of `from` with a value, delivered on `connection`, with
    /// `origin` if any.
    fn delivered(
        state: &mut ReplayState,
        from: u8,
        name: &str,
        counter: u64,
        connection: u64,
        origin: Option<[u8; ORIGIN_BYTES]>,
    ) {
        assert!(offer(state, key(from, name), 1, counter, b"v"));
        state.set_delivery(&key(from, name), Delivery { connection, origin });
    }

    #[test]
    fn a_gone_returns_exactly_the_keys_it_dropped() {
        let mut state = ReplayState::new();
        let origin = [9; ORIGIN_BYTES];
        delivered(&mut state, 1, "b", 1, 1, Some(origin));
        delivered(&mut state, 1, "a", 2, 1, Some(origin));
        // Another origin on the same connection, the same origin on
        // another, and a value of the same origin already cleared.
        delivered(&mut state, 2, "a", 1, 1, Some([8; ORIGIN_BYTES]));
        delivered(&mut state, 3, "a", 1, 2, Some(origin));
        delivered(&mut state, 4, "a", 1, 1, Some(origin));
        assert!(offer(&mut state, key(4, "a"), 1, 2, b""));
        // In key order, whatever the order of arrival.
        assert_eq!(
            state.drop_gone(&SPACE, 1, origin),
            vec![key(1, "a"), key(1, "b")]
        );
        assert_eq!(state.drop_gone(&SPACE, 1, origin), vec![]);
        assert_eq!(state.drop_gone(&[1; 32], 1, origin), vec![]);
        assert_eq!(state.values().count(), 2);
    }

    #[test]
    fn a_close_returns_exactly_the_keys_it_dropped_in_every_space() {
        let mut state = ReplayState::new();
        delivered(&mut state, 1, "a", 1, 1, None);
        delivered(&mut state, 2, "a", 1, 1, Some([8; ORIGIN_BYTES]));
        delivered(&mut state, 3, "a", 1, 2, None);
        let other = SlotKey {
            space: [1; 32],
            ..key(1, "a")
        };
        assert!(offer(&mut state, other.clone(), 1, 1, b"v"));
        state.set_delivery(
            &other,
            Delivery {
                connection: 1,
                origin: None,
            },
        );
        // A value held with no delivery named does not go with a
        // connection.
        assert!(offer(&mut state, key(5, "a"), 1, 1, b"v"));
        let mut expected = vec![key(1, "a"), key(2, "a"), other];
        expected.sort();
        assert_eq!(state.drop_connection(1), expected);
        assert_eq!(state.drop_connection(1), vec![]);
        assert_eq!(state.drop_connection(2), vec![key(3, "a")]);
        assert_eq!(state.values().count(), 1);
    }

    #[test]
    fn a_sender_and_a_space_dropped_return_the_values_they_held() {
        let mut state = ReplayState::new();
        assert!(offer(&mut state, key(1, "b"), 1, 1, b"x"));
        assert!(offer(&mut state, key(1, "a"), 1, 2, b"y"));
        assert!(offer(&mut state, key(1, "c"), 1, 3, b""));
        assert!(offer(&mut state, key(2, "a"), 1, 1, b"z"));
        // The cleared slot is forgotten too, but held no value.
        assert_eq!(
            state.drop_sender(&SPACE, &sender(1)),
            vec![key(1, "a"), key(1, "b")]
        );
        assert_eq!(state.held_by(&SPACE, &sender(1)), 0);
        assert_eq!(state.drop_sender(&SPACE, &sender(1)), vec![]);
        assert_eq!(state.drop_sender(&SPACE, &sender(9)), vec![]);
        assert!(offer(&mut state, key(3, "a"), 1, 1, b""));
        assert_eq!(state.drop_space(&SPACE), vec![key(2, "a")]);
        assert_eq!(state.drop_space(&SPACE), vec![]);
    }

    #[test]
    fn a_leave_returns_the_values_it_cleared() {
        let mut state = ReplayState::new();
        assert!(offer(&mut state, key(1, "a"), 1, 5, b"x"));
        assert!(offer(&mut state, key(1, "b"), 1, 9, b"y"));
        assert!(offer(&mut state, key(1, "c"), 1, 2, b""));
        assert!(offer(&mut state, key(2, "a"), 1, 1, b"z"));
        // b is newer than the leave and stays; c held no value.
        assert_eq!(
            state.clear_sender(&SPACE, &sender(1), 1, 7),
            vec![key(1, "a")]
        );
        assert_eq!(state.clear_sender(&SPACE, &sender(1), 1, 8), vec![]);
        assert_eq!(state.clear_sender(&SPACE, &sender(3), 1, 8), vec![]);
        assert!(state.slot(&key(1, "b")).unwrap().value.is_some());
    }

    #[test]
    fn a_value_drops_only_what_it_lets_go() {
        let mut state = ReplayState::new();
        // A new value in place of the last lets nothing go; empty data
        // lets the slot's own go, once.
        assert_eq!(state.accept_slot(key(1, "a"), 1, 1, b"x"), vec![]);
        assert_eq!(state.accept_slot(key(1, "a"), 1, 2, b"y"), vec![]);
        assert_eq!(state.accept_slot(key(1, "a"), 1, 3, b""), vec![key(1, "a")]);
        assert_eq!(state.accept_slot(key(1, "a"), 1, 4, b""), vec![]);
        assert!(!state.drop_value(&key(1, "a")));
        assert_eq!(state.accept_slot(key(1, "a"), 1, 5, b"x"), vec![]);
        assert!(state.drop_value(&key(1, "a")));
        assert!(!state.drop_value(&key(1, "a")));
    }

    #[test]
    fn the_bounds_return_a_forgotten_value_and_not_a_cleared_one() {
        let mut state = ReplayState::new();
        for i in 0..RECEIVER_SLOTS_PER_SENDER as u64 {
            assert_eq!(
                state.accept_slot(key(1, &format!("n{i:02}")), 1, i + 1, b"v"),
                vec![]
            );
        }
        // The 33rd forgets the lowest, n00, which held a value.
        assert_eq!(
            state.accept_slot(key(1, "new"), 1, 40, b"v"),
            vec![key(1, "n00")]
        );
        // With n05 cleared, the 34th forgets it, and no value goes.
        assert_eq!(
            state.accept_slot(key(1, "n05"), 1, 41, b""),
            vec![key(1, "n05")]
        );
        assert_eq!(state.accept_slot(key(1, "other"), 1, 42, b"v"), vec![]);
        assert!(state.slot(&key(1, "n05")).is_none());
        assert!(state.slot(&key(1, "n01")).is_some());
    }

    #[test]
    fn a_new_run_returns_the_older_runs_values() {
        let mut state = ReplayState::new();
        assert!(offer(&mut state, key(1, "b"), 1, 5, b"x"));
        assert!(offer(&mut state, key(1, "a"), 1, 6, b"y"));
        assert!(offer(&mut state, key(1, "c"), 1, 7, b""));
        assert!(offer(&mut state, key(2, "a"), 1, 1, b"z"));
        assert_eq!(state.accept_message(&SPACE, &sender(1), 1, 8), vec![]);
        assert_eq!(
            state.accept_message(&SPACE, &sender(1), 2, 1),
            vec![key(1, "a"), key(1, "b")]
        );
        assert!(offer(&mut state, key(2, "b"), 1, 2, b"z"));
        // A slot value of a new run forgets the older run's values, its own
        // slot's among them.
        assert_eq!(
            state.accept_slot(key(2, "a"), 2, 1, b"w"),
            vec![key(2, "a"), key(2, "b")]
        );
        assert_eq!(state.values().count(), 1);
    }

    #[test]
    fn values_are_read_by_name_and_stream() {
        let mut state = ReplayState::new();
        let scoped = |from: u8, name: &str| SlotKey {
            stream: Some([3; 16]),
            ..key(from, name)
        };
        assert!(offer(&mut state, key(1, "cursor"), 1, 1, b"1"));
        assert!(offer(&mut state, scoped(1, "cursor"), 1, 2, b"1s"));
        assert!(offer(&mut state, key(2, "cursor"), 1, 1, b"2"));
        assert!(offer(&mut state, key(3, "cursor"), 1, 1, b""));
        assert!(offer(&mut state, key(3, "typing"), 1, 2, b"3"));
        let read = |state: &ReplayState, name: &str, stream| {
            let mut values: Vec<(DeviceId, Vec<u8>)> = state
                .values_named(&SPACE, name, stream)
                .map(|(sender, data)| (*sender, data.to_vec()))
                .collect();
            values.sort();
            values
        };
        assert_eq!(
            read(&state, "cursor", None),
            vec![(sender(1), b"1".to_vec()), (sender(2), b"2".to_vec())]
        );
        assert_eq!(
            read(&state, "cursor", Some([3; 16])),
            vec![(sender(1), b"1s".to_vec())]
        );
        assert_eq!(
            read(&state, "typing", None),
            vec![(sender(3), b"3".to_vec())]
        );
        assert_eq!(read(&state, "none", None), vec![]);
        let mut holders: Vec<DeviceId> = state.holders().map(|(_, s)| *s).collect();
        holders.sort();
        assert_eq!(holders, vec![sender(1), sender(2), sender(3)]);
        state.drop_sender(&SPACE, &sender(2));
        assert_eq!(state.holders().count(), 2);
    }
}
