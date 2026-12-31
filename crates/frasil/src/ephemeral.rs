//! The ephemeral channel at a device (ext-ephemeral.md), behind the
//! `ephemeral` feature.
//!
//! - **Sending.** A frame is signed by the device's Ed25519 key, carrying
//!   its `ed || kc`, whose device ID names the sender, and sealed
//!   under `ek(S)` of its current content state, numbered by the run's
//!   epoch and a counter per space. The epoch is kept in the `epoch` table:
//!   the next start uses the stored epoch plus one, and a start after a
//!   restore, or with no record, jumps by 2^32 and a random offset, so that
//!   no counter is reused (ext-ephemeral.md, "Epoch, counter and replay").
//!   The device keeps its live ephemeral slots per space.
//! - **Receiving** runs the receiver's checks in order against the current
//!   view: the space followed, the state held, the seal, the signature,
//!   membership, targets, freshness and replay. What is accepted goes to
//!   the application ([`Engine::subscribe_ephemeral`]).
//! - **Connections** carry each frame in an `Ephemeral` message, lossy, on
//!   every admitted member attach of its space; a targeted ephemeral
//!   message goes only on those whose device is a target, and on the
//!   connection to an always-on peer, which relays.
//! - **Held values.** The ephemeral slot values the device holds of other
//!   senders are read by name and stream ([`Engine::ephemeral_values`]).
//!   Each change to them, a value set or let go, is announced with the
//!   slots it touched and what caused it ([`Engine::subscribe_held`]): an
//!   accepted or refused frame, a closed connection, a relaying peer's
//!   `Gone`, a roster change that ends the sender's membership, or a space
//!   no longer followed. A roster change drops the values of every sender
//!   whose membership it ends in this device's view at once, with no
//!   further frame of that sender (ext-ephemeral.md, 3.6 "Membership
//!   against the current view").
//! - **Paths.** The device keeps, while they stay open, the connections
//!   that delivered a space's frames through a relaying peer, and those
//!   that delivered a sender's own frames there: what may still carry a
//!   sender's frames once one connection is lost.

use crate::at_rest::Batch;
use crate::device::{Engine, State};
use crate::error::{Error, Result};
use frasil_crypto::device::DeviceId;
use frasil_ephemeral::counters::Counters;
use frasil_ephemeral::inner::{Inner, Kind};
use frasil_ephemeral::limits::ORIGIN_BYTES;
use frasil_ephemeral::limits::RECEIVER_NONCE_BYTES;
use frasil_ephemeral::membership::Membership;
use frasil_ephemeral::receive::{AdapterCheck, CheckContext, Delivered, SpaceKind, View};
use frasil_ephemeral::replay::{Delivery, ReplayState, SlotKey};
use frasil_ephemeral::sending::LiveSlots;
use frasil_events::EventId;
use frasil_store::{Continuity, Table, TableValue};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::broadcast;
use zeroize::Zeroizing;

/// The next number of a connection that delivers ephemeral frames.
static CONNECTIONS: AtomicU64 = AtomicU64::new(1);

/// A number for a connection that delivers ephemeral frames to this
/// process, unique while it runs: what a held ephemeral slot value names as
/// the connection that delivered it (ext-ephemeral.md, "Relaying").
#[cfg_attr(
    not(any(feature = "server", feature = "iroh", feature = "server-socket")),
    allow(dead_code)
)]
pub(crate) fn ephemeral_connection() -> u64 {
    CONNECTIONS.fetch_add(1, Ordering::Relaxed)
}

/// An outer frame this device sends, for its connections: its space and,
/// for a targeted ephemeral message, its targets, which the outer frame
/// does not show. A targeted ephemeral message goes only on connections
/// whose device is a target or that relay (ext-ephemeral.md, 3.1
/// Sending).
#[derive(Debug, Clone)]
#[cfg_attr(not(feature = "iroh"), allow(dead_code))]
pub(crate) struct OutgoingFrame {
    /// The space.
    pub(crate) space: EventId,
    /// The outer frame.
    pub(crate) frame: Vec<u8>,
    /// The targets of a targeted ephemeral message.
    pub(crate) targets: Option<Vec<DeviceId>>,
}

/// What the application receives of an accepted frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EphemeralReceived {
    /// The space.
    pub space: EventId,
    /// The sender's device ID.
    pub sender: DeviceId,
    /// The frame's name.
    pub name: String,
    /// The document it narrows to, if any.
    pub stream: Option<[u8; 16]>,
    /// Its data; empty clears an ephemeral slot.
    pub data: Vec<u8>,
    /// Whether it is an ephemeral slot value rather than a message. A
    /// slot value taken again after a close (ext-ephemeral.md, 3.2 "Open
    /// again after a close") is received again, as the same frame; an
    /// ephemeral message is never received twice.
    pub slot: bool,
    /// Whether it was a `frasil/leave`.
    pub leave: bool,
}

/// An ephemeral slot of another sender in a space: its sender, name and
/// stream.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EphemeralSlot {
    /// The sender's device ID.
    pub sender: DeviceId,
    /// The name.
    pub name: String,
    /// The stream it narrows to, if any.
    pub stream: Option<[u8; 16]>,
}

impl From<SlotKey> for EphemeralSlot {
    fn from(key: SlotKey) -> Self {
        Self {
            sender: key.sender,
            name: key.name,
            stream: key.stream,
        }
    }
}

/// One sender's value of an ephemeral slot, as this device holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EphemeralValue {
    /// The sender's device ID.
    pub sender: DeviceId,
    /// The value: never empty, since empty data clears a slot.
    pub data: Vec<u8>,
}

/// The values held under one name and stream of a space, with the number
/// of the last change to the held values that they reflect.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct EphemeralValues {
    /// The [`EphemeralChange::seq`] of the last change made before the
    /// read, 0 before any: a change with a higher one came after it.
    pub seq: u64,
    /// One per sender, in device ID order.
    pub values: Vec<EphemeralValue>,
}

/// What changed the ephemeral slot values this device holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ChangeCause {
    /// A frame, accepted or refused: a value set, cleared by empty data or
    /// a `frasil/leave`, forgotten under a sender's newer run or for room,
    /// or a sender's values dropped when its frame shows its membership
    /// ended.
    Frame,
    /// The connection that delivered the values closed.
    Closed,
    /// A relaying peer's `Gone` named the origin they came with.
    Gone,
    /// A refresh of this device's view put the sender out of the space: a
    /// roster change ended its membership, or its chain forked.
    Roster,
    /// The device no longer follows the space.
    Forgotten,
}

/// A change to the ephemeral slot values this device holds of a space.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct EphemeralChange {
    /// The space.
    pub space: EventId,
    /// The change's number at this device while it runs: one more than the
    /// last change's, in every space, from 1.
    pub seq: u64,
    /// What caused it.
    pub cause: ChangeCause,
    /// The slots whose value is new, in key order.
    pub set: Vec<EphemeralSlot>,
    /// Of `set`, the slots whose value was taken again: the same frame
    /// this device held before the connection that delivered it closed,
    /// delivered again, as a peer sends what it holds to a connection that
    /// joins (ext-ephemeral.md, 3.2 "Open again after a close"). Such a
    /// value is as old as its frame: a reader that ages values ages it from
    /// when it first heard that frame, not from now. In key order.
    pub retaken: Vec<EphemeralSlot>,
    /// The slots whose value this device no longer holds, in key order.
    pub dropped: Vec<EphemeralSlot>,
}

/// The device's ephemeral state while it runs.
pub(crate) struct EphemeralState {
    counters: Counters,
    replay: ReplayState,
    slots: BTreeMap<EventId, LiveSlots>,
    outgoing: broadcast::Sender<OutgoingFrame>,
    received: broadcast::Sender<EphemeralReceived>,
    /// This device's receiver nonces of this run, its last 4 per space
    /// (ext-ephemeral.md, "Freshness across restarts").
    nonces: BTreeMap<EventId, std::collections::VecDeque<[u8; RECEIVER_NONCE_BYTES]>>,
    /// Each sender's latest receiver nonce, from its `frasil/nonce` slot.
    their_nonces: BTreeMap<(EventId, DeviceId), [u8; RECEIVER_NONCE_BYTES]>,
    /// The key reference this device's live slots were last sealed under,
    /// by space: they are published again once the state changes.
    slots_sealed_under: BTreeMap<EventId, Vec<u8>>,
    /// Changes to the held values.
    changes: broadcast::Sender<EphemeralChange>,
    /// The last change's number.
    seq: u64,
    /// The open connections that have delivered a frame of each space
    /// through a relaying peer, accepted or refused: paths that may carry
    /// any sender's frames there.
    relays: BTreeMap<EventId, std::collections::BTreeSet<u64>>,
    /// The open connections that have delivered a sender's frame of a
    /// space with no relaying peer, accepted: paths straight to it.
    direct: BTreeMap<(EventId, DeviceId), std::collections::BTreeSet<u64>>,
}

/// The open paths that may carry a sender's ephemeral frames of a space
/// to this device.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct EphemeralPaths {
    /// Connections that delivered frames of the space through a relaying
    /// peer.
    pub(crate) relays: usize,
    /// Connections that delivered the sender's own frames of the space.
    pub(crate) direct: usize,
}

impl EphemeralState {
    /// A space this device no longer follows: its replay state and the
    /// receiver nonces its senders published go (ext-ephemeral.md, "Epoch,
    /// counter and replay").
    pub(crate) fn forget_space(&mut self, space: &EventId) {
        let dropped = self.replay.drop_space(&space.0);
        self.note(*space, ChangeCause::Forgotten, Vec::new(), dropped);
        self.their_nonces.retain(|(of, _), _| of != space);
        self.relays.remove(space);
        self.direct.retain(|(of, _), _| of != space);
    }

    /// Announces a change to the values held of a space, if any.
    fn note(
        &mut self,
        space: EventId,
        cause: ChangeCause,
        set: Vec<SlotKey>,
        dropped: Vec<SlotKey>,
    ) {
        self.note_with(space, cause, set, Vec::new(), dropped);
    }

    /// [`note`](Self::note), with the values of `set` that were taken
    /// again after a close.
    fn note_with(
        &mut self,
        space: EventId,
        cause: ChangeCause,
        set: Vec<SlotKey>,
        retaken: Vec<SlotKey>,
        dropped: Vec<SlotKey>,
    ) {
        if set.is_empty() && dropped.is_empty() {
            return;
        }
        self.seq += 1;
        let mut set: Vec<EphemeralSlot> = set.into_iter().map(EphemeralSlot::from).collect();
        set.sort_unstable();
        let mut retaken: Vec<EphemeralSlot> =
            retaken.into_iter().map(EphemeralSlot::from).collect();
        retaken.sort_unstable();
        let mut dropped: Vec<EphemeralSlot> =
            dropped.into_iter().map(EphemeralSlot::from).collect();
        dropped.sort_unstable();
        dropped.dedup();
        let _ = self.changes.send(EphemeralChange {
            space,
            seq: self.seq,
            cause,
            set,
            retaken,
            dropped,
        });
    }

    /// A connection closed: it is no path of any space.
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    fn forget_path(&mut self, connection: u64) {
        self.relays.retain(|_, paths| {
            paths.remove(&connection);
            !paths.is_empty()
        });
        self.direct.retain(|_, paths| {
            paths.remove(&connection);
            !paths.is_empty()
        });
    }

    /// Announces values dropped across spaces, one change per space.
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    fn note_dropped(&mut self, cause: ChangeCause, dropped: Vec<SlotKey>) {
        let mut by_space: BTreeMap<[u8; 32], Vec<SlotKey>> = BTreeMap::new();
        for key in dropped {
            by_space.entry(key.space).or_default().push(key);
        }
        for (space, keys) in by_space {
            self.note(EventId(space), cause, Vec::new(), keys);
        }
    }
}

/// The receiver's view of its own state, for the checks.
struct Viewing<'a> {
    state: &'a State,
    own: DeviceId,
    registry: &'a crate::adapters::AdapterRegistry,
    fresh_only: &'a std::collections::BTreeSet<String>,
}

impl View for Viewing<'_> {
    fn own(&self) -> DeviceId {
        self.own
    }

    fn follows(&self, space: &[u8; 32]) -> Option<SpaceKind> {
        let replica = self.state.replicas.get(&EventId(*space))?;
        #[cfg(feature = "ext-restricted-spaces")]
        if replica.restricted_parent().is_some() {
            return Some(SpaceKind::Restricted);
        }
        let _ = replica;
        Some(SpaceKind::Plain)
    }

    fn holds_rotation(&self, space: &[u8; 32], id: &frasil_keys::names::RotationId) -> bool {
        self.state
            .replicas
            .get(&EventId(*space))
            .is_some_and(|replica| replica.secrets_held(id))
    }

    fn content_key(&self, space: &[u8; 32], reference: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
        let replica = self.state.replicas.get(&EventId(*space))?;
        replica.object_key(reference).map(|(key, _)| key)
    }

    fn member(&self, space: &[u8; 32], sender: &DeviceId) -> Membership {
        let Some(replica) = self.state.replicas.get(&EventId(*space)) else {
            return Membership::Unjudgeable;
        };
        if replica.forked(sender) {
            return Membership::Forked;
        }
        if replica.level_of(sender).is_none() {
            // No path holds: if the space's roster still names the sender,
            // its membership ended, as through a parent it no longer
            // reaches (ext-ephemeral.md, 3.6, step 3).
            let named = replica
                .roster()
                .state(&frasil_space::MemberRef::device(*sender))
                .is_some();
            return if named {
                Membership::MembershipEnded
            } else {
                Membership::NotAMember
            };
        }
        // A restricted space counts only if the sender also reaches its
        // parent, in the parent's merged roster as this device holds it;
        // without the parent's log the path cannot be judged
        // (ext-ephemeral.md, 3.6 "Membership against the current view";
        // ext-restricted-spaces.md, 3.3 "Membership of a restricted
        // space"). The space's own roster named the sender, so a parent it
        // no longer reaches ends its membership.
        #[cfg(feature = "ext-restricted-spaces")]
        if replica.is_restricted() {
            let Some(parent) = replica
                .restricted_parent()
                .and_then(|parent| self.state.replicas.get(&parent))
            else {
                return Membership::Unjudgeable;
            };
            if parent.forked(sender) || parent.level_of(sender).is_none() {
                return Membership::MembershipEnded;
            }
        }
        Membership::In
    }

    fn holds_nonce(&self, space: &[u8; 32], nonce: &[u8; RECEIVER_NONCE_BYTES]) -> bool {
        self.state
            .ephemeral
            .as_ref()
            .and_then(|e| e.nonces.get(&EventId(*space)))
            .is_some_and(|held| held.contains(nonce))
    }

    fn fresh_only(&self, name: &str) -> bool {
        self.fresh_only.contains(name)
    }

    /// The named adapter's checks, with the sender's level and
    /// capabilities in this device's current view, those of its strongest
    /// path (ext-ephemeral.md, 3.5 "Capability checks").
    fn check_capabilities(
        &self,
        adapter: &str,
        context: &CheckContext<'_>,
        data: &[u8],
    ) -> AdapterCheck {
        let replica = self.state.replicas.get(&EventId(*context.space));
        let level = replica.and_then(|r| r.level_of(context.sender)).map_or(
            frasil_adapter::Level::Read,
            |level| match level {
                frasil_space::Level::Read => frasil_adapter::Level::Read,
                frasil_space::Level::Write => frasil_adapter::Level::Write,
                frasil_space::Level::Administer => frasil_adapter::Level::Administer,
            },
        );
        // A sender in the view whose capabilities are not found has its
        // frame refused, never checked as an unnarrowed writer's (units.md,
        // 3.17 "Capability checks").
        let found = replica.and_then(|r| r.frame_capabilities(context.sender));
        let capabilities = found.clone().unwrap_or_default();
        let frame = frasil_adapter::EphemeralContext {
            space: *context.space,
            kind: match context.kind {
                Kind::Message => frasil_adapter::EphemeralKind::Message,
                Kind::Slot => frasil_adapter::EphemeralKind::Slot,
            },
            name: context.name.to_owned(),
            stream: context.stream.copied(),
            targets: context
                .targets
                .map(|targets| targets.iter().map(|target| target.0).collect()),
            sender: context.sender.0,
            level,
            capabilities,
        };
        match self.registry.check_ephemeral(adapter, &frame, data) {
            None => AdapterCheck::Unknown,
            Some(_) if found.is_none() => AdapterCheck::Refuse,
            Some(true) => AdapterCheck::Accept,
            Some(false) => AdapterCheck::Refuse,
        }
    }
}

#[cfg(all(test, feature = "iroh"))]
#[path = "ephemeral_close_tests.rs"]
mod close_tests;

impl Engine {
    /// Starts the ephemeral state on first use: the epoch from the `epoch`
    /// table, committed for this run.
    async fn ephemeral_state<'a>(&self, state: &'a mut State) -> Result<&'a mut EphemeralState> {
        if state.ephemeral.is_none() {
            let stored = match state.vault.get_device(Table::Epoch).await? {
                Some(TableValue::Epoch(epoch)) => Some(epoch),
                _ => None,
            };
            let counters = match (stored, state.vault.continuity()) {
                (Some(epoch), Continuity::Current) => Counters::start(epoch),
                _ => Counters::restore_with(
                    stored,
                    u32::from_be_bytes(self.platform().nonce::<4>()?),
                ),
            }
            .ok_or(Error::Class("TooLarge"))?;
            let value = TableValue::Epoch(counters.epoch()).encode();
            let (address, record) = state.vault.seal(None, Table::Epoch, &[], &value)?;
            let mut batch = Batch::default();
            batch.puts.push((address, record));
            state.vault.commit(batch).await?;
            state.ephemeral = Some(EphemeralState {
                counters,
                replay: ReplayState::new(),
                slots: BTreeMap::new(),
                outgoing: broadcast::channel(256).0,
                received: broadcast::channel(256).0,
                nonces: BTreeMap::new(),
                their_nonces: BTreeMap::new(),
                slots_sealed_under: BTreeMap::new(),
                changes: broadcast::channel(256).0,
                seq: 0,
                relays: BTreeMap::new(),
                direct: BTreeMap::new(),
            });
        }
        state.ephemeral.as_mut().ok_or(Error::Class("Missing"))
    }

    /// Accepted ephemeral frames, as they arrive.
    ///
    /// # Errors
    ///
    /// The store's, on the first use.
    pub async fn subscribe_ephemeral(&self) -> Result<broadcast::Receiver<EphemeralReceived>> {
        let mut state = self.lock().await;
        Ok(self.ephemeral_state(&mut state).await?.received.subscribe())
    }

    /// Changes to the ephemeral slot values this device holds, as they
    /// happen. A receiver that lags misses changes; it reads the values
    /// again ([`Engine::ephemeral_values`]), and a change whose
    /// [`EphemeralChange::seq`] is not above the read's came before it.
    ///
    /// # Errors
    ///
    /// The store's, on the first use.
    pub async fn subscribe_held(&self) -> Result<broadcast::Receiver<EphemeralChange>> {
        let mut state = self.lock().await;
        Ok(self.ephemeral_state(&mut state).await?.changes.subscribe())
    }

    /// The values this device holds now of other senders' ephemeral slots
    /// in a space under one name and stream, one per sender, in device ID
    /// order (ext-ephemeral.md, "Epoch, counter and replay"). A slot
    /// narrowed to a stream and one that is not are apart. Values arrive
    /// on connections that admit the space; none are held before the
    /// channel's first use.
    pub async fn ephemeral_values(
        &self,
        space: EventId,
        name: &str,
        stream: Option<[u8; 16]>,
    ) -> EphemeralValues {
        self.ephemeral_values_again(space, name, stream).await.0
    }

    /// [`Engine::ephemeral_values`], with the senders of those values that
    /// were taken again after a close (ext-ephemeral.md, 3.2 "Open again
    /// after a close"), read at the same moment.
    pub(crate) async fn ephemeral_values_again(
        &self,
        space: EventId,
        name: &str,
        stream: Option<[u8; 16]>,
    ) -> (EphemeralValues, std::collections::BTreeSet<DeviceId>) {
        let state = self.lock().await;
        let Some(ephemeral) = state.ephemeral.as_ref() else {
            return Default::default();
        };
        let mut again = std::collections::BTreeSet::new();
        let mut values: Vec<EphemeralValue> = ephemeral
            .replay
            .values_named(&space.0, name, stream)
            .map(|(sender, data)| {
                let key = SlotKey {
                    space: space.0,
                    sender: *sender,
                    name: name.to_owned(),
                    stream,
                };
                if ephemeral.replay.taken_again(&key) {
                    again.insert(*sender);
                }
                EphemeralValue {
                    sender: *sender,
                    data: data.to_vec(),
                }
            })
            .collect();
        values.sort_unstable_by_key(|value| value.sender);
        let values = EphemeralValues {
            seq: ephemeral.seq,
            values,
        };
        (values, again)
    }

    /// Outer frames this device sends, with their spaces and targets, for
    /// its connections.
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    pub(crate) async fn ephemeral_outgoing(&self) -> Result<broadcast::Receiver<OutgoingFrame>> {
        let mut state = self.lock().await;
        Ok(self.ephemeral_state(&mut state).await?.outgoing.subscribe())
    }

    /// Sends an ephemeral message, or an ephemeral slot value when `slot`,
    /// to every member connected in the space (ext-ephemeral.md,
    /// "Sending"). Empty data clears a slot.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSpace`]; [`Error::NotAllowed`] while the device holds
    /// no current state; `TooLarge` past 32 live slots or the frame's
    /// limits; `Malformed` for a name the channel refuses.
    pub async fn send_ephemeral(
        &self,
        space: EventId,
        name: &str,
        stream: Option<[u8; 16]>,
        data: &[u8],
        slot: bool,
    ) -> Result<()> {
        self.send_frame(space, name, stream, None, data, slot).await
    }

    /// Sends an ephemeral message targeted at these devices: with a fresh
    /// entry for each one whose receiver nonce this device holds, so that
    /// a replay after the target's restart is `Stale` there
    /// (ext-ephemeral.md, "Freshness across restarts").
    ///
    /// It goes only on member connections whose device is a target, and
    /// through always-on peers, which relay (ext-ephemeral.md, 3.1
    /// Sending).
    ///
    /// # Errors
    ///
    /// As [`Engine::send_ephemeral`].
    pub async fn send_ephemeral_to(
        &self,
        space: EventId,
        name: &str,
        targets: &[DeviceId],
        data: &[u8],
    ) -> Result<()> {
        self.send_targeted(space, name, None, targets, data).await
    }

    /// [`Engine::send_ephemeral_to`], narrowed to a stream, as
    /// [`Engine::send_ephemeral`] narrows an untargeted message
    /// (ext-ephemeral.md, "The inner map").
    ///
    /// # Errors
    ///
    /// As [`Engine::send_ephemeral`].
    pub async fn send_ephemeral_to_stream(
        &self,
        space: EventId,
        name: &str,
        stream: Option<[u8; 16]>,
        targets: &[DeviceId],
        data: &[u8],
    ) -> Result<()> {
        self.send_targeted(space, name, stream, targets, data).await
    }

    /// Marks names fresh-only at this device (ext-ephemeral.md, "Freshness
    /// across restarts"): an ephemeral message under one of them is
    /// refused (`Stale`) unless it carries a fresh entry for this device
    /// with one of its receiver nonces, so that a command never runs twice.
    pub fn set_fresh_only(&self, names: impl IntoIterator<Item = String>) {
        let mut held = self
            .shared_fresh_only()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        held.extend(names);
    }

    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    fn fresh_only_names(&self) -> std::collections::BTreeSet<String> {
        self.shared_fresh_only()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Starts receiving a space's channel (ext-ephemeral.md, "Freshness
    /// across restarts"): draws a receiver nonce, holds its last 4, and
    /// publishes the newest as its `frasil/nonce` ephemeral slot. Once per
    /// space and run; a connection that admits the space calls it.
    ///
    /// # Errors
    ///
    /// As [`Engine::send_ephemeral`].
    pub async fn start_receiving(&self, space: EventId) -> Result<()> {
        let nonce = {
            let mut state = self.lock().await;
            let ephemeral = self.ephemeral_state(&mut state).await?;
            if ephemeral.nonces.contains_key(&space) {
                return Ok(());
            }
            let nonce = self.platform().nonce::<RECEIVER_NONCE_BYTES>()?;
            let held = ephemeral.nonces.entry(space).or_default();
            held.push_back(nonce);
            while held.len() > frasil_ephemeral::limits::RECEIVER_NONCES {
                held.pop_front();
            }
            nonce
        };
        self.send_frame(
            space,
            frasil_ephemeral::names::NONCE,
            None,
            None,
            &nonce,
            true,
        )
        .await
    }

    /// Publishes this device's live ephemeral slots of a space again
    /// (ext-ephemeral.md, "Sending"): when its current state has changed
    /// since it sealed them, for members who hold only the new state, or
    /// with `always`, for a connection that newly admits the space.
    ///
    /// # Errors
    ///
    /// As [`Engine::send_ephemeral`].
    pub async fn republish_slots(&self, space: EventId, always: bool) -> Result<()> {
        let live: Vec<(String, Option<[u8; 16]>, Vec<u8>)> = {
            let mut state = self.lock().await;
            let Ok((reference, _)) = self.sealing(&state, &space) else {
                return Ok(());
            };
            let ephemeral = self.ephemeral_state(&mut state).await?;
            let current = ephemeral.slots_sealed_under.get(&space) == Some(&reference);
            if current && !always {
                return Ok(());
            }
            ephemeral
                .slots
                .get(&space)
                .map(|slots| {
                    slots
                        .iter()
                        .map(|(name, stream, data)| {
                            (name.to_owned(), stream.copied(), data.to_vec())
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
        for (name, stream, data) in live {
            self.send_frame(space, &name, stream, None, &data, true)
                .await?;
        }
        Ok(())
    }

    /// Sends an ephemeral message of one of Frasil's names targeted at
    /// these devices (ext-ephemeral.md, "Frasil's names"), such as a leave
    /// request.
    ///
    /// # Errors
    ///
    /// As [`Engine::send_ephemeral`].
    pub(crate) async fn send_targeted(
        &self,
        space: EventId,
        name: &str,
        stream: Option<[u8; 16]>,
        targets: &[DeviceId],
        data: &[u8],
    ) -> Result<()> {
        let mut targets = targets.to_vec();
        targets.sort_unstable();
        targets.dedup();
        self.send_frame(space, name, stream, Some(targets), data, false)
            .await
    }

    async fn send_frame(
        &self,
        space: EventId,
        name: &str,
        stream: Option<[u8; 16]>,
        targets: Option<Vec<DeviceId>>,
        data: &[u8],
        slot: bool,
    ) -> Result<()> {
        let seed = self.keys().identity_seed_bytes();
        // The 64-byte `ed || kc` whose device ID names the sender
        // (ext-ephemeral.md, "The inner map").
        let sender = self.signer().signatory();
        let nonce = self.platform().nonce::<24>()?;
        let mut state = self.lock().await;
        // A device that may not write seals no ephemeral message
        // (admission.md, 3.17 Leave requests, `Left`; ext-guests.md, "The
        // writer's decision"), but for its leave request itself.
        if name != frasil_ephemeral::names::LEAVE_REQUEST {
            self.seal_check(&mut state, &space).await?;
        }
        // Its own removals beside a waiting checkpoint go before anything it
        // seals in the space, which a member they remove must not open
        // (roster.md, 3.15.7, "Work concurrent with a checkpoint").
        Box::pin(self.resign_beside_locked(&mut state, space)).await?;
        // In a restricted space, k_F and the restricted key reference
        // (ext-ephemeral.md, "The ephemeral key").
        let (reference, key) = self.sealing(&state, &space)?;
        let ephemeral = self.ephemeral_state(&mut state).await?;
        if slot {
            ephemeral
                .slots
                .entry(space)
                .or_default()
                .set(name, stream, data)
                .map_err(Error::class)?;
            ephemeral
                .slots_sealed_under
                .insert(space, reference.clone());
        }
        let (epoch, counter) = ephemeral
            .counters
            .next(&space.0)
            .ok_or(Error::Class("TooLarge"))?;
        let inner = Inner {
            kind: if slot { Kind::Slot } else { Kind::Message },
            sender,
            epoch,
            counter,
            name: name.to_owned(),
            stream,
            fresh: targets.as_ref().and_then(|targets| {
                // A fresh entry for each target whose nonce this device
                // holds (ext-ephemeral.md, "Freshness across restarts").
                let entries: Vec<_> = targets
                    .iter()
                    .filter_map(|target| {
                        ephemeral
                            .their_nonces
                            .get(&(space, *target))
                            .map(|nonce| (*target, *nonce))
                    })
                    .take(frasil_ephemeral::limits::MAX_TARGETS)
                    .collect();
                (!entries.is_empty()).then_some(entries)
            }),
            targets: targets.clone(),
            adapter: None,
            data: data.to_vec(),
        };
        let sealed = frasil_ephemeral::seal_with(&inner, &space.0, &reference, &key, &seed, &nonce)
            .map_err(Error::class)?;
        let _ = ephemeral.outgoing.send(OutgoingFrame {
            space,
            frame: sealed.outer,
            targets,
        });
        Ok(())
    }

    /// A connection that delivered ephemeral frames closed: the ephemeral
    /// slot values it delivered are dropped, their marks kept
    /// (ext-ephemeral.md, "Relaying").
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    pub(crate) async fn ephemeral_closed(&self, connection: u64) {
        let mut state = self.lock().await;
        if let Some(ephemeral) = state.ephemeral.as_mut() {
            let dropped = ephemeral.replay.drop_connection(connection);
            ephemeral.forget_path(connection);
            ephemeral.note_dropped(ChangeCause::Closed, dropped);
        }
    }

    /// The open connections that may carry a sender's frames of a space
    /// to this device now: those that delivered the space's frames through
    /// a relaying peer, and those that delivered the sender's own.
    pub(crate) async fn ephemeral_paths(&self, space: EventId, sender: DeviceId) -> EphemeralPaths {
        let state = self.lock().await;
        let Some(ephemeral) = state.ephemeral.as_ref() else {
            return EphemeralPaths::default();
        };
        EphemeralPaths {
            relays: ephemeral
                .relays
                .get(&space)
                .map_or(0, std::collections::BTreeSet::len),
            direct: ephemeral
                .direct
                .get(&(space, sender))
                .map_or(0, std::collections::BTreeSet::len),
        }
    }

    /// A relaying peer's `Gone` on a connection names an origin: the
    /// ephemeral slot values that connection delivered with it in the
    /// space are dropped, their marks kept (ext-ephemeral.md, "Relaying").
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    pub(crate) async fn ephemeral_gone(
        &self,
        space: EventId,
        connection: u64,
        origin: [u8; ORIGIN_BYTES],
    ) {
        let mut state = self.lock().await;
        if let Some(ephemeral) = state.ephemeral.as_mut() {
            let dropped = ephemeral.replay.drop_gone(&space.0, connection, origin);
            ephemeral.note(space, ChangeCause::Gone, Vec::new(), dropped);
        }
    }

    /// Drops the ephemeral slots of every sender whose membership has ended
    /// in this device's current view, or whose chain has forked there:
    /// called once a replica is refreshed, so that a roster change takes
    /// them at once, with no further frame of the sender (ext-ephemeral.md,
    /// 3.6 "Membership against the current view"). A sender that cannot be
    /// judged keeps them.
    pub(crate) fn drop_ended_senders(&self, state: &mut State) {
        let Some(ephemeral) = state.ephemeral.as_ref() else {
            return;
        };
        let fresh_only = std::collections::BTreeSet::new();
        let view = Viewing {
            state: &*state,
            own: self.device_id(),
            registry: self.registry(),
            fresh_only: &fresh_only,
        };
        let ended: Vec<([u8; 32], DeviceId)> = ephemeral
            .replay
            .holders()
            .filter(|(space, sender)| {
                matches!(
                    view.member(space, sender),
                    Membership::MembershipEnded | Membership::Forked | Membership::NotAMember
                )
            })
            .map(|(space, sender)| (*space, *sender))
            .collect();
        if ended.is_empty() {
            return;
        }
        let Some(ephemeral) = state.ephemeral.as_mut() else {
            return;
        };
        let mut by_space: BTreeMap<[u8; 32], Vec<SlotKey>> = BTreeMap::new();
        for (space, sender) in ended {
            by_space
                .entry(space)
                .or_default()
                .extend(ephemeral.replay.drop_sender(&space, &sender));
        }
        for (space, dropped) in by_space {
            ephemeral.note(EventId(space), ChangeCause::Roster, Vec::new(), dropped);
        }
    }

    /// Takes an outer frame a connection carried for a space: the
    /// receiver's checks, in order, and, when accepted, delivery to the
    /// application. `delivery` names the connection, and the origin a
    /// relaying peer added, so that an ephemeral slot value goes when they
    /// do. A refused frame is dropped, and nothing is answered.
    ///
    /// # Errors
    ///
    /// The refusal's class.
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    pub(crate) async fn receive_ephemeral(
        &self,
        space: EventId,
        outer: &[u8],
        delivery: Delivery,
    ) -> Result<()> {
        let own = self.device_id();
        let registry = self.registry().clone();
        let fresh_only = self.fresh_only_names();
        let mut state = self.lock().await;
        let started = self.ephemeral_state(&mut state).await?;
        if delivery.origin.is_some() {
            started
                .relays
                .entry(space)
                .or_default()
                .insert(delivery.connection);
        }
        let mut replay = std::mem::take(
            &mut state
                .ephemeral
                .as_mut()
                .ok_or(Error::Class("Missing"))?
                .replay,
        );
        let mut dropped = Vec::new();
        let accepted = {
            let view = Viewing {
                state: &state,
                own,
                registry: &registry,
                fresh_only: &fresh_only,
            };
            frasil_ephemeral::receive_noting(outer, &space.0, &view, &mut replay, &mut dropped)
        };
        let ephemeral = state.ephemeral.as_mut().ok_or(Error::Class("Missing"))?;
        ephemeral.replay = replay;
        let accepted = match accepted {
            Ok(accepted) => accepted,
            Err(refusal) => {
                ephemeral.note(space, ChangeCause::Frame, Vec::new(), dropped);
                return Err(Error::class(refusal.class));
            }
        };
        let mut set = Vec::new();
        let mut retaken = Vec::new();
        if accepted.delivered == Delivered::SlotValue {
            let key = SlotKey {
                space: space.0,
                sender: accepted.inner.sender.device_id(),
                name: accepted.inner.name.clone(),
                stream: accepted.inner.stream,
            };
            ephemeral.replay.set_delivery(&key, delivery);
            if delivery.origin.is_none() {
                ephemeral
                    .direct
                    .entry((space, key.sender))
                    .or_default()
                    .insert(delivery.connection);
            }
            // A value that takes the place of one of an older run is new,
            // not let go.
            dropped.retain(|gone| *gone != key);
            if ephemeral.replay.taken_again(&key) {
                retaken.push(key.clone());
            }
            set.push(key);
        }
        // A slot cleared by empty data is announced as let go even when
        // its value went before, with the connection that delivered it.
        if accepted.delivered == Delivered::SlotCleared {
            let key = SlotKey {
                space: space.0,
                sender: accepted.inner.sender.device_id(),
                name: accepted.inner.name.clone(),
                stream: accepted.inner.stream,
            };
            if !dropped.contains(&key) {
                dropped.push(key);
            }
        }
        ephemeral.note_with(space, ChangeCause::Frame, set, retaken, dropped);
        // A sender's receiver nonce, for the fresh entries this device
        // adds when it targets the sender: Frasil's own, not the
        // application's.
        if accepted.inner.name == frasil_ephemeral::names::NONCE {
            if let Ok(nonce) =
                <[u8; RECEIVER_NONCE_BYTES]>::try_from(accepted.inner.data.as_slice())
            {
                ephemeral
                    .their_nonces
                    .insert((space, accepted.inner.sender.device_id()), nonce);
            }
            return Ok(());
        }
        // A leave request, at an administering device it targets
        // (admission.md, 3.17 Leave requests).
        if accepted.inner.name == frasil_ephemeral::names::LEAVE_REQUEST {
            drop(state);
            return self.take_leave_request(space, &accepted.inner.data).await;
        }
        let _ = ephemeral.received.send(EphemeralReceived {
            space,
            sender: accepted.inner.sender.device_id(),
            name: accepted.inner.name,
            stream: accepted.inner.stream,
            data: accepted.inner.data,
            slot: accepted.inner.kind == Kind::Slot,
            leave: accepted.delivered == Delivered::Leave,
        });
        Ok(())
    }
}

/// A restricted space's sender judged against its parent, and the values
/// held of a sender as the view changes (ext-ephemeral.md, 3.6 "Membership
/// against the current view").
#[cfg(all(test, feature = "ext-restricted-spaces"))]
mod tests {
    use super::*;
    use crate::advanced::{AdapterRegistry, Platform};
    use frasil_space::{HistoryMode, MemberRef, Via};

    async fn device(key: u8) -> Engine {
        Engine::create(
            Platform::memory(),
            &[key; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .expect("a device")
        .0
    }

    async fn grant(by: &Engine, space: EventId, to: &Engine) {
        by.grant_device(
            space,
            to.public_keys().clone(),
            frasil_space::Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    }

    /// Step 12's standing of a sender at this device, as a frame of it
    /// would meet it.
    async fn standing(at: &Engine, space: EventId, sender: &DeviceId) -> Membership {
        let registry = at.registry().clone();
        let fresh_only = std::collections::BTreeSet::new();
        let state = at.lock().await;
        let view = Viewing {
            state: &state,
            own: at.device_id(),
            registry: &registry,
            fresh_only: &fresh_only,
        };
        view.member(&space.0, sender)
    }

    #[tokio::test]
    async fn a_restricted_spaces_sender_must_reach_its_parent() {
        let alice = device(1).await;
        let bob = device(2).await;
        let p = alice.create_space().await.unwrap();
        grant(&alice, p, &bob).await;
        let f = alice.create_restricted(p).await.unwrap();
        grant(&alice, f, &bob).await;
        assert_eq!(standing(&alice, f, &bob.device_id()).await, Membership::In);
        // Bob is removed from the parent; F's roster, not yet mirrored,
        // still grants him. His frames in F are refused at once.
        alice
            .remove(p, MemberRef::device(bob.device_id()))
            .await
            .unwrap();
        assert_eq!(
            standing(&alice, f, &bob.device_id()).await,
            Membership::MembershipEnded
        );
        // In the parent itself, the removal has ended his membership too.
        assert_ne!(standing(&alice, p, &bob.device_id()).await, Membership::In);
    }

    async fn join(member: &Engine, from: &Engine, space: EventId) {
        member.follow(space).await;
        member
            .ingest(space, from.events(&space).await)
            .await
            .unwrap();
    }

    /// Bob sets `cursor` in a space, and Alice takes its frame as a
    /// connection would hand it to her.
    async fn cursor_held(bob: &Engine, alice: &Engine, space: EventId) {
        let mut frames = bob.ephemeral_outgoing().await.unwrap();
        bob.send_ephemeral(space, "cursor", None, b"v", true)
            .await
            .unwrap();
        while let Ok(OutgoingFrame {
            space: of, frame, ..
        }) = frames.try_recv()
        {
            if of == space {
                let delivery = Delivery {
                    connection: 7,
                    origin: None,
                };
                let _ = alice.receive_ephemeral(space, &frame, delivery).await;
            }
        }
        assert_eq!(cursors(alice, space).await, 1);
    }

    async fn cursors(at: &Engine, space: EventId) -> usize {
        at.ephemeral_values(space, "cursor", None)
            .await
            .values
            .len()
    }

    /// The `Roster` changes announced so far that dropped a `cursor`, by
    /// space.
    fn roster_drops(changes: &mut broadcast::Receiver<EphemeralChange>) -> Vec<EventId> {
        let mut spaces = Vec::new();
        while let Ok(change) = changes.try_recv() {
            if change.cause == ChangeCause::Roster
                && change.dropped.iter().any(|slot| slot.name == "cursor")
            {
                spaces.push(change.space);
            }
        }
        spaces
    }

    #[tokio::test]
    async fn a_sender_still_in_keeps_its_values_and_a_removed_one_loses_them() {
        let alice = device(1).await;
        let bob = device(2).await;
        let carol = device(3).await;
        let p = alice.create_space().await.unwrap();
        grant(&alice, p, &bob).await;
        join(&bob, &alice, p).await;
        let mut changes = alice.subscribe_held().await.unwrap();
        cursor_held(&bob, &alice, p).await;
        // Refreshes that leave Bob in keep his value: another space, and
        // another member of this one.
        let other = alice.create_space().await.unwrap();
        grant(&alice, other, &carol).await;
        grant(&alice, p, &carol).await;
        assert_eq!(cursors(&alice, p).await, 1);
        // Read is enough: a demotion keeps it.
        alice
            .set_level(
                p,
                MemberRef::device(bob.device_id()),
                frasil_space::Level::Read,
            )
            .await
            .unwrap();
        assert_eq!(cursors(&alice, p).await, 1);
        assert!(roster_drops(&mut changes).is_empty());
        // His removal takes it, with no frame of his.
        alice
            .remove(p, MemberRef::device(bob.device_id()))
            .await
            .unwrap();
        assert_eq!(cursors(&alice, p).await, 0);
        assert_eq!(roster_drops(&mut changes), vec![p]);
    }

    #[tokio::test]
    async fn a_removal_from_the_parent_takes_the_values_held_in_a_restricted_space() {
        let alice = device(1).await;
        let bob = device(2).await;
        let p = alice.create_space().await.unwrap();
        grant(&alice, p, &bob).await;
        let f = alice.create_restricted(p).await.unwrap();
        grant(&alice, f, &bob).await;
        join(&bob, &alice, p).await;
        join(&bob, &alice, f).await;
        let mut changes = alice.subscribe_held().await.unwrap();
        cursor_held(&bob, &alice, f).await;
        // Bob is removed from the parent; F's own roster still grants him.
        alice
            .remove(p, MemberRef::device(bob.device_id()))
            .await
            .unwrap();
        assert_eq!(cursors(&alice, f).await, 0);
        assert_eq!(roster_drops(&mut changes), vec![f]);
    }
}
