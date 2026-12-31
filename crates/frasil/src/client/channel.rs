//! Named live channels of a space at the root (ext-ephemeral.md): messages
//! and one value per device, under a name, never stored.
//!
//! - **Names.** A channel's name is 1 to 64 bytes of UTF-8, with no control
//!   character, not only white space, and not beginning `frasil/`, which
//!   names Frasil's own frames (ext-ephemeral.md, 2.7 "Frasil's names"). A
//!   channel narrowed to a stream and the unnarrowed one are apart.
//! - **Messages** are kind 1 frames: sent to the members connected now,
//!   lost when nobody is, never sent again.
//! - **Values** are kind 2 frames, one slot per device under the name and
//!   stream. A device sends at most 30 frames a second of one value, the
//!   latest set winning; every 15 seconds it sends each value it has set
//!   again, in the spaces where it has set one. A receiver stops showing
//!   a value it has not heard for 75 seconds. A value whose connection is
//!   lost goes at once, or after 17 seconds while another path may still
//!   carry its sender. Once connected again, the device holds it again
//!   from the frame an always-on peer kept, as old as that frame was
//!   (ext-ephemeral.md, 3.2 "Open again after a close").
//! - **Data** is JSON of the channel's type ([`Channel`]), or bytes
//!   ([`RawChannel`]), at most 16,384 bytes. Data that is not JSON of the
//!   type is skipped at the receiver and counted.

mod hub;
#[cfg(test)]
pub(super) mod tests;

pub(crate) use hub::Hub;

use super::{Device, MemberId, PersonId, Space, StreamId};
use crate::error::{Error, Result};
use frasil_crypto::device::DeviceId;
use frasil_space::Level;
use hub::{Held, Key, Note};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::collections::BTreeMap;
use std::marker::PhantomData;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::broadcast::{self, error::RecvError};

/// The most bytes a message's or a value's data holds.
const MAX_DATA: usize = frasil_ephemeral::limits::MAX_DATA_BYTES;
/// The most devices a message goes to.
const MAX_TARGETS: usize = frasil_ephemeral::limits::MAX_TARGETS;

/// Who sent a message or holds a value. The frame is signed by the device
/// and checked before delivery, so `device` cannot be forged by another
/// member.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Sender {
    /// The device.
    pub device: MemberId,
    /// The person the device belongs to, when a person the space grants
    /// lists the device in this device's view. `None` for a device the
    /// space grants by itself, and for a guest.
    pub person: Option<PersonId>,
    /// The device's level in this device's view when it was read; `Read`
    /// for a device whose level this device cannot find.
    pub level: Level,
}

/// A message another device sent on a channel.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Message<T> {
    /// Who sent it.
    pub from: Sender,
    /// What it carries.
    pub data: T,
}

/// Another device's value on a channel, as this device holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ChannelValue<T> {
    /// Who holds it.
    pub from: Sender,
    /// The value.
    pub data: T,
    /// How long ago this device last heard it, set or kept alive. A value
    /// held again after a reconnect, from the frame an always-on peer kept,
    /// is as old as that frame.
    pub age: Duration,
}

/// What a channel handle names: its space, name and stream, and the count
/// of the data it skipped.
#[derive(Clone)]
struct Core {
    space: Space,
    key: Key,
    invalid: Arc<Invalid>,
}

/// The data a channel skipped because it did not decode.
#[derive(Default)]
struct Invalid {
    count: AtomicU64,
    /// The value of each device last counted, so that a value read again
    /// is counted once.
    values: Mutex<BTreeMap<DeviceId, Vec<u8>>>,
}

impl Core {
    fn new(space: &Space, name: &str) -> Result<Self> {
        if !frasil_ephemeral::inner::name_ok(name) {
            return Err(Error::Invalid(
                "a channel's name is 1 to 64 bytes, with no control character and not only white space",
            ));
        }
        if name.starts_with(frasil_ephemeral::names::RESERVED_PREFIX) {
            return Err(Error::Invalid(
                "a channel's name does not begin \"frasil/\"",
            ));
        }
        Ok(Self::named(space, name))
    }

    /// The channel of a name already known to be one a channel takes.
    fn named(space: &Space, name: &str) -> Self {
        Self {
            space: space.clone(),
            key: Key {
                space: space.id().event(),
                name: name.to_owned(),
                stream: None,
            },
            invalid: Arc::default(),
        }
    }

    fn scoped(&self, stream: StreamId) -> Self {
        Self {
            space: self.space.clone(),
            key: Key {
                stream: Some(*stream.as_bytes()),
                ..self.key.clone()
            },
            invalid: Arc::default(),
        }
    }

    fn device(&self) -> &Device {
        &self.space.device
    }

    fn hub(&self) -> Arc<Hub> {
        self.device().channels()
    }

    fn skipped_message(&self) {
        self.invalid.count.fetch_add(1, Ordering::Relaxed);
    }

    fn skipped_value(&self, device: DeviceId, data: &[u8]) {
        let mut values = self
            .invalid
            .values
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if values.get(&device).map(Vec::as_slice) != Some(data) {
            values.insert(device, data.to_vec());
            self.invalid.count.fetch_add(1, Ordering::Relaxed);
        }
    }

    async fn send(&self, data: &[u8]) -> Result<()> {
        if data.len() > MAX_DATA {
            return Err(Error::Class("TooLarge"));
        }
        let key = &self.key;
        self.device()
            .engine()
            .send_ephemeral(key.space, &key.name, key.stream, data, false)
            .await
    }

    async fn send_to(&self, devices: &[MemberId], data: &[u8]) -> Result<()> {
        let mut targets: Vec<DeviceId> = devices
            .iter()
            .map(|device| DeviceId(*device.as_bytes()))
            .collect();
        targets.sort_unstable();
        targets.dedup();
        if targets.is_empty() || targets.len() > MAX_TARGETS {
            return Err(Error::Invalid("a message goes to 1 to 16 devices"));
        }
        if data.len() > MAX_DATA {
            return Err(Error::Class("TooLarge"));
        }
        let key = &self.key;
        self.device()
            .engine()
            .send_ephemeral_to_stream(key.space, &key.name, key.stream, &targets, data)
            .await
    }

    async fn set(&self, data: Vec<u8>) -> Result<()> {
        if data.len() > MAX_DATA {
            return Err(Error::Class("TooLarge"));
        }
        self.hub().set(self.device(), &self.key, data).await
    }

    async fn clear(&self) -> Result<()> {
        self.hub().clear(self.device(), &self.key).await
    }

    fn mine(&self) -> Option<Vec<u8>> {
        self.hub().mine(&self.key)
    }

    async fn values<T>(&self, decode: fn(&[u8]) -> Option<T>) -> Vec<ChannelValue<T>> {
        let hub = self.hub();
        // Values held before the first read count as heard at that read;
        // from it on, each one is timed as it arrives.
        if hub.start(self.device()).await.is_err() {
            return Vec::new();
        }
        let held = hub.values(self.device(), &self.key).await;
        self.decoded(held.values, decode)
    }

    fn decoded<T>(&self, held: Vec<Held>, decode: fn(&[u8]) -> Option<T>) -> Vec<ChannelValue<T>> {
        held.into_iter()
            .filter_map(|held| match decode(&held.data) {
                Some(data) => Some(ChannelValue {
                    from: held.from,
                    data,
                    age: held.age,
                }),
                None => {
                    self.skipped_value(DeviceId(*held.from.device.as_bytes()), &held.data);
                    None
                }
            })
            .collect()
    }

    async fn subscribe<T>(&self, decode: fn(&[u8]) -> Option<T>) -> Result<Messages<T>> {
        let device = self.device().clone();
        // The hub follows the held values, so that a sender's person is
        // found again once the space's members change.
        self.hub().start(&device).await?;
        let receiver = device.engine().subscribe_ephemeral().await?;
        Ok(Messages {
            core: self.clone(),
            decode,
            receiver,
        })
    }

    /// This device's own `data` as an entry, with who this device is in
    /// its own view and an age of zero.
    async fn own<T>(&self, data: T) -> Option<ChannelValue<T>> {
        let device = self.device();
        let hub = self.hub();
        // The hub follows the space's members, so that this device's
        // person is found again once they change.
        hub.start(device).await.ok()?;
        let id = DeviceId(*device.id().as_bytes());
        let from = hub.senders(device, self.key.space, &[id]).await.pop()?;
        Some(ChannelValue {
            from,
            data,
            age: Duration::ZERO,
        })
    }

    fn watch<T>(&self, decode: fn(&[u8]) -> Option<T>) -> Values<T> {
        Values {
            core: self.clone(),
            decode,
            notes: None,
            last: Vec::new(),
            deadline: None,
        }
    }
}

impl core::fmt::Debug for Core {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Channel")
            .field("space", &self.space.id())
            .field("name", &self.key.name)
            .field("stream", &self.key.stream.map(StreamId::from_bytes))
            .finish_non_exhaustive()
    }
}

fn json<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|_| Error::Invalid("the data does not encode as JSON"))
}

fn from_json<T: DeserializeOwned>(data: &[u8]) -> Option<T> {
    serde_json::from_slice(data).ok()
}

#[expect(
    clippy::unnecessary_wraps,
    reason = "the decoder of every channel has this type"
)]
fn bytes(data: &[u8]) -> Option<Vec<u8>> {
    Some(data.to_vec())
}

/// A named live channel of a space, whose messages and values are JSON of
/// `T` (`serde_json`). What it carries is never stored. Other members
/// receive it only while they are connected, directly or through an
/// always-on peer that relays the channel. Clones name the same channel.
///
/// Messages are fire and forget: they may be lost and arrive in any order.
/// Values are one per device, the latest kept: a device that connects later
/// receives them.
///
/// A value belongs to the device, not to the handle: it stays set, and is
/// sent again every 15 seconds, after every handle is dropped, until
/// [`Channel::clear`]. Clear a value when what it belongs to closes, as a
/// document's cursor when the document does.
///
/// An always-on peer relays a space's channels only while its `ephemeral`
/// extension is on. No call reports a peer that does not relay: messages
/// and values then reach only the devices connected directly.
///
/// # Limits
///
/// - A message's or value's JSON holds at most 16,384 bytes.
/// - A device keeps at most 31 values in a space, over every channel of it:
///   each name and stream is one, so a cursor in 40 documents is 40.
/// - A device sends at most 30 frames a second of one value; a newer value
///   takes the place of one not yet sent.
/// - Every 15 seconds the device sends each value it has set again, so
///   that a lost frame is repaired; another device's value that has not
///   been heard for 75 seconds is not shown.
/// - A value whose connection closed is held again, once the device is
///   connected again, from the frame an always-on peer kept, with no wait
///   for its sender's next frame; it keeps that frame's age, so it is not
///   shown longer than 75 seconds after its sender was last heard.
pub struct Channel<T> {
    core: Core,
    kind: PhantomData<fn() -> T>,
}

impl<T> Clone for Channel<T> {
    fn clone(&self) -> Self {
        Self {
            core: self.core.clone(),
            kind: PhantomData,
        }
    }
}

impl<T> core::fmt::Debug for Channel<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.core.fmt(f)
    }
}

/// A named live channel of a space over bytes, for data that is not JSON:
/// [`Channel`]'s calls with `&[u8]` in and `Vec<u8>` out. `raw_channel("app")`
/// and [`Space::ephemeral`] carry the same messages.
#[derive(Clone)]
pub struct RawChannel {
    core: Core,
}

impl core::fmt::Debug for RawChannel {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.core.fmt(f)
    }
}

impl Space {
    /// A named live channel of the space. What it carries is never stored.
    /// Other members receive it only while they are connected, directly or
    /// through an always-on peer that relays the channel: one whose
    /// `ephemeral` extension is on. Messages and values are JSON
    /// (`serde_json`) of `T`. [`Channel`] has the limits.
    ///
    /// `name` is 1 to 64 bytes of UTF-8, with no control character, not
    /// only white space, and not beginning `frasil/`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a name the channel refuses.
    pub fn channel<T>(&self, name: &str) -> Result<Channel<T>>
    where
        T: Serialize + DeserializeOwned + Send + 'static,
    {
        Ok(Channel {
            core: Core::new(self, name)?,
            kind: PhantomData,
        })
    }

    /// The same channel over bytes, for data that is not JSON.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a name the channel refuses.
    pub fn raw_channel(&self, name: &str) -> Result<RawChannel> {
        Ok(RawChannel {
            core: Core::new(self, name)?,
        })
    }

    /// The channel of `name`, one that [`Space::channel`] takes.
    pub(super) fn named_channel<T>(&self, name: &'static str) -> Channel<T> {
        debug_assert!(Core::new(self, name).is_ok(), "{name} is a channel's name");
        Channel {
            core: Core::named(self, name),
            kind: PhantomData,
        }
    }
}

#[cfg(feature = "adapter-loro")]
impl super::Document {
    /// A named live channel of this document: the space's channel of
    /// `name`, narrowed to the document ([`Channel::scoped`]).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a name the channel refuses.
    pub fn channel<T>(&self, name: &str) -> Result<Channel<T>>
    where
        T: Serialize + DeserializeOwned + Send + 'static,
    {
        Ok(self.space().channel(name)?.scoped(self.id()))
    }
}

impl<T> Channel<T>
where
    T: Serialize + DeserializeOwned + Send + 'static,
{
    /// The same name, narrowed to one stream: a document, records or
    /// blobs. A narrowed channel and the unnarrowed one do not see each
    /// other's messages or values, nor do two streams'.
    pub fn scoped(&self, stream: StreamId) -> Channel<T> {
        Channel {
            core: self.core.scoped(stream),
            kind: PhantomData,
        }
    }

    /// Sends a message to every member connected now. It may be lost, and
    /// it is lost when nobody is connected. Nothing is answered.
    ///
    /// # Errors
    ///
    /// `TooLarge` when the JSON is over 16,384 bytes;
    /// [`Error::Invalid`] for data that does not encode as JSON;
    /// [`Error::NotAllowed`] while the device holds no current key of the
    /// space; `Left`, `SessionEnded`, `WindowElapsed` or `NotOnline` while
    /// the device may not write, as after it asked to leave, or as a guest;
    /// [`Error::UnknownSpace`]. The names in code are [`Error::Class`]:
    /// [`Error::class_name`] gives them.
    pub async fn send(&self, data: &T) -> Result<()> {
        self.core.send(&json(data)?).await
    }

    /// Sends a message to 1 to 16 devices only.
    ///
    /// Targets choose which devices are delivered the message; they are not
    /// a secret among members. The message is sealed under the space's key,
    /// as every frame of the channel is, so a member's device that receives
    /// it can open it, and only its client drops what is not addressed to
    /// it. Never send to some members what the others must not read. A
    /// device that is not connected, or is no member, receives nothing,
    /// and nothing says so.
    ///
    /// # Errors
    ///
    /// As [`Channel::send`]; [`Error::Invalid`] for no device or more than
    /// 16.
    pub async fn send_to(&self, devices: &[MemberId], data: &T) -> Result<()> {
        self.core.send_to(devices, &json(data)?).await
    }

    /// The messages other devices send on this channel, never this
    /// device's own. The stream starts when this call returns: a message
    /// that arrives after it waits for [`Messages::next`], and one that
    /// arrived before it is not kept. A reader that falls behind skips
    /// what it missed: the device keeps the last 256 frames it accepted,
    /// of every channel of every space together, values included.
    ///
    /// # Errors
    ///
    /// The store's, on the device's first use of a channel.
    pub async fn subscribe(&self) -> Result<Messages<T>> {
        self.core.subscribe(from_json::<T>).await
    }

    /// Sets this device's value. Other devices keep the latest, and a
    /// device that connects later receives it. The value is kept first and
    /// sent as soon as it can be, so it is safe to call while offline. At
    /// most 30 frames a second leave for one value; a newer value takes the
    /// place of one that has not left yet. A send that cannot go now is not
    /// an error: the keep-alive sends it. That holds while the device may
    /// not write, as after it asked to leave: the value is kept and not
    /// sent, and [`Channel::send`] is the call that reports it.
    ///
    /// A value set again unchanged is sent again: other devices hear it as
    /// kept alive, so its [`ChannelValue::age`] starts again there, and no
    /// watcher wakes. The value stays set once the handle is dropped, until
    /// [`Channel::clear`].
    ///
    /// # Errors
    ///
    /// `TooLarge` (an [`Error::Class`]) when the JSON is over 16,384 bytes,
    /// or when this device already keeps 31 values in the space;
    /// [`Error::Invalid`] for data that does not encode as JSON;
    /// [`Error::UnknownSpace`].
    pub async fn set(&self, value: &T) -> Result<()> {
        self.core.set(json(value)?).await
    }

    /// Clears this device's value. Other devices drop it at once.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSpace`].
    pub async fn clear(&self) -> Result<()> {
        self.core.clear().await
    }

    /// This device's own value, if it has set one.
    pub fn mine(&self) -> Option<T> {
        self.core.mine().and_then(|data| from_json(&data))
    }

    /// This device's own value as an entry, with who this device is in
    /// its own view and an age of zero.
    pub(super) async fn own(&self) -> Option<ChannelValue<T>> {
        let data = self.mine()?;
        self.core.own(data).await
    }

    /// The other devices' values as held now, in device ID order: never
    /// this device's own, nor a value not heard for 75 seconds. A value
    /// whose connection was lost is listed for 17 seconds more while
    /// another path may still carry its sender.
    pub async fn values(&self) -> Vec<ChannelValue<T>> {
        self.core.values(from_json::<T>).await
    }

    /// Yields [`Channel::values`] now, and again after each change to
    /// them: a device that comes or goes, or new data, and not a value
    /// kept alive, so each [`ChannelValue::age`] is as of its list.
    /// Changes that arrive together give one list.
    pub fn watch(&self) -> Values<T> {
        self.core.watch(from_json::<T>)
    }

    /// How many messages and values on this channel were skipped because
    /// their data was not JSON of `T`; a value read again counts once. For
    /// debugging.
    pub fn invalid_count(&self) -> u64 {
        self.core.invalid.count.load(Ordering::Relaxed)
    }
}

impl RawChannel {
    /// [`Channel::scoped`].
    pub fn scoped(&self, stream: StreamId) -> RawChannel {
        RawChannel {
            core: self.core.scoped(stream),
        }
    }

    /// [`Channel::send`].
    ///
    /// # Errors
    ///
    /// As [`Channel::send`].
    pub async fn send(&self, data: &[u8]) -> Result<()> {
        self.core.send(data).await
    }

    /// [`Channel::send_to`]. Targets choose which devices are delivered the
    /// message; they are not a secret among members.
    ///
    /// # Errors
    ///
    /// As [`Channel::send_to`].
    pub async fn send_to(&self, devices: &[MemberId], data: &[u8]) -> Result<()> {
        self.core.send_to(devices, data).await
    }

    /// [`Channel::subscribe`].
    ///
    /// # Errors
    ///
    /// As [`Channel::subscribe`].
    pub async fn subscribe(&self) -> Result<Messages<Vec<u8>>> {
        self.core.subscribe(bytes).await
    }

    /// [`Channel::set`]. Empty data is how the channel clears a value, so
    /// it is refused here: use [`RawChannel::clear`].
    ///
    /// # Errors
    ///
    /// As [`Channel::set`]; [`Error::Invalid`] for empty data.
    pub async fn set(&self, value: &[u8]) -> Result<()> {
        if value.is_empty() {
            return Err(Error::Invalid("a value is not empty: clear it instead"));
        }
        self.core.set(value.to_vec()).await
    }

    /// [`Channel::clear`].
    ///
    /// # Errors
    ///
    /// As [`Channel::clear`].
    pub async fn clear(&self) -> Result<()> {
        self.core.clear().await
    }

    /// [`Channel::mine`].
    pub fn mine(&self) -> Option<Vec<u8>> {
        self.core.mine()
    }

    /// This device's own value as an entry, if it has set one: the value,
    /// with who this device is in its own view and an age of zero, in the
    /// shape of [`RawChannel::values`]' entries, which never hold it. A
    /// binding over bytes builds [`Presence::me`](crate::Presence::me) on
    /// it.
    pub async fn me(&self) -> Option<ChannelValue<Vec<u8>>> {
        let data = self.core.mine()?;
        self.core.own(data).await
    }

    /// [`Channel::values`].
    pub async fn values(&self) -> Vec<ChannelValue<Vec<u8>>> {
        self.core.values(bytes).await
    }

    /// [`Channel::watch`].
    pub fn watch(&self) -> Values<Vec<u8>> {
        self.core.watch(bytes)
    }
}

/// The messages other devices send on a channel.
pub struct Messages<T> {
    core: Core,
    decode: fn(&[u8]) -> Option<T>,
    receiver: broadcast::Receiver<crate::ephemeral::EphemeralReceived>,
}

impl<T> core::fmt::Debug for Messages<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("Messages").field(&self.core).finish()
    }
}

impl<T> Messages<T> {
    /// The next message; `None` once the device is gone. A reader that
    /// falls behind skips what it missed.
    pub async fn next(&mut self) -> Option<Message<T>> {
        let device = self.core.device().clone();
        let receiver = &mut self.receiver;
        let key = &self.core.key;
        loop {
            match receiver.recv().await {
                Ok(frame)
                    if !frame.slot
                        && frame.space == key.space
                        && frame.stream == key.stream
                        && frame.name == key.name =>
                {
                    let Some(data) = (self.decode)(&frame.data) else {
                        self.core.skipped_message();
                        continue;
                    };
                    let from = self
                        .core
                        .hub()
                        .senders(&device, key.space, &[frame.sender])
                        .await
                        .pop()?;
                    return Some(Message { from, data });
                }
                Ok(_) | Err(RecvError::Lagged(_)) => {}
                Err(RecvError::Closed) => return None,
            }
        }
    }
}

/// The values of other devices on a channel, each time they change.
pub struct Values<T> {
    core: Core,
    decode: fn(&[u8]) -> Option<T>,
    notes: Option<broadcast::Receiver<Note>>,
    /// What the last list yielded held: each device and its data.
    last: Vec<(MemberId, Vec<u8>)>,
    /// When a value of the last list stops being shown.
    deadline: Option<Duration>,
}

impl<T> core::fmt::Debug for Values<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("Values").field(&self.core).finish()
    }
}

impl<T> Values<T> {
    /// The values now, at the first call; then the values once they have
    /// changed: a value set, cleared, lost with its connection, or no
    /// longer shown. `None` once the device is gone.
    pub async fn next(&mut self) -> Option<Vec<ChannelValue<T>>> {
        let hub = self.core.hub();
        let device = self.core.device().clone();
        if self.notes.is_none() {
            hub.start(&device).await.ok()?;
            self.notes = Some(hub.notes());
            let held = hub.values(&device, &self.core.key).await;
            return Some(self.yielded(held));
        }
        loop {
            let wait = self
                .deadline
                .map(|deadline| deadline.saturating_sub(hub.now()));
            let notes = self.notes.as_mut()?;
            let woke = tokio::select! {
                note = notes.recv() => match note {
                    Ok(Note::Key(key)) => key == self.core.key,
                    Ok(Note::All) | Err(RecvError::Lagged(_)) => true,
                    Ok(Note::Gone) | Err(RecvError::Closed) => return None,
                },
                () = sleep(&device, wait) => true,
            };
            if !woke {
                continue;
            }
            // Changes that arrived together give one list.
            loop {
                match notes.try_recv() {
                    Ok(Note::Gone) | Err(broadcast::error::TryRecvError::Closed) => return None,
                    Ok(_) | Err(broadcast::error::TryRecvError::Lagged(_)) => {}
                    Err(broadcast::error::TryRecvError::Empty) => break,
                }
            }
            let held = hub.values(&device, &self.core.key).await;
            let now: Vec<(MemberId, Vec<u8>)> = held
                .values
                .iter()
                .map(|held| (held.from.device, held.data.clone()))
                .collect();
            if now == self.last {
                self.deadline = Self::ahead(&hub, held.deadline);
                continue;
            }
            return Some(self.yielded(held));
        }
    }

    fn yielded(&mut self, held: hub::HeldList) -> Vec<ChannelValue<T>> {
        self.last = held
            .values
            .iter()
            .map(|held| (held.from.device, held.data.clone()))
            .collect();
        self.deadline = Self::ahead(&self.core.hub(), held.deadline);
        self.core.decoded(held.values, self.decode)
    }

    /// A deadline still to come: one that has passed is no reason to read
    /// again.
    fn ahead(hub: &Hub, deadline: Option<Duration>) -> Option<Duration> {
        deadline.filter(|deadline| *deadline > hub.now())
    }
}

/// Ready once `wait` has passed on the device's tasks; never without one.
async fn sleep(device: &Device, wait: Option<Duration>) {
    match wait {
        Some(wait) => device.sleep(wait).await,
        None => std::future::pending().await,
    }
}

impl Device {
    /// The device's live channels' shared state.
    pub(super) fn channels(&self) -> Arc<Hub> {
        self.inner
            .channels
            .get_or_init(|| Arc::new(Hub::new(&self.inner)))
            .clone()
    }
}

/// Who each device is, in a space, as this device's view has it.
pub(super) fn sender(device: DeviceId, person: Option<[u8; 32]>, level: Option<Level>) -> Sender {
    Sender {
        device: MemberId::device(device),
        person: person.map(MemberId::from_bytes),
        level: level.unwrap_or(Level::Read),
    }
}
