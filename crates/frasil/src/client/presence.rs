//! Who is here: the live channel named `presence`, where each device that
//! entered keeps a slot value (ext-ephemeral.md, 2.3 The inner map).
//!
//! A device is here, in this device's view, while all of these hold:
//!
//! - it entered and has not left: presence is declared by the
//!   application, not derived from being connected;
//! - it is still a member of the space in this device's view
//!   (ext-ephemeral.md, 3.6 Membership against the current view);
//! - this device holds its value: a connection that carried it is still
//!   up, or was lost less than 17 seconds ago while another path may still
//!   carry the device;
//! - its value was heard, entered or kept alive, within the last 75
//!   seconds.
//!
//! The channel decides the last three, as it does for any value
//! ([`Channel`]): presence adds no timer and no frame of its own.

#[cfg(test)]
mod tests;

use super::{Channel, ChannelValue, Space, StreamId, Values};
use crate::error::Result;
use serde::Serialize;
use serde::de::DeserializeOwned;

/// The name of the channel presence is carried on.
const PRESENCE: &str = "presence";

/// Who is here in a space, or in one of its documents: the live channel
/// named `presence`, where each device that entered keeps a value of `T`,
/// as JSON (`serde_json`). Clones name the same presence.
///
/// - [`Presence::enter`] says this device is here, with a value; called
///   again, the new value takes the place of the old.
/// - [`Presence::leave`] says it is here no more; other devices drop it at
///   once.
/// - [`Presence::list`] and [`Presence::watch`] give the other devices
///   that are here, never this one: [`Presence::me`] gives this device's
///   own entry, to put beside them, and [`Presence::mine`] its value
///   alone.
///
/// Each entry ([`ChannelValue`]) gives the device, the person it belongs
/// to when this device knows it, its level, its value, and how long ago
/// its value was heard.
///
/// An entry is a device, not a person: a person with a laptop and a phone
/// is two entries, and this person's other devices are among the others.
/// To show each person once, group the entries by
/// `entry.from.person.unwrap_or(entry.from.device)`.
///
/// Entering belongs to the device, not to the handle: it lasts, and is
/// sent again every 15 seconds, after every handle is dropped, until
/// [`Presence::leave`]. It lasts across a lost connection: each connection
/// the device opens, or opens again, carries it with no call from the
/// application. It does not last across a restart: nothing of it is
/// stored, and the application enters again.
///
/// Another device drops this one when it leaves, when its membership ends,
/// when the connection that carried it is lost (17 seconds later while
/// another path may still carry this device), and when nothing of it has
/// been heard for 75 seconds.
///
/// An always-on peer carries presence only while its `ephemeral` extension
/// is on. No call reports a peer that does not: [`Presence::enter`]
/// succeeds, and the others' lists hold only the devices connected
/// directly, which in a browser is none.
///
/// Presence takes one of the 31 values a device keeps in a space
/// ([`Channel`]), and one more for each document it is narrowed to.
/// [`Space::channel`]`("presence")` is the same channel.
pub struct Presence<T> {
    channel: Channel<T>,
}

impl<T> Clone for Presence<T> {
    fn clone(&self) -> Self {
        Self {
            channel: self.channel.clone(),
        }
    }
}

impl<T> core::fmt::Debug for Presence<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("Presence").field(&self.channel).finish()
    }
}

impl Space {
    /// Who is here in the space: the live channel named `presence`, with a
    /// value of `T` per device ([`Presence`]).
    pub fn presence<T>(&self) -> Presence<T>
    where
        T: Serialize + DeserializeOwned + Send + 'static,
    {
        Presence {
            channel: self.named_channel(PRESENCE),
        }
    }
}

#[cfg(feature = "adapter-loro")]
impl super::Document {
    /// Who has this document open: the space's presence narrowed to the
    /// document ([`Presence::scoped`]).
    pub fn presence<T>(&self) -> Presence<T>
    where
        T: Serialize + DeserializeOwned + Send + 'static,
    {
        self.space().presence().scoped(self.id())
    }
}

impl<T> Presence<T>
where
    T: Serialize + DeserializeOwned + Send + 'static,
{
    /// Presence narrowed to one stream: a document, records or blobs. A
    /// device that entered the narrowed presence is not here in the
    /// space's, nor the reverse, nor in another stream's.
    pub fn scoped(&self, stream: StreamId) -> Presence<T> {
        Presence {
            channel: self.channel.scoped(stream),
        }
    }

    /// Says this device is here, with `value`. Called again, the new value
    /// takes the place of the old, as other devices see it. The value is
    /// kept first and sent as soon as it can be, so it is safe to call
    /// while offline; other devices see this device once a connection
    /// carries it, and a device that connects later sees it too.
    ///
    /// # Errors
    ///
    /// As [`Channel::set`]: `TooLarge` (an
    /// [`Error::Class`](crate::Error::Class)) when the JSON is over 16,384
    /// bytes, or when this device already keeps 31 values in the space;
    /// [`Error::Invalid`](crate::Error::Invalid) for a value that does not
    /// encode as JSON; [`Error::UnknownSpace`](crate::Error::UnknownSpace).
    pub async fn enter(&self, value: &T) -> Result<()> {
        self.channel.set(value).await
    }

    /// Says this device is here no more. Other devices drop it at once,
    /// through every connection that carries it. For a device that has not
    /// entered, it sends an empty value and changes nothing.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSpace`](crate::Error::UnknownSpace).
    pub async fn leave(&self) -> Result<()> {
        self.channel.clear().await
    }

    /// This device's own value, while it is entered.
    pub fn mine(&self) -> Option<T> {
        self.channel.mine()
    }

    /// This device's own entry, while it is entered: its value, with the
    /// device, its person and its level as this device sees them, and an
    /// age of zero. It is what [`Presence::list`] leaves out, in the same
    /// shape, for a list that shows this device too:
    ///
    /// ```no_run
    /// # async fn run(here: frasil::Presence<String>) {
    /// let mut everyone = here.list().await;
    /// everyone.extend(here.me().await);
    /// # }
    /// ```
    ///
    /// No frame carries it: it is there as soon as [`Presence::enter`]
    /// returns, connected or not.
    pub async fn me(&self) -> Option<ChannelValue<T>> {
        self.channel.own().await
    }

    /// The other devices that are here now, in device ID order: never this
    /// one ([`Presence::me`]). A list is who this device knows of now:
    /// a device that has just connected receives the others within a
    /// round trip, and lists fewer until then.
    pub async fn list(&self) -> Vec<ChannelValue<T>> {
        self.channel.values().await
    }

    /// Yields [`Presence::list`] now, and again after each change to it: a
    /// device that comes or goes, or a new value. A value kept alive is no
    /// change, so each [`ChannelValue::age`] is as of its list. This
    /// device's own [`Presence::enter`] and [`Presence::leave`] are no
    /// change to it either. [`Values::next`] gives `None` only once the
    /// device is closed: to stop watching, drop the watch.
    pub fn watch(&self) -> Values<T> {
        self.channel.watch()
    }

    /// How many values on this presence were skipped because their data
    /// was not JSON of `T`, as when another application uses the name
    /// `presence` for another type; a value read again counts once. The
    /// count is of what this handle and its clones read: a handle made
    /// anew by [`Space::presence`] starts at 0. For debugging.
    pub fn invalid_count(&self) -> u64 {
        self.channel.invalid_count()
    }
}
