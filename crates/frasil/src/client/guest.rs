//! Guests, as an application sees them (ext-guests.md): a guest is a
//! device admitted for a session, which reaches one space and nothing
//! else, reads what the space held before, or with [`Guest::from_now_on`]
//! only what is shared from its admission on, and leaves when its session
//! ends. A carve-out's guest is always admitted from now on.

use super::{Device, Space};
use crate::error::{Error, Result};
use frasil_space::ext_guests::{Preset, SESSION_BYTES};
use frasil_space::{HistoryMode, Level};
#[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
use frasil_store::store::MaybeSend;
#[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
use std::future::Future;
use std::time::Duration;

/// The terms on which a guest is admitted: its level, its session, how
/// long the session lasts, whether it reads what the space held before,
/// and whether its device keeps anything at rest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Guest {
    level: Level,
    session: [u8; SESSION_BYTES],
    lifetime: Option<Duration>,
    history: HistoryMode,
    nothing_at_rest: bool,
}

impl Guest {
    /// A guest at `level` (`read` or `write`) of `session`: 16 random
    /// bytes the application draws once per session, and names again to
    /// end it with [`Space::end_session`]. It is admitted with history
    /// unless [`Guest::from_now_on`] says otherwise, and from now on
    /// whatever its terms say when the space is a carve-out
    /// (`Document::carve_out`).
    pub fn new(level: Level, session: [u8; SESSION_BYTES]) -> Self {
        Self {
            level,
            session,
            lifetime: None,
            history: HistoryMode::WithHistory,
            nothing_at_rest: false,
        }
    }

    /// Ends the session `lifetime` after the admission, at most 30 days:
    /// the guest's own device stops writing then, and an administering
    /// device removes it.
    #[must_use]
    pub fn lasting(mut self, lifetime: Duration) -> Self {
        self.lifetime = Some(lifetime);
        self
    }

    /// Admits the guest with history (ext-guests.md, 2.1 The guest preset,
    /// `history`): it reads what the space held before it was admitted,
    /// its files included, fetched from the members or the peer it
    /// connects to, as a device admitted with
    /// [`HistoryMode::WithHistory`](crate::HistoryMode::WithHistory) does.
    /// A guest is admitted so unless [`Guest::from_now_on`] says
    /// otherwise; this undoes that. A carve-out's guest is admitted from
    /// now on all the same (ext-restricted-spaces.md, 3.6 Carve-out
    /// administration and the guest): it is no member of the space the
    /// carve-out grants, and only its snapshot carries that space's
    /// membership, which it needs to check who writes the document. Either
    /// way, ending the session removes it.
    #[must_use]
    pub fn with_history(mut self) -> Self {
        self.history = HistoryMode::WithHistory;
        self
    }

    /// Admits the guest from now on (ext-guests.md, 2.1 The guest preset,
    /// `history`), for a guest that must not read the past: it reads what
    /// is shared from its admission on, and the files put after it; one
    /// put before is listed, and reading it fails with `Sealed`. It starts
    /// from a snapshot of the space at its admission, and a document a
    /// member edits concurrently with the admission can stop updating on
    /// it. A guest that also keeps nothing at rest is admitted this way
    /// only by [`Space::invite_guest`]. A carve-out's guest is admitted so
    /// whatever its terms say.
    #[must_use]
    pub fn from_now_on(mut self) -> Self {
        self.history = HistoryMode::FromNowOn;
        self
    }

    /// Asks the guest's device to keep the space in memory only, never at
    /// rest. It binds honest clients only. What the space held before is
    /// kept in memory only too.
    #[must_use]
    pub fn nothing_at_rest(mut self) -> Self {
        self.nothing_at_rest = true;
        self
    }

    /// The session.
    pub fn session(&self) -> [u8; SESSION_BYTES] {
        self.session
    }

    /// The guest preset, its `expires_at` from this device's wall clock.
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    fn preset(&self, device: &Device) -> Result<Preset> {
        if self.level == Level::Administer {
            return Err(Error::Invalid(
                "a guest reads or writes, and never administers",
            ));
        }
        let mut preset = Preset::new(self.level, self.session);
        preset.history = self.history;
        preset.nothing_at_rest = self.nothing_at_rest;
        if let Some(lifetime) = self.lifetime {
            if lifetime.as_secs() > frasil_space::ext_guests::SESSION_LIFETIME_MAX {
                return Err(Error::Invalid("a session lasts at most 30 days"));
            }
            let wall = device
                .engine()
                .platform()
                .clock
                .wall()
                .ok_or(Error::NotAllowed("a session's end needs a wall clock"))?;
            preset.expires_at = Some(wall.saturating_add(lifetime.as_secs()));
        }
        Ok(preset)
    }
}

impl Space {
    /// The guest preset for these terms in this space: the history its
    /// terms ask for, except in a carve-out, where
    /// [`Space::default_history`] is from now on and a guest is granted so
    /// whatever its terms say (ext-restricted-spaces.md, 3.6 Carve-out
    /// administration and the guest). Its terms cannot tell a default from
    /// a request for history.
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    async fn guest_preset(&self, guest: &Guest) -> Result<Preset> {
        let mut preset = guest.preset(self.device())?;
        if self.default_history().await == HistoryMode::FromNowOn {
            preset.history = HistoryMode::FromNowOn;
        }
        Ok(preset)
    }

    /// Invites a guest on these terms: as [`Space::invite`], and the
    /// device admitted is a guest of the session. In a carve-out, the
    /// guest is admitted from now on whatever its terms say.
    ///
    /// # Errors
    ///
    /// As [`Space::invite`]; [`Error::Invalid`] for terms that do not
    /// read.
    #[cfg(feature = "iroh")]
    pub async fn invite_guest<F>(
        &self,
        guest: &Guest,
        name: &str,
        confirm: impl FnOnce(String, String) -> F + MaybeSend + 'static,
    ) -> Result<super::Invitation>
    where
        F: Future<Output = bool> + MaybeSend + 'static,
    {
        let offer = frasil_admission::ext_guests::guest_offer(&self.guest_preset(guest).await?);
        super::invite::invite_with(self, offer, name, confirm).await
    }

    /// Admits a guest on these terms, through the exchange mailbox its
    /// [`Joining::text`](super::Joining::text) names: as [`Space::admit`],
    /// and the device admitted is a guest of the session.
    ///
    /// In a carve-out, the guest is admitted from now on whatever its terms
    /// say. A guest that keeps nothing at rest is admitted this way only
    /// with history: one admitted [from now on](Guest::from_now_on) takes
    /// its snapshot on a nearby connection, never from a peer
    /// (ext-guests.md, 3.1 Admitting a guest), so [`Space::invite_guest`]
    /// admits it, and admits a carve-out's guest that keeps nothing at
    /// rest.
    ///
    /// # Errors
    ///
    /// As [`Space::admit`]; [`Error::Invalid`] for terms that do not read;
    /// [`Error::Unsupported`] for a guest that keeps nothing at rest and is
    /// admitted from now on, which a carve-out's guest always is.
    #[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
    pub async fn admit_guest<F>(
        &self,
        code: &str,
        guest: &Guest,
        name: &str,
        confirm: impl FnOnce(String, String) -> F + MaybeSend + 'static,
    ) -> Result<()>
    where
        F: Future<Output = bool> + MaybeSend + 'static,
    {
        let offer = frasil_admission::ext_guests::guest_offer(&self.guest_preset(guest).await?);
        super::exchange::admit(self, None, code, offer, None, name, confirm).await
    }

    /// Ends a session: every guest of it is removed in one change of the
    /// membership, and reads nothing written after.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when no guest of the session is in;
    /// [`Error::NotAllowed`] unless this device administers the space.
    pub async fn end_session(&self, session: [u8; SESSION_BYTES]) -> Result<()> {
        self.settle_view().await;
        self.device
            .engine()
            .end_session(self.id().event(), &session)
            .await
            .map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A guest is admitted with history unless its terms ask for from now
    /// on (roster.md, 2.3 Changes, "History"), and `with_history` undoes
    /// that ask.
    #[test]
    fn a_guest_is_admitted_with_history_unless_asked_otherwise() {
        let guest = Guest::new(Level::Read, [1; SESSION_BYTES]);
        assert_eq!(guest.history, HistoryMode::WithHistory);
        let from_now_on = guest.clone().from_now_on();
        assert_eq!(from_now_on.history, HistoryMode::FromNowOn);
        assert_eq!(from_now_on.with_history().history, HistoryMode::WithHistory);
        assert_eq!(
            frasil_space::ext_guests::Preset::new(Level::Read, [1; SESSION_BYTES]).history,
            HistoryMode::WithHistory
        );
    }
}
