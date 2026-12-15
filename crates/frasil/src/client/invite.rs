//! Admitting a device: by its person's comparison of a code (admission.md,
//! "Nearby pairing"), where the host shows an invitation, the newcomer
//! enters it, and both screens show one six-digit admission code; or by an
//! invite link (ext-invite-links.md), which `super::link` follows.

use super::Device;
#[cfg(feature = "iroh")]
use super::{Space, SpaceId};
use crate::error::{Error, Result};
#[cfg(feature = "iroh")]
use frasil_events::EventId;
#[cfg(feature = "iroh")]
use frasil_space::Level;
#[cfg(feature = "iroh")]
use frasil_store::store::MaybeSend;
#[cfg(feature = "iroh")]
use frasil_transport::ticket::{Ticket, TicketKind};
use std::future::Future;
#[cfg(feature = "iroh")]
use tokio::sync::oneshot;

/// An invitation into a space, waiting for its newcomer.
///
/// This device hosts it until a newcomer is admitted, another invitation
/// replaces it, [`Invitation::cancel`] withdraws it, or the device closes.
/// Dropping it ends none of these: the device goes on hosting it, and
/// admits a newcomer whose person and this device's both confirm the code.
#[cfg(feature = "iroh")]
#[derive(Debug)]
pub struct Invitation {
    text: String,
    space: SpaceId,
    done: oneshot::Receiver<Result<EventId>>,
    canceller: InvitationCanceller,
}

/// Cancels one [`Invitation`], from wherever the application holds it,
/// such as while another task waits in [`Invitation::admitted`]. Clones
/// share it; [`Invitation::canceller`] gives it.
#[cfg(feature = "iroh")]
#[derive(Debug, Clone)]
pub struct InvitationCanceller(crate::node::Withdrawal);

#[cfg(feature = "iroh")]
impl InvitationCanceller {
    /// Cancels the invitation, as [`Invitation::cancel`] says.
    pub fn cancel(&self) {
        self.0.withdraw();
    }
}

#[cfg(feature = "iroh")]
impl Invitation {
    /// The text the newcomer enters in [`Device::join`]: show it, or a QR
    /// code of it, or send it by any channel to the person invited, such
    /// as a message, when the two devices are on different networks.
    ///
    /// It is a nearby ticket, short enough for a QR code: this device's
    /// member endpoint key, the addresses it listens on, and its relays.
    /// It names nothing of the space and admits no one by itself: the
    /// newcomer still has to show the same admission code, which both
    /// people compare. It serves while this invitation is hosted, until a
    /// newcomer is admitted, another invitation replaces it or the
    /// application cancels it; every invitation of this device has the
    /// same text, so it serves again whenever a later one is hosted. It
    /// stops reaching this device once its member endpoint key rotates. Whoever
    /// reads it learns those addresses and relays, so send it only to the
    /// person invited.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The space it invites into.
    pub fn space(&self) -> SpaceId {
        self.space
    }

    /// Cancels the invitation: this device stops hosting it, and admits
    /// no one by it.
    ///
    /// - Before a newcomer connects, a newcomer that dials the invitation's
    ///   text later is not served by it. Every invitation of this device
    ///   has the same text, so a later invitation, while it is hosted,
    ///   serves a newcomer that holds this one's.
    /// - While a newcomer's exchange runs and before it reaches the code,
    ///   the connection is closed at once, as for a newcomer that dials an
    ///   invitation no longer hosted: no code is shown on either side, and
    ///   the newcomer's [`Device::join`] fails with a connection error.
    ///   `confirm` is never called.
    /// - While this device's person is asked, both screens show the code:
    ///   the newcomer is sent a Cancel, as when the person does not
    ///   confirm the code, the `confirm` future is dropped, and the
    ///   newcomer's [`Device::join`] fails with `Cancelled`. The connection
    ///   closes once the newcomer has read the Cancel, or a few seconds
    ///   after.
    /// - Once this device's person has confirmed the code, the admission
    ///   goes ahead, the grant signed and the welcome sent, and cancelling
    ///   has no effect. Which of the two comes first is decided at one
    ///   point, so either the admission completes or nothing is signed.
    ///
    /// Until then, [`Invitation::admitted`] fails with
    /// [`Error::Class`]`("Cancelled")` as soon as the invitation is
    /// cancelled. Cancelling an invitation that has ended, or that another
    /// has replaced, does nothing and leaves the newer invitation hosted.
    /// It may be called more than once, and after the device closed.
    pub fn cancel(&self) {
        self.canceller.cancel();
    }

    /// A handle that cancels this invitation, to keep where the
    /// application can reach it once [`Invitation::admitted`] has taken
    /// the invitation.
    pub fn canceller(&self) -> InvitationCanceller {
        self.canceller.clone()
    }

    /// Waits until the newcomer is admitted.
    ///
    /// # Errors
    ///
    /// `Mismatch` when either person did not confirm the code: this
    /// device's, after which the newcomer is sent a Cancel, or the
    /// newcomer's, whose Cancel this device reads. While this device's
    /// person compares, the `confirm` future is then dropped, and nothing
    /// is signed. A newcomer's Cancel that comes only after the grant was
    /// signed ends it with `Mismatch` too, once this device has removed
    /// the grant, of which the newcomer took nothing (admission.md, 3.2
    /// The approver, "A Cancel after the Result"). `AlreadyMember` when
    /// such a Cancel leaves the grant standing, as when this device's log
    /// shows the newcomer acting on it, and when the pairing's deadline, 90
    /// seconds after the newcomer dialed, passes once the grant is signed:
    /// the newcomer is in the roster, and may hold the space; a later
    /// invitation it pairs with admits it again when it took nothing
    /// ([`Space::invite`]). `AlreadyMember` too for a newcomer the space
    /// grants already; `SelfGrant` for this device's own keys; `Timeout`
    /// when the pairing's deadline passes before the grant is signed, as
    /// while a person still compares: nothing is signed; `Cancelled` when
    /// the application cancelled the invitation ([`Invitation::cancel`]),
    /// or the newcomer cancelled before the code was shown; the
    /// connection's failure; the store's failure while a removal is
    /// signed, with the grant standing; [`Error::Connection`] when the
    /// device closed before a newcomer came.
    pub async fn admitted(self) -> Result<()> {
        self.done
            .await
            .map_err(|_| Error::Connection("the device closed before a newcomer came".into()))?
            .map(drop)
    }
}

/// What an invitation's text names: a host's nearby endpoint, or an
/// invite link (ext-invite-links.md).
enum Invited {
    /// A host's nearby endpoint.
    #[cfg(feature = "iroh")]
    Nearby(Ticket),
    /// An invite link: the URL before `#`, if any, and the fragment.
    #[cfg(all(
        feature = "ext-invite-links",
        any(feature = "server", feature = "iroh", feature = "server-socket")
    ))]
    Link {
        base: Option<String>,
        fragment: String,
    },
}

impl Invited {
    fn read(text: &str) -> Result<Self> {
        #[cfg(feature = "iroh")]
        if let Ok(ticket) = Ticket::read(text.trim())
            && ticket.kind == TicketKind::Nearby
        {
            return Ok(Self::Nearby(ticket));
        }
        #[cfg(all(
            feature = "ext-invite-links",
            any(feature = "server", feature = "iroh", feature = "server-socket")
        ))]
        if let Some((base, fragment)) = super::link::split(text) {
            return Ok(Self::Link {
                base: base.map(str::to_owned),
                fragment: fragment.to_owned(),
            });
        }
        Err(Error::Invalid(
            "an invitation is the text that another device's Space::invite or \
             Space::invite_link shows",
        ))
    }
}

#[cfg(feature = "iroh")]
pub(super) async fn invite<F>(
    space: &Space,
    level: Level,
    name: &str,
    confirm: impl FnOnce(String, String) -> F + MaybeSend + 'static,
) -> Result<Invitation>
where
    F: Future<Output = bool> + MaybeSend + 'static,
{
    let offer = frasil_admission::Offer::new(level, space.default_history().await);
    invite_with(space, offer, name, confirm).await
}

/// [`invite`], with the offer the newcomer is admitted on.
#[cfg(feature = "iroh")]
pub(super) async fn invite_with<F>(
    space: &Space,
    offer: frasil_admission::Offer,
    name: &str,
    confirm: impl FnOnce(String, String) -> F + MaybeSend + 'static,
) -> Result<Invitation>
where
    F: Future<Output = bool> + MaybeSend + 'static,
{
    // Nearby admission carries no rank: it admits at most `write`, and an
    // explicit raise at a rank follows (roster.md, 2.3 Changes, "Ranks").
    if offer.level == Level::Administer {
        return Err(Error::Invalid(
            "nearby admission grants at most write; raise the member at a rank after",
        ));
    }
    let me = space.device.engine().device_id();
    let administers = space
        .read(|replica| replica.roster().is_administrator(&me.0))
        .await?;
    if !administers {
        return Err(Error::NotAllowed("inviting needs administer"));
    }
    let node = space.device.node().await?;
    let text = node
        .ticket(TicketKind::Nearby)
        .encode()
        .map_err(Error::class)?;
    let (done, withdrawal) =
        node.host_pairing_withdrawable(space.id().event(), offer, name, confirm);
    Ok(Invitation {
        text,
        space: space.id(),
        done,
        canceller: InvitationCanceller(withdrawal),
    })
}

pub(super) async fn join<F>(
    device: &Device,
    invitation: &str,
    name: &str,
    confirm: impl FnOnce(String, String) -> F,
) -> Result<super::Space>
where
    F: Future<Output = bool>,
{
    match Invited::read(invitation)? {
        #[cfg(feature = "iroh")]
        Invited::Nearby(ticket) => {
            let node = device.node().await?;
            let joined = node.join(&ticket, name, confirm).await?;
            device.present(joined.space);
            Ok(Space::new(device.clone(), SpaceId::of(joined.space)))
        }
        #[cfg(all(
            feature = "ext-invite-links",
            any(feature = "server", feature = "iroh", feature = "server-socket")
        ))]
        Invited::Link { base, fragment } => {
            let _ = name;
            super::link::join_link(device, base.as_deref(), &fragment, confirm).await
        }
    }
}
