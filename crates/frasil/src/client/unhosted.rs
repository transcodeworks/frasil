//! Unhosted spaces (ext-unhosted-spaces.md): a space whose genesis marks it
//! so that no always-on peer ever hosts it. Its members' devices sync it
//! among themselves over member connections; this device presents it to no
//! peer, stores nothing of it there and deposits nothing of it in a peer's
//! mailbox, on every connection, one opened for a mailbox alone included.
//! What needs a peer is refused at once with [`Error::Unhosted`].

use super::Space;
#[cfg(feature = "ext-unhosted-spaces")]
use super::{Device, SpaceId};
use crate::error::{Error, Result};

#[cfg(feature = "ext-unhosted-spaces")]
impl Device {
    /// Creates a space that this device administers and that no always-on
    /// peer ever hosts (ext-unhosted-spaces.md). The mark is in the space's
    /// genesis: it never changes, and every member's device reads it and
    /// keeps the space off every peer, after a restart too, with nothing
    /// for the application to repeat. A peer this device is connected to
    /// for other spaces never learns the space's ID.
    ///
    /// Members' devices sync the space over member connections: on a local
    /// network ([`Options::local_discovery`](super::Options::local_discovery)),
    /// at the addresses kept from earlier connections, and through iroh
    /// relays, those [`Options::relay`](super::Options::relay) names and
    /// those learned from any peer the device is connected to. Admit
    /// members with [`Space::invite`] nearby, a person's new device over a
    /// direct connection, or [`Space::admit_member`]; calls that need a
    /// peer return [`Error::Unhosted`] at once. A change is durable once
    /// another member's device acknowledges it, and a blob this device puts
    /// stays on it until the application drops it with
    /// [`Blobs::drop_local`](super::Blobs::drop_local).
    ///
    /// # Errors
    ///
    /// [`Error::NoRandomness`]; the store's.
    pub async fn create_unhosted_space(&self) -> Result<Space> {
        self.create_unhosted(None).await
    }

    /// [`Device::create_unhosted_space`], with a descriptor that names
    /// `kind`, as [`Device::create_space_of_kind`] does.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a kind that is empty or longer than 255
    /// bytes; as [`Device::create_unhosted_space`].
    pub async fn create_unhosted_space_of_kind(&self, kind: &str) -> Result<Space> {
        if kind.is_empty() || kind.len() > frasil_space::MAX_APPLICATION_BYTES {
            return Err(Error::Invalid("a space kind is 1 to 255 bytes"));
        }
        self.create_unhosted(Some(kind.to_owned())).await
    }

    async fn create_unhosted(&self, application: Option<String>) -> Result<Space> {
        let descriptor = frasil_space::Descriptor {
            kind: frasil_space::DescriptorKind::Unhosted,
            parent: None,
            application,
        };
        let id = self
            .engine()
            .create_space_as(frasil_space::Policy::default(), descriptor)
            .await?;
        self.grant_own_person(id).await?;
        Ok(Space::new(self.clone(), SpaceId::of(id)))
    }
}

impl Space {
    /// Whether the space is unhosted (ext-unhosted-spaces.md): no
    /// always-on peer hosts it, and this device shows it to none. False
    /// until the device holds the space's genesis.
    #[cfg(feature = "ext-unhosted-spaces")]
    pub async fn is_unhosted(&self) -> bool {
        self.device().engine().is_unhosted(&self.id().event()).await
    }

    /// Refuses, in an unhosted space, a grant whose welcome only a member
    /// connection can carry, in a build that has none, such as a browser's
    /// (ext-unhosted-spaces.md, "Admission and welcomes").
    pub(super) async fn refuse_without_member_connections(&self) -> Result<()> {
        if cfg!(feature = "iroh") {
            return Ok(());
        }
        self.refuse_unhosted(
            "this build has no member connections, so no welcome to an unhosted space reaches anyone",
        )
        .await
    }

    /// Refuses `what`, which needs an always-on peer, in an unhosted space
    /// (ext-unhosted-spaces.md, "What is refused").
    pub(super) async fn refuse_unhosted(&self, what: &'static str) -> Result<()> {
        if self.device().engine().is_unhosted(&self.id().event()).await {
            return Err(Error::Unhosted(what));
        }
        Ok(())
    }
}
