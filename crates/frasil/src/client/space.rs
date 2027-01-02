//! A space, as an application sees it: its members and its streams.

use super::{Device, MemberId, SpaceId, StreamId};
use crate::error::{Error, Result};
use crate::write_state::WriteState;
use frasil_space::{Level, MemberRef, MemberType};
#[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
use frasil_store::store::MaybeSend;
#[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
use std::future::Future;

/// How long a change of members or keys waits at most, before it is
/// refused, for this device to judge the space events it holds
/// ([`Space::settle_view`]): a checkpoint's record object usually arrives
/// within a second of the events that need it.
pub(super) const SETTLE_VIEW: std::time::Duration = std::time::Duration::from_secs(5);

/// A space this device holds. Clones name the same space.
#[derive(Debug, Clone)]
pub struct Space {
    pub(super) device: Device,
    id: SpaceId,
}

/// What kind of member a space names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum MemberKind {
    /// A device.
    Device,
    /// A person, with every device on its device list.
    Person,
    /// Another space, with every member of it.
    Space,
}

/// A member of a space.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Member {
    /// Its ID.
    pub id: MemberId,
    /// What it is.
    pub kind: MemberKind,
    /// What it may do.
    pub level: Level,
    /// The name it was admitted with, if any: shown, never checked.
    pub name: Option<String>,
    /// Its rank, 0 to 255, while it administers: a larger rank outranks a
    /// smaller one (roster.md, 2.3 Changes, "Ranks").
    pub rank: Option<u8>,
    /// Whether it administers marked dormant, as a recovery member is: a
    /// checkpoint does not wait for it.
    pub dormant: bool,
}

/// What kind of stream a stream is: which adapter reads it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum StreamKind {
    /// A Loro document.
    Document,
    /// A Records table set.
    Records,
    /// A set of blobs.
    Blobs,
    /// Another adapter's stream, by its adapter type.
    Other(String),
}

impl StreamKind {
    pub(crate) fn of(adapter_type: &str) -> Self {
        match adapter_type {
            "frasil:loro" => Self::Document,
            "frasil:records" => Self::Records,
            "frasil:blobs" => Self::Blobs,
            other => Self::Other(other.to_owned()),
        }
    }
}

/// A stream of a space.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct StreamInfo {
    /// Its ID.
    pub id: StreamId,
    /// Its kind.
    pub kind: StreamKind,
}

impl Space {
    pub(super) fn new(device: Device, id: SpaceId) -> Self {
        Self { device, id }
    }

    /// The space's ID.
    pub fn id(&self) -> SpaceId {
        self.id
    }

    /// The device the space is held by.
    pub fn device(&self) -> &Device {
        &self.device
    }

    /// Whether this device keeps nothing of the space at rest: its grant,
    /// or the offer that admitted it, carries `frasil.nothing-at-rest`, so
    /// the space's keys, events, objects and snapshot stay in memory only
    /// and are forgotten when the session ends, the device is removed, it
    /// leaves, or the application closes the device (ext-guests.md,
    /// "Nothing at rest"). An application keeps no copy of such a space's
    /// content in its own files or caches either.
    pub async fn keeps_nothing_at_rest(&self) -> bool {
        self.device.engine().is_memory_only(&self.id.event()).await
    }

    /// Whether this device joined the space "from now on" and no longer
    /// finds the space snapshot it started from (at-rest.md, 2.8 Held
    /// objects). What was written before it joined is then not on this
    /// device whole: a document holding operations it cannot apply is
    /// refused with [`Error::Class`]`("Missing")`, and a document begun
    /// before it joined and not written since is not held here at all, so
    /// it reads as empty, as a new one does. The device also compacts
    /// nothing, makes no space snapshot for another newcomer and admits
    /// no one "from now on". The members that hold the space whole read
    /// these documents whole.
    pub async fn snapshot_missing(&self) -> bool {
        self.read(|replica| replica.snapshot_missing())
            .await
            .unwrap_or(false)
    }

    /// The documents of the space that are behind their base on this
    /// device: it joined "from now on", and holds an edit that rests on
    /// history the state it started each from left out, or an accept of a
    /// suggestion made before it joined (units.md, 3.8
    /// Rebuilds, "A document behind its base"). Such an edit, and every
    /// edit written over it, waits; the device asks the next member it
    /// syncs with directly, at `write` or above, for a fresh state of the
    /// document, and the edits show once it takes one. Meanwhile it
    /// compacts and moves none of these documents, makes no space snapshot
    /// for another newcomer, and admits no one "from now on": such a grant
    /// fails with [`Error::NotAllowed`]. Connecting to a member that holds
    /// the space whole ends it; always-on peers alone do not. Empty when no
    /// document is behind.
    pub async fn behind_their_base(&self) -> Vec<StreamId> {
        self.read(|replica| {
            replica
                .behind_their_base()
                .into_iter()
                .map(StreamId::from_bytes)
                .collect()
        })
        .await
        .unwrap_or_default()
    }

    /// This device's level in the space; `None` once it is no member.
    pub async fn level(&self) -> Option<Level> {
        let me = self.device.engine().device_id();
        self.read(|replica| replica.level_of(&me))
            .await
            .ok()
            .flatten()
    }

    /// A 32-byte key for the application's own data of this space on this
    /// device, as [`Device::derive_key`](super::Device::derive_key) gives,
    /// under the space's log key instead of the device's store secret
    /// (at-rest.md, "Application keys"). It goes with the space: once the
    /// device forgets the space, no call gives it again, and a space held
    /// again later gives another.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for an empty purpose; [`Error::UnknownSpace`] once
    /// the device no longer keeps the space.
    pub async fn derive_key(&self, purpose: &str) -> Result<zeroize::Zeroizing<[u8; 32]>> {
        if purpose.is_empty() {
            return Err(Error::Invalid("a key's purpose is not empty"));
        }
        self.device
            .engine()
            .app_key(Some(&self.id.event()), purpose.as_bytes())
            .await
    }

    /// The kind of space the application made it, set when it was created
    /// with [`Device::create_space_of_kind`](super::Device::create_space_of_kind);
    /// `None` for a space created without one. Every member reads it.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSpace`] when the device no longer holds the space.
    pub async fn kind(&self) -> Result<Option<String>> {
        self.read(|replica| replica.application().map(str::to_owned))
            .await
    }

    /// Whether this device writes here only suggestions: it reaches the
    /// space at `write`, and its strongest path carries `suggest`
    /// narrowing, whether through its own grant, its person's or a granted
    /// space's (units.md, "`suggest`"). Its edits then stay suggestions
    /// until a writer accepts them. `false` for a full writer, an
    /// administrator, a reader and a device that is no member.
    pub async fn can_suggest(&self) -> bool {
        let me = self.device.engine().device_id();
        self.read(|replica| {
            replica.level_of(&me) == Some(Level::Write)
                && replica.capabilities_of(&me).is_suggester()
        })
        .await
        .unwrap_or(false)
    }

    /// The members this device is connected to for this space now, over a
    /// member connection: on the local network or through a relay
    /// (transport.md, "The iroh binding"). With no always-on peer, changes
    /// move only while the other side is among them.
    #[cfg(feature = "iroh")]
    pub fn connected_members(&self) -> Vec<MemberId> {
        self.device
            .engine()
            .links()
            .connected(&self.id().event())
            .into_iter()
            .map(MemberId::device)
            .collect()
    }

    /// The space's members as this device's view of it has them.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSpace`].
    pub async fn members(&self) -> Result<Vec<Member>> {
        self.read(|replica| {
            replica
                .roster()
                .members_in()
                .filter_map(|(member, state)| {
                    let kind = match member.kind {
                        MemberType::Device => MemberKind::Device,
                        MemberType::Person => MemberKind::Person,
                        MemberType::Space => MemberKind::Space,
                        MemberType::Invite => return None,
                    };
                    Some(Member {
                        id: MemberId::from_bytes(member.id),
                        kind,
                        level: state.level,
                        name: state.label.clone(),
                        rank: state.rank,
                        dormant: state.level == Level::Administer
                            && state.capabilities.iter().any(|c| {
                                c.name == frasil_space::checkpoint::DORMANT
                                    && c.mode == frasil_space::CapabilityMode::Extends
                            }),
                    })
                })
                .collect()
        })
        .await
    }

    /// Removes a member. The space rotates its keys, so the member reads
    /// nothing written after; devices still connected heal and cascade by
    /// themselves.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when no member has this ID; [`Error::NotAllowed`]
    /// unless this device administers the space;
    /// [`Error::SyncBeforeWriting`] until this device has synced the space,
    /// as after a restore, or when it must first judge a change of
    /// members it holds: nothing was signed.
    pub async fn remove(&self, member: MemberId) -> Result<()> {
        let found: Option<MemberRef> = self
            .read(|replica| {
                replica
                    .roster()
                    .members_in()
                    .map(|(member, _)| *member)
                    .find(|m| m.id == *member.as_bytes() && m.kind != MemberType::Invite)
            })
            .await?;
        let member = found.ok_or(Error::Invalid("no member of the space has this ID"))?;
        self.settle_view().await;
        self.device
            .engine()
            .remove(self.id.event(), member)
            .await
            .map(drop)
    }

    /// The space's streams that this device holds a change of.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSpace`].
    pub async fn streams(&self) -> Result<Vec<StreamInfo>> {
        self.read(|replica| {
            let system = replica.system_stream();
            replica
                .streams()
                .filter(|(id, _)| Some(**id) != system)
                .map(|(id, adapter_type)| StreamInfo {
                    id: StreamId::from_bytes(*id),
                    kind: StreamKind::of(adapter_type),
                })
                .collect()
        })
        .await
    }

    /// Number of locally authored events not yet acknowledged at the same
    /// durability boundary as [`Space::flush`]. This includes roster, key
    /// and storage events as well as units, those of the system stream
    /// such as the device's key-set statement among them, not application
    /// operations.
    /// An always-on peer's acknowledgement counts; in a space without an
    /// always-on peer, another member's acknowledgement counts instead, as
    /// it always does in an unhosted space.
    pub async fn pending_authored_changes(&self) -> u64 {
        self.device.engine().outbox(&self.id.event()).await.len() as u64
    }

    /// Whether every change this device made in the space is durable: an
    /// always-on peer, or the members it must reach, acknowledged it.
    pub async fn is_durable(&self) -> bool {
        self.pending_authored_changes().await == 0
    }

    /// Sends every change this device made in the space that is not yet
    /// durable, and waits until it is, as [`Space::is_durable`] says: for
    /// example after [`Space::set_level`], before the device closes or goes
    /// offline. A change of who administers and its twin in the
    /// administrator skeleton go to each connected peer at once, each on
    /// its own connection (peers.md, "Administration connections").
    ///
    /// # Errors
    ///
    /// [`Error::Connection`] when the changes are not durable within 30
    /// seconds, as when no peer is connected: they stay on this device,
    /// which sends them once it reaches a peer. While waiting, it retries
    /// the administration connection once per second, less often at a
    /// peer whose connections stored nothing, after a wait that doubles
    /// from one second to 20.
    pub async fn flush(&self) -> Result<()> {
        #[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
        {
            const DURABLE_WITHIN: std::time::Duration = std::time::Duration::from_secs(30);
            const STEP: std::time::Duration = std::time::Duration::from_millis(50);
            #[cfg(feature = "ext-libraries")]
            self.device.send_held_ticket(self.id.event());
            self.device.administer(self.id.event()).await;
            let mut waited = std::time::Duration::ZERO;
            let mut since = std::time::Duration::ZERO;
            while !self.is_durable().await && waited < DURABLE_WITHIN {
                self.device.sleep(STEP).await;
                waited += STEP;
                since += STEP;
                if since >= std::time::Duration::from_secs(1) {
                    since = std::time::Duration::ZERO;
                    self.device.administer(self.id.event()).await;
                }
            }
        }
        if self.is_durable().await {
            Ok(())
        } else {
            Err(self.not_durable().await)
        }
    }

    /// Waits until every change this device made in the space is durable,
    /// as [`Space::is_durable`] says, for at most `within`, and returns as
    /// soon as it is. Like [`Space::flush`], it drives the administration
    /// connection the space needs itself, a new space's included (peers.md,
    /// "Administration connections"); unlike `flush`, it returns at the
    /// acknowledgement without waiting for that connection to close, which
    /// then finishes on the device's tasks.
    ///
    /// # Errors
    ///
    /// [`Error::Connection`] when the changes are not durable within
    /// `within`: they stay on this device, which sends them once it
    /// reaches a peer.
    pub async fn wait_durable(&self, within: std::time::Duration) -> Result<()> {
        const STEP: std::time::Duration = std::time::Duration::from_millis(25);
        if self.is_durable().await {
            return Ok(());
        }
        let waiting = async {
            let mut waited = std::time::Duration::ZERO;
            while waited < within {
                let step = STEP.min(within - waited);
                self.device.sleep(step).await;
                waited += step;
                if self.is_durable().await {
                    return true;
                }
            }
            false
        };
        // The administration connection is driven here for the whole wait,
        // its checks of durability included; what is left of it once the
        // wait ends finishes on the device's tasks.
        #[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
        let durable = {
            let device = self.device.clone();
            let space = self.id.event();
            // A new space's ticket that a closed connection handed back
            // goes again first: the peer stores nothing of a space it does
            // not host (ext-libraries.md, 3.3 Attaching).
            #[cfg(feature = "ext-libraries")]
            device.send_held_ticket(space);
            let mut administering: Option<frasil_store::BoxFuture<'static, ()>> =
                Some(Box::pin(async move { device.administer(space).await }));
            let durable = drive_beside(&mut administering, waiting).await;
            if let Some(task) = administering {
                self.device.spawn(task);
            }
            durable
        };
        #[cfg(not(any(feature = "server", feature = "iroh", feature = "server-socket")))]
        let durable = waiting.await;
        if durable {
            Ok(())
        } else {
            Err(self.not_durable().await)
        }
    }

    /// The failure of a wait for durability: no peer, or in an unhosted
    /// space no other member, holds this device's changes yet.
    async fn not_durable(&self) -> Error {
        Error::Connection(
            if self.device.engine().is_unhosted(&self.id.event()).await {
                "no other member's device holds this device's changes yet; they stay on this device"
                    .into()
            } else {
                "no peer holds this device's changes yet; they stay on this device".into()
            },
        )
    }

    /// Whether an edit in the space goes through now, and if not, why:
    /// [`WriteState::Ready`]; [`WriteState::Waiting`] while it fails for a
    /// reason that ends by itself once the device has synced or the space
    /// has moved on, as after a restore, while the device cannot open the
    /// space yet, or while the space owes a rotation; or
    /// [`WriteState::Refused`] while it fails for one that waiting does not
    /// change, as a read-only level, a sent leave request or a space that
    /// needs a later version. [`WriteWait`](crate::WriteWait) and
    /// [`WriteRefusal`](crate::WriteRefusal) name the reason, and the error
    /// an edit fails with meanwhile.
    ///
    /// It says nothing of one document alone: an edit of a released
    /// document, or of one that lacks its past, fails with that document's
    /// own error. It can change more than once while the device is open;
    /// [`Space::observe_write_state`] follows it.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSpace`] once the device no longer holds the space,
    /// or while it follows it only to check a welcome.
    pub async fn write_state(&self) -> Result<WriteState> {
        self.device.engine().write_state(&self.id.event()).await
    }

    /// Whether no edit in the space waits for something that ends by
    /// itself: `false` exactly while [`Space::write_state`] is
    /// [`WriteState::Waiting`], and while the device follows the space
    /// only to check a welcome. While it is `false`, every edit there
    /// fails; once the device has synced the space, or the space has moved
    /// on, it turns `true`. For example, it is `false` while a device
    /// opened as
    /// restored has not synced the space since (at-rest.md, 3.6 "After a
    /// restore"; events.md, 3.8 "Restored devices sync before writing"),
    /// while the device lacks events it signed there itself, while it
    /// cannot open the space yet because it waits for keys or a member's
    /// snapshot, while the space owes a rotation for a member it lost, and
    /// while the next edit would build on a checkpoint the device does not
    /// accept yet.
    ///
    /// It is `true` where an edit is refused for a reason that waiting does
    /// not change: a level below `write`, a sent leave request, a space
    /// that needs a later version, and a space the device no longer holds.
    /// [`Space::write_state`] tells these from [`WriteState::Ready`];
    /// [`Space::level`] and [`Space::needs_later_version`] tell them too.
    /// So a `true` does not promise that an edit goes through, and a
    /// `false` is not a refusal:
    /// show "opening…" or "syncing…", not "read-only", and observe it
    /// rather than read it once, since it can turn `false` again, as after
    /// a member is removed.
    ///
    /// A device may also have to sync before it changes members or keys
    /// there while this is `true`, after a restart or while it holds a
    /// change of members it cannot judge yet, and its edits go through
    /// meanwhile: see [`Error::SyncBeforeWriting`]. An administering
    /// device that has yet to sign again its own removals beside a waiting
    /// checkpoint signs them before anything else, so its edits fail with
    /// that error too until it may, while this is `true`.
    pub async fn is_write_ready(&self) -> bool {
        self.device.engine().may_write(&self.id.event()).await
    }

    /// Waits until this device may write in the space, as
    /// [`Space::is_write_ready`] says, for at most `within`, and returns at
    /// once when it already may. The device syncs the space on its own
    /// connections, to a peer or a member, while this waits; once what the
    /// edit waits for has arrived, it returns. It does not wait for what
    /// waiting does not change: where [`Space::write_state`] is
    /// [`WriteState::Refused`], it returns at once, and the edit still
    /// fails.
    ///
    /// ```ignore
    /// let device = Device::open(storage, unlock_key).await?;
    /// let space = device.space(id).await?;
    /// space.wait_write_ready(Duration::from_secs(30)).await?;
    /// space.document(note).await?.edit(|doc| /* ... */).await?;
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::SyncBeforeWriting`] when the edit still waits after
    /// `within`, as when no peer or member that holds what it waits for is
    /// reachable: writes there keep failing until it has arrived.
    pub async fn wait_write_ready(&self, within: std::time::Duration) -> Result<()> {
        const STEP: std::time::Duration = std::time::Duration::from_millis(25);
        let mut waited = std::time::Duration::ZERO;
        loop {
            if self.is_write_ready().await {
                return Ok(());
            }
            if waited >= within {
                return Err(Error::SyncBeforeWriting);
            }
            let step = STEP.min(within - waited);
            self.device.sleep(step).await;
            waited += step;
        }
    }

    /// Waits, [`SETTLE_VIEW`] at most, while this device holds back from
    /// changing members or keys in the space because it holds a space
    /// event it cannot judge yet, or one it had placed waits again, so that
    /// a change asked for while the space syncs is signed once what it
    /// waits for has arrived (roster.md, 3.18 Handing out keys while an
    /// event waits). Each refresh wakes it, and it returns as soon as the
    /// device may sign; what still holds it back after that the signing
    /// refuses with [`Error::SyncBeforeWriting`].
    pub(super) async fn settle_view(&self) {
        let within = self.device.sleep(SETTLE_VIEW);
        let _ = self
            .device
            .engine()
            .view_settled(&self.id.event(), within)
            .await;
    }

    /// The history mode this device admits a newcomer with when the caller
    /// names none, as [`Space::invite`], [`Space::admit`],
    /// [`Space::invite_link`] and [`Space::invite_guest`] do (roster.md, 2.3
    /// Changes, "History"): "with history", except in a space carved out of
    /// another (`Document::carve_out`), where it is "from now on". A device
    /// outside the space a carve-out grants receives that space's
    /// membership, by which it checks a writer who reaches the carve-out
    /// through it, only from the snapshot of an admission from now on
    /// (ext-restricted-spaces.md, 3.6 Carve-out administration and the
    /// guest); admitted with history, it would hold every unit of such a
    /// writer. A call that names a mode, as [`Space::invite_with`] does,
    /// admits with that mode; a carve-out's guest is admitted from now on
    /// whatever its terms say. "With history" for a space this device holds
    /// no replica of, which those calls then refuse.
    pub async fn default_history(&self) -> frasil_space::HistoryMode {
        #[cfg(feature = "ext-restricted-spaces")]
        if self
            .read(|replica| replica.restricted.carve_out_of.is_some())
            .await
            .unwrap_or(false)
        {
            return frasil_space::HistoryMode::FromNowOn;
        }
        frasil_space::HistoryMode::WithHistory
    }

    /// Invites a device into the space at `level`. The invitation's
    /// [`text`](super::Invitation::text) goes to the newcomer, shown as text
    /// or a QR code, and its person enters it in [`Device::join`]. Both
    /// screens then show the same six-digit admission code: `confirm` is
    /// given the code and the newcomer's name, and its future says whether
    /// this device's person saw that code on both, so that an application
    /// can wait for the person's answer. `name` is what the newcomer's
    /// screen shows for this device.
    ///
    /// The newcomer is admitted "with history": it reads what the space
    /// held before, its files included, which it fetches from the members
    /// it connects to. [`Space::invite_with`] can admit it "from now on"
    /// instead, when it must not read the past (roster.md, 2.3 Changes,
    /// "History"). In a carve-out, it is admitted from now on unless
    /// [`Space::invite_with`] asks for history ([`Space::default_history`]).
    /// A device hosts one invitation at a time; a new one replaces the
    /// last. [`Invitation::cancel`](super::Invitation::cancel)
    /// withdraws one, from any task through its
    /// [`canceller`](super::Invitation::canceller); dropping the invitation
    /// does not, and the device goes on hosting it.
    ///
    /// While this device's person compares the code, the newcomer's
    /// device still reads, and so does this one: a no from either person
    /// ends the exchange on both sides at once. When the newcomer's person
    /// answers no, the `confirm` future is dropped,
    /// [`Invitation::admitted`](super::Invitation::admitted) is
    /// `Mismatch`, and nothing is signed (admission.md, 3.2 The approver,
    /// "While the person compares").
    ///
    /// A newcomer that holds a grant of the space already, one it never
    /// took because its person answered no or its connection dropped
    /// before the welcome, is removed and granted again when this offer
    /// gives what that grant gave (for a guest, under this offer's
    /// session) and this device's log shows it took nothing of it, so
    /// that it ends where a first admission would have left it. Any other
    /// newcomer the space grants already, one that has acted there or is
    /// offered other terms, is refused, and so is this device's own keys:
    /// [`Invitation::admitted`](super::Invitation::admitted) is then
    /// `AlreadyMember` or `SelfGrant`, and nothing is signed (admission.md,
    /// 3.2 The approver, "A device in the roster already"). The history is
    /// one of those terms: outside a carve-out, a device granted "from now
    /// on" that took nothing is refused by this offer "with history", and
    /// [`Space::invite_with`] with
    /// [`HistoryMode::FromNowOn`](crate::HistoryMode::FromNowOn) admits it
    /// again.
    ///
    /// # Errors
    ///
    /// [`Error::NotAllowed`] unless this device administers the space;
    /// [`Error::SyncBeforeWriting`] until this device has synced the space,
    /// as after a restore, or when it must first judge a change of
    /// members it holds; [`Error::Connection`] when its
    /// endpoint does not bind.
    #[cfg(feature = "iroh")]
    pub async fn invite<F>(
        &self,
        level: Level,
        name: &str,
        confirm: impl FnOnce(String, String) -> F + MaybeSend + 'static,
    ) -> Result<super::Invitation>
    where
        F: Future<Output = bool> + MaybeSend + 'static,
    {
        super::invite::invite(self, level, name, confirm).await
    }

    /// [`Space::invite`], admitting the newcomer with `history`:
    /// [`HistoryMode::FromNowOn`](crate::HistoryMode::FromNowOn) lets it
    /// read only what is written after its admission, files put before it
    /// included only once they are put again. It starts from a snapshot of
    /// the space at its admission, and a document a member edits
    /// concurrently with the admission can stop updating on it.
    ///
    /// # Errors
    ///
    /// As [`Space::invite`].
    #[cfg(feature = "iroh")]
    pub async fn invite_with<F>(
        &self,
        level: Level,
        history: frasil_space::HistoryMode,
        name: &str,
        confirm: impl FnOnce(String, String) -> F + MaybeSend + 'static,
    ) -> Result<super::Invitation>
    where
        F: Future<Output = bool> + MaybeSend + 'static,
    {
        super::invite::invite_with(
            self,
            frasil_admission::Offer::new(level, history),
            name,
            confirm,
        )
        .await
    }

    /// Makes an invite link into the space at `level` (`read` or `write`),
    /// open for `lifetime`, 15 minutes to 7 days: whoever opens the link joins
    /// with [`Device::join`](super::Device::join), with no administrator
    /// online. Treat it as a password until it is used: the first device to
    /// claim it is admitted. The link is the URL of a peer this device is
    /// connected to, `#`, and a fragment that carries the secret; an
    /// application may put the fragment after a base URL of its own.
    ///
    /// The claimant is admitted "with history": it reads what the space
    /// held before; [`Space::invite_link_with`] can admit it "from now on"
    /// instead, when it reads what is written after the invite and starts
    /// from a snapshot of the space that this device leaves at its peers.
    /// In a carve-out, it is admitted from now on unless
    /// [`Space::invite_link_with`] asks for history
    /// ([`Space::default_history`]). Once it has claimed, this device
    /// closes the
    /// invite and deletes its drops, and a writer of the space rotates its
    /// key, so that anyone else who opened the link reads only what was
    /// written while it was open; an invite nobody claims is revoked, with
    /// a rotation, when it expires.
    ///
    /// # Errors
    ///
    /// [`Error::NotAllowed`] unless this device administers the space and
    /// is connected to a peer, or without a wall clock; [`Error::Invalid`]
    /// for `administer` or a lifetime out of range;
    /// [`Error::SyncBeforeWriting`] until this device has synced the space,
    /// as after a restore, or when it must first judge a change of
    /// members it holds; [`Error::Connection`] when no
    /// peer keeps the link's drop, or the snapshot;
    /// [`Error::Unhosted`](crate::Error::Unhosted) in an unhosted space, at
    /// once.
    #[cfg(all(
        feature = "ext-invite-links",
        any(feature = "server", feature = "iroh", feature = "server-socket")
    ))]
    pub async fn invite_link(&self, level: Level, lifetime: std::time::Duration) -> Result<String> {
        super::link::invite_link(
            self,
            level,
            self.default_history().await,
            crate::Claimant::Device,
            lifetime,
        )
        .await
    }

    /// [`Space::invite_link`], admitting the claimant with `history`:
    /// [`HistoryMode::FromNowOn`](crate::HistoryMode::FromNowOn) lets it
    /// read only what is written after the invite. It starts from a
    /// snapshot of the space, and a document a member edits concurrently
    /// with the claim can stop updating on it.
    ///
    /// # Errors
    ///
    /// As [`Space::invite_link`].
    #[cfg(all(
        feature = "ext-invite-links",
        any(feature = "server", feature = "iroh", feature = "server-socket")
    ))]
    pub async fn invite_link_with(
        &self,
        level: Level,
        lifetime: std::time::Duration,
        history: frasil_space::HistoryMode,
    ) -> Result<String> {
        super::link::invite_link(self, level, history, crate::Claimant::Device, lifetime).await
    }

    /// [`Space::invite_link_with`], for `claimant`: with
    /// [`Claimant::Person`](crate::Claimant::Person), the link admits the
    /// person of the device that opens it, with every device on the
    /// person's list, and the claimant hands the person's list to the
    /// space, so that an administering device can change the person's level
    /// or remove the person later. Only a person's device can claim it.
    ///
    /// # Errors
    ///
    /// As [`Space::invite_link`].
    #[cfg(all(
        feature = "ext-invite-links",
        any(feature = "server", feature = "iroh", feature = "server-socket")
    ))]
    pub async fn invite_link_for(
        &self,
        claimant: crate::Claimant,
        level: Level,
        lifetime: std::time::Duration,
        history: frasil_space::HistoryMode,
    ) -> Result<String> {
        super::link::invite_link(self, level, history, claimant, lifetime).await
    }

    /// Revokes an invite link into the space that nobody has claimed yet:
    /// the space removes its invite key and rotates, so a claim of it is
    /// refused from then on (ext-invite-links.md, "Administering
    /// devices"). Once a link this device made is revoked, its drops go
    /// from the peers it is connected to. A link already claimed, closed or
    /// revoked changes nothing.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a text that is no invite link, a link into
    /// another space, or one whose invite this device's view of the space
    /// does not hold; [`Error::NotAllowed`] unless this device administers
    /// the space.
    #[cfg(all(
        feature = "ext-invite-links",
        any(feature = "server", feature = "iroh", feature = "server-socket")
    ))]
    pub async fn revoke_invite_link(&self, link: &str) -> Result<()> {
        super::link::revoke_invite_link(self, link).await
    }

    /// Admits the device whose [`Joining::text`](super::Joining::text) a
    /// newcomer shows, at `level`, through the exchange mailbox at the peer
    /// that text names: the route of a device that cannot take part in
    /// nearby pairing, such as a browser (admission.md, "Without a nearby
    /// connection"). Both screens then show the same six-digit admission
    /// code: `confirm` is given the code and the newcomer's name, and its
    /// future says whether this device's person saw that code on both,
    /// as [`Space::invite`]'s does. `name` is what
    /// the newcomer's screen shows for this device. The newcomer is
    /// admitted "with history": it reads what the space held before,
    /// fetched from the peer; [`Space::admit_with`] can admit it "from now
    /// on" instead, when it reads what is written after its admission and
    /// starts from a snapshot of the space that this device leaves at the
    /// peer. In a carve-out, it is admitted from now on unless
    /// [`Space::admit_with`] asks for history ([`Space::default_history`]).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for `administer`, which
    /// [`Space::admit_administrator`] gives at a rank;
    /// [`Error::NotAllowed`] unless this device administers the space;
    /// [`Error::SyncBeforeWriting`] until this device has synced the space,
    /// as after a restore, or when it must first judge a change of
    /// members it holds; the code's classes;
    /// `CommitmentMismatch` when the mailbox's Request is not the one the
    /// code names; `Mismatch` when this device's person
    /// did not confirm the code, or when the newcomer's person did not:
    /// this device polls the mailbox for the newcomer's Cancel while its
    /// person compares, and once more after a yes, before it signs, and
    /// one it finds drops the `confirm` future and signs nothing. One that
    /// reached the mailbox after that poll makes the peer refuse the
    /// Result: this device then removes the grant, of which the newcomer
    /// took nothing, and ends with `Mismatch` too, or ends with
    /// `AlreadyMember` when the grant stands, or with the store's failure
    /// while it signs the removal (admission.md, 3.2 The approver, "A
    /// Cancel after the Result");
    /// `Cancelled` when the newcomer cancelled before the code was shown;
    /// `Expired` once the code's lifetime passed, while the person compares
    /// too, with nothing signed; `AlreadyMember` or `SelfGrant` for a
    /// device the space grants already, as `Space::invite` says;
    /// [`Error::Connection`] when the peer does not answer, or the last
    /// poll before signing fails, with nothing signed;
    /// [`Error::Unhosted`](crate::Error::Unhosted) in an unhosted space,
    /// at once, before any code is read.
    #[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
    pub async fn admit<F>(
        &self,
        code: &str,
        level: Level,
        name: &str,
        confirm: impl FnOnce(String, String) -> F + MaybeSend + 'static,
    ) -> Result<()>
    where
        F: Future<Output = bool> + MaybeSend + 'static,
    {
        super::exchange::admit(
            self,
            None,
            code,
            frasil_admission::Offer::new(level, self.default_history().await),
            None,
            name,
            confirm,
        )
        .await
    }

    /// [`Space::admit`], admitting the newcomer with `history`:
    /// [`HistoryMode::FromNowOn`](crate::HistoryMode::FromNowOn) lets it
    /// read only what is written after its admission. It starts from a
    /// snapshot of the space, and a document a member edits concurrently
    /// with the admission can stop updating on it.
    ///
    /// # Errors
    ///
    /// As [`Space::admit`].
    #[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
    pub async fn admit_with<F>(
        &self,
        code: &str,
        level: Level,
        history: frasil_space::HistoryMode,
        name: &str,
        confirm: impl FnOnce(String, String) -> F + MaybeSend + 'static,
    ) -> Result<()>
    where
        F: Future<Output = bool> + MaybeSend + 'static,
    {
        super::exchange::admit(
            self,
            None,
            code,
            frasil_admission::Offer::new(level, history),
            None,
            name,
            confirm,
        )
        .await
    }

    /// [`Space::admit_with`], admitting the newcomer as an administrator at
    /// `rank`, 0 to 255, at most this device's own: a larger rank outranks a
    /// smaller one (roster.md, 2.3 Changes, "Ranks"). [`Space::admit`] and
    /// [`Space::admit_with`] refuse `administer`, which has no default rank.
    ///
    /// # Errors
    ///
    /// `HigherRank` for a rank above this device's own; as [`Space::admit`].
    #[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
    pub async fn admit_administrator<F>(
        &self,
        code: &str,
        rank: u8,
        history: frasil_space::HistoryMode,
        name: &str,
        confirm: impl FnOnce(String, String) -> F + MaybeSend + 'static,
    ) -> Result<()>
    where
        F: Future<Output = bool> + MaybeSend + 'static,
    {
        super::exchange::admit(
            self,
            None,
            code,
            frasil_admission::Offer::new(Level::Administer, history),
            Some(rank),
            name,
            confirm,
        )
        .await
    }

    /// [`Space::admit_with`], reading the exchange at `peer`, a URL of the
    /// same always-on peer that this device reaches, and not at the
    /// address the code names (admission.md, 3.6 Exchange mailboxes). A
    /// newcomer in a browser names the origin it reaches the peer through,
    /// such as its own page's, which this device may not reach: give this
    /// device's own address of that peer, and pass the code as it is.
    /// [`Space::default_history`] is the history [`Space::admit`] gives.
    /// Only where the exchange is read changes: the Request is taken only
    /// when its commitment is the code's, and the welcome still names the
    /// code's address, which the newcomer reaches. An address of another
    /// peer holds no such Request: the call then waits out the code's
    /// lifetime and ends with [`Error::Timeout`](crate::Error::Timeout),
    /// with nothing signed.
    ///
    /// `peer` is this device's to name: take it from what the application
    /// is set up with or from a peer this device is connected to, never
    /// from the code or from the newcomer. This device connects to it as
    /// [`Device::connect`](super::Device::connect) does, and stays
    /// connected.
    ///
    /// # Errors
    ///
    /// [`Error::NotAllowed`](crate::Error::NotAllowed) for a `peer` that is
    /// not a peer's origin this device may connect to, as
    /// [`Device::connect`](super::Device::connect) says; as
    /// [`Space::admit`].
    #[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
    pub async fn admit_at<F>(
        &self,
        peer: &str,
        code: &str,
        level: Level,
        history: frasil_space::HistoryMode,
        name: &str,
        confirm: impl FnOnce(String, String) -> F + MaybeSend + 'static,
    ) -> Result<()>
    where
        F: Future<Output = bool> + MaybeSend + 'static,
    {
        super::exchange::admit(
            self,
            Some(peer),
            code,
            frasil_admission::Offer::new(level, history),
            None,
            name,
            confirm,
        )
        .await
    }

    /// [`Space::admit_administrator`], reading the exchange at `peer`, as
    /// [`Space::admit_at`] does.
    ///
    /// # Errors
    ///
    /// As [`Space::admit_at`] and [`Space::admit_administrator`].
    #[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
    pub async fn admit_administrator_at<F>(
        &self,
        peer: &str,
        code: &str,
        rank: u8,
        history: frasil_space::HistoryMode,
        name: &str,
        confirm: impl FnOnce(String, String) -> F + MaybeSend + 'static,
    ) -> Result<()>
    where
        F: Future<Output = bool> + MaybeSend + 'static,
    {
        super::exchange::admit(
            self,
            Some(peer),
            code,
            frasil_admission::Offer::new(Level::Administer, history),
            Some(rank),
            name,
            confirm,
        )
        .await
    }

    /// Creates a restricted space under this one: a private part of it
    /// (ext-restricted-spaces.md). Only devices that also reach this space
    /// reach the restricted one, whatever its own roster grants: a member
    /// removed here loses it too. Its members join it as any space's do,
    /// by [`invite`](Space::invite) or [`admit`](Space::admit), and only a
    /// device that reaches this space can be admitted; a member of this
    /// space it does not grant reads nothing of it. Restricted spaces do
    /// not nest.
    ///
    /// # Errors
    ///
    /// [`Error::NotAllowed`] when this device does not reach this space,
    /// or this space is itself restricted; [`Error::Unhosted`] when this
    /// space is unhosted; [`Error::NoRandomness`]; the store's.
    #[cfg(feature = "ext-restricted-spaces")]
    pub async fn create_restricted(&self) -> Result<Space> {
        self.refuse_unhosted("a restricted space under an unhosted one is not made")
            .await?;
        let id = self
            .device
            .engine()
            .create_restricted(self.id.event())
            .await?;
        self.device.present(id);
        Ok(Space::new(self.device.clone(), SpaceId::of(id)))
    }

    /// Steps down in a carve-out this device made for a guest
    /// ([`Document::carve_out`](super::Document::carve_out)), once the
    /// guest is admitted: a device that does not administer the space it
    /// carved the document from keeps `write` here, and no more
    /// (ext-restricted-spaces.md, "Creating a carve-out").
    ///
    /// # Errors
    ///
    /// [`Error::NotAllowed`] for a space that is no carve-out this device
    /// administers; as [`Space::end_session`].
    #[cfg(feature = "ext-restricted-spaces")]
    pub async fn step_down(&self) -> Result<()> {
        self.device
            .engine()
            .step_down_in_carve_out(self.id().event())
            .await
            .map(drop)
    }

    pub(super) async fn read<R>(&self, f: impl FnOnce(&crate::replica::Replica) -> R) -> Result<R> {
        self.device.engine().read(&self.id.event(), f).await
    }
}

/// Runs `main` to its end while polling `task` beside it; `task` becomes
/// `None` once it finishes.
#[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
async fn drive_beside<T>(
    task: &mut Option<frasil_store::BoxFuture<'static, ()>>,
    main: impl std::future::Future<Output = T>,
) -> T {
    let mut main = std::pin::pin!(main);
    std::future::poll_fn(|cx| {
        if let Some(running) = task.as_mut()
            && running.as_mut().poll(cx).is_ready()
        {
            *task = None;
        }
        main.as_mut().poll(cx)
    })
    .await
}
