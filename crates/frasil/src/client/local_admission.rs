//! A person's new device, admitted by code over a direct connection with no
//! peer (admission.md, "A person's new device", "Over a direct
//! connection"): two applications on one machine, or two machines on a
//! local network.
//!
//! A device of the person hosts: [`Device::invite_device`] shows its nearby
//! endpoint's ticket as a [`DeviceInvitation`]. The new device enters it in
//! [`Device::join_person`], dials, and runs the joiner with ctx `0x01` over
//! that connection, whose channel both codes bind. Both compare the same
//! six-digit code; while one side waits for its person, it still reads the
//! other's messages and stops at a Cancel. On a match the host signs an
//! `add` of the new device in the person's list and sends the Result, the
//! list's events. It then hands over each space it writes in that grants
//! the person: a Welcome naming the delivery that reaches the new device,
//! with the host's member ticket beside it, then the space's events on an
//! object stream. The new device checks the list, takes the person, keeps
//! its keys sealed again under its unlock key, checks each Welcome and its
//! own resolution of each space, closes the connection, and dials the
//! member ticket. No mailbox and no peer take part.

use super::{Device, Space, SpaceId};
use crate::device::Engine;
use crate::error::{Error, Result};
use crate::pairing::{Incoming, cancel, events_messages, receive_snapshot, send_frame};
use frasil_admission::approver::{ApproverSide, ResponseDraw};
use frasil_admission::bodies::{ListEvents, RevealBody};
use frasil_admission::joiner::{JoinerKeys, JoinerStart, expires_at};
use frasil_admission::message::read_message;
use frasil_admission::new_device::check_list_result;
use frasil_admission::welcome::Welcome;
use frasil_admission::{Approver, Ctx, Joiner, MessageType};
use frasil_base::errors::Class;
use frasil_events::EventId;
use frasil_identity::PublicKeys;
use frasil_iroh::{Config, Connection, Endpoint, FrameSender, PAIRING_DEADLINE};
use frasil_space::Status;
use frasil_store::store::MaybeSend;
use frasil_transport::Code as Close;
use frasil_transport::messages::{Scope, Sync};
use frasil_transport::ticket::{Ticket, TicketKind};
use std::collections::BTreeSet;
use std::future::Future;
use tokio::sync::oneshot;

/// An invitation for one of the person's new devices, waiting for it.
#[derive(Debug)]
pub struct DeviceInvitation {
    text: String,
    done: oneshot::Receiver<Result<()>>,
}

impl DeviceInvitation {
    /// The text the new device enters in [`Device::join_person`]: show it,
    /// or a QR code of it, or hand it to the other application over local
    /// IPC. It names this device's endpoint, not the person, and admits no
    /// one by itself.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Waits until the new device is on the person's list and has been
    /// handed the person's spaces.
    ///
    /// # Errors
    ///
    /// `Mismatch` when either person did not confirm the code, and nothing
    /// was signed: this device's, after which the new device is sent a
    /// Cancel, or the new device's, whose Cancel this device reads while
    /// its person compares or as the last thing before it signs; while
    /// this device's person compares, the `confirm` future is then
    /// dropped. `AlreadyListed` when the `add` was signed and stands
    /// although the new device did not take it: its Cancel came only after
    /// the `add` was signed, as when its person answered no late, or the
    /// new device had not closed the connection 90 seconds after this
    /// device handed over the person's spaces. The new device is then on
    /// the person's list though its person did not confirm, and holds
    /// nothing of the person: revoke it ([`Device::remove_device`]); it
    /// joins the person again only with new device keys (admission.md,
    /// 3.2 The approver, "A Cancel after the Result"). `Cancelled` when
    /// the new device cancelled before the code was shown; `Timeout` when
    /// this device's person, or the new device, had not reached the answer
    /// 90 seconds after the new device dialed, with nothing signed.
    /// Signing the `add` and handing over the spaces take as long as they
    /// take. The connection's failure; [`Error::Connection`] when the
    /// device closed, or hosted another pairing, before a new device came.
    pub async fn admitted(self) -> Result<()> {
        self.done
            .await
            .map_err(|_| Error::Connection("the device closed before a new device came".into()))?
    }
}

impl Device {
    /// Invites a new device of this device's person over a direct
    /// connection, with no peer (admission.md, "A person's new device",
    /// "Over a direct connection"): another application on this machine,
    /// or a machine on the same local network. The invitation's
    /// [`text`](DeviceInvitation::text) goes to the new device, which
    /// enters it in [`Device::join_person`]. Both then show the same
    /// six-digit admission code: `confirm` is given the code and the new
    /// device's name, and its future says whether the code is the same on
    /// both, as this device's person saw it, or as two applications on one
    /// machine compared it between themselves over local IPC that
    /// authenticates both. `name` is what the new device shows for this
    /// device.
    ///
    /// The new device then reaches every space this device writes in that
    /// grants the person, as the person's grant there says. A device hosts
    /// one invitation at a time; a new one replaces the last, of either
    /// kind.
    ///
    /// # Errors
    ///
    /// [`Error::NotAllowed`] for a device of no person; [`Error::Connection`]
    /// when its endpoint does not bind.
    pub async fn invite_device<F>(
        &self,
        name: &str,
        confirm: impl FnOnce(String, String) -> F + MaybeSend + 'static,
    ) -> Result<DeviceInvitation>
    where
        F: Future<Output = bool> + MaybeSend + 'static,
    {
        if self.engine().person().await.is_none() {
            return Err(Error::NotAllowed("the device is no person's"));
        }
        let node = self.node().await?;
        let text = node
            .ticket(TicketKind::Nearby)
            .encode()
            .map_err(Error::class)?;
        let (finished, done) = oneshot::channel();
        let engine = self.engine().clone();
        let name = name.to_owned();
        node.host_nearby(Box::new(move |node, connection| {
            Box::pin(async move {
                let ticket = node.ticket(TicketKind::Member);
                let result = host(
                    &engine,
                    &connection,
                    &name,
                    &ticket,
                    confirm,
                    PAIRING_DEADLINE,
                )
                .await;
                let _ = finished.send(result);
            })
        }));
        Ok(DeviceInvitation { text, done })
    }

    /// Joins `person` as its new device over a direct connection, with no
    /// peer (admission.md, "A person's new device", "Over a direct
    /// connection"): `text` is the [`DeviceInvitation::text`] a device of
    /// the person shows. A device of another person adds this device to no
    /// list: this device refuses its answer before it reveals anything
    /// (admission.md, 3.1 The joiner, step 5). Both then
    /// show the same six-digit admission code: `confirm` is given the code
    /// and the other device's name, and its future says whether the code
    /// is the same on both. `name` is what the other device shows for this
    /// one. `unlock_key` is the key this device was opened with: once
    /// admitted, its keys are sealed again under it to name the person, and
    /// kept as [`Device::make_person`] keeps them.
    ///
    /// Returns the person's spaces the other device handed over;
    /// [`Device::person`] is the person from then on. The device keeps a
    /// member connection with the other device for those spaces.
    ///
    /// # Errors
    ///
    /// [`Error::NotAllowed`] for a device of a person already;
    /// [`Error::Invalid`] for text that is no device invitation;
    /// [`Error::WrongUnlockKey`] when `unlock_key` is not the key this
    /// device was opened with; `WrongPerson`
    /// when a device of another person than `person` answered; `Mismatch` when
    /// this device's person did not confirm the code: if the other device
    /// had signed the `add` already, it ends with `AlreadyListed`, and this
    /// device's keys stay on the person's list until a device of the person
    /// revokes them, so this device joins that person again only with new
    /// device keys; `Cancelled` when the other device cancelled; the list's classes (`WrongPerson`,
    /// `WrongMember`, `WrongApprover`, `NotFollowing`, `NotInList`); a
    /// Welcome's classes and each space's verdict; [`Error::Connection`]
    /// when the other device is not reachable.
    pub async fn join_person<F>(
        &self,
        text: &str,
        person: super::PersonId,
        name: &str,
        unlock_key: &[u8; 32],
        confirm: impl FnOnce(String, String) -> F,
    ) -> Result<Vec<Space>>
    where
        F: Future<Output = bool>,
    {
        if self.engine().person().await.is_some() {
            return Err(Error::NotAllowed("the device is already a person's"));
        }
        self.check_unlock_key(unlock_key)?;
        let ticket = Ticket::read(text.trim())
            .ok()
            .filter(|ticket| ticket.kind == TicketKind::Nearby)
            .ok_or(Error::Invalid(
                "a device invitation is the text that another device's \
                 Device::invite_device shows",
            ))?;
        let node = self.node().await?;
        // A fresh endpoint key per pairing session (transport.md, "Endpoint
        // keys"), on loopback alone when the device's options say so.
        let key = self.engine().platform().nonce::<32>()?;
        let config = Config::new(key, &[]);
        let config = if self.inner.loopback {
            config.loopback()
        } else {
            config
        };
        let dialer = Endpoint::bind(config).await.map_err(failed)?;
        let joined = match dialer.dial(&ticket).await {
            Ok(connection) => {
                join(
                    self,
                    &connection,
                    *person.as_bytes(),
                    name,
                    unlock_key,
                    confirm,
                )
                .await
            }
            Err(error) => Err(failed(error)),
        };
        dialer.close().await;
        let (spaces, member) = joined?;
        if let Some(member) = member
            && !spaces.is_empty()
        {
            node.dial(&member, spaces.clone()).await?;
        }
        Ok(spaces
            .into_iter()
            .map(|space| {
                self.present(space);
                Space::new(self.clone(), SpaceId::of(space))
            })
            .collect())
    }
}

fn failed(error: impl core::fmt::Display) -> Error {
    Error::Connection(error.to_string())
}

async fn send(sender: &mut FrameSender, message: Vec<u8>) -> Result<()> {
    send_frame(sender, message, None).await
}

/// `deadline`, past which the host closes the connection `timeout` and
/// ends with `Timeout`.
async fn by<T>(
    deadline: tokio::time::Instant,
    connection: &Connection,
    waiting: impl Future<Output = Result<T>>,
) -> Result<T> {
    match tokio::time::timeout_at(deadline, waiting).await {
        Ok(result) => result,
        Err(_) => {
            connection.close(Close::Timeout);
            Err(Error::Class("Timeout"))
        }
    }
}

/// The host: the approver with ctx `0x01`, on the connection the new device
/// dialed (admission.md, "The approver", "A person's new device").
/// `deadline`, the pairing's, bounds its waits for the new device and for
/// the persons (transport.md, "Nearby pairing"; admission.md, "A person's
/// new device", "Over a direct connection"): from the dial to this
/// device's person's answer, and, once it has finished its stream, for the
/// new device to close the connection. The signing of the `add` and the
/// hand-over of the person's spaces, which a deadline would cut off with
/// the `add` signed, are not bounded by it.
async fn host<F>(
    engine: &Engine,
    connection: &Connection,
    display: &str,
    ticket: &Ticket,
    confirm: impl FnOnce(String, String) -> F,
    deadline: std::time::Duration,
) -> Result<()>
where
    F: Future<Output = bool>,
{
    let dialed = tokio::time::Instant::now();
    let person = engine
        .person()
        .await
        .ok_or(Error::NotAllowed("the device is no person's"))?;
    let (mut sender, receiver) = connection.control().await.map_err(failed)?;
    let mut incoming = Incoming::new(receiver);
    let mut heads = engine.list_heads(&person).await;
    heads.sort_unstable();
    heads.truncate(256);
    let mut approver = Approver::new(ApproverSide {
        approver: engine.device_id(),
        ctx: Ctx::DeviceList,
        log: person,
        heads,
        offer: Vec::new(),
        display: display.to_owned(),
        channel: connection.channel().to_vec(),
    })
    .map_err(Error::class)?;
    let platform = engine.platform();
    let wall = || platform.clock.wall();
    // Up to this device's person's answer, within the pairing's deadline;
    // past it nothing is signed.
    let compared = by(dialed + deadline, connection, async {
        let request = incoming.next().await?;
        let response = approver
            .on_request_with(
                &request.message,
                wall(),
                ResponseDraw {
                    nonce: platform.draw()?,
                    eph_seed: platform.draw()?,
                    encapsulation: platform.draw()?,
                },
            )
            .map_err(Error::class)?;
        if let Ok(read) = read_message(&request.message) {
            incoming.expect(read.request);
        }
        send(&mut sender, response).await?;
        let reveal = incoming.next().await?;
        let approved = approver
            .on_reveal(&reveal.message, wall())
            .map_err(Error::class)?
            .ok_or(Error::Class("Replayed"))?;
        // While the person compares, the new device's Cancel, or the
        // connection closing, ends the exchange, and nothing is signed
        // (admission.md, 3.2 The approver, "While the person compares").
        let agreed = match incoming
            .decided(confirm(
                approved.code.to_string(),
                approved.reveal.display().to_owned(),
            ))
            .await
        {
            Ok(agreed) => agreed,
            Err(error) => {
                connection.close(Close::Done);
                return Err(error.for_approver());
            }
        };
        Ok((approved, agreed))
    })
    .await;
    let (approved, agreed) = compared?;
    if !agreed {
        let message = approver.cancel(&approved.request);
        cancel(&mut sender, &mut incoming, message).await;
        return Err(Error::Class("Mismatch"));
    }
    // Once the person approved, the new device waits for the Result: a
    // failure on the way to it ends the exchange with a Cancel. The last
    // look for the new device's Cancel, or the connection's close, is
    // taken under the lock the `add` is signed under: one read by then
    // signs nothing.
    let mut stopped = false;
    let added = async {
        let RevealBody::Device {
            keys, possession, ..
        } = &approved.reveal
        else {
            return Err(Error::Class("Malformed"));
        };
        // The keys the code authenticated by their device ID, and the
        // device's possession proof for the list `add` (identity.md, "The
        // possession statement").
        let device_keys = keys.checked().map_err(Error::class)?;
        let possession = possession.clone().ok_or(Error::Class("Malformed"))?;
        let (_, reached) = engine
            .add_device_reaching(
                PublicKeys {
                    identity: device_keys.ed,
                    xwing: Some(keys.xwing.clone()),
                    mldsa: keys.mldsa.clone(),
                },
                possession,
                || {
                    let looked = incoming.look();
                    stopped = looked.is_err();
                    looked
                },
            )
            .await?;
        let list = ListEvents {
            events: engine.list_events(&person).await,
        };
        let result = approver
            .result_with(
                &approved.request,
                &list.encode(),
                wall(),
                &*platform.draw::<64>()?,
            )
            .map_err(Error::class)?;
        Ok((result, reached))
    }
    .await;
    let (result, reached) = match added {
        Ok(added) => added,
        Err(error) if stopped => {
            connection.close(Close::Done);
            return Err(error.for_approver());
        }
        Err(error) => {
            let message = approver.cancel(&approved.request);
            cancel(&mut sender, &mut incoming, message).await;
            return Err(error);
        }
    };
    // The Result, then the person's spaces, each a Welcome and then its
    // events, the unhosted ones last, then the end of the stream: a device
    // that reads welcome keys 1 to 9 only refuses the first welcome with
    // key 10 and ends the exchange there, after every other space
    // (admission.md, 3.4 A person's new device). The new device closes the
    // connection once it has read everything. One whose person answered no
    // after the `add` was signed sends a Cancel instead, read before the
    // Result is sent, while the spaces are handed over and after, until
    // the new device closes or the pairing's deadline: it takes nothing of
    // the person, and the `add` stands, which ends the exchange with
    // `AlreadyListed`, as the deadline does (admission.md, 3.2 The
    // approver, "A Cancel after the Result", "The deadline after I
    // signs"). Such a device waits a few seconds for this device to close
    // the connection and then closes it, which it may do while this
    // device still signs the deliveries: its Cancel, read by then, is the
    // exchange's ending, not the send that finds the connection closed.
    #[cfg(test)]
    if crate::member::hooks::has(
        &crate::member::hooks::RESULT_AFTER_CLOSE,
        &engine.device_id(),
    ) {
        let _ = connection.closed().await;
    }
    let member = ticket.encode().map_err(Error::class)?;
    let mut ordered = Vec::with_capacity(reached.len());
    for (space, delivery, wrap) in reached {
        ordered.push((engine.is_unhosted(&space).await, space, delivery, wrap));
    }
    ordered.sort_by_key(|(unhosted, ..)| *unhosted);
    let handing = async {
        send(&mut sender, result).await?;
        for (unhosted, space, delivery, wrap) in ordered {
            let welcome = Welcome {
                space: space.0,
                event: delivery,
                key_name: wrap.key_name.encode(),
                grant_name: wrap
                    .grant_name
                    .as_ref()
                    .map(|n| n.encode())
                    .unwrap_or_default(),
                wrap: wrap.wrap.clone(),
                approver: engine.device_id(),
                peers: engine.welcome_hints(&space, &[]).await,
                snapshot: None,
                unhosted,
            };
            let message = approver
                .welcome_with(
                    &approved.request,
                    &welcome.encode(),
                    &*platform.draw::<64>()?,
                )
                .map_err(Error::class)?;
            send_frame(&mut sender, message, Some(member.clone())).await?;
            #[cfg(test)]
            crate::member::hooks::welcomed(&welcome);
            hand_over(engine, connection, space).await?;
        }
        sender.finish().map_err(failed)
    };
    // The hand-over is not bounded by the pairing's deadline; the wait
    // for the close that follows it is. The hand-over's future is dropped
    // before anything else happens.
    let handed = {
        let mut handing = std::pin::pin!(handing);
        tokio::select! {
            biased;
            ended = incoming.ended() => match ended {
                Ok(()) => handing.await.map(|()| true),
                Err(error) => Err(error),
            },
            handed = &mut handing => handed.map(|()| false),
        }
    };
    let ended = match handed {
        Ok(true) => Ok(()),
        Ok(false) => tokio::time::timeout(deadline, incoming.ended())
            .await
            .unwrap_or(Err(Error::Timeout)),
        Err(error) => Err(error),
    };
    match ended {
        Ok(()) => Ok(()),
        Err(Error::Timeout) => {
            connection.close(Close::Timeout);
            Err(Error::Class("AlreadyListed"))
        }
        Err(Error::Class("Cancelled")) => {
            connection.close(Close::Done);
            Err(Error::Class("AlreadyListed"))
        }
        Err(error) => {
            connection.close(Close::Done);
            Err(error)
        }
    }
}

/// A space's events, on an object stream scoped by the space.
async fn hand_over(engine: &Engine, connection: &Connection, space: EventId) -> Result<()> {
    let mut object = connection
        .open_object(Scope::Space(space.0))
        .await
        .map_err(failed)?;
    for message in events_messages(space, engine.events(&space).await) {
        object
            .send(
                &Sync {
                    scope: Scope::Space(space.0),
                    message: message.encode(),
                }
                .encode(),
            )
            .await
            .map_err(failed)?;
    }
    object.finish().map_err(failed)
}

/// The new device: the joiner with ctx `0x01`, on the connection it
/// dialed. Returns the spaces it accepted and the member ticket to dial.
async fn join<F>(
    device: &Device,
    connection: &Connection,
    person: [u8; 32],
    name: &str,
    unlock_key: &[u8; 32],
    confirm: impl FnOnce(String, String) -> F,
) -> Result<(Vec<EventId>, Option<Ticket>)>
where
    F: Future<Output = bool>,
{
    let engine = device.engine();
    let platform = engine.platform();
    let (mut sender, receiver) = connection.control().await.map_err(failed)?;
    let mut incoming = Incoming::new(receiver);
    let now = platform.clock.wall().ok_or(Error::Class("Expired"))?;
    let me = engine.device_id();
    let (mut joiner, request) = Joiner::start_with(
        JoinerStart {
            ctx: Ctx::DeviceList,
            request: platform.nonce()?,
            expires_at: expires_at(now),
            nonce: platform.draw()?,
            eph_seed: platform.draw()?,
            display: name.to_owned(),
            channel: connection.channel().to_vec(),
        },
        JoinerKeys::Device {
            signer: engine.signer(),
        },
    )
    .map_err(Error::class)?;
    joiner.expect_person(person);
    incoming.expect(*joiner.request());
    send(&mut sender, request).await?;
    let response = incoming.next().await?;
    let revealed = match joiner.accept_response_with(
        &response.message,
        platform.clock.wall().unwrap_or(now),
        &*platform.draw::<64>()?,
    ) {
        Ok(Some(revealed)) => revealed,
        Ok(None) => return Err(Error::Class("Malformed")),
        Err(class) => {
            cancel(&mut sender, &mut incoming, joiner.cancel()).await;
            return Err(Error::class(class));
        }
    };
    send(&mut sender, revealed.message.clone()).await?;
    let host = joiner
        .response()
        .cloned()
        .ok_or(Error::Class("Malformed"))?;
    let agreed = incoming
        .decided(confirm(revealed.code.to_string(), host.display.clone()))
        .await?;
    if !agreed {
        cancel(&mut sender, &mut incoming, joiner.cancel()).await;
        return Err(Error::Class("Mismatch"));
    }
    // The Result: the person's list, with this device's add.
    let result = incoming.next().await?;
    let plaintext = joiner.open_result(&result.message).map_err(Error::class)?;
    check_list_result(&plaintext, &host.log, &host.approver, &host.heads, &me)
        .map_err(Error::class)?;
    let events = ListEvents::read(&plaintext).map_err(Error::class)?.events;
    let sealed = engine.adopt_person(host.log, events, unlock_key).await?;
    device.keep_sealed_keys(&host.log, &sealed).await?;
    // Each Welcome, then its space's events, until the host finishes.
    let mut spaces = Vec::new();
    let mut named = BTreeSet::new();
    let mut member = None;
    while let Some(frame) = incoming.next_or_end().await? {
        if read_message(&frame.message).is_ok_and(|read| read.kind != MessageType::Welcome) {
            continue;
        }
        let welcome = joiner.on_welcome(&frame.message).map_err(Error::class)?;
        if !named.insert(welcome.space) {
            continue;
        }
        if member.is_none() {
            member = frame
                .ticket
                .as_deref()
                .and_then(|text| Ticket::read(text).ok())
                .filter(|ticket| ticket.kind == TicketKind::Member);
        }
        spaces.push(welcomed(engine, connection, &welcome).await?);
    }
    connection.close(Close::Done);
    Ok((spaces, member))
}

/// Step 3 of a Welcome's checks: the space's events from its object
/// stream, and this device's own resolution, which must find the delivery
/// valid and the person's grant reaching this device.
async fn welcomed(engine: &Engine, connection: &Connection, welcome: &Welcome) -> Result<EventId> {
    let space = engine.begin_welcomed(welcome, false).await?;
    let received = receive_snapshot(connection, space).await?;
    if let Some(snapshot) = &received.snapshot {
        engine
            .adopt_snapshot(space, snapshot, received.parts.clone())
            .await?;
    }
    engine.ingest(space, received.events).await?;
    engine.check_mark(&space, welcome.unhosted).await?;
    let me = engine.device_id();
    let (status, level) = engine
        .read(&space, |replica| {
            (
                replica.status(&welcome.event).copied(),
                replica.level_of(&me),
            )
        })
        .await?;
    match status {
        Some(Status::Valid(_)) if level.is_some() => {
            let _ = engine.keep_peer_hints(&space, &welcome.peers).await;
            Ok(space)
        }
        Some(Status::Valid(_)) => Err(Error::Class("WrongMember")),
        Some(Status::Void { class, .. }) => Err(Error::Class(class.name())),
        None => Err(Error::Class("Pending")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Options, Storage};
    use frasil_iroh::Alpn;
    use std::time::Duration;

    /// The pairing's deadline in these tests.
    const SHORT: Duration = Duration::from_secs(2);

    const WITHIN: Duration = Duration::from_secs(60);

    async fn device(key: u8) -> Device {
        Device::open_with(
            Storage::Memory,
            &[key; 32],
            Options::new().loopback().never_restored(),
        )
        .await
        .unwrap()
    }

    /// `desktop` hosts one pairing with `deadline`, on a nearby endpoint of
    /// its own: the text the new device enters, and the host's result.
    async fn hosting<F>(
        desktop: &Device,
        deadline: Duration,
        confirm: impl FnOnce(String, String) -> F + Send + 'static,
    ) -> (String, tokio::task::JoinHandle<Result<()>>)
    where
        F: Future<Output = bool> + Send + 'static,
    {
        let endpoint = Endpoint::bind(Config::new([0x5a; 32], &[Alpn::Nearby]).loopback())
            .await
            .unwrap();
        let text = endpoint.ticket(TicketKind::Nearby).encode().unwrap();
        let member = desktop.node().await.unwrap().ticket(TicketKind::Member);
        let engine = desktop.engine().clone();
        let hosted = tokio::spawn(async move {
            let connection = endpoint.accept().await.unwrap().unwrap();
            host(&engine, &connection, "Desktop", &member, confirm, deadline).await
        });
        (text, hosted)
    }

    /// Signing the `add` takes longer than the pairing's deadline, as when
    /// the lock it is signed under is held: it is not cut off, and the new
    /// device is admitted and handed the person's spaces.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn signing_the_add_is_not_bounded_by_the_deadline() {
        let desktop = device(1).await;
        let person = desktop.make_person(&[1; 32]).await.unwrap();
        let engine = desktop.engine().clone();
        let (text, hosted) = hosting(&desktop, SHORT, move |_, _| async move {
            let (locked, held) = oneshot::channel();
            tokio::spawn(async move {
                let state = engine.lock().await;
                let _ = locked.send(());
                tokio::time::sleep(SHORT * 2).await;
                drop(state);
            });
            held.await.unwrap();
            true
        })
        .await;
        let phone = device(2).await;
        let joined = tokio::time::timeout(
            WITHIN,
            phone.join_person(&text, person, "Phone", &[2; 32], |_, _| async { true }),
        )
        .await
        .unwrap()
        .unwrap();
        tokio::time::timeout(WITHIN, hosted)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(phone.person().await, Some(person));
        assert!(!joined.is_empty(), "the person's spaces are handed over");
        desktop.close().await.unwrap();
        phone.close().await.unwrap();
    }

    /// The deadline bounds this device's person, with nothing signed, and
    /// the wait for the new device to close the connection after the
    /// hand-over.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_deadline_bounds_the_persons_and_the_wait_for_the_close() {
        let desktop = device(3).await;
        let person = desktop.make_person(&[3; 32]).await.unwrap();
        let (text, hosted) = hosting(&desktop, SHORT, |_, _| std::future::pending()).await;
        let phone = device(4).await;
        let joining = tokio::spawn({
            let phone = phone.clone();
            async move {
                phone
                    .join_person(&text, person, "Phone", &[4; 32], |_, _| async { true })
                    .await
            }
        });
        let hosted = tokio::time::timeout(WITHIN, hosted).await.unwrap().unwrap();
        assert_eq!(hosted, Err(Error::Class("Timeout")));
        let joined = tokio::time::timeout(WITHIN, joining)
            .await
            .unwrap()
            .unwrap();
        assert!(joined.is_err());
        let devices = desktop.engine().person_devices(person.as_bytes()).await;
        assert_eq!(devices.len(), 1, "nothing is signed");

        // The new device's person never answers, so it never closes.
        let (text, hosted) = hosting(&desktop, SHORT, |_, _| async { true }).await;
        let joining = tokio::spawn({
            let phone = phone.clone();
            async move {
                phone
                    .join_person(&text, person, "Phone", &[4; 32], |_, _| {
                        std::future::pending()
                    })
                    .await
            }
        });
        let hosted = tokio::time::timeout(WITHIN, hosted).await.unwrap().unwrap();
        assert_eq!(hosted, Err(Error::Class("AlreadyListed")));
        joining.abort();
        let devices = desktop.engine().person_devices(person.as_bytes()).await;
        assert!(
            devices.contains(&phone.engine().device_id()),
            "the add stands"
        );
        desktop.close().await.unwrap();
        phone.close().await.unwrap();
    }

    /// The new device's person answers no after the `add` was signed, and
    /// the new device, which waits a few seconds after its Cancel for this
    /// device to close the connection, closes it before this device sent
    /// the Result, as when the deliveries take that long to sign
    /// (`RESULT_AFTER_CLOSE` stands that in). The Cancel this device read
    /// by then ends the exchange with `AlreadyListed`, as one read after
    /// the Result does, and not with the failure of a send on the closed
    /// connection: the `add` stands, and the new device took nothing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_no_read_before_the_result_is_sent_ends_with_already_listed() {
        use crate::member::hooks;
        let desktop = device(7).await;
        let person = desktop.make_person(&[7; 32]).await.unwrap();
        hooks::add(&hooks::RESULT_AFTER_CLOSE, desktop.engine().device_id());
        let (text, hosted) = hosting(&desktop, WITHIN, |_, _| async { true }).await;
        let tablet = device(8).await;
        let adding = desktop.engine().clone();
        let declined = tokio::time::timeout(
            WITHIN,
            tablet.join_person(&text, person, "Tablet", &[8; 32], move |_, _| async move {
                while adding.person_devices(person.as_bytes()).await.len() < 2 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                false
            }),
        )
        .await
        .unwrap();
        assert_eq!(declined.err(), Some(Error::Class("Mismatch")));
        let hosted = tokio::time::timeout(WITHIN, hosted).await.unwrap().unwrap();
        assert_eq!(hosted, Err(Error::Class("AlreadyListed")));
        let devices = desktop.engine().person_devices(person.as_bytes()).await;
        assert!(
            devices.contains(&tablet.engine().device_id()),
            "the add stands"
        );
        assert_eq!(tablet.person().await, None);
        assert!(tablet.spaces().await.is_empty());
        desktop.close().await.unwrap();
        tablet.close().await.unwrap();
    }

    /// A build without ext-unhosted-spaces joins a person whose approver
    /// has it: the approver hands the person's unhosted space last, with
    /// key 10, as a build with the extension signs and orders it
    /// (`SIGNS_LATER` stands that build in). The new device adopts the
    /// person's list and takes every hosted space at its grant's level,
    /// then holds the unhosted one as a later version's, which admits it to
    /// nothing, and the join fails there with `ExtensionRequired`, while
    /// the approver's invitation ends as admitted. No peer is shown the
    /// unhosted space (ext-unhosted-spaces.md, section 4).
    #[cfg(not(feature = "ext-unhosted-spaces"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_build_without_the_extension_fails_its_join_at_an_unhosted_space() {
        use crate::member::hooks;
        use frasil_space::{Descriptor, DescriptorKind, Policy};
        let desktop = device(5).await;
        let person = desktop.make_person(&[5; 32]).await.unwrap();
        let first = desktop.create_space().await.unwrap().id().event();
        hooks::add(&hooks::SIGNS_LATER, desktop.engine().device_id());
        let unhosted = desktop
            .engine()
            .create_space_unchecked(
                Policy::default(),
                Descriptor {
                    kind: DescriptorKind::Unhosted,
                    parent: None,
                    application: None,
                },
            )
            .await
            .unwrap();
        desktop.grant_own_person(unhosted).await.unwrap();
        // Made after the unhosted space, and handed before it.
        let second = desktop.create_space().await.unwrap().id().event();
        let (text, hosted) = hosting(&desktop, WITHIN, |_, _| async { true }).await;
        let phone = device(6).await;
        let joined = tokio::time::timeout(
            WITHIN,
            phone.join_person(&text, person, "Phone", &[6; 32], |_, _| async { true }),
        )
        .await
        .unwrap();
        assert_eq!(
            joined.map(|spaces| spaces.len()),
            Err(Error::Class("ExtensionRequired"))
        );
        assert_eq!(
            tokio::time::timeout(WITHIN, hosted).await.unwrap().unwrap(),
            Ok(())
        );
        assert_eq!(phone.person().await, Some(person));
        // The unhosted space's welcome, with key 10 and no peer, came last.
        let approver = desktop.engine().device_id();
        let welcomed: Vec<_> = hooks::WELCOMED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|(by, ..)| *by == approver)
            .map(|(_, space, key_10, peers)| (*space, *key_10, *peers))
            .collect();
        assert_eq!(welcomed.last(), Some(&(unhosted, true, false)));
        let engine = phone.engine();
        let me = engine.device_id();
        for space in [first, second] {
            let level = engine.read(&space, |r| r.level_of(&me)).await.unwrap();
            assert_eq!(level, Some(frasil_space::Level::Write));
            assert!(engine.shown_to_peers(&space).await);
        }
        let (level, later) = engine
            .read(&unhosted, |r| (r.level_of(&me), r.needs_later_version()))
            .await
            .unwrap();
        assert_eq!(level, None);
        assert!(later);
        assert!(engine.is_unhosted(&unhosted).await);
        assert!(!engine.shown_to_peers(&unhosted).await);
        assert!(!engine.spaces_for_peers().await.contains(&unhosted));
        desktop.close().await.unwrap();
        phone.close().await.unwrap();
    }
}
