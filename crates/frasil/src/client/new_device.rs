//! A person's new device, admitted by code through an exchange mailbox at a
//! peer (admission.md, "A person's new device", "Exchange mailboxes"), for
//! a device that cannot take part in nearby pairing, such as a browser.
//!
//! The new device runs the joiner with ctx `0x01`:
//! [`Device::join_person_via_peer`] deposits its Request in the exchange
//! mailbox at a peer and shows a QR code naming that peer. A device of the
//! person runs the approver: [`Device::admit_device`] takes the QR code's
//! text, and both compare the same six-digit code. On a match the approver
//! signs an `add` of the new device in the person's list, publishes the list
//! in each space it writes in that grants the person, delivers each such
//! space's current state to the new device, and waits for the peer to hold
//! what it published. It deposits a sealed welcome per space the peer keeps
//! in the new
//! device's own device mailbox at the peer, then sends the Result: the
//! list's events. The new device checks the list, takes the person, keeps
//! its keys sealed again under its unlock key, collects its welcomes and
//! fetches each space from the peer. Either side stops at the other's
//! Cancel, which it polls for while its person compares; the approver
//! polls once more before it signs.

use super::exchange::{
    ANSWER_DEADLINE, POLL_EVERY, PUBLISH_DEADLINE, REQUEST_DEADLINE, SPACE_DEADLINE, collect,
    collect_own, decided, peer_at, poll, put, refused_as_cancelled,
};
use super::{Device, Peer, Space, SpaceId};
use crate::error::{Error, Result};
use frasil_admission::approver::{ApproverSide, ResponseDraw};
use frasil_admission::bodies::{ListEvents, RequestBody, ResponseBody, RevealBody};
use frasil_admission::joiner::{JoinerKeys, JoinerStart, expires_at};
use frasil_admission::message::read_message;
use frasil_admission::new_device::check_list_result;
use frasil_admission::qr::AdmitQr;
use frasil_admission::welcome::Welcome;
use frasil_admission::{Approver, Ctx, Joiner, MessageType};
use frasil_crypto::device::DeviceId;
use frasil_events::EventId;
use frasil_identity::PublicKeys;
use frasil_space::Status;
use frasil_store::store::MaybeSend;
use frasil_transport::mailbox::{Kind, address};
use std::collections::VecDeque;
use std::future::Future;
use std::time::Duration;
use tokio::sync::oneshot;

/// A new device's admission to its person through an exchange mailbox,
/// waiting for a device of the person to enter its code.
#[derive(Debug)]
pub struct JoiningPerson {
    text: String,
    done: oneshot::Receiver<Result<Joined>>,
}

/// What a new device's admission to its person brought
/// ([`JoiningPerson::finish`]): the device is a device of the person, and
/// each space that grants the person has arrived, is still arriving, or
/// could not be taken.
#[derive(Debug)]
#[non_exhaustive]
pub struct Joined {
    /// The person this device is a device of now.
    pub person: super::PersonId,
    /// The spaces that have arrived from the peer and admit this device:
    /// open on this device now.
    pub arrived: Vec<Space>,
    /// The spaces this device was welcomed to that had not arrived by the
    /// deadline. The device goes on fetching each; once one has arrived,
    /// [`Event::SpaceWelcomed`](super::Event::SpaceWelcomed) names it.
    pub arriving: Vec<SpaceId>,
    /// The first failure after this device took the person, if any: its
    /// welcomes could not be collected, a welcome could not be taken, or a
    /// space's mark disagrees with its welcome. The spaces it concerns are
    /// in neither list. Welcomes left in the device's mailbox at the peer
    /// are collected again as the device collects its mailbox there.
    pub problem: Option<Error>,
}

impl JoiningPerson {
    /// The text a device of the person enters in [`Device::admit_device`]:
    /// show it as a QR code. It names the peer and the exchange, and admits
    /// no one by itself.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Waits until a device of the person has added this device to the
    /// person's list, then for the spaces that grant the person to arrive
    /// from the peer, up to a deadline. Once this device has taken the
    /// person and kept its keys sealed again under its unlock key, the call
    /// no longer fails: [`Joined`] says which spaces arrived, which are
    /// still arriving, and what went wrong, if anything. [`Device::person`]
    /// is the person from then on.
    ///
    /// # Errors
    ///
    /// Only before this device took the person and kept its keys:
    /// `WrongPerson` when a device of another person than the expected one
    /// answered, which added this device to no list; `Mismatch` when this
    /// device's person did not confirm the code: if the other device had
    /// signed the `add` already, it ends with `AlreadyListed`, and this
    /// device's keys stay on the person's list until a device of the person
    /// revokes them, so this device joins that person again only with new
    /// device keys; `Cancelled` when the other device cancelled; `Expired`
    /// once the code's lifetime passed; the list's classes (`WrongPerson`,
    /// `WrongMember`, `WrongApprover`, `NotFollowing`, `NotInList`);
    /// [`Error::Connection`] when the device closed first. After each of
    /// these the device is no person's. The store's, when the keys sealed
    /// again cannot be kept: the device is then on the person's list and
    /// acts as the person's until it closes, and opens again as no
    /// person's.
    pub async fn finish(self) -> Result<Joined> {
        self.done
            .await
            .map_err(|_| Error::Connection("the device closed before the admission".into()))?
    }

    /// [`JoiningPerson::finish`], giving the spaces that arrived
    /// ([`Joined::arrived`]). A space still arriving at the deadline is
    /// left out, and opens by itself later, and a failure after this
    /// device took the person is not shown: use [`JoiningPerson::finish`]
    /// to learn of either.
    ///
    /// # Errors
    ///
    /// As [`JoiningPerson::finish`].
    pub async fn joined(self) -> Result<Vec<Space>> {
        self.finish().await.map(|joined| joined.arrived)
    }
}

impl Device {
    /// Joins `person` as its new device through an exchange mailbox at the
    /// peer at `url` (admission.md, "A person's new device"), where this
    /// device cannot take part in nearby pairing, such as in a browser.
    /// Show the returned [`JoiningPerson::text`] as a QR code; a device of
    /// the person enters it in [`Device::admit_device`]. A device of
    /// another person that enters it adds this device to no list: this
    /// device refuses its answer before it reveals anything, and the
    /// exchange ends with `WrongPerson` (admission.md, 3.1 The joiner, step
    /// 5). `person` is the ID of the person the device is meant to join,
    /// such as the one an account names. Both screens then
    /// show the same six-digit admission code: `confirm` is given the code
    /// and the other device's name, and its future says whether this
    /// device's person saw that code on both. `name` is what the other
    /// screen shows for this device. `unlock_key` is the key this device
    /// was opened with: once admitted, its keys are sealed again under it
    /// to name the person, and kept as [`Device::make_person`] keeps them.
    /// [`JoiningPerson::finish`] waits for the person's spaces.
    ///
    /// # Errors
    ///
    /// [`Error::NotAllowed`] for a device of a person already, or a URL that
    /// is not HTTPS; [`Error::WrongUnlockKey`] when `unlock_key` is not
    /// the key this device was opened with; [`Error::Connection`] when the
    /// peer does not answer; `Expired` without a wall clock.
    pub async fn join_person_via_peer<F>(
        &self,
        url: &str,
        person: super::PersonId,
        name: &str,
        unlock_key: &[u8; 32],
        confirm: impl FnOnce(String, String) -> F + MaybeSend + 'static,
    ) -> Result<JoiningPerson>
    where
        F: Future<Output = bool> + MaybeSend + 'static,
    {
        if self.engine().person().await.is_some() {
            return Err(Error::NotAllowed("the device is already a person's"));
        }
        self.check_unlock_key(unlock_key)?;
        let peer = peer_at(self, url).await?;
        let (shown, text) = oneshot::channel();
        let (finished, done) = oneshot::channel();
        let task_device = self.clone();
        let location = url.trim_end_matches('/').to_owned();
        let name = name.to_owned();
        let unlock_key = zeroize::Zeroizing::new(*unlock_key);
        self.spawn(Box::pin(async move {
            let result = run_joiner(
                &task_device,
                &peer,
                location,
                *person.as_bytes(),
                name,
                &unlock_key,
                confirm,
                shown,
            )
            .await;
            let _ = finished.send(result);
        }));
        let text = text
            .await
            .map_err(|_| Error::Connection("the exchange did not start".into()))??;
        Ok(JoiningPerson { text, done })
    }

    /// Adds the device whose [`JoiningPerson::text`] a new device shows to
    /// this device's person, through the exchange mailbox at the peer that
    /// text names (admission.md, "A person's new device"). `confirm` is
    /// given the six-digit code both screens show and the new device's
    /// name, and its future says whether this device's person saw it on
    /// both. `name` is what the new device's screen shows for this device.
    /// The new device then reaches every space this device writes in that
    /// grants the person, as the person's grant there says; it is welcomed
    /// to those the peer keeps, and fetches them there. An unhosted space
    /// is never welcomed through the peer: its welcome waits for a member
    /// connection with the new device (ext-unhosted-spaces.md, "Admission
    /// and welcomes").
    ///
    /// # Errors
    ///
    /// [`Error::NotAllowed`] for a device of no person; `Malformed` for a
    /// text that is no person's new device's; `CommitmentMismatch`;
    /// `Mismatch` when this device's person did not confirm the code, or
    /// when the new device's person did not: this device polls the mailbox
    /// for the new device's Cancel while its person compares, and once
    /// more after a yes, before it signs, and one it finds drops the
    /// `confirm` future and adds no one. `AlreadyListed` when the new
    /// device's Cancel reached the mailbox only after that last poll, and
    /// the peer refused the Result: the `add` stands, so the new device is
    /// on the person's list though its person did not confirm, and holds
    /// nothing of the person; revoke it ([`Device::remove_device`]); it
    /// joins the person again only with new device keys (admission.md, 3.2
    /// The approver, "A Cancel after the Result"). `Cancelled` when the new device
    /// cancelled before the code was shown; `Expired` once the code's
    /// lifetime passed, while the person compares too, with no one added;
    /// [`Error::Timeout`] when no Request arrives; [`Error::Connection`]
    /// when the peer does not answer, or the last poll before signing
    /// fails, with no one added.
    pub async fn admit_device<F>(
        &self,
        text: &str,
        name: &str,
        confirm: impl FnOnce(String, String) -> F,
    ) -> Result<()>
    where
        F: Future<Output = bool>,
    {
        admit(self, None, text, name, confirm).await
    }

    /// [`Device::admit_device`], reading the exchange at `peer`, a URL of
    /// the same always-on peer that this device reaches, and not at the
    /// address the text names (admission.md, 3.6 Exchange mailboxes). A
    /// new device in a browser names the origin it reaches the peer
    /// through, such as its own page's, which another device may not
    /// reach: give this device's own address of that peer, and pass the
    /// text as it is. Only where the exchange is read changes: the Request
    /// is taken only when its commitment is the text's, the welcomes go to
    /// the new device's mailbox at that same peer, and they still name the
    /// text's address, which the new device reaches. An address of another
    /// peer holds no such Request: the call then waits out the code's
    /// lifetime and ends with [`Error::Timeout`], with no one added.
    ///
    /// `peer` is this device's to name: take it from what the application
    /// is set up with or from a peer this device is connected to, never
    /// from the text or from the other party. This device connects to it
    /// as [`Device::connect`] does, and stays connected.
    ///
    /// # Errors
    ///
    /// [`Error::NotAllowed`] for a `peer` that is not a peer's origin this
    /// device may connect to, as [`Device::connect`] says, before any
    /// exchange; as [`Device::admit_device`].
    pub async fn admit_device_at<F>(
        &self,
        peer: &str,
        text: &str,
        name: &str,
        confirm: impl FnOnce(String, String) -> F,
    ) -> Result<()>
    where
        F: Future<Output = bool>,
    {
        admit(self, Some(peer), text, name, confirm).await
    }
}

/// The joiner, ctx `0x01`, through the mailbox.
#[allow(clippy::too_many_arguments)]
async fn run_joiner<F>(
    device: &Device,
    peer: &Peer,
    location: String,
    person: [u8; 32],
    name: String,
    unlock_key: &[u8; 32],
    confirm: impl FnOnce(String, String) -> F,
    shown: oneshot::Sender<Result<String>>,
) -> Result<Joined>
where
    F: Future<Output = bool>,
{
    let engine = device.engine().clone();
    let platform = engine.platform().clone();
    let wall = || platform.clock.wall();
    let started = (|| -> Result<_> {
        let now = wall().ok_or(Error::Class("Expired"))?;
        Ok((
            platform.nonce::<16>()?,
            expires_at(now),
            platform.draw()?,
            platform.draw()?,
        ))
    })();
    let (request, expires, nonce, eph_seed) = match started {
        Ok(drawn) => drawn,
        Err(error) => {
            let _ = shown.send(Err(error.clone()));
            return Err(error);
        }
    };
    let me = engine.device_id();
    let start = Joiner::start_with(
        JoinerStart {
            ctx: Ctx::DeviceList,
            request,
            expires_at: expires,
            nonce,
            eph_seed,
            display: name,
            channel: Vec::new(),
        },
        JoinerKeys::Device {
            signer: engine.signer(),
        },
    );
    let (mut joiner, request_message) = match start {
        Ok(started) => started,
        Err(class) => {
            let _ = shown.send(Err(Error::class(class)));
            return Err(Error::class(class));
        }
    };
    joiner.expect_person(person);
    let mailbox = address(Kind::Exchange, &request);
    if let Err(error) = put(device, peer, mailbox, request_message).await {
        let _ = shown.send(Err(error.clone()));
        return Err(error);
    }
    let qr = AdmitQr {
        ctx: Ctx::DeviceList,
        request,
        commitment: joiner.commitment(),
        location,
    };
    let _ = shown.send(Ok(qr.text()));
    let mut confirm = Some(confirm);
    let mut after = None;
    let mut queue = VecDeque::new();
    loop {
        if wall().is_none_or(|now| now > expires) {
            return Err(Error::Class("Expired"));
        }
        queue.extend(collect(device, peer, mailbox, &mut after).await?);
        while let Some(item) = queue.pop_front() {
            let Ok(message) = read_message(&item) else {
                continue;
            };
            if message.request != request {
                continue;
            }
            match message.kind {
                MessageType::Response if joiner.response().is_none() => {
                    let now = wall().ok_or(Error::Class("Expired"))?;
                    let revealed =
                        match joiner.accept_response_with(&item, now, &*platform.draw::<64>()?) {
                            Ok(Some(revealed)) => revealed,
                            Ok(None) => continue,
                            Err(class) => {
                                put(device, peer, mailbox, joiner.cancel()).await?;
                                return Err(Error::class(class));
                            }
                        };
                    put(device, peer, mailbox, revealed.message.clone()).await?;
                    let other = joiner.response().map(|r| r.display.clone());
                    // While the person compares, the approver's Cancel ends
                    // the exchange, and a Result that comes first waits in
                    // the queue for the person's answer.
                    let agreed = match confirm.take() {
                        Some(confirm) => {
                            decided(
                                device,
                                |after| poll(device, peer, mailbox, after),
                                &mut after,
                                joiner.request(),
                                expires,
                                &mut queue,
                                false,
                                || confirm(revealed.code.to_string(), other.unwrap_or_default()),
                            )
                            .await?
                        }
                        None => false,
                    };
                    if !agreed {
                        put(device, peer, mailbox, joiner.cancel()).await?;
                        return Err(Error::Class("Mismatch"));
                    }
                }
                MessageType::Result => {
                    let Some(host) = joiner.response().cloned() else {
                        continue;
                    };
                    let plaintext = joiner.open_result(&item).map_err(Error::class)?;
                    check_list_result(&plaintext, &host.log, &host.approver, &host.heads, &me)
                        .map_err(Error::class)?;
                    let events = ListEvents::read(&plaintext).map_err(Error::class)?.events;
                    let sealed = engine.adopt_person(host.log, events, unlock_key).await?;
                    device.keep_sealed_keys(&host.log, &sealed).await?;
                    // The device is the person's from here on: what
                    // follows fails no longer, and reports instead.
                    return Ok(welcomed(device, peer, &host).await);
                }
                MessageType::Cancel => return Err(Error::Class("Cancelled")),
                _ => {}
            }
        }
        device.sleep(POLL_EVERY).await;
    }
}

/// The welcomes the approver deposited in this device's own device mailbox
/// at the peer: each opens, and names the approver.
async fn collect_welcomes(
    device: &Device,
    peer: &Peer,
    approver: &DeviceId,
) -> Result<Vec<Welcome>> {
    let engine = device.engine();
    let me = engine.device_id();
    let mut welcomes = Vec::new();
    let mut after = None;
    loop {
        let items = collect_own(device, peer, after).await?;
        let Some((last, _)) = items.last() else {
            return Ok(welcomes);
        };
        after = Some(*last);
        for (_, item) in items {
            let Ok(welcome) = Welcome::open(&item, &me, engine.xwing_seed()) else {
                continue;
            };
            if welcome.approver == *approver {
                welcomes.push(welcome);
            }
        }
    }
}

/// A space this device was welcomed to, waited for until it admits the
/// device.
struct Awaited {
    space: EventId,
    /// The welcome's event: the delivery, valid once the space arrived.
    event: EventId,
    unhosted: bool,
    /// The welcome's peer hints, kept once the space admits the device.
    peers: Vec<String>,
}

/// What became of an awaited space at one look.
enum Look {
    Arrived,
    Waiting,
    Failed(Error),
}

/// Whether `awaited` has arrived and admits this device: the delivery is
/// valid there, and the person's grant reaches the device. Key 10 agrees
/// with the genesis once it is read (admission.md, "The welcome"). The
/// peer hints are kept on arrival.
async fn look(device: &Device, awaited: &Awaited) -> Look {
    let engine = device.engine();
    let me = engine.device_id();
    if let Err(error) = engine.check_mark(&awaited.space, awaited.unhosted).await {
        return Look::Failed(error);
    }
    let admitted = engine
        .read(&awaited.space, |replica| {
            matches!(replica.status(&awaited.event), Some(Status::Valid(_)))
                && replica.level_of(&me).is_some()
        })
        .await
        .unwrap_or(false);
    if !admitted {
        return Look::Waiting;
    }
    let _ = engine.keep_peer_hints(&awaited.space, &awaited.peers).await;
    Look::Arrived
}

/// Collects the welcomes, follows each space they name, and waits, up to
/// the deadline, until each has arrived from the peer and admits this
/// device. Fails no longer: the device has taken the person. A failure
/// goes to [`Joined::problem`], and a space still on its way at the
/// deadline to [`Joined::arriving`], which [`follow_arriving`] goes on
/// watching.
async fn welcomed(device: &Device, peer: &Peer, host: &ResponseBody) -> Joined {
    let engine = device.engine();
    let mut joined = Joined {
        person: super::MemberId::from_bytes(host.log),
        arrived: Vec::new(),
        arriving: Vec::new(),
        problem: None,
    };
    let problem = |joined: &mut Joined, error: Error| {
        joined.problem.get_or_insert(error);
    };
    // The approver deposits every welcome before it sends the Result; a
    // peer that has not yet made them readable gets a little time. Those
    // left uncollected stay in the device's mailbox at the peer, which the
    // device collects again by itself.
    let mut waited = Duration::ZERO;
    let welcomes = loop {
        match collect_welcomes(device, peer, &host.approver).await {
            Ok(welcomes) if !welcomes.is_empty() || waited >= ANSWER_DEADLINE => break welcomes,
            Ok(_) => {}
            Err(error) => {
                problem(&mut joined, error);
                break Vec::new();
            }
        }
        device.sleep(POLL_EVERY).await;
        waited += POLL_EVERY;
    };
    // Subscribed before the first look, so that nothing placed after it
    // goes unseen by the follower.
    let notices = engine.subscribe();
    let mut awaited: Vec<Awaited> = Vec::new();
    for welcome in &welcomes {
        if awaited.iter().any(|one| one.space.0 == welcome.space) {
            continue;
        }
        match engine.begin_welcomed(welcome, true).await {
            Ok(space) => {
                device.present(space);
                awaited.push(Awaited {
                    space,
                    event: welcome.event,
                    unhosted: welcome.unhosted,
                    peers: welcome.peers.clone(),
                });
            }
            Err(error) => problem(&mut joined, error),
        }
    }
    let tick = Duration::from_millis(250);
    let mut waited = Duration::ZERO;
    while !awaited.is_empty() {
        let mut still = Vec::new();
        for one in awaited {
            match look(device, &one).await {
                Look::Arrived => joined
                    .arrived
                    .push(Space::new(device.clone(), SpaceId::of(one.space))),
                Look::Waiting => still.push(one),
                Look::Failed(error) => problem(&mut joined, error),
            }
        }
        awaited = still;
        if awaited.is_empty() || waited >= SPACE_DEADLINE {
            break;
        }
        device.sleep(tick).await;
        waited += tick;
    }
    if !awaited.is_empty() {
        joined.arriving = awaited.iter().map(|one| SpaceId::of(one.space)).collect();
        follow_arriving(device, awaited, notices);
    }
    joined
}

/// How often, at most, [`follow_arriving`] looks again while nothing is
/// placed in a space it watches: how soon it ends after the device closed.
const FOLLOW_EVERY: Duration = Duration::from_secs(5);

/// Watches, off the caller, the spaces [`welcomed`] left arriving: each
/// that arrives and admits this device has its peer hints kept, and
/// [`Event::SpaceWelcomed`](super::Event::SpaceWelcomed) names it, as for
/// a space a welcome brought. Looks again whenever something is placed in
/// one of them, and every [`FOLLOW_EVERY`] besides. It ends once none is
/// left, a space the device forgot among them, and within
/// [`FOLLOW_EVERY`] of [`Device::close`]; it holds the device only while
/// it looks, so it ends too once the application has dropped the device.
fn follow_arriving(
    device: &Device,
    mut awaited: Vec<Awaited>,
    mut notices: tokio::sync::broadcast::Receiver<crate::device::Notice>,
) {
    use tokio::sync::broadcast::error::RecvError;
    let held = std::sync::Arc::downgrade(&device.inner);
    device.spawn(Box::pin(async move {
        loop {
            let Some(inner) = held.upgrade() else {
                return;
            };
            let device = Device { inner };
            if device.is_closed() {
                return;
            }
            let mut still = Vec::new();
            for one in awaited {
                match look(&device, &one).await {
                    Look::Arrived => device
                        .engine()
                        .welcome_news(crate::device::WelcomeNews::Kept(one.space)),
                    Look::Waiting => still.push(one),
                    Look::Failed(_) => {}
                }
            }
            awaited = still;
            if awaited.is_empty() {
                return;
            }
            let mut pause = device.sleep(FOLLOW_EVERY);
            drop(device);
            loop {
                tokio::select! {
                    notice = notices.recv() => match notice {
                        Ok(notice) if awaited.iter().any(|one| one.space == notice.space) => break,
                        Ok(_) => {}
                        Err(RecvError::Lagged(_)) => break,
                        Err(RecvError::Closed) => return,
                    },
                    () = &mut pause => break,
                }
            }
        }
    }));
}

/// [`Device::admit_device`]: the approver, ctx `0x01`, through the mailbox
/// the QR code names, read at the QR code's location or at `at`.
async fn admit<F>(
    device: &Device,
    at: Option<&str>,
    code: &str,
    name: &str,
    confirm: impl FnOnce(String, String) -> F,
) -> Result<()>
where
    F: Future<Output = bool>,
{
    let engine = device.engine();
    let me = engine.device_id();
    let person = engine
        .person()
        .await
        .ok_or(Error::NotAllowed("the device is no person's"))?;
    let qr = AdmitQr::read(code.trim()).map_err(Error::class)?;
    if qr.ctx != Ctx::DeviceList {
        return Err(Error::Class("Malformed"));
    }
    let peer = peer_at(device, at.unwrap_or(&qr.location)).await?;
    let mut heads = engine.list_heads(&person).await;
    heads.sort_unstable();
    heads.truncate(256);
    let mut approver = Approver::new(ApproverSide {
        approver: me,
        ctx: Ctx::DeviceList,
        log: person,
        heads,
        offer: Vec::new(),
        display: name.to_owned(),
        channel: Vec::new(),
    })
    .map_err(Error::class)?;
    let platform = engine.platform().clone();
    let wall = || platform.clock.wall();
    let mailbox = address(Kind::Exchange, &qr.request);
    let mut after = None;
    let mut expires: Option<u64> = None;
    let mut waited = Duration::ZERO;
    let mut confirm = Some(confirm);
    let mut queue = VecDeque::new();
    loop {
        queue.extend(collect(device, &peer, mailbox, &mut after).await?);
        while let Some(item) = queue.pop_front() {
            let Ok(message) = read_message(&item) else {
                continue;
            };
            if message.request != qr.request {
                continue;
            }
            match message.kind {
                MessageType::Request if expires.is_none() => {
                    let body = RequestBody::read(message.body).map_err(Error::class)?;
                    if body.commitment != qr.commitment {
                        return Err(Error::Class("CommitmentMismatch"));
                    }
                    let response = approver
                        .on_request_with(
                            &item,
                            wall(),
                            ResponseDraw {
                                nonce: platform.draw()?,
                                eph_seed: platform.draw()?,
                                encapsulation: platform.draw()?,
                            },
                        )
                        .map_err(Error::class)?;
                    expires = Some(body.expires_at);
                    put(device, &peer, mailbox, response).await?;
                }
                MessageType::Reveal => {
                    let Some(approved) = approver.on_reveal(&item, wall()).map_err(Error::class)?
                    else {
                        continue;
                    };
                    // While the person compares, the new device's Cancel
                    // ends the exchange, and nothing is signed; so does
                    // `expires_at` passing.
                    let agreed = match confirm.take() {
                        Some(confirm) => {
                            let decision = decided(
                                device,
                                |after| poll(device, &peer, mailbox, after),
                                &mut after,
                                &qr.request,
                                expires.unwrap_or(0),
                                &mut queue,
                                true,
                                || {
                                    confirm(
                                        approved.code.to_string(),
                                        approved.reveal.display().to_owned(),
                                    )
                                },
                            )
                            .await;
                            match decision {
                                Ok(agreed) => agreed,
                                Err(error @ Error::Class("Cancelled")) => {
                                    return Err(error.for_approver());
                                }
                                // The last poll before signing failed, or
                                // the code expired: nothing is signed, and
                                // the exchange ends with a Cancel, as any
                                // failure on the way to the Result does.
                                Err(error) => {
                                    let cancel = approver.cancel(&approved.request);
                                    let _ = put(device, &peer, mailbox, cancel).await;
                                    return Err(error);
                                }
                            }
                        }
                        None => false,
                    };
                    if !agreed {
                        let cancel = approver.cancel(&approved.request);
                        put(device, &peer, mailbox, cancel).await?;
                        return Err(Error::Class("Mismatch"));
                    }
                    // Once the person approved, the new device waits for
                    // the Result: a failure on the way to it ends the
                    // exchange with a Cancel.
                    let added: Result<Vec<u8>> = async {
                        let RevealBody::Device {
                            keys, possession, ..
                        } = &approved.reveal
                        else {
                            return Err(Error::Class("Malformed"));
                        };
                        // The keys the code authenticated by their device
                        // ID, and the device's possession proof for the
                        // list `add` (identity.md, "The possession
                        // statement").
                        let device_keys = keys.checked().map_err(Error::class)?;
                        let possession = possession.clone().ok_or(Error::Class("Malformed"))?;
                        let new = device_keys.device_id();
                        let public = PublicKeys {
                            identity: device_keys.ed,
                            xwing: Some(keys.xwing.clone()),
                            mldsa: keys.mldsa.clone(),
                        };
                        let recipient = public.device_keys();
                        let (_, reached) = engine
                            .add_device_reaching(public, possession, || Ok(()))
                            .await?;
                        // The person's unhosted spaces never go through the
                        // peer: their welcomes wait for a member connection
                        // with the new device (ext-unhosted-spaces.md,
                        // "Admission and welcomes").
                        let mut unhosted = Vec::new();
                        let mut hosted = Vec::new();
                        for entry in reached {
                            if engine.is_unhosted(&entry.0).await {
                                unhosted.push(entry);
                            } else {
                                hosted.push(entry);
                            }
                        }
                        engine.welcome_over_members(&recipient, unhosted).await?;
                        // Each space's delivery at the peer before the
                        // welcome that names it. Only a space the peer keeps
                        // is welcomed, as the new device fetches it there;
                        // one the peer does not take in time is not.
                        let kept = peer.status().spaces;
                        let tick = Duration::from_millis(50);
                        let mut waited = Duration::ZERO;
                        let mut pending: Vec<_> = hosted
                            .into_iter()
                            .filter(|(space, ..)| kept.contains(&SpaceId::of(*space)))
                            .collect();
                        let mut ready = Vec::new();
                        loop {
                            let mut still = Vec::new();
                            for entry in pending {
                                if engine.outbox(&entry.0).await.contains(&entry.1) {
                                    still.push(entry);
                                } else {
                                    ready.push(entry);
                                }
                            }
                            pending = still;
                            if pending.is_empty() || waited >= PUBLISH_DEADLINE {
                                break;
                            }
                            device.sleep(tick).await;
                            waited += tick;
                        }
                        let own = address(Kind::Device, &new.0);
                        for (space, delivery, wrap) in ready {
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
                                approver: me,
                                peers: engine
                                    .welcome_hints(&space, std::slice::from_ref(&qr.location))
                                    .await,
                                snapshot: None,
                                unhosted: engine.is_unhosted(&space).await,
                            };
                            let sealed = welcome
                                .seal_with(&device_keys, &*platform.draw::<64>()?)
                                .map_err(Error::class)?;
                            // A welcome the peer does not take now is kept
                            // and goes again; one refused for good fails.
                            if let super::deposits::Delivery::Refused(code) =
                                device.deposit(peer.url(), own, sealed, true).await
                            {
                                return Err(Error::refused_with(code));
                            }
                        }
                        let list = ListEvents {
                            events: engine.list_events(&person).await,
                        };
                        approver
                            .result_with(
                                &approved.request,
                                &list.encode(),
                                wall(),
                                &*platform.draw::<64>()?,
                            )
                            .map_err(Error::class)
                    }
                    .await;
                    match added {
                        // A Result the peer refuses because the new
                        // device's Cancel came first: the `add` stands
                        // (admission.md, 3.2 The approver, "A Cancel after
                        // the Result").
                        Ok(result) => {
                            return match put(device, &peer, mailbox, result).await {
                                Ok(()) => Ok(()),
                                Err(error) if refused_as_cancelled(&error) => {
                                    Err(Error::Class("AlreadyListed"))
                                }
                                Err(error) => Err(error),
                            };
                        }
                        Err(error) => {
                            let cancel = approver.cancel(&approved.request);
                            let _ = put(device, &peer, mailbox, cancel).await;
                            return Err(error);
                        }
                    }
                }
                MessageType::Cancel => return Err(Error::Class("Cancelled")),
                _ => {}
            }
        }
        let now = wall().ok_or(Error::Class("Expired"))?;
        match expires {
            Some(expires) if now > expires => return Err(Error::Class("Expired")),
            None if waited >= REQUEST_DEADLINE => return Err(Error::Timeout),
            _ => {}
        }
        device.sleep(POLL_EVERY).await;
        waited += POLL_EVERY;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Options, Storage};
    use std::sync::Arc;

    /// A space left arriving that never arrives holds the device no longer
    /// than its application does: the watch ends with the device's close.
    #[tokio::test(start_paused = true)]
    async fn the_watch_of_an_arriving_space_ends_with_the_device() {
        let device = Device::open_with(
            Storage::Memory,
            &[1; 32],
            Options::new().loopback().never_restored(),
        )
        .await
        .expect("a device");
        let space = EventId([9; 32]);
        device.engine().follow(space).await;
        tokio::time::sleep(FOLLOW_EVERY).await;
        let held = Arc::strong_count(&device.inner);
        let watchers = device.engine().notices().receiver_count();
        assert!(watchers > 0, "the device's own upkeep watches too");
        let awaited = vec![Awaited {
            space,
            event: EventId([8; 32]),
            unhosted: false,
            peers: Vec::new(),
        }];
        follow_arriving(&device, awaited, device.engine().subscribe());
        tokio::time::sleep(FOLLOW_EVERY * 3).await;
        assert_eq!(
            device.engine().notices().receiver_count(),
            watchers + 1,
            "the space is watched"
        );
        assert_eq!(
            Arc::strong_count(&device.inner),
            held,
            "the device is held only for a look"
        );
        device.close().await.expect("closed");
        tokio::time::sleep(FOLLOW_EVERY * 3).await;
        assert_eq!(
            device.engine().notices().receiver_count(),
            0,
            "the watch ended, as every other of a closed device does"
        );
    }
}
