//! Admission by code over a nearby connection (admission.md, "The joiner",
//! "The approver", "Accepting a grant", "Nearby pairing"; transport.md,
//! "The iroh binding", nearby pairing).
//!
//! The newcomer dials the host's nearby endpoint (`frasil/p1/nearby`) and
//! writes first. Each message of the exchange travels in a `Pairing` frame
//! of the connection's one stream, and both codes bind the connection's
//! exporter, so a party in the middle, which holds two sessions, makes the
//! two codes differ.
//!
//! - **The host** ([`host_pairing`]) answers the Request with its
//!   `Approver`, shows the code, and once its person confirms that the
//!   newcomer's screen shows the same, and no Cancel of the newcomer's
//!   came meanwhile, signs the grant (`via` = `code`)
//!   and sends the Result, a welcome with a member ticket beside it in the
//!   same `Pairing` frame (transport.md, "Messages"), then the space's
//!   events as `Sync` frames on an object stream scoped by the
//!   space.
//! - **The newcomer** ([`join_nearby`]) runs its `Joiner`, shows the code,
//!   opens the welcome's wrap, and checks the admitting event, steps 1 to 6
//!   of "Accepting a grant"; step 7 is the welcome's key 10 against the
//!   genesis, and step 8 its own resolution of the space, which must find
//!   the event valid. Nothing on the nearby connection
//!   admits it to anything by itself: it then dials the member ticket.
//!
//! While its person compares the codes, each side reads on and stops at
//! the other's Cancel (`Incoming`; admission.md, 3.2 The approver,
//! "While the person compares").

use crate::device::Engine;
use crate::error::{Error, Result};
use frasil_admission::approver::{ApproverSide, ResponseDraw};
use frasil_admission::grant::grant_change;
use frasil_admission::joiner::{JoinerKeys, JoinerStart, expires_at};
use frasil_admission::params::REQUEST_BYTES;
use frasil_admission::welcome::Welcome;
use frasil_admission::{Approver, Code, Ctx, Joiner, Offer};
use frasil_events::EventId;
use frasil_iroh::{Connection, FrameReceiver, FrameSender, Stream};
use frasil_space::Change;
use frasil_transport::Code as Close;
use frasil_transport::frame::{ConnectionKind, MessageType};
use frasil_transport::messages::{Pairing, Scope, Sync};
use frasil_transport::ticket::{Ticket, TicketKind};
use frasil_units::messages::{Message as UnitsMessage, SyncMessage};
use std::collections::VecDeque;
use std::future::Future;
use std::time::Duration;
use tokio::sync::mpsc;

/// What a newcomer holds once admitted.
#[derive(Debug, Clone)]
pub struct Joined {
    /// The space.
    pub space: EventId,
    /// The admitting event.
    pub admitting: EventId,
    /// The member ticket the host handed over, to dial next.
    pub ticket: Ticket,
    /// The code both screens showed.
    pub code: Code,
}

fn failed(error: impl core::fmt::Display) -> Error {
    Error::Connection(error.to_string())
}

fn wall(device: &Engine) -> Option<u64> {
    device.platform().clock.wall()
}

async fn next_frame(receiver: &mut FrameReceiver) -> Result<Pairing> {
    loop {
        let Some(message) = receiver.receive().await.map_err(failed)? else {
            return Err(Error::Connection("the nearby connection ended".into()));
        };
        if message.kind == MessageType::Pairing {
            return Pairing::read(&message).map_err(Error::class);
        }
    }
}

async fn next_pairing(receiver: &mut FrameReceiver) -> Result<Vec<u8>> {
    Ok(next_frame(receiver).await?.message)
}

pub(crate) async fn send_frame(
    sender: &mut FrameSender,
    message: Vec<u8>,
    ticket: Option<String>,
) -> Result<()> {
    sender
        .send(&Pairing { message, ticket }.encode())
        .await
        .map_err(failed)
}

async fn send_pairing(sender: &mut FrameSender, message: Vec<u8>) -> Result<()> {
    send_frame(sender, message, None).await
}

/// How long a side that sent a Cancel waits for the other to close the
/// connection, so that the Cancel arrives before the connection closes.
pub(crate) const CLOSE_DEADLINE: Duration = Duration::from_secs(5);

/// Frames read ahead of the exchange, or kept while a person compares, at
/// most; the exchange needs a few. Past them a side reads no further until
/// its person answers.
const FRAMES_AHEAD: usize = 8;

/// What the reader task hands on: a frame, `None` when the other side
/// finished its stream, or the failure that ends the reading, the
/// connection's close among them.
type Read = Result<Option<Pairing>>;

/// The nearby stream's frames, read as they come by a task of their own,
/// so that a side whose person compares the codes still reads the other's
/// Cancel (admission.md, 3.2 The approver, "While the person compares").
/// The task holds the stream, which keeps the connection open while it
/// reads; once the other side finishes its stream, it waits for the
/// connection to close and hands on the close.
pub(crate) struct Incoming {
    frames: mpsc::Receiver<Read>,
    kept: VecDeque<Pairing>,
    /// The other side finished its stream.
    finished: bool,
    /// The exchange's request, once known: a message of another is
    /// ignored.
    request: Option<[u8; REQUEST_BYTES]>,
    reader: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for Incoming {
    fn drop(&mut self) {
        if let Some(reader) = &self.reader {
            reader.abort();
        }
    }
}

impl Incoming {
    pub(crate) fn new(mut receiver: FrameReceiver) -> Self {
        let (sender, frames) = mpsc::channel(FRAMES_AHEAD);
        let reader = tokio::spawn(async move {
            loop {
                let read = match receiver.receive().await {
                    Ok(Some(message)) if message.kind == MessageType::Pairing => {
                        Pairing::read(&message).map(Some).map_err(Error::class)
                    }
                    Ok(Some(_)) => continue,
                    Ok(None) => {
                        if sender.send(Ok(None)).await.is_ok() {
                            let closed = receiver.closed().await;
                            let _ = sender.send(Err(failed(closed))).await;
                        }
                        return;
                    }
                    Err(error) => Err(failed(error)),
                };
                let ended = read.is_err();
                if sender.send(read).await.is_err() || ended {
                    return;
                }
            }
        });
        Self {
            frames,
            kept: VecDeque::new(),
            finished: false,
            request: None,
            reader: Some(reader),
        }
    }

    /// Frames from `frames` rather than from a stream.
    #[cfg(test)]
    fn of(frames: mpsc::Receiver<Read>) -> Self {
        Self {
            frames,
            kept: VecDeque::new(),
            finished: false,
            request: None,
            reader: None,
        }
    }

    /// The exchange's request: from now on a message of another request
    /// is ignored, and only a Cancel of this one ends the exchange.
    pub(crate) fn expect(&mut self, request: [u8; REQUEST_BYTES]) {
        self.request = Some(request);
    }

    /// Whether a frame belongs to another exchange than the expected one.
    fn other(&self, frame: &Pairing) -> bool {
        self.request.is_some_and(|request| {
            frasil_admission::message::read_message(&frame.message)
                .is_ok_and(|read| read.request != request)
        })
    }

    /// Whether a frame is a Cancel of the exchange: of the expected
    /// request, or, before it is known, of any.
    fn cancels(&self, frame: &Pairing) -> bool {
        frasil_admission::message::read_message(&frame.message).is_ok_and(|read| {
            read.kind == frasil_admission::MessageType::Cancel
                && self.request.is_none_or(|request| read.request == request)
        })
    }

    /// The next frame, or `None` once the other side finished the stream.
    /// A frame of another request is ignored.
    pub(crate) async fn next_or_end(&mut self) -> Result<Option<Pairing>> {
        loop {
            if let Some(frame) = self.kept.pop_front() {
                return Ok(Some(frame));
            }
            if self.finished {
                return Ok(None);
            }
            match self.frames.recv().await {
                Some(Ok(Some(frame))) if self.other(&frame) => {}
                Some(Ok(Some(frame))) => return Ok(Some(frame)),
                Some(Ok(None)) | None => {
                    self.finished = true;
                    return Ok(None);
                }
                Some(Err(error)) => return Err(error),
            }
        }
    }

    /// The next frame; the other's Cancel ends the exchange.
    pub(crate) async fn next(&mut self) -> Result<Pairing> {
        let frame = self
            .next_or_end()
            .await?
            .ok_or_else(|| Error::Connection("the nearby connection ended".into()))?;
        if self.cancels(&frame) {
            return Err(Error::Class("Cancelled"));
        }
        Ok(frame)
    }

    /// Waits for the person's decision while it reads on (admission.md,
    /// 3.2 The approver, "While the person compares"): a Cancel of the
    /// exchange ends it with `Cancelled`, and the decision's future is
    /// dropped; any other frame is kept, in order, for the step that takes
    /// it, and one of another request is ignored. The connection closing
    /// ends it with its failure, and so does a frame that does not read;
    /// the other side finishing its stream ends nothing. Past
    /// [`FRAMES_AHEAD`] kept frames it reads no further until the
    /// decision. The decision is polled before the next frame is read, so
    /// that frames that keep coming never hold up the answer. Once the
    /// person has answered, it [looks](Self::look) for what came
    /// meanwhile, so that nothing read is left between the answer and what
    /// follows it.
    pub(crate) async fn decided(&mut self, decision: impl Future<Output = bool>) -> Result<bool> {
        let mut decision = std::pin::pin!(decision);
        let mut reading = true;
        let agreed = loop {
            if !reading || self.kept.len() >= FRAMES_AHEAD {
                break decision.await;
            }
            tokio::select! {
                biased;
                agreed = &mut decision => break agreed,
                read = self.frames.recv() => match read {
                    Some(read) => self.take(read)?,
                    None => reading = false,
                },
            }
        };
        self.look()?;
        Ok(agreed)
    }

    /// Looks, without waiting, at what has come since it last read, and
    /// at nothing that comes while it looks: a Cancel of the exchange is
    /// `Cancelled`, and the connection's close its failure. An approver
    /// looks as the last thing it reads before it signs (admission.md, 3.2
    /// The approver, "While the person compares").
    pub(crate) fn look(&mut self) -> Result<()> {
        for _ in 0..self.frames.len() {
            if self.kept.len() >= FRAMES_AHEAD {
                break;
            }
            match self.frames.try_recv() {
                Ok(read) => self.take(read)?,
                Err(_) => break,
            }
        }
        Ok(())
    }

    /// What the reader handed on while the person compares: `Cancelled`
    /// for a Cancel of the exchange, the failure for one; a frame is kept,
    /// or ignored when it is of another request.
    fn take(&mut self, read: Read) -> Result<()> {
        match read? {
            Some(frame) if self.cancels(&frame) => Err(Error::Class("Cancelled")),
            Some(frame) if self.other(&frame) => Ok(()),
            Some(frame) => {
                self.kept.push_back(frame);
                Ok(())
            }
            None => {
                self.finished = true;
                Ok(())
            }
        }
    }

    /// Waits for the other side to close the connection, reading on past
    /// the end of its stream. A Cancel of the exchange read first, or on
    /// the way, is `Cancelled`.
    pub(crate) async fn ended(&mut self) -> Result<()> {
        while let Some(frame) = self.kept.pop_front() {
            if self.cancels(&frame) {
                return Err(Error::Class("Cancelled"));
            }
        }
        loop {
            match self.frames.recv().await {
                Some(Ok(Some(frame))) if self.cancels(&frame) => {
                    return Err(Error::Class("Cancelled"));
                }
                Some(Ok(_)) => {}
                Some(Err(_)) | None => return Ok(()),
            }
        }
    }

    /// Waits, for [`CLOSE_DEADLINE`] at most, for the other side to close
    /// the connection, reading on past the end of its stream.
    pub(crate) async fn closed(&mut self) {
        let _ = tokio::time::timeout(CLOSE_DEADLINE, async {
            while let Some(Ok(_)) = self.frames.recv().await {}
        })
        .await;
    }
}

/// Sends a Cancel, then waits, for [`CLOSE_DEADLINE`] at most, for the
/// other side to close the connection, so that closing it here does not
/// drop the Cancel before the other side reads it. The other side
/// finishing its stream is not the close: it may still read.
pub(crate) async fn cancel(sender: &mut FrameSender, incoming: &mut Incoming, message: Vec<u8>) {
    if send_pairing(sender, message).await.is_ok() {
        incoming.closed().await;
    }
}

/// The host's Cancel: sends it, and leaves to a task of its own the wait,
/// for [`CLOSE_DEADLINE`] at most, for the newcomer to close the
/// connection, so that the host's result does not wait for it. The task
/// holds the stream, which keeps the connection open until the newcomer
/// closes it or the wait ends. A newcomer that reads while its person
/// compares closes it as soon as it reads the Cancel; one that does not
/// read while its person compares reads it only if its person answers
/// before the wait ends, and the connection's close otherwise.
fn cancel_then_wait(mut sender: FrameSender, mut incoming: Incoming, message: Vec<u8>) {
    tokio::spawn(async move {
        cancel(&mut sender, &mut incoming, message).await;
    });
}

/// Hosts one admission exchange on a nearby connection the newcomer
/// dialed: grants the newcomer `offer` in `space` once `confirm` says the
/// person saw the same code on both screens. `confirm` is given the code
/// and the newcomer's display text. `ticket` is the member ticket handed
/// over with the welcome.
///
/// # Errors
///
/// `Mismatch` when the person did not confirm the code, after which the
/// newcomer is sent a Cancel, or when the newcomer sent one once the code
/// was shown, as it does when its person says the codes differ: while the
/// person compares, `confirm`'s future is then dropped, and nothing is
/// signed when the Cancel comes before the grant, which is removed when it
/// comes after; `AlreadyMember` for a Cancel after the grant that leaves
/// the grant standing, as when this device's log shows the device acting
/// on it; `Cancelled` for a newcomer's Cancel before the code;
/// admission.md's classes; [`Error::NotAllowed`] unless this device
/// administers the space; the connection's failure; the failure of the
/// store, its randomness or another process's commit while the removal is
/// signed, with the grant then standing.
pub async fn host_pairing<F>(
    device: &Engine,
    connection: &Connection,
    space: EventId,
    offer: Offer,
    display: &str,
    ticket: &Ticket,
    confirm: impl FnOnce(String, String) -> F,
) -> Result<EventId>
where
    F: std::future::Future<Output = bool>,
{
    let signed = std::sync::atomic::AtomicBool::new(false);
    host_pairing_signing(
        device, connection, space, offer, display, ticket, confirm, &signed,
    )
    .await
}

/// [`host_pairing`], raising `signed` once the grant is signed, so that a
/// caller whose deadline cuts the exchange off knows whether the grant
/// stands (admission.md, 3.2 The approver, "The deadline after I signs").
#[allow(clippy::too_many_arguments)]
pub(crate) async fn host_pairing_signing<F>(
    device: &Engine,
    connection: &Connection,
    space: EventId,
    offer: Offer,
    display: &str,
    ticket: &Ticket,
    confirm: impl FnOnce(String, String) -> F,
    signed: &std::sync::atomic::AtomicBool,
) -> Result<EventId>
where
    F: std::future::Future<Output = bool>,
{
    // This flow carries no rank: it admits at most `write`, and an
    // explicit raise at a rank follows (roster.md, 2.3 Changes, "Ranks").
    if offer.level == frasil_space::Level::Administer {
        return Err(Error::Invalid(
            "nearby admission grants at most write; raise the member at a rank after",
        ));
    }
    let (mut sender, receiver) = connection.control().await.map_err(failed)?;
    let mut incoming = Incoming::new(receiver);
    let heads = device
        .read(&space, |replica| {
            let mut heads = replica.citable_heads();
            heads.sort_unstable();
            heads.truncate(256);
            heads
        })
        .await?;
    let mut approver = Approver::new(ApproverSide {
        approver: device.device_id(),
        ctx: Ctx::Space,
        log: space.0,
        heads,
        offer: offer.encode(),
        display: display.to_owned(),
        channel: connection.channel().to_vec(),
    })
    .map_err(Error::class)?;
    let request = incoming.next().await?.message;
    let platform = device.platform();
    let response = approver
        .on_request_with(
            &request,
            wall(device),
            ResponseDraw {
                nonce: platform.draw()?,
                eph_seed: platform.draw()?,
                encapsulation: platform.draw()?,
            },
        )
        .map_err(Error::class)?;
    if let Ok(read) = frasil_admission::message::read_message(&request) {
        incoming.expect(read.request);
    }
    send_pairing(&mut sender, response).await?;
    let reveal = incoming.next().await?.message;
    let approved = approver
        .on_reveal(&reveal, wall(device))
        .map_err(Error::class)?
        .ok_or(Error::Class("Replayed"))?;
    // While the person compares, the newcomer's Cancel, or the connection
    // closing, ends the exchange, and nothing is signed (admission.md, 3.2
    // The approver, "While the person compares").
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
    if !agreed {
        let cancel = approver.cancel(&approved.request);
        cancel_then_wait(sender, incoming, cancel);
        return Err(Error::Class("Mismatch"));
    }
    let change = grant_change(&offer, &approved.reveal).map_err(Error::class)?;
    let Some(joiner) = change.member.and_then(|member| member.device_id()) else {
        return Err(Error::Class("Malformed"));
    };
    // The revealed keys, which the code authenticated by their device ID,
    // are a source of keys for every check (crypto.md, "Keys by their
    // hash").
    if let Some(keys) = change.keys.as_deref() {
        device.learn_keys(keys.clone()).await?;
    }
    if !device.reaches_parent_of(&space, &joiner).await {
        let cancel = approver.cancel(&approved.request);
        cancel_then_wait(sender, incoming, cancel);
        return Err(Error::NotAllowed(
            "the newcomer does not reach the restricted space's parent",
        ));
    }
    // A newcomer the roster grants already is removed and granted again
    // when it took nothing of an earlier grant alike, and refused
    // otherwise (admission.md, 3.2 The approver, "A device in the roster
    // already"); a refusal ends the exchange with a Cancel, so the
    // newcomer stops at once. The last look for the newcomer's Cancel, or
    // the connection's close, is taken under the lock the grant is signed
    // under: one read by then signs nothing.
    let mut stopped = false;
    let granted = change.clone();
    let grant = device
        .sign_code_grant(space, change, || {
            let looked = incoming.look();
            stopped |= looked.is_err();
            looked
        })
        .await;
    let (admitting, wraps) = match grant {
        Ok(grant) => {
            signed.store(true, std::sync::atomic::Ordering::SeqCst);
            grant
        }
        Err(error) if stopped => {
            connection.close(Close::Done);
            return Err(error.for_approver());
        }
        Err(error) => {
            let cancel = approver.cancel(&approved.request);
            cancel_then_wait(sender, incoming, cancel);
            return Err(error);
        }
    };
    let wrap = wraps.get(&joiner).ok_or(Error::NotAllowed(
        "the grant delivered nothing to the newcomer",
    ))?;
    let snapshot = snapshot_for(device, &offer, space, admitting).await?;
    let welcome = welcome_for(device, space, admitting, wrap, &snapshot).await;
    let result = approver
        .result_with(
            &approved.request,
            &welcome.encode(),
            wall(device),
            &*platform.draw::<64>()?,
        )
        .map_err(Error::class)?;
    // The member ticket travels beside the welcome, in its frame.
    let ticket = ticket.encode().map_err(Error::class)?;
    // The Result is sent as the first step of the hand-over, which runs
    // beside the read for the newcomer's Cancel: a newcomer whose person
    // answered no once the grant was signed waits a few seconds for this
    // device to close the connection and then closes it, which it may do
    // before the Result is sent, as while the snapshot is made. Its
    // Cancel, read by then, ends the exchange as one read after the
    // Result does, not the send that finds the connection closed.
    #[cfg(test)]
    if crate::member::hooks::has(
        &crate::member::hooks::GRANT_RESULT_AFTER_CLOSE,
        &device.device_id(),
    ) {
        let _ = connection.closed().await;
    }
    let handing = async {
        send_frame(&mut sender, result, Some(ticket)).await?;
        hand_over(device, connection, space, snapshot).await
    };
    handed_over(
        device,
        || connection.close(Close::Done),
        &mut incoming,
        handing,
        space,
        &granted,
        admitting,
    )
    .await?;
    Ok(admitting)
}

/// Once the grant is signed: sends the Result and hands the space over by
/// `handing` while it reads on until the newcomer closes the connection,
/// which it does once it has read everything. A newcomer whose person
/// answered no after the grant was signed sends a Cancel instead, read
/// before the Result is sent, while the space is handed over and after:
/// it took nothing of the grant, which is removed when this device's log
/// shows so (admission.md, 3.2 The approver, "A Cancel after the
/// Result"). `close` closes the connection when the exchange ends
/// otherwise than by the newcomer's close. `handing` is dropped before
/// the removal is signed: a hand-over that waits for the engine's lock
/// would otherwise hold the lock's next turn, and the removal would wait
/// behind it for good.
async fn handed_over(
    device: &Engine,
    close: impl FnOnce(),
    incoming: &mut Incoming,
    handing: impl Future<Output = Result<()>>,
    space: EventId,
    granted: &Change,
    admitting: EventId,
) -> Result<()> {
    let ended = {
        let mut handing = std::pin::pin!(handing);
        tokio::select! {
            biased;
            ended = incoming.ended() => match ended {
                Ok(()) => handing.await,
                Err(error) => Err(error),
            },
            handed = &mut handing => match handed {
                Ok(()) => incoming.ended().await,
                Err(error) => Err(error),
            },
        }
    };
    let Err(error) = ended else {
        return Ok(());
    };
    close();
    Err(match error {
        Error::Class("Cancelled") => {
            device
                .cancelled_after_result(space, granted, admitting)
                .await
        }
        error => error,
    })
}

/// From now on: the newcomer's snapshot, published and named in the
/// welcome, and handed over the connection (admission.md, "The newcomer's
/// snapshot"). A guest that keeps nothing at rest takes it over the
/// connection only, never from a peer (ext-guests.md, "Admitting a
/// guest").
async fn snapshot_for(
    device: &Engine,
    offer: &Offer,
    space: EventId,
    admitting: EventId,
) -> Result<
    Option<(
        crate::snapshots::NewcomerSnapshot,
        Option<frasil_adapter::Locator>,
    )>,
> {
    if offer.history != frasil_space::HistoryMode::FromNowOn {
        return Ok(None);
    }
    let made = device.newcomer_snapshot(&space, admitting).await?;
    let locator = if crate::admitting::keeps_nothing_at_rest(offer) {
        None
    } else {
        let (locator, _) = device
            .publish_newcomer_snapshot(&space, admitting, &made)
            .await?;
        Some(locator)
    };
    Ok(Some((made, locator)))
}

/// The welcome a newcomer is handed: the admitting event, its wrap, the
/// space's peers, home peer first, and the snapshot's locator.
async fn welcome_for(
    device: &Engine,
    space: EventId,
    admitting: EventId,
    wrap: &crate::writer::WrapOf,
    snapshot: &Option<(
        crate::snapshots::NewcomerSnapshot,
        Option<frasil_adapter::Locator>,
    )>,
) -> Welcome {
    let welcome = Welcome {
        space: space.0,
        event: admitting,
        key_name: wrap.key_name.encode(),
        grant_name: wrap
            .grant_name
            .as_ref()
            .map(|n| n.encode())
            .unwrap_or_default(),
        wrap: wrap.wrap.clone(),
        approver: device.device_id(),
        peers: device.welcome_hints(&space, &[]).await,
        snapshot: snapshot.as_ref().and_then(|(_, locator)| *locator),
        unhosted: device.is_unhosted(&space).await,
    };
    #[cfg(test)]
    crate::member::hooks::welcomed(&welcome);
    welcome
}

/// Hands the newcomer the space on an object stream: with history, the
/// space's events; from now on, the space snapshot, the objects it names,
/// and the events the newcomer holds in full, every one but the units
/// before its base.
async fn hand_over(
    device: &Engine,
    connection: &Connection,
    space: EventId,
    snapshot: Option<(
        crate::snapshots::NewcomerSnapshot,
        Option<frasil_adapter::Locator>,
    )>,
) -> Result<()> {
    let mut object = connection
        .open_object(Scope::Space(space.0))
        .await
        .map_err(failed)?;
    let mut messages = Vec::new();
    let mut events = device.events(&space).await;
    if let Some((snapshot, _)) = snapshot {
        messages.push(SyncMessage {
            space,
            message: UnitsMessage::SnapshotOffer {
                snapshot: snapshot.signed.clone(),
            },
        });
        for part in snapshot.parts() {
            messages.push(SyncMessage {
                space,
                message: UnitsMessage::ObjectChunks {
                    locator: part.locator,
                    header: part.header,
                    index: part.index,
                    chunk: part.chunk,
                },
            });
        }
        events.retain(|signed| {
            frasil_events::decode(signed).is_ok_and(|e| e.kind() != frasil_events::kind::UNIT)
        });
    }
    messages.extend(events_messages(space, events));
    for message in messages {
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
    object.finish().map_err(failed)?;
    Ok(())
}

/// What a device set up by a setup code holds once provisioned.
#[derive(Debug, Clone)]
pub struct Provisioned {
    /// The space.
    pub space: EventId,
    /// The admitting event.
    pub admitting: EventId,
    /// The member ticket the administrator handed over, to dial next.
    pub ticket: Ticket,
}

/// The administrator's side of setup (admission.md, "Setup"), on a nearby
/// connection it dialed to the device whose setup code it scanned: the
/// device, the listener, opens the control stream and writes its Hello
/// first. The Hello must match the scanned keys digest; the administrator
/// sends the Offer, MACed over this connection's channel, then grants the
/// device `offer` with `via` = code and sends the Result, the newcomer's
/// snapshot and `ticket`. Returns the admitting event.
///
/// # Errors
///
/// `SetupMismatch`, `InvalidKey`, `BadPossession` and the message's
/// classes; [`Error::NotAllowed`] unless this device administers the space;
/// the connection's failure.
pub async fn administer_setup(
    device: &Engine,
    connection: &Connection,
    space: EventId,
    offer: Offer,
    scanned: &frasil_admission::setup::SetupCode,
    display: &str,
    ticket: &Ticket,
) -> Result<EventId> {
    use frasil_admission::setup::{SetupAnswer, check_hello, offer_message_with, read_hello};
    // This flow carries no rank: it admits at most `write`, and an
    // explicit raise at a rank follows (roster.md, 2.3 Changes, "Ranks").
    if offer.level == frasil_space::Level::Administer {
        return Err(Error::Invalid(
            "nearby admission grants at most write; raise the member at a rank after",
        ));
    }
    let (mut sender, mut receiver) = connection.accept_control().await.map_err(failed)?;
    let hello = next_pairing(&mut receiver).await?;
    let (request, hello) = read_hello(&hello).map_err(Error::class)?;
    // The Hello's keys give the device ID the scanned code carries
    // (admission.md, "Setup").
    let keys = check_hello(scanned, &hello).map_err(Error::class)?;
    device.learn_keys(keys.clone()).await?;
    // A device grant with the offer's fields and `via` = code, carrying the
    // device's three keys (roster.md, "A device's keys").
    let joiner = keys.device_id();
    let mut change = frasil_space::Change::grant_device(
        keys,
        offer.level,
        offer.history,
        frasil_space::Via::Code,
    );
    change.capabilities = offer.capabilities.clone();
    change.label = offer.label.clone();
    change.session = offer.session;
    change.replaces = offer.replaces;
    change.expires_at = offer.expires_at();
    // A device the roster grants already, as one whose earlier Result never
    // arrived, is decided before the Offer (admission.md, 3.2 The approver,
    // "A device in the roster already"; 3.8 Setup): setup has no Cancel,
    // so a refusal closes the connection with the device bound to nothing.
    device.check_code_grant(space, &change).await?;
    let heads = device
        .read(&space, |replica| {
            let mut heads = replica.citable_heads();
            heads.sort_unstable();
            heads.truncate(256);
            heads
        })
        .await?;
    let platform = device.platform();
    let (offer_message, _) = offer_message_with(
        scanned,
        &request,
        &hello,
        &SetupAnswer {
            approver: device.device_id(),
            log: space.0,
            heads,
            offer: &offer,
            display: display.to_owned(),
            eph_seed: platform.draw()?,
            channel: &connection.channel(),
        },
        &*platform.draw::<64>()?,
    )
    .map_err(Error::class)?;
    send_pairing(&mut sender, offer_message).await?;
    // Decided again under the lock the signing holds; a view that changed
    // since refuses here, with the device bound to the Offer.
    let (admitting, wraps) = device.sign_code_grant(space, change, || Ok(())).await?;
    let wrap = wraps.get(&joiner).ok_or(Error::NotAllowed(
        "the grant delivered nothing to the device",
    ))?;
    let snapshot = snapshot_for(device, &offer, space, admitting).await?;
    let welcome = welcome_for(device, space, admitting, wrap, &snapshot).await;
    let result = frasil_admission::message::sealed_message_with(
        frasil_admission::MessageType::Result,
        &request,
        &hello.eph[..],
        &welcome.encode(),
        &*platform.draw::<64>()?,
    )
    .map_err(Error::class)?;
    let ticket = ticket.encode().map_err(Error::class)?;
    send_frame(&mut sender, result, Some(ticket)).await?;
    hand_over(device, connection, space, snapshot).await?;
    // The device closes the connection once it has read everything.
    let _ = receiver.receive().await;
    Ok(admitting)
}

/// The device's side of setup (admission.md, "Setup"), on a nearby
/// connection the administrator dialed: as the listener, it opens the
/// control stream and writes its Hello first, binds to the Offer whose MAC
/// verifies over this connection's channel, then takes the Result, the
/// snapshot and the space, and checks the grant ("Accepting a grant", with
/// the Offer in place of the Response). A match provisions `headless`.
///
/// # Errors
///
/// `Provisioned`, `BadMac` and admission.md's classes; the connection's
/// failure.
pub async fn serve_setup(
    device: &Engine,
    connection: &Connection,
    headless: &mut frasil_admission::setup::HeadlessDevice,
) -> Result<Provisioned> {
    let (mut sender, mut receiver) = connection.open_control().await.map_err(failed)?;
    send_pairing(&mut sender, headless.hello()).await?;
    let offer = next_pairing(&mut receiver).await?;
    let body = headless
        .on_offer(&offer, &connection.channel())
        .map_err(Error::class)?
        .clone();
    let frame = next_frame(&mut receiver).await?;
    let read = frasil_admission::message::read_message(&frame.message).map_err(Error::class)?;
    if read.kind != frasil_admission::MessageType::Result || read.request != *headless.request() {
        return Err(Error::Class("Malformed"));
    }
    let plaintext = frasil_admission::message::open_body(
        frasil_admission::MessageType::Result,
        &read.request,
        headless.eph_seed(),
        read.body,
    )
    .map_err(Error::class)?;
    let welcome = Welcome::read(&plaintext).map_err(Error::class)?;
    let ticket = frame
        .ticket
        .as_deref()
        .ok_or(Error::Class("Malformed"))
        .and_then(|text| Ticket::read(text).map_err(Error::class))?;
    if ticket.kind != TicketKind::Member || welcome.space != body.log {
        return Err(Error::Class("Malformed"));
    }
    let space = EventId(body.log);
    // A route of the device's own (admission.md, 3.10 Welcomes, "Taking a
    // welcome").
    let taking = device.take_up(space).await?;
    crate::admitting::keep_as_offered(device, space, &body.offer).await?;
    let received = receive_snapshot(connection, space).await?;
    device.follow(space).await;
    if let Some(snapshot) = &received.snapshot {
        device
            .adopt_snapshot(space, snapshot, received.parts.clone())
            .await?;
    }
    device.ingest(space, received.events).await?;
    // "Accepting a grant", with the Offer in place of the Response.
    let host = frasil_admission::bodies::ResponseBody {
        nonce: Default::default(),
        log: body.log,
        heads: body.heads.clone(),
        approver: body.approver,
        eph: body.eph.clone(),
        offer: body.offer.clone(),
        display: body.display.clone(),
    };
    crate::admitting::accept_grant(device, &welcome, &host).await?;
    // Off the forgotten list only once the route has succeeded.
    taking.followed().await?;
    headless.provision();
    connection.close(Close::Done);
    Ok(Provisioned {
        space,
        admitting: welcome.event,
        ticket,
    })
}

/// `Events` messages carrying these signed events, within the limits.
pub(crate) fn events_messages(space: EventId, events: Vec<Vec<u8>>) -> Vec<SyncMessage> {
    let mut out = Vec::new();
    let mut batch = Vec::new();
    let mut size = 64;
    for event in events {
        if !batch.is_empty()
            && (size + event.len() + 8 > frasil_units::limits::MAX_MESSAGE_BYTES
                || batch.len() == frasil_units::limits::MAX_MESSAGE_ITEMS)
        {
            out.push(SyncMessage {
                space,
                message: UnitsMessage::Events {
                    events: std::mem::take(&mut batch),
                },
            });
            size = 64;
        }
        size += event.len() + 8;
        batch.push(event);
    }
    if !batch.is_empty() {
        out.push(SyncMessage {
            space,
            message: UnitsMessage::Events { events: batch },
        });
    }
    out
}

/// Joins a space through a host's nearby endpoint this device dialed:
/// runs the exchange as the joiner, and once `confirm` says the person
/// saw the same code on both screens, checks the grant and its own
/// resolution of the space. `confirm` is given the code and the host's
/// display text.
///
/// # Errors
///
/// `Mismatch` when the person did not confirm the code, after which the
/// host is sent a Cancel; `Cancelled` when the host sent one, at once
/// while the person compares, with `confirm`'s future dropped;
/// admission.md's classes; the connection's failure.
pub async fn join_nearby<F>(
    device: &Engine,
    connection: &Connection,
    display: &str,
    confirm: impl FnOnce(String, String) -> F,
) -> Result<Joined>
where
    F: std::future::Future<Output = bool>,
{
    let (mut sender, receiver) = connection.control().await.map_err(failed)?;
    let mut incoming = Incoming::new(receiver);
    let platform = device.platform();
    let now = wall(device).ok_or(Error::Class("Expired"))?;
    let (mut joiner, request) = Joiner::start_with(
        JoinerStart {
            ctx: Ctx::Space,
            request: platform.nonce()?,
            expires_at: expires_at(now),
            nonce: platform.draw()?,
            eph_seed: platform.draw()?,
            display: display.to_owned(),
            channel: connection.channel().to_vec(),
        },
        JoinerKeys::Device {
            signer: device.signer(),
        },
    )
    .map_err(Error::class)?;
    incoming.expect(*joiner.request());
    send_pairing(&mut sender, request).await?;
    let response = incoming.next().await?.message;
    let revealed = joiner
        .on_response_with(
            &response,
            wall(device).unwrap_or(now),
            &*platform.draw::<64>()?,
        )
        .ok_or(Error::Class("Malformed"))?;
    send_pairing(&mut sender, revealed.message.clone()).await?;
    let host = joiner
        .response()
        .cloned()
        .ok_or(Error::Class("Malformed"))?;
    // The host stops the exchange with a Cancel when it signs nothing: its
    // person did not confirm, it withdrew, or it refused the newcomer.
    // While this device's person compares, the host's Cancel ends the
    // exchange at once, and a Result that comes first is kept for the
    // person's answer (admission.md, 3.2 The approver, "While the person
    // compares").
    let agreed = match incoming
        .decided(confirm(revealed.code.to_string(), host.display.clone()))
        .await
    {
        Ok(agreed) => agreed,
        Err(error) => {
            connection.close(Close::Done);
            return Err(error);
        }
    };
    if !agreed {
        // The host reads the Cancel and closes the connection; a host that
        // does not read while its person compares reads it only if its
        // person answers before the wait ends.
        cancel(&mut sender, &mut incoming, joiner.cancel()).await;
        return Err(Error::Class("Mismatch"));
    }
    let frame = incoming
        .next_or_end()
        .await?
        .ok_or_else(|| Error::Connection("the nearby connection ended".into()))?;
    if incoming.cancels(&frame) {
        connection.close(Close::Done);
        return Err(Error::Class("Cancelled"));
    }
    let plaintext = joiner.open_result(&frame.message).map_err(Error::class)?;
    let welcome = Welcome::read(&plaintext).map_err(Error::class)?;
    // The member ticket beside the welcome: a member ticket, never another
    // kind.
    let ticket = frame
        .ticket
        .as_deref()
        .ok_or(Error::Class("Malformed"))
        .and_then(|text| Ticket::read(text).map_err(Error::class))?;
    if ticket.kind != TicketKind::Member {
        return Err(Error::Class("Malformed"));
    }
    let space = EventId(host.log);
    if welcome.space != host.log {
        return Err(Error::Class("WrongSpace"));
    }
    // A route of the device's own (admission.md, 3.10 Welcomes, "Taking a
    // welcome").
    let taking = device.take_up(space).await?;
    // A guest that keeps nothing at rest keeps the space in memory only
    // before anything of it is adopted (ext-guests.md, "Nothing at rest").
    crate::admitting::keep_as_offered(device, space, &host.offer).await?;
    // The space's events, on the object stream the host opened.
    let received = receive_snapshot(connection, space).await?;
    device.follow(space).await;
    if let Some(snapshot) = &received.snapshot {
        device
            .adopt_snapshot(space, snapshot, received.parts.clone())
            .await?;
    }
    device.ingest(space, received.events).await?;
    crate::admitting::accept_grant(device, &welcome, &host).await?;
    // Off the forgotten list only once the route has succeeded.
    taking.followed().await?;
    connection.close(Close::Done);
    Ok(Joined {
        space,
        admitting: welcome.event,
        ticket,
        code: revealed.code,
    })
}

/// What a host hands a newcomer on the nearby connection's object stream.
#[derive(Debug, Default)]
pub(crate) struct Received {
    pub(crate) snapshot: Option<Vec<u8>>,
    pub(crate) parts: Vec<crate::snapshots::ObjectPart>,
    pub(crate) events: Vec<Vec<u8>>,
}

pub(crate) async fn receive_snapshot(connection: &Connection, space: EventId) -> Result<Received> {
    let mut receiver = loop {
        match connection.accept_stream().await.map_err(failed)? {
            Stream::Object {
                scope: Scope::Space(scoped),
                receiver,
            } if scoped == space.0 => break receiver,
            _ => continue,
        }
    };
    let mut received = Received::default();
    while let Some(message) = receiver.receive().await.map_err(failed)? {
        let sync = Sync::read(&message, ConnectionKind::Nearby).map_err(Error::class)?;
        let Some(units) = crate::intake::read_sync(&sync.message).map_err(Error::Class)? else {
            continue;
        };
        if units.space != space {
            return Err(Error::Class("Malformed"));
        }
        match units.message {
            UnitsMessage::Events { events } => received.events.extend(events),
            UnitsMessage::SnapshotOffer { snapshot } => received.snapshot = Some(snapshot),
            UnitsMessage::ObjectChunks {
                locator,
                header,
                index,
                chunk,
            } => received.parts.push(crate::snapshots::ObjectPart {
                locator,
                header,
                index,
                chunk,
            }),
            _ => {}
        }
    }
    Ok(received)
}

/// The offer a client makes a device member by default outside a
/// carve-out: "with history" (roster.md, 2.3 Changes, "History": clients
/// default to "with history" for every member, and grant "from now on"
/// only when the administrator asks for it, or in a carve-out).
/// `Space::default_history` says which applies to a space; `Space::invite`
/// offers it.
pub fn default_offer(level: frasil_space::Level) -> Offer {
    Offer::new(level, frasil_space::HistoryMode::WithHistory)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Device, Options, Storage};
    use frasil_space::{Change, HistoryMode, Level, MemberRef, Via};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    const REQUEST: [u8; REQUEST_BYTES] = [7; REQUEST_BYTES];

    /// A device member is offered "with history" unless the administrator
    /// asks otherwise (roster.md, 2.3 Changes, "History").
    #[test]
    fn the_default_offer_is_with_history() {
        for level in [Level::Read, Level::Write] {
            let offer = default_offer(level);
            assert_eq!(offer.history, HistoryMode::WithHistory);
            assert_eq!(offer.level, level);
        }
    }

    /// A Cancel of `request` (admission.md, 2.5 Messages): version, type
    /// 6, the request, no body.
    fn cancel_of(request: [u8; REQUEST_BYTES]) -> Pairing {
        let mut message = vec![1, 6];
        message.extend_from_slice(&request);
        Pairing {
            message,
            ticket: None,
        }
    }

    /// A frame that is not a Cancel: a Result's header, as far as the
    /// reader looks, of `request`.
    fn result_of(request: [u8; REQUEST_BYTES], tag: u8) -> Pairing {
        let mut message = vec![1, 5];
        message.extend_from_slice(&request);
        message.extend_from_slice(&[tag; 32]);
        Pairing {
            message,
            ticket: None,
        }
    }

    fn result() -> Pairing {
        result_of(REQUEST, 0)
    }

    /// A reader of the exchange `REQUEST`, fed by hand, which keeps up to
    /// `room` reads in its channel.
    fn reading_with(room: usize) -> (mpsc::Sender<Read>, Incoming) {
        let (sender, frames) = mpsc::channel(room);
        let mut incoming = Incoming::of(frames);
        incoming.expect(REQUEST);
        (sender, incoming)
    }

    fn reading() -> (mpsc::Sender<Read>, Incoming) {
        reading_with(FRAMES_AHEAD)
    }

    fn closed() -> Read {
        Err(Error::Connection("closed".into()))
    }

    /// Sets its flag when dropped: whether a future was dropped.
    struct Dropped(Arc<AtomicBool>);

    impl Drop for Dropped {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    /// A Cancel that comes while the person compares ends the exchange
    /// with `Cancelled`, and drops the decision's future unanswered.
    #[tokio::test]
    async fn a_cancel_while_the_person_compares_drops_the_decision() {
        let (sender, mut incoming) = reading();
        let dropped = Arc::new(AtomicBool::new(false));
        let guard = Dropped(dropped.clone());
        sender.send(Ok(Some(cancel_of(REQUEST)))).await.unwrap();
        let decided = incoming
            .decided(async move {
                let _guard = guard;
                std::future::pending::<bool>().await
            })
            .await;
        assert_eq!(decided, Err(Error::Class("Cancelled")));
        assert!(dropped.load(Ordering::SeqCst));
    }

    /// A Cancel read as the person answers yes is not left behind the
    /// answer: the decision is `Cancelled`.
    #[tokio::test]
    async fn a_cancel_that_comes_with_the_yes_ends_the_exchange() {
        let (sender, mut incoming) = reading();
        let decided = incoming
            .decided(async move {
                sender.send(Ok(Some(cancel_of(REQUEST)))).await.unwrap();
                true
            })
            .await;
        assert_eq!(decided, Err(Error::Class("Cancelled")));
    }

    /// A Result that comes while the person compares is kept for after the
    /// answer; a message of another request, a Cancel among them, is
    /// ignored, there and at every later step.
    #[tokio::test]
    async fn other_frames_are_kept_and_other_requests_ignored() {
        let (sender, mut incoming) = reading();
        let (answer, answered) = tokio::sync::oneshot::channel();
        let feeding = sender.clone();
        let feeder = tokio::spawn(async move {
            feeding.send(Ok(Some(result()))).await.unwrap();
            feeding
                .send(Ok(Some(cancel_of([8; REQUEST_BYTES]))))
                .await
                .unwrap();
            let _ = answer.send(());
        });
        let decided = incoming
            .decided(async move {
                answered.await.unwrap();
                tokio::task::yield_now().await;
                true
            })
            .await;
        feeder.await.unwrap();
        assert_eq!(decided, Ok(true));
        sender
            .send(Ok(Some(result_of([8; REQUEST_BYTES], 1))))
            .await
            .unwrap();
        sender
            .send(Ok(Some(cancel_of([9; REQUEST_BYTES]))))
            .await
            .unwrap();
        sender.send(Ok(Some(result_of(REQUEST, 2)))).await.unwrap();
        drop(sender);
        assert_eq!(incoming.next().await, Ok(result()));
        assert_eq!(incoming.next().await, Ok(result_of(REQUEST, 2)));
        assert_eq!(incoming.next_or_end().await, Ok(None));
    }

    /// Before its request is known, a reader takes a Cancel of any request
    /// as the end of the exchange; once it is known, only that request's.
    #[tokio::test]
    async fn a_cancel_ends_the_exchange_only_for_its_request_once_known() {
        let (sender, frames) = mpsc::channel(FRAMES_AHEAD);
        let mut incoming = Incoming::of(frames);
        sender
            .send(Ok(Some(cancel_of([8; REQUEST_BYTES]))))
            .await
            .unwrap();
        assert_eq!(incoming.next().await, Err(Error::Class("Cancelled")));

        let (sender, mut incoming) = reading();
        sender
            .send(Ok(Some(cancel_of([8; REQUEST_BYTES]))))
            .await
            .unwrap();
        sender.send(Ok(Some(cancel_of(REQUEST)))).await.unwrap();
        assert_eq!(incoming.next().await, Err(Error::Class("Cancelled")));
    }

    /// The other side finishing its stream while the person compares ends
    /// nothing, and a close that follows still ends the exchange; a close
    /// alone ends it too.
    #[tokio::test]
    async fn a_finished_stream_waits_for_the_answer_and_a_close_after_it_ends_it() {
        let (sender, mut incoming) = reading();
        sender.send(Ok(Some(result()))).await.unwrap();
        sender.send(Ok(None)).await.unwrap();
        assert_eq!(incoming.decided(async { true }).await, Ok(true));
        assert_eq!(incoming.next_or_end().await, Ok(Some(result())));
        assert_eq!(incoming.next_or_end().await, Ok(None));

        let (sender, mut incoming) = reading();
        sender.send(Ok(None)).await.unwrap();
        let (closing, closes) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            closes.await.unwrap();
            sender.send(closed()).await.unwrap();
        });
        let decided = tokio::time::timeout(
            Duration::from_secs(10),
            incoming.decided(async move {
                let _ = closing.send(());
                std::future::pending::<bool>().await
            }),
        )
        .await
        .expect("the close ends the wait");
        assert_eq!(decided, Err(Error::Connection("closed".into())));

        let (sender, mut incoming) = reading();
        sender.send(closed()).await.unwrap();
        let decided = incoming.decided(std::future::pending::<bool>()).await;
        assert_eq!(decided, Err(Error::Connection("closed".into())));
    }

    /// A Cancel already read when the other side closes is reported as a
    /// Cancel, not as the close.
    #[tokio::test]
    async fn a_cancel_read_before_the_close_is_a_cancel() {
        let (sender, mut incoming) = reading();
        sender.send(Ok(Some(cancel_of(REQUEST)))).await.unwrap();
        sender.send(closed()).await.unwrap();
        drop(sender);
        assert_eq!(incoming.ended().await, Err(Error::Class("Cancelled")));

        let (sender, mut incoming) = reading();
        sender.send(Ok(Some(result()))).await.unwrap();
        sender.send(Ok(Some(cancel_of(REQUEST)))).await.unwrap();
        drop(sender);
        assert_eq!(incoming.decided(async { true }).await.ok(), None);
    }

    /// The other side finishing its stream is not the end it waits for
    /// after its Result: it waits on for the close. A Cancel the other side
    /// sent before it finished its stream is still a Cancel.
    #[tokio::test(start_paused = true)]
    async fn the_end_waited_for_is_the_close_not_the_end_of_the_stream() {
        let (sender, mut incoming) = reading();
        sender.send(Ok(None)).await.unwrap();
        let mut ending = std::pin::pin!(incoming.ended());
        assert!(
            tokio::time::timeout(CLOSE_DEADLINE, &mut ending)
                .await
                .is_err(),
            "a finished stream is not the close"
        );
        sender.send(closed()).await.unwrap();
        assert_eq!(ending.await, Ok(()));

        let (sender, mut incoming) = reading();
        sender.send(Ok(Some(result()))).await.unwrap();
        sender.send(Ok(Some(cancel_of(REQUEST)))).await.unwrap();
        sender.send(Ok(None)).await.unwrap();
        sender.send(closed()).await.unwrap();
        assert_eq!(incoming.ended().await, Err(Error::Class("Cancelled")));
    }

    /// A side that sent its Cancel waits for the other to close the
    /// connection, not for the other's stream to end: a finished stream
    /// leaves it waiting, and the close ends the wait at once.
    #[tokio::test(start_paused = true)]
    async fn the_wait_after_a_cancel_is_for_the_close() {
        let (sender, mut incoming) = reading();
        sender.send(Ok(Some(result()))).await.unwrap();
        sender.send(Ok(None)).await.unwrap();
        let waiting = tokio::spawn(async move { incoming.closed().await });
        tokio::time::sleep(CLOSE_DEADLINE / 2).await;
        assert!(!waiting.is_finished(), "a finished stream is not the close");
        let closed_at = tokio::time::Instant::now();
        sender.send(closed()).await.unwrap();
        waiting.await.unwrap();
        assert!(closed_at.elapsed() < CLOSE_DEADLINE / 2);
    }

    /// More frames than it keeps come while the person compares, as for a
    /// new device handed many spaces: none is lost, and they come in
    /// order once the person answers.
    #[tokio::test]
    async fn more_frames_than_are_kept_wait_for_the_answer_in_order() {
        let count = u8::try_from(FRAMES_AHEAD * 2 + 3).unwrap();
        let (sender, mut incoming) = reading_with(usize::from(count) + 1);
        for tag in 0..count {
            sender
                .send(Ok(Some(result_of(REQUEST, tag))))
                .await
                .unwrap();
        }
        sender.send(Ok(None)).await.unwrap();
        assert_eq!(incoming.decided(async { true }).await, Ok(true));
        for tag in 0..count {
            assert_eq!(
                incoming.next_or_end().await,
                Ok(Some(result_of(REQUEST, tag)))
            );
        }
        assert_eq!(incoming.next_or_end().await, Ok(None));
    }

    /// Frames of another request that keep coming while the person
    /// answers do not hold up the answer: it is taken before any of them is
    /// read, with nothing else to wait for, as when the reader keeps the
    /// channel full.
    #[tokio::test]
    async fn frames_that_keep_coming_do_not_hold_up_the_answer() {
        const FLOOD: usize = 1_000;
        let (sender, mut incoming) = reading_with(FLOOD);
        for tag in 0..FLOOD {
            let tag = u8::try_from(tag % 256).unwrap();
            sender
                .send(Ok(Some(result_of([8; REQUEST_BYTES], tag))))
                .await
                .unwrap();
        }
        let unread = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = unread.clone();
        let waiting = sender.clone();
        let decided = tokio::task::unconstrained(incoming.decided(async move {
            seen.store(
                waiting.max_capacity() - waiting.capacity(),
                Ordering::SeqCst,
            );
            true
        }))
        .await;
        assert_eq!(decided, Ok(true));
        assert_eq!(
            unread.load(Ordering::SeqCst),
            FLOOD,
            "the answer is taken before the frames"
        );
    }

    async fn device(key: u8) -> Device {
        Device::open_with(
            Storage::Memory,
            &[key; 32],
            Options::new().loopback().never_restored(),
        )
        .await
        .unwrap()
    }

    /// Polls `signing` once, until it waits for the engine's lock the test
    /// holds.
    async fn until_it_waits<T>(signing: &mut (impl Future<Output = T> + Unpin)) {
        tokio::select! {
            biased;
            _ = signing => panic!("it signed while the lock was held"),
            () = tokio::task::yield_now() => {}
        }
    }

    /// The newcomer's Cancel that arrives after the person's yes, while
    /// the host waits for the lock it signs under, is read under that lock:
    /// nothing is signed (admission.md, 3.2 The approver, "While the
    /// person compares").
    #[tokio::test]
    async fn a_cancel_read_under_the_signing_lock_signs_no_grant() {
        let host = device(1).await;
        let newcomer = device(2).await;
        let engine = host.engine();
        let space = engine.create_space().await.unwrap();
        let grant = Change::grant_device(
            newcomer.engine().public_keys().clone(),
            Level::Write,
            HistoryMode::FromNowOn,
            Via::Code,
        );
        let (sender, mut incoming) = reading();
        let held = engine.lock().await;
        let mut signing = std::pin::pin!(engine.sign_code_grant(space, grant, || incoming.look()));
        until_it_waits(&mut signing).await;
        sender.send(Ok(Some(cancel_of(REQUEST)))).await.unwrap();
        drop(held);
        assert_eq!(signing.await.err(), Some(Error::Class("Cancelled")));
        let member = MemberRef::device(newcomer.engine().device_id());
        assert!(
            !engine
                .read(&space, |replica| replica.roster().is_in(&member))
                .await
                .unwrap(),
            "nothing is signed"
        );
    }

    /// The newcomer's Cancel after the Result comes while the hand-over
    /// waits for the engine's lock, which another task holds: once that
    /// task lets go, the removal is signed, rather than wait behind the
    /// hand-over, which nothing polls any more (admission.md, 3.2 The
    /// approver, "A Cancel after the Result").
    #[tokio::test]
    async fn a_hand_over_waiting_for_the_lock_does_not_hold_up_the_removal() {
        let host = device(5).await;
        let newcomer = device(6).await;
        let engine = host.engine();
        let space = engine.create_space().await.unwrap();
        let grant = Change::grant_device(
            newcomer.engine().public_keys().clone(),
            Level::Write,
            HistoryMode::FromNowOn,
            Via::Code,
        );
        let (admitting, _) = engine
            .sign_code_grant(space, grant.clone(), || Ok(()))
            .await
            .unwrap();
        let (sender, mut incoming) = reading();
        let held = engine.lock().await;
        let handing = async {
            engine.events(&space).await;
            Ok(())
        };
        let mut ending = std::pin::pin!(handed_over(
            engine,
            || {},
            &mut incoming,
            handing,
            space,
            &grant,
            admitting,
        ));
        tokio::select! {
            biased;
            _ = &mut ending => panic!("it ended while the lock was held"),
            () = tokio::task::yield_now() => {}
        }
        sender.send(Ok(Some(cancel_of(REQUEST)))).await.unwrap();
        drop(held);
        let ended = tokio::time::timeout(Duration::from_secs(10), ending)
            .await
            .expect("the removal waits for nothing the hand-over holds");
        assert_eq!(ended, Err(Error::Class("Mismatch")));
        let member = MemberRef::device(newcomer.engine().device_id());
        assert!(
            !engine
                .read(&space, |replica| replica.roster().is_in(&member))
                .await
                .unwrap(),
            "the grant is removed"
        );
    }

    /// The newcomer's person answers no once the grant is signed, and the
    /// newcomer, which waits a few seconds after its Cancel for the host
    /// to close the connection, closes it before the host sent the
    /// Result, as when the newcomer's snapshot takes that long to make
    /// (`GRANT_RESULT_AFTER_CLOSE` stands that in). The Cancel the host
    /// read by then ends the exchange as one read after the Result does:
    /// the grant, of which the newcomer took nothing, is removed, and the
    /// host ends with `Mismatch`, not with the failure of a send on the
    /// closed connection (admission.md, 3.2 The approver, "A Cancel after
    /// the Result").
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_no_read_before_the_result_is_sent_removes_the_grant() {
        use crate::member::hooks;
        const WITHIN: Duration = Duration::from_secs(60);
        let host = device(93).await;
        let newcomer = device(94).await;
        hooks::add(&hooks::GRANT_RESULT_AFTER_CLOSE, host.engine().device_id());
        let space = host.create_space().await.unwrap();
        let id = space.id().event();
        let invitation = space
            .invite(Level::Write, "Host", |_, _| async { true })
            .await
            .unwrap();
        let engine = host.engine().clone();
        let member = MemberRef::device(newcomer.engine().device_id());
        let granted = move || {
            let engine = engine.clone();
            async move {
                engine
                    .read(&id, |replica| replica.roster().is_in(&member))
                    .await
                    .unwrap()
            }
        };
        let waiting = granted.clone();
        let declined = tokio::time::timeout(
            WITHIN,
            newcomer.join(invitation.text(), "Newcomer", move |_, _| async move {
                while !waiting().await {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                false
            }),
        )
        .await
        .unwrap();
        assert_eq!(declined.err(), Some(Error::Class("Mismatch")));
        let hosted = tokio::time::timeout(WITHIN, invitation.admitted())
            .await
            .unwrap();
        assert_eq!(hosted, Err(Error::Class("Mismatch")));
        assert!(!granted().await, "the grant is removed");
        assert!(newcomer.spaces().await.is_empty());
        host.close().await.unwrap();
        newcomer.close().await.unwrap();
    }

    /// The same for the `add` of a person's new device.
    #[tokio::test]
    async fn a_cancel_read_under_the_signing_lock_signs_no_add() {
        let host = device(3).await;
        let person = host.engine().make_person(&[3; 32]).await.unwrap().person;
        let new = device(4).await;
        let (keys, possession) = new.engine().list_keys(&person, &host.engine().device_id());
        let engine = host.engine();
        let (sender, mut incoming) = reading();
        let held = engine.lock().await;
        let mut adding =
            std::pin::pin!(engine.add_device_reaching(keys, possession, || incoming.look()));
        until_it_waits(&mut adding).await;
        sender.send(Ok(Some(cancel_of(REQUEST)))).await.unwrap();
        drop(held);
        assert_eq!(adding.await.err(), Some(Error::Class("Cancelled")));
        assert_eq!(engine.person_devices(&person).await.len(), 1, "no add");
    }
}
