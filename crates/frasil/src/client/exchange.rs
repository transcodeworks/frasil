//! Admission by code through an exchange mailbox at a peer (admission.md,
//! "Exchange mailboxes", "Without a nearby connection"), for a device that
//! cannot take part in nearby pairing, such as a browser.
//!
//! The newcomer runs the joiner: [`Device::join_via_peer`] deposits its
//! Request in the exchange mailbox named by the request ID at a peer, and
//! shows a QR code whose `location` is that peer's origin. The
//! administrator's device runs the approver: [`Space::admit`] takes the QR
//! code's text, fetches the Request, requires its commitment to be the QR
//! code's, and answers. Both read every message of the mailbox, polling at
//! most once a second until the exchange ends or `expires_at` passes, and
//! both compare the same six-digit code. `channel` is empty: the code binds
//! no connection, and the commitment in the QR code is what keeps a party
//! in the middle out. The newcomer is admitted "with history", unless the
//! administrator chooses "from now on". From now on, the administrator
//! publishes the newcomer's snapshot at the peer and names it in the
//! welcome, and the newcomer fetches it, then the space, with the state its
//! welcome hands it (admission.md, "The newcomer's snapshot"). Either side
//! stops at the other's Cancel, which it polls for while its person
//! compares; the approver polls once more before it signs.

use super::{Device, Peer, Space, SpaceId};
use crate::error::{Error, Result};
use crate::peer::MailboxAsk;
use frasil_admission::approver::{ApproverSide, ResponseDraw};
use frasil_admission::bodies::{RequestBody, ResponseBody};
use frasil_admission::grant::grant_change_ranked;
use frasil_admission::joiner::{JoinerKeys, JoinerStart, expires_at};
use frasil_admission::message::read_message;
use frasil_admission::params::REQUEST_BYTES;
use frasil_admission::qr::AdmitQr;
use frasil_admission::welcome::Welcome;
use frasil_admission::{Approver, Ctx, Joiner, MessageType, Offer};
use frasil_events::EventId;
use frasil_space::{Change, HistoryMode};
use frasil_store::store::MaybeSend;
use frasil_transport::mailbox::{Kind, address};
use std::collections::VecDeque;
use std::future::Future;
use std::time::Duration;
use tokio::sync::oneshot;

/// How often, at most, a party polls the exchange mailbox.
pub(super) const POLL_EVERY: Duration = Duration::from_secs(1);

/// How long a party waits for one answer of the peer.
pub(super) const ANSWER_DEADLINE: Duration = Duration::from_secs(10);

/// How long a newcomer waits for the space to arrive once welcomed.
pub(super) const SPACE_DEADLINE: Duration = Duration::from_secs(60);

/// How long an administrator waits for a peer to hold what it published.
pub(super) const PUBLISH_DEADLINE: Duration = Duration::from_secs(60);

/// How long an approver waits for a Request that is not in the mailbox
/// yet: the code's lifetime.
pub(super) const REQUEST_DEADLINE: Duration =
    Duration::from_secs(frasil_admission::params::ADMISSION_CODE_LIFETIME);

/// A newcomer's admission through an exchange mailbox, waiting for an
/// administrator to enter its code.
#[derive(Debug)]
pub struct Joining {
    text: String,
    done: oneshot::Receiver<Result<Space>>,
}

impl Joining {
    /// The text an administrator enters in [`Space::admit`]: show it as a
    /// QR code. It names the peer and the exchange, and admits no one by
    /// itself.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Waits until the administrator has admitted this device and the
    /// space has arrived from the peer.
    ///
    /// # Errors
    ///
    /// `Mismatch` when this device's person did not confirm the code;
    /// `Cancelled` when the administrator cancelled; `Expired` once the
    /// code's lifetime passed; the grant's classes; [`Error::Timeout`]
    /// when the space does not arrive; [`Error::Connection`] when the
    /// device closed first.
    pub async fn joined(self) -> Result<Space> {
        self.done
            .await
            .map_err(|_| Error::Connection("the device closed before the admission".into()))?
    }
}

/// The device's connection to the peer at `url`, connected: the open one,
/// or the one [`Device::connect`] keeps per peer, which dials now when it
/// is away after a loss and opens when there is none.
pub(super) async fn peer_at(device: &Device, url: &str) -> Result<Peer> {
    let url = url.trim_end_matches('/');
    let open = device
        .peers()
        .into_iter()
        .find(|peer| peer.url().trim_end_matches('/') == url && peer.status().connected);
    match open {
        Some(peer) => Ok(peer),
        None => device.connect(url).await,
    }
}

/// Sends a mailbox message within [`ANSWER_DEADLINE`].
pub(super) async fn ask(
    device: &Device,
    peer: &Peer,
    message: MailboxAsk,
) -> Result<Vec<([u8; 16], Vec<u8>)>> {
    let answer = peer.handle().mailbox(message);
    let deadline = device.sleep(ANSWER_DEADLINE);
    tokio::select! {
        answer = answer => answer,
        () = deadline => Err(Error::Timeout),
    }
}

/// Collects this device's own device mailbox at `peer` after the item
/// `after`, within [`ANSWER_DEADLINE`], on the peer's collecting
/// connection: never on `peer`'s own, which presents the device's spaces
/// (transport.md, 3.12 What a peer learns of a device).
pub(super) async fn collect_own(
    device: &Device,
    peer: &Peer,
    after: Option<[u8; 16]>,
) -> Result<Vec<([u8; 16], Vec<u8>)>> {
    let answer = device.collect_own(peer.url(), after);
    let deadline = device.sleep(ANSWER_DEADLINE);
    tokio::select! {
        answer = answer => answer,
        () = deadline => Err(Error::Timeout),
    }
}

/// Deposits an admission message in the exchange mailbox.
pub(super) async fn put(
    device: &Device,
    peer: &Peer,
    mailbox: [u8; 32],
    item: Vec<u8>,
) -> Result<()> {
    ask(
        device,
        peer,
        MailboxAsk::Exchange {
            address: mailbox,
            item,
        },
    )
    .await
    .map(drop)
}

/// The mailbox's messages after the last one collected, which moves on.
pub(super) async fn collect(
    device: &Device,
    peer: &Peer,
    mailbox: [u8; 32],
    after: &mut Option<[u8; 16]>,
) -> Result<Vec<Vec<u8>>> {
    let items = poll(device, peer, mailbox, *after).await?;
    Ok(moved_on(after, items))
}

/// The mailbox's items after `after`, with their IDs: one poll.
pub(super) async fn poll(
    device: &Device,
    peer: &Peer,
    mailbox: [u8; 32],
    after: Option<[u8; 16]>,
) -> Result<Vec<([u8; 16], Vec<u8>)>> {
    ask(
        device,
        peer,
        MailboxAsk::Collect {
            address: mailbox,
            after,
        },
    )
    .await
}

/// A poll's items, with `after` moved on to the last of them.
fn moved_on(after: &mut Option<[u8; 16]>, items: Vec<([u8; 16], Vec<u8>)>) -> Vec<Vec<u8>> {
    if let Some((id, _)) = items.last() {
        *after = Some(*id);
    }
    items.into_iter().map(|(_, item)| item).collect()
}

/// Waits for the person's decision, which `ask` asks for, while it polls
/// the exchange mailbox by `poll`, after `after`, at most once every
/// [`POLL_EVERY`] (admission.md,
/// 3.2 The approver, "While the person compares"; 3.6 Exchange
/// mailboxes, "Without a nearby connection"). A Cancel of `request`, among
/// the messages collected already in `queue` or collected meanwhile, ends
/// the exchange with `Cancelled`: the person is not asked, or the
/// decision's future is dropped. Anything else collected goes to `queue`,
/// in order, for the step that takes it. A poll that fails meanwhile shows
/// nothing, and the next one tries again; a poll under way gives way to the
/// person's answer, and is dropped: `after` moves on only once a poll
/// completes, and a peer's mailbox keeps what a poll reads. Once
/// the wall clock passes `expires`, or is not known, polling ends, and so
/// does the exchange, with `Expired`. With `signs`, as for an approver
/// whose yes leads to a signature, a yes is followed by one more poll, once
/// [`POLL_EVERY`] has passed since the last: a Cancel it collects ends the
/// exchange before anything is signed, and its failure is returned.
#[allow(clippy::too_many_arguments)]
pub(super) async fn decided<D, P>(
    device: &Device,
    poll: impl Fn(Option<[u8; 16]>) -> P,
    after: &mut Option<[u8; 16]>,
    request: &[u8; REQUEST_BYTES],
    expires: u64,
    queue: &mut VecDeque<Vec<u8>>,
    signs: bool,
    ask: impl FnOnce() -> D,
) -> Result<bool>
where
    D: Future<Output = bool>,
    P: Future<Output = Result<Vec<([u8; 16], Vec<u8>)>>>,
{
    let platform = device.engine().platform().clone();
    let expired = || platform.clock.wall().is_none_or(|now| now > expires);
    if queue.iter().any(|item| cancels(item, request)) {
        return Err(Error::Class("Cancelled"));
    }
    if expired() {
        return Err(Error::Class("Expired"));
    }
    let mut decision = std::pin::pin!(ask());
    let mut since = device.sleep(POLL_EVERY);
    let agreed = loop {
        let agreed = tokio::select! {
            biased;
            () = &mut since => None,
            agreed = &mut decision => Some(agreed),
        };
        if let Some(agreed) = agreed {
            break agreed;
        }
        if expired() {
            return Err(Error::Class("Expired"));
        }
        let polled = tokio::select! {
            biased;
            agreed = &mut decision => Err(agreed),
            items = poll(*after) => Ok(items),
        };
        since = device.sleep(POLL_EVERY);
        match polled {
            Ok(Ok(items)) => keep_unless_cancelled(queue, moved_on(after, items), request)?,
            Ok(Err(_)) => {}
            Err(agreed) => break agreed,
        }
    };
    if agreed && signs {
        since.await;
        if expired() {
            return Err(Error::Class("Expired"));
        }
        let items = poll(*after).await?;
        keep_unless_cancelled(queue, moved_on(after, items), request)?;
    }
    Ok(agreed)
}

/// Whether a peer refused a put because a Cancel marked the exchange
/// mailbox (admission.md, 3.6 Exchange mailboxes, step 9).
pub(super) fn refused_as_cancelled(error: &Error) -> bool {
    error.peer_code() == Some(crate::refusal::CANCELLED)
}

/// Whether a mailbox item is a Cancel of `request`.
fn cancels(item: &[u8], request: &[u8; REQUEST_BYTES]) -> bool {
    read_message(item)
        .is_ok_and(|message| message.kind == MessageType::Cancel && message.request == *request)
}

/// Adds `items` to `queue`: `Cancelled` when one is a Cancel of `request`.
fn keep_unless_cancelled(
    queue: &mut VecDeque<Vec<u8>>,
    items: Vec<Vec<u8>>,
    request: &[u8; REQUEST_BYTES],
) -> Result<()> {
    for item in items {
        if cancels(&item, request) {
            return Err(Error::Class("Cancelled"));
        }
        queue.push_back(item);
    }
    Ok(())
}

/// [`Device::join_via_peer`].
pub(super) async fn join_via_peer<F>(
    device: &Device,
    url: &str,
    name: &str,
    confirm: impl FnOnce(String, String) -> F + MaybeSend + 'static,
) -> Result<Joining>
where
    F: Future<Output = bool> + MaybeSend + 'static,
{
    let peer = peer_at(device, url).await?;
    let (shown, text) = oneshot::channel();
    let (finished, done) = oneshot::channel();
    let task_device = device.clone();
    let location = url.trim_end_matches('/').to_owned();
    let name = name.to_owned();
    device.spawn(Box::pin(async move {
        let result = run_joiner(&task_device, &peer, location, name, confirm, shown).await;
        let _ = finished.send(result);
    }));
    let text = text
        .await
        .map_err(|_| Error::Connection("the exchange did not start".into()))??;
    Ok(Joining { text, done })
}

/// The joiner (admission.md, "The joiner"), through the mailbox.
async fn run_joiner<F>(
    device: &Device,
    peer: &Peer,
    location: String,
    name: String,
    confirm: impl FnOnce(String, String) -> F,
    shown: oneshot::Sender<Result<String>>,
) -> Result<Space>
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
    let start = Joiner::start_with(
        JoinerStart {
            ctx: Ctx::Space,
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
    let mailbox = address(Kind::Exchange, &request);
    if let Err(error) = put(device, peer, mailbox, request_message).await {
        let _ = shown.send(Err(error.clone()));
        return Err(error);
    }
    let qr = AdmitQr {
        ctx: Ctx::Space,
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
                    let Some(revealed) =
                        joiner.on_response_with(&item, now, &*platform.draw::<64>()?)
                    else {
                        continue;
                    };
                    put(device, peer, mailbox, revealed.message.clone()).await?;
                    let host = joiner.response().map(|r| r.display.clone());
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
                                || confirm(revealed.code.to_string(), host.unwrap_or_default()),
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
                    let welcome = Welcome::read(&plaintext).map_err(Error::class)?;
                    if welcome.space != host.log {
                        return Err(Error::Class("WrongSpace"));
                    }
                    return welcomed(device, &welcome, &host).await;
                }
                MessageType::Cancel => return Err(Error::Class("Cancelled")),
                _ => {}
            }
        }
        device.sleep(POLL_EVERY).await;
    }
}

/// Waits until no event of `space` in this device's outbox is `unit`: a
/// peer holds it, and the objects it names, which go before it.
pub(super) async fn published(
    device: &Device,
    space: frasil_events::EventId,
    unit: frasil_events::EventId,
) -> Result<()> {
    let tick = Duration::from_millis(50);
    let mut waited = Duration::ZERO;
    while device.engine().outbox(&space).await.contains(&unit) {
        if waited >= PUBLISH_DEADLINE {
            return Err(Error::Connection(
                "the admission event did not become durable at a peer".into(),
            ));
        }
        device.sleep(tick).await;
        waited += tick;
    }
    Ok(())
}

/// Fetches the space a welcome admits this device to from the peer, and
/// checks the grant once it arrives (admission.md, "Accepting a grant"). A
/// newcomer admitted "from now on" fetches its snapshot first.
async fn welcomed(device: &Device, welcome: &Welcome, host: &ResponseBody) -> Result<Space> {
    let engine = device.engine();
    crate::admitting::keep_as_offered(engine, frasil_events::EventId(welcome.space), &host.offer)
        .await?;
    let space = engine.begin_welcomed(welcome, true).await?;
    device.present(space);
    let mut waited = Duration::ZERO;
    let tick = Duration::from_millis(250);
    loop {
        device.fetch_snapshot(space).await;
        match crate::admitting::accept_grant(engine, welcome, host).await {
            Ok(()) => return Ok(Space::new(device.clone(), SpaceId::of(space))),
            Err(Error::Class("Pending" | "Sealed")) => {}
            Err(error) => return Err(error),
        }
        if waited >= SPACE_DEADLINE {
            return Err(Error::Timeout);
        }
        device.sleep(tick).await;
        waited += tick;
    }
}

/// [`Space::admit`]: the approver (admission.md, "The approver"), through
/// the mailbox the QR code names, read at the QR code's location or at
/// `at`, an address of the same peer (admission.md, 3.6 Exchange
/// mailboxes).
pub(super) async fn admit<F>(
    space: &Space,
    at: Option<&str>,
    code: &str,
    offer: Offer,
    rank: Option<u8>,
    name: &str,
    confirm: impl FnOnce(String, String) -> F,
) -> Result<()>
where
    F: Future<Output = bool>,
{
    space
        .refuse_unhosted(
            "admission through a peer's exchange mailbox needs a peer that holds the space",
        )
        .await?;
    // An administrator is admitted at the rank the caller names, at most
    // this device's own (roster.md, 2.3 Changes, "Ranks"), checked before
    // any code is exchanged; no other level carries one.
    match (offer.level == frasil_space::Level::Administer, rank) {
        (true, None) => {
            return Err(Error::Invalid(
                "an administrator is admitted at a rank: Space::admit_administrator",
            ));
        }
        (false, Some(_)) => return Err(Error::Invalid("only an administrator has a rank")),
        (true, Some(rank)) => {
            let mine = space.device.engine().my_rank(&space.id().event()).await;
            if rank > mine.unwrap_or(0) {
                return Err(Error::Class("HigherRank"));
            }
        }
        (false, None) => {}
    }
    let history = offer.history;
    // A guest that keeps nothing at rest takes its snapshot on a
    // connection to the device that admits it, never from a peer
    // (ext-guests.md, "Admitting a guest"); through a mailbox there is
    // none. Admitted with history, it has no snapshot, and fetches the
    // space's events as any newcomer with history does.
    if history == HistoryMode::FromNowOn && crate::admitting::keeps_nothing_at_rest(&offer) {
        return Err(Error::Unsupported(
            "a guest that keeps nothing at rest is admitted nearby, where its snapshot travels on the connection",
        ));
    }
    let device = space.device();
    let engine = device.engine();
    let me = engine.device_id();
    let administers = space
        .read(|replica| replica.roster().is_administrator(&me.0))
        .await?;
    if !administers {
        return Err(Error::NotAllowed("admitting needs administer"));
    }
    let qr = AdmitQr::read(code.trim()).map_err(Error::class)?;
    if qr.ctx != Ctx::Space {
        return Err(Error::Class("Malformed"));
    }
    let peer = peer_at(device, at.unwrap_or(&qr.location)).await?;
    let id = space.id().event();
    let heads = space
        .read(|replica| {
            let mut heads = replica.citable_heads();
            heads.sort_unstable();
            heads.truncate(256);
            heads
        })
        .await?;
    let mut approver = Approver::new(ApproverSide {
        approver: me,
        ctx: Ctx::Space,
        log: id.0,
        heads,
        offer: offer.encode(),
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
                    // While the person compares, the newcomer's Cancel ends
                    // the exchange, and nothing is signed; so does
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
                    // Once the person approved, the newcomer waits for the
                    // Result: a failure on the way to it ends the exchange
                    // with a Cancel, so the newcomer stops at once.
                    // The Result, and the grant it names, signed in
                    // `admitting`.
                    let granted: Result<(Vec<u8>, Change, EventId)> = async {
                        let change = grant_change_ranked(
                            &offer,
                            &approved.reveal,
                            rank.unwrap_or(frasil_space::change::MAX_RANK),
                        )
                        .map_err(Error::class)?;
                        let Some(joiner) = change.member.and_then(|m| m.device_id()) else {
                            return Err(Error::Class("Malformed"));
                        };
                        // The revealed keys, which the code authenticated
                        // by their device ID (crypto.md, "Keys by their
                        // hash").
                        if let Some(keys) = change.keys.as_deref() {
                            engine.learn_keys(keys.clone()).await?;
                        }
                        if !engine.reaches_parent_of(&id, &joiner).await {
                            return Err(Error::NotAllowed(
                                "the newcomer does not reach the restricted space's parent",
                            ));
                        }
                        // A newcomer the roster grants already
                        // (admission.md, 3.2 The approver, "A device in
                        // the roster already").
                        let signed = change.clone();
                        space.settle_view().await;
                        let (admitting, wraps) =
                            engine.sign_code_grant(id, change, || Ok(())).await?;
                        let wrap = wraps.get(&joiner).ok_or(Error::NotAllowed(
                            "the grant delivered nothing to the newcomer",
                        ))?;
                        // From now on: the snapshot, at the peer before the
                        // welcome that names it.
                        let snapshot = if history == HistoryMode::FromNowOn {
                            let made = engine.newcomer_snapshot(&id, admitting).await?;
                            let (locator, unit) = engine
                                .publish_newcomer_snapshot(&id, admitting, &made)
                                .await?;
                            published(device, id, unit).await?;
                            Some(locator)
                        } else {
                            None
                        };
                        let welcome = Welcome {
                            space: id.0,
                            event: admitting,
                            key_name: wrap.key_name.encode(),
                            grant_name: wrap
                                .grant_name
                                .as_ref()
                                .map(|n| n.encode())
                                .unwrap_or_default(),
                            wrap: wrap.wrap.clone(),
                            approver: me,
                            peers: engine
                                .welcome_hints(&id, std::slice::from_ref(&qr.location))
                                .await,
                            snapshot,
                            unhosted: engine.is_unhosted(&id).await,
                        };
                        let result = approver
                            .result_with(
                                &approved.request,
                                &welcome.encode(),
                                wall(),
                                &*platform.draw::<64>()?,
                            )
                            .map_err(Error::class)?;
                        Ok((result, signed, admitting))
                    }
                    .await;
                    match granted {
                        // A Result the peer refuses because the newcomer's
                        // Cancel came first (admission.md, 3.2 The
                        // approver, "A Cancel after the Result").
                        Ok((result, signed, admitting)) => {
                            return match put(device, &peer, mailbox, result).await {
                                Ok(()) => Ok(()),
                                Err(error) if refused_as_cancelled(&error) => {
                                    Err(engine.cancelled_after_result(id, &signed, admitting).await)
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

    const REQUEST: [u8; REQUEST_BYTES] = [7; REQUEST_BYTES];

    /// A poll the peer never answers, and the person answers meanwhile:
    /// the answer is taken at once, not after the poll's own deadline.
    #[tokio::test(start_paused = true)]
    async fn a_poll_under_way_gives_way_to_the_answer() {
        let device = Device::open_with(
            Storage::Memory,
            &[1; 32],
            Options::new().loopback().never_restored(),
        )
        .await
        .unwrap();
        let mut after = None;
        let mut queue = VecDeque::new();
        let started = tokio::time::Instant::now();
        let answer = POLL_EVERY + POLL_EVERY / 2;
        let decided = tokio::time::timeout(
            ANSWER_DEADLINE,
            decided(
                &device,
                |_| std::future::pending::<Result<Vec<([u8; 16], Vec<u8>)>>>(),
                &mut after,
                &REQUEST,
                u64::MAX,
                &mut queue,
                false,
                || async move {
                    tokio::time::sleep(answer).await;
                    true
                },
            ),
        )
        .await;
        assert_eq!(decided, Ok(Ok(true)), "the answer waits for no poll");
        assert!(
            started.elapsed() < answer + POLL_EVERY,
            "answered after {:?}",
            started.elapsed()
        );
        assert_eq!(after, None, "a dropped poll moves nothing on");
    }
}
