//! Connections to always-on peers, by URL.

use super::SpaceId;
use crate::device::Engine;
use crate::error::Result;
use crate::peer::PeerHandle;
use frasil_events::EventId;
use frasil_store::BoxFuture;
use frasil_store::store::{MaybeSend, MaybeSync};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};

/// Opens a device's connection to a peer by URL, for a platform where this
/// crate opens no socket of its own: a browser's, through `frasil-wasm`.
pub trait Connect: MaybeSend + MaybeSync {
    /// Connects `engine` to the peer at `url`, presenting `spaces`, and
    /// returns once the handshake has completed. The device keeps one
    /// connection per peer ([`Device::connect`](super::Device::connect)),
    /// so it calls this again for a URL only once the connection this
    /// returned has ended or was closed: what the connector resolved the
    /// URL to, such as endpoint keys, stays with that connection until
    /// then.
    fn connect(
        &self,
        engine: Engine,
        url: String,
        spaces: Vec<EventId>,
    ) -> BoxFuture<'static, Result<PeerHandle>>;

    /// Connects `engine` to the peer at `url`, presenting `spaces`, as
    /// [`connect`](Self::connect) does, but returns at once with a
    /// connection that has no transport yet and dials for its first until
    /// the peer can be reached, under the waits of a connection that was
    /// lost, such as
    /// [`connect_socket_when_reachable`](crate::advanced::peer::socket::connect_socket_when_reachable)
    /// over sockets of its own, whose tasks and timers run on `tasks`, the
    /// device's. It fails only for a `url` the connector would refuse
    /// before it dials, as [`connect`](Self::connect) refuses it;
    /// [`Device::connect_when_reachable`](super::Device::connect_when_reachable)
    /// calls it. A connector that does not implement it answers
    /// [`Error::Unsupported`](crate::error::Error::Unsupported) at once, and
    /// the application connects with
    /// [`Device::connect`](super::Device::connect) instead.
    fn connect_when_reachable(
        &self,
        engine: Engine,
        url: String,
        spaces: Vec<EventId>,
        tasks: Arc<dyn crate::tasks::Tasks>,
    ) -> Result<PeerHandle> {
        let _ = (engine, url, spaces, tasks);
        Err(crate::error::Error::Unsupported(
            "this connector connects only while the peer can be reached",
        ))
    }

    /// Stores `engine`'s own skeleton events of `space` at the peer at
    /// `url` over a fresh administration connection (peers.md,
    /// "Administration connections"), such as
    /// [`administer_socket`](crate::advanced::peer::socket::administer_socket)
    /// over a socket of its own, and closes it once the peer has
    /// acknowledged them. A connector that reads the wire itself passes a
    /// late answer to [`Engine::receive_erasure_late`]. It reaches the
    /// peer that [`connect`](Self::connect) reaches at `url`, by a name
    /// that connection knows it by: a skeleton cut goes only once that
    /// peer took the cut's record object there, or with an erasure of the
    /// device's own that waits after it. `connect_server` and
    /// `administer_server` take the origin as given, while the `socket`
    /// functions trim a trailing `/` from it first, so a connector that
    /// mixes them passes the origin in the same form, without a trailing
    /// `/`. Returns whether anything was stored. Without it, the device's
    /// skeleton events, an erasure among them, never reach its peers.
    fn administer(
        &self,
        engine: Engine,
        url: String,
        space: EventId,
    ) -> BoxFuture<'static, Result<bool>> {
        let _ = (engine, url, space);
        Box::pin(async {
            Err(crate::error::Error::Unsupported(
                "this connector opens no administration connection",
            ))
        })
    }

    /// Opens a connection of its own to the peer at `url` that presents
    /// nothing, as an administration connection is opened (a fresh
    /// transport, no cookie, no session resumed), such as
    /// [`bare_socket`](crate::advanced::peer::socket::bare_socket) over a
    /// socket of its own. The device deposits in device mailboxes on it,
    /// asks for and spends deposit tokens (ext-deposit-tokens.md, 3.2 and
    /// 3.6), and keeps one per peer to collect its own device mailbox.
    /// Without it, the device draws no tokens, its deposits in device
    /// mailboxes are undelivered (`unsupported`), and it collects no
    /// welcome or list events from its mailbox: a deposit names its
    /// recipient and a collection names the device, so neither rides the
    /// connection that presents the device's spaces (transport.md, 3.12
    /// What a peer learns of a device).
    fn bare(&self, engine: Engine, url: String) -> BoxFuture<'static, Result<crate::peer::Bare>> {
        let _ = (engine, url);
        Box::pin(async {
            Err(crate::error::Error::Unsupported(
                "this connector opens no connection of the device's own",
            ))
        })
    }
}

/// A connection of the device's own to the peer at `url` that presents
/// nothing: through the application's connector when it has one, else
/// over the server binding where this build has it.
#[cfg_attr(not(feature = "server"), allow(unused_variables))]
pub(super) async fn bare(
    engine: &Engine,
    connect: Option<&Arc<dyn Connect>>,
    url: &str,
) -> Result<crate::peer::Bare> {
    if let Some(connect) = connect {
        return connect.bare(engine.clone(), url.to_owned()).await;
    }
    #[cfg(feature = "server")]
    {
        crate::peer::bare_server(engine, url).await
    }
    #[cfg(not(feature = "server"))]
    {
        Err(crate::error::Error::Unsupported(
            "a connection of the device's own needs the `server` feature, or Options::connect_with",
        ))
    }
}

/// Stores the device's own skeleton events of `space` at the peer at
/// `url` over a fresh administration connection: through the
/// application's connector when it has one, else over the server binding
/// where this build has it.
#[cfg_attr(not(feature = "server"), allow(unused_variables))]
pub(super) async fn administer(
    engine: &Engine,
    connect: Option<&Arc<dyn Connect>>,
    url: &str,
    space: EventId,
) -> Result<bool> {
    // Not even the application's connector is asked for a space shown to
    // no peer (ext-unhosted-spaces.md, "The client's rule").
    if !engine.shown_to_peers(&space).await {
        return Ok(false);
    }
    if let Some(connect) = connect {
        return connect
            .administer(engine.clone(), url.to_owned(), space)
            .await;
    }
    #[cfg(feature = "server")]
    {
        crate::peer::administer_server(engine, url, space).await
    }
    #[cfg(not(feature = "server"))]
    {
        Err(crate::error::Error::Unsupported(
            "an administration connection needs the `server` feature, or Options::connect_with",
        ))
    }
}

/// The wait after an administration connection of a space to a peer that
/// left the device's skeleton events there as they were, before another
/// opens for the same events: each further such connection in a row
/// doubles it, to at most [`ADMINISTRATION_DEADLINE`](crate::peer::ADMINISTRATION_DEADLINE).
const ADMINISTRATION_RETRY_FIRST: std::time::Duration = std::time::Duration::from_secs(1);

/// When the device opens its next administration connection of a space to
/// a peer, after connections that ended and left what waited there as it
/// was: the peer acknowledged none of it, as when it refused every event
/// (peers.md, "Administration connections"), or answered nothing before
/// the deadline. Each such connection starts a wait, from when it opened,
/// [`ADMINISTRATION_RETRY_FIRST`] doubled for each before it in a row, to
/// at most the longest a connection runs; until the wait ends, no other
/// connection for the same events opens there, whatever asks for one, and
/// the device's next round after it opens one. A connection that leaves
/// anything changed, an event acknowledged or one signed since, ends the
/// waits, and so does an event signed meanwhile: the events that wait are
/// then not the same. A connection that failed, or whose present the peer
/// refused, as a present of a space the peer does not host yet, changes
/// nothing here, and neither does one that opened with no event waiting,
/// for a vote the device owes a cut (peers.md, "Skeleton cuts"): it sent
/// nothing, and only the peer's awaiting report tells the device when it
/// can vote.
#[derive(Default)]
pub(super) struct AdministrationRetries(Mutex<BTreeMap<(EventId, String), Retry>>);

/// A wait that runs from when it was made: a sleep on the device's tasks,
/// looked at when a connection is asked for and never awaited, so that it
/// ends whether or not the tasks run anything in the background. It is
/// looked at once when made, so that a sleep that starts its timer when
/// first polled, as one in an `async` block or over a browser's promise
/// does, runs from then; and no more once it has run, since a future is
/// not polled again after it finished.
pub(super) struct Wait(Option<BoxFuture<'static, ()>>);

impl Wait {
    /// The wait that `sleep` times, from now.
    pub(super) fn started(sleep: BoxFuture<'static, ()>) -> Self {
        let mut wait = Self(Some(sleep));
        wait.due();
        wait
    }

    /// Whether the wait has run.
    fn due(&mut self) -> bool {
        let Some(sleep) = &mut self.0 else {
            return true;
        };
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        if std::future::Future::poll(sleep.as_mut(), &mut context).is_pending() {
            return false;
        }
        self.0 = None;
        true
    }
}

struct Retry {
    /// The skeleton events that waited when the last connection opened.
    waiting: BTreeSet<EventId>,
    /// The connections in a row that left them as they were.
    fruitless: u32,
    /// The wait after the last of them, from when it opened.
    wait: Wait,
}

impl AdministrationRetries {
    /// Whether a connection of `space` to the peer at `url` opens now that
    /// `waiting` waits: `None` while the wait after the last one that left
    /// the same events as they were runs; otherwise the wait this one
    /// starts if it leaves them as they were too.
    pub(super) fn opening(
        &self,
        space: EventId,
        url: &str,
        waiting: &BTreeSet<EventId>,
    ) -> Option<std::time::Duration> {
        let mut retries = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        match retries.get_mut(&(space, url.to_owned())) {
            Some(retry) if retry.waiting == *waiting => {
                retry.wait.due().then(|| retry_wait(retry.fruitless + 1))
            }
            _ => Some(retry_wait(1)),
        }
    }

    /// Notes how a connection that opened when `waiting` waited ended:
    /// `left` waits after it, and `wait` is the wait it started, the sleep
    /// for what [`opening`](Self::opening) answered, made when it opened.
    pub(super) fn closed(
        &self,
        space: EventId,
        url: &str,
        waiting: BTreeSet<EventId>,
        left: &BTreeSet<EventId>,
        wait: Wait,
    ) {
        let mut retries = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let key = (space, url.to_owned());
        if *left != waiting || waiting.is_empty() {
            retries.remove(&key);
            return;
        }
        let fruitless = match retries.get(&key) {
            Some(retry) if retry.waiting == waiting => retry.fruitless.saturating_add(1),
            _ => 1,
        };
        retries.insert(
            key,
            Retry {
                waiting,
                fruitless,
                wait,
            },
        );
    }
}

/// The wait after the `fruitless`th administration connection in a row
/// that left what waited as it was.
fn retry_wait(fruitless: u32) -> std::time::Duration {
    ADMINISTRATION_RETRY_FIRST
        .saturating_mul(1 << fruitless.saturating_sub(1).min(16))
        .min(crate::peer::ADMINISTRATION_DEADLINE)
}

/// How long the device waits for a peer to take a cut's record object.
const RECORD_UPLOAD_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// The wait after the first upload of a waiting checkpoint's record object
/// to a peer on one connection before the next: each further upload on it
/// doubles the wait, to at most [`RECORD_RETRY_CAP`].
const RECORD_RETRY_FIRST: std::time::Duration = std::time::Duration::from_secs(60);

/// The longest wait between two uploads of a waiting checkpoint's record
/// object to a peer on one connection.
const RECORD_RETRY_CAP: std::time::Duration = std::time::Duration::from_secs(16 * 60);

impl super::Device {
    /// Tells the application how `peer`, a connection of
    /// [`Device::peers`](super::Device::peers), stands, from now on: one
    /// task per connection turns the changes of its phase into
    /// [`Event::PeerConnection`](super::Event::PeerConnection). It starts
    /// from what the connection last told ([`Peer::told_away`]), so a
    /// connection that carries when `connect` returns raises nothing, and
    /// it raises nothing once [`Peer::close`] or
    /// [`Device::close`](super::Device::close) was called, or the device
    /// is gone. It holds neither the device nor the connection.
    pub(super) fn report_connection(&self, peer: &Peer) {
        use super::events::PeerChange;
        use crate::peer::Phase;
        let mut watch = peer.handle().phase();
        let told = peer.link.told_away.clone();
        let url = peer.url().to_owned();
        let device = Arc::downgrade(&self.inner);
        self.spawn(Box::pin(async move {
            loop {
                let phase = watch.phases.borrow_and_update().clone();
                {
                    // Held while the event goes out, so that a connection
                    // taking this one's place reads what was told.
                    let mut away = told.lock().unwrap_or_else(PoisonError::into_inner);
                    let change = match phase {
                        Phase::Retrying(lost) if !*away => Some(PeerChange::Retrying { lost }),
                        Phase::Carrying if *away => Some(PeerChange::Back),
                        Phase::Ended(why) => Some(PeerChange::Ended { why }),
                        Phase::Carrying | Phase::Retrying(_) => None,
                    };
                    if let Some(change) = change {
                        let Some(inner) = device.upgrade() else {
                            return;
                        };
                        if watch.closing() || inner.closed.load(std::sync::atomic::Ordering::SeqCst)
                        {
                            return;
                        }
                        let ended = matches!(change, PeerChange::Ended { .. });
                        *away = matches!(change, PeerChange::Retrying { .. });
                        let _ = inner.reports.send(super::Event::PeerConnection {
                            peer: url.clone(),
                            change,
                        });
                        if ended {
                            return;
                        }
                    }
                }
                if watch.phases.changed().await.is_err() {
                    return;
                }
            }
        }));
    }

    /// Tells the application at once that `peer`, a connection with no
    /// transport yet
    /// ([`Device::connect_when_reachable`](super::Device::connect_when_reachable)),
    /// does not carry: [`PeerChange::Retrying`](super::PeerChange::Retrying)
    /// with no `lost`, whatever its first attempt does meanwhile, unless
    /// [`Device::close`](super::Device::close) was called. It then reports
    /// the connection as [`report_connection`](Self::report_connection)
    /// does, from a connection told away, so that its first transport
    /// raises `Back`.
    pub(super) fn report_opening(&self, peer: &Peer) {
        if !self.inner.closed.load(std::sync::atomic::Ordering::SeqCst) {
            peer.told_away_already();
            self.report(super::Event::PeerConnection {
                peer: peer.url().to_owned(),
                change: super::events::PeerChange::Retrying { lost: None },
            });
        }
        self.report_connection(peer);
    }

    /// Uploads to `peer` the record objects of this device's own skeleton
    /// cuts of `space` that no peer has acknowledged, and waits, for at
    /// most [`RECORD_UPLOAD_WAIT`], until the peer holds each. Returns
    /// whether it holds them all.
    async fn upload_cut_records(&self, peer: &Peer, space: EventId) -> bool {
        use tokio::sync::oneshot::error::TryRecvError;
        const POLL: std::time::Duration = std::time::Duration::from_millis(50);
        if self.engine().stores_cuts_without_records() {
            return true;
        }
        let mut answers: Vec<_> = self
            .engine()
            .pending_cut_records(&space)
            .await
            .into_iter()
            .map(|locator| peer.handle().upload(space, locator))
            .collect();
        let mut waited = std::time::Duration::ZERO;
        loop {
            let mut open = Vec::new();
            for mut answer in answers {
                match answer.try_recv() {
                    Ok(true) => {}
                    Ok(false) | Err(TryRecvError::Closed) => return false,
                    Err(TryRecvError::Empty) => open.push(answer),
                }
            }
            if open.is_empty() {
                return true;
            }
            if waited >= RECORD_UPLOAD_WAIT {
                return false;
            }
            answers = open;
            self.sleep(POLL).await;
            waited += POLL;
        }
    }

    /// Stores this device's own skeleton events of `space` at `peer` over
    /// an administration connection of its own, once the record objects
    /// of its pending skeleton cuts were uploaded there: a cut whose
    /// record the peer has not taken waits, with the events after it
    /// (roster.md, "The record object"), unless an erasure of the
    /// device's own is among them, which goes with the cut.
    #[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
    pub(super) async fn administer_at(&self, peer: &Peer, space: EventId) -> Result<bool> {
        let _ = self.upload_cut_records(peer, space).await;
        administer(
            self.engine(),
            self.inner.connect.as_ref(),
            peer.url(),
            space,
        )
        .await
    }

    /// Stores this device's own skeleton events of `space` at each
    /// connected peer that may carry the space, over administration
    /// connections of their own (peers.md, "Administration connections"),
    /// then offers the space's unacknowledged events again on that peer's
    /// connection: a roster event that changes who administers cites its
    /// twin, so the peer acknowledges it only once it holds the twin
    /// (peers.md, "The skeleton"). After connections to a peer that left
    /// the same events waiting, none opens there until the wait the last
    /// one started has run ([`AdministrationRetries`]).
    pub(super) async fn administer(&self, space: EventId) {
        let engine = self.engine();
        // Skeleton events of a space shown to no peer, such as an unhosted
        // one, go to members only: no administration connection is opened
        // for it, and nothing waits on one (ext-unhosted-spaces.md, "The
        // client's rule").
        if !engine.shown_to_peers(&space).await {
            return;
        }
        let _one = self.inner.administering.lock().await;
        for peer in self.peers_of(&space) {
            if !peer.status().connected || !engine.skeleton_pending(&space).await {
                continue;
            }
            // After connections that left what waits as it was, the next
            // one for the same events waits ([`AdministrationRetries`]).
            let waiting: BTreeSet<EventId> = crate::peer::pending_ids(engine, &space)
                .await
                .into_iter()
                .collect();
            let retries = &self.inner.administration_retries;
            let Some(wait) = retries.opening(space, peer.url(), &waiting) else {
                continue;
            };
            // The record object a pending skeleton cut names reaches the
            // peer before the cut, on the space's own connection, which
            // holds the store right (roster.md, "The record object"); until
            // the peer holds it, the cut waits for the next attempt. The
            // administration connection holds back a cut whose record it
            // has not seen this peer take, such as one signed after these
            // uploads. An erasure of the device's own goes whatever the
            // peer answered: the connection then sends the cut with it.
            if !self.upload_cut_records(&peer, space).await
                && !engine.own_erasure_pending(&space).await
            {
                continue;
            }
            let wait = Wait::started(self.sleep(wait));
            let administered =
                administer(engine, self.inner.connect.as_ref(), peer.url(), space).await;
            if administered.is_ok() {
                let left: BTreeSet<EventId> = crate::peer::pending_ids(engine, &space)
                    .await
                    .into_iter()
                    .collect();
                retries.closed(space, peer.url(), waiting, &left, wait);
            }
            match administered {
                Ok(true) => peer.handle().reoffer(space),
                Err(crate::Error::Class("extension_required")) => {
                    self.report(super::Event::PeerNeedsVersion {
                        space: SpaceId::of(space),
                        peer: peer.url().to_owned(),
                    })
                }
                Err(error) if crate::peer::refused_as_erased(&error) => {
                    engine.note_erased_at_peer(space);
                }
                _ => {}
            }
        }
    }

    /// Uploads the record object of each checkpoint of this device's own
    /// in `space` that waits for votes to each connected peer that holds
    /// the space's store right on its connection and has not been seen to
    /// hold the object whole, whether or not a peer acknowledged the
    /// checkpoint's cut: a peer that stored the cut without its record
    /// keeps the record once it arrives, and members fetch it from there
    /// (roster.md, "The record object"; peers.md, 3.8 Objects). On a new
    /// connection to a peer a record goes at once; on the same one again
    /// after [`RECORD_RETRY_FIRST`], doubled after each further upload to
    /// at most [`RECORD_RETRY_CAP`], on the device's timeline
    /// ([`RecordRetries::due`]). The answer is not awaited: a peer that
    /// takes it is noted by the connection ([`Engine::record_at_peer`]),
    /// and the record is not uploaded there again.
    pub(super) async fn upload_waiting_records(&self, space: EventId) {
        let engine = self.engine();
        if !engine.shown_to_peers(&space).await {
            for peer in self.peers_of(&space) {
                peer.forget_record_uploads(&space);
            }
            return;
        }
        let mut now = None;
        for peer in self.peers_of(&space) {
            let handle = peer.handle();
            let status = handle.status();
            let stores = status
                .granted
                .get(&space)
                .is_some_and(|rights| rights.contains(&frasil_transport::codes::Right::Store));
            if status.closed.is_some() || status.reconnecting || !stores {
                continue;
            }
            let records = engine
                .records_to_upload(&space, &handle.acknowledger())
                .await;
            peer.keep_record_uploads(&space, &records);
            if records.is_empty() {
                continue;
            }
            let now = match now {
                Some(now) => now,
                None => match engine.reading().await {
                    Ok(reading) => *now.insert(reading.timeline),
                    Err(_) => return,
                },
            };
            for record in records {
                if peer.record_upload_due(space, record, status.reconnect_attempts, now) {
                    drop(handle.upload(space, record));
                }
            }
        }
    }
}

/// The turns to find or open the device's connection to each peer, by its
/// URL without a trailing `/` ([`crate::hints::same_peer`]): one at a time
/// per peer, so that calls made together while one opens the connection
/// find it, and none opens a second.
#[derive(Default)]
pub(super) struct Connecting(Mutex<BTreeMap<String, Arc<tokio::sync::Mutex<()>>>>);

/// A turn of [`Connecting`]; the next waits until it is dropped.
pub(super) struct Turn<'a> {
    turns: &'a Connecting,
    key: String,
    held: Option<tokio::sync::OwnedMutexGuard<()>>,
}

impl Connecting {
    /// Waits for the turn at the peer at `url`.
    pub(super) async fn turn(&self, url: &str) -> Turn<'_> {
        let key = url.trim_end_matches('/').to_owned();
        let gate = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(key.clone())
            .or_default()
            .clone();
        Turn {
            turns: self,
            key,
            held: Some(gate.lock_owned().await),
        }
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        drop(self.held.take());
        // A peer no one waits for keeps no gate.
        let mut gates = self.turns.0.lock().unwrap_or_else(PoisonError::into_inner);
        if gates
            .get(&self.key)
            .is_some_and(|gate| Arc::strong_count(gate) == 1)
        {
            gates.remove(&self.key);
        }
    }
}

/// Connects over the server binding's WebSocket, where this build has it.
#[cfg_attr(not(feature = "server"), allow(unused_variables))]
pub(super) async fn connect_default(
    engine: &Engine,
    url: &str,
    spaces: Vec<EventId>,
) -> Result<PeerHandle> {
    #[cfg(feature = "server")]
    {
        crate::peer::connect_server(engine, url, spaces).await
    }
    #[cfg(not(feature = "server"))]
    {
        Err(crate::error::Error::Unsupported(
            "connecting by URL needs the `server` feature, or Options::connect_with",
        ))
    }
}

/// A connection over the server binding's WebSocket that dials until the
/// peer can be reached, where this build has it.
#[cfg_attr(not(feature = "server"), allow(unused_variables))]
pub(super) fn connect_default_when_reachable(
    engine: &Engine,
    url: &str,
    spaces: Vec<EventId>,
) -> Result<PeerHandle> {
    #[cfg(feature = "server")]
    {
        crate::peer::connect_server_when_reachable(engine, url, spaces)
    }
    #[cfg(not(feature = "server"))]
    {
        Err(crate::error::Error::Unsupported(
            "connecting by URL needs the `server` feature, or Options::connect_with",
        ))
    }
}

/// The iroh relays the peer at `url`, an origin, names in its discovery
/// document (transport.md, "The server binding"): 1 to 4 `https` URLs, or
/// plain `http` on loopback for tests. None when the document does not
/// arrive or names none that pass. Discovery is a hint; a relay carries the
/// member handshake end to end, so a wrong one costs only reachability.
#[cfg(all(feature = "iroh", feature = "server"))]
pub(super) async fn discovery_relays(url: &str) -> Option<Vec<String>> {
    let url = format!(
        "{}{}",
        url.trim_end_matches('/'),
        frasil_transport::peer::DISCOVERY_PATH
    );
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .ok()?;
    let response = client.get(url).send().await.ok()?;
    if !response.status().is_success() {
        return None;
    }
    let body = response.bytes().await.ok()?;
    let document: serde_json::Value = serde_json::from_slice(&body).ok()?;
    let relays: Vec<String> = document
        .get("relays")?
        .as_array()?
        .iter()
        .filter_map(serde_json::Value::as_str)
        .filter(|relay| is_relay(relay))
        .take(frasil_iroh::endpoint::TICKET_RELAYS)
        .map(str::to_owned)
        .collect();
    (!relays.is_empty()).then_some(relays)
}

/// An `https` URL with no credentials, query or fragment, or one over
/// plain `http` on loopback.
#[cfg(all(feature = "iroh", feature = "server"))]
fn is_relay(url: &str) -> bool {
    let rest = if let Some(rest) = url.strip_prefix("https://") {
        rest
    } else if let Some(rest) = url.strip_prefix("http://") {
        let host = rest.split(['/', ':']).next().unwrap_or_default();
        if !matches!(host, "127.0.0.1" | "localhost") && !rest.starts_with("[::1]") {
            return false;
        }
        rest
    } else {
        return false;
    };
    !rest.is_empty() && !rest.contains(['?', '#', '@']) && url.len() <= 2048
}

struct Link {
    url: String,
    handle: PeerHandle,
    presented: Mutex<BTreeSet<EventId>>,
    /// The last item collected from this device's own device mailbox.
    collected: Mutex<Option<[u8; 16]>>,
    versions_reported: Mutex<BTreeSet<EventId>>,
    /// The uploads of waiting checkpoints' record objects on this
    /// connection ([`super::Device::upload_waiting_records`]).
    record_uploads: Mutex<RecordRetries>,
    /// Whether the last [`Event::PeerConnection`](super::Event::PeerConnection)
    /// of this connection said it is away ([`Peer::told_away`]).
    told_away: Arc<Mutex<bool>>,
}

/// When a waiting checkpoint's record object goes to a peer again on one
/// connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RecordRetry {
    /// The connection's count of reconnect attempts at the last upload: at
    /// another count, the transport is another, and the record goes at
    /// once.
    attempts: u64,
    /// The device's timeline reading, in seconds, from which the record
    /// goes again on this transport.
    next: u64,
    /// The wait, in seconds, after that upload.
    delay: u64,
}

/// The uploads of waiting checkpoints' record objects on one connection, by
/// space and record object: only records still to upload there are kept.
#[derive(Debug, Default)]
struct RecordRetries(BTreeMap<(EventId, frasil_adapter::Locator), RecordRetry>);

impl RecordRetries {
    /// Whether `record` goes now, on the transport opened after `attempts`
    /// reconnect attempts, at timeline reading `now`, noting the upload
    /// when it does: at once on a transport it did not go on before, then
    /// [`RECORD_RETRY_FIRST`] after, and after a wait that doubles with
    /// each upload, to at most [`RECORD_RETRY_CAP`].
    fn due(
        &mut self,
        space: EventId,
        record: frasil_adapter::Locator,
        attempts: u64,
        now: u64,
    ) -> bool {
        let delay = match self.0.get(&(space, record)) {
            Some(retry) if retry.attempts == attempts => {
                if now < retry.next {
                    return false;
                }
                retry.delay
            }
            _ => RECORD_RETRY_FIRST.as_secs(),
        };
        self.0.insert(
            (space, record),
            RecordRetry {
                attempts,
                next: now.saturating_add(delay),
                delay: delay.saturating_mul(2).min(RECORD_RETRY_CAP.as_secs()),
            },
        );
        true
    }

    /// Keeps only `records` of `space`: the others are no longer to upload.
    fn keep(&mut self, space: &EventId, records: &[frasil_adapter::Locator]) {
        self.0
            .retain(|(of, record), _| of != space || records.contains(record));
    }

    /// Drops every record of `space`: those still to upload go at once.
    fn forget(&mut self, space: &EventId) {
        self.0.retain(|(of, _), _| of != space);
    }
}

/// A connection to an always-on peer. Clones share it.
/// [`Event::PeerConnection`](super::Event::PeerConnection) tells the
/// application when it stops carrying, carries again, or ends for good.
#[derive(Clone)]
pub struct Peer {
    link: Arc<Link>,
}

impl core::fmt::Debug for Peer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Peer")
            .field("url", &self.link.url)
            .finish_non_exhaustive()
    }
}

/// What a peer connection has done, for an application to show.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct PeerStatus {
    /// Whether the connection runs.
    pub connected: bool,
    /// Whether it is connecting again: because the peer asked it to, such
    /// as to move it to another of its machines (transport.md,
    /// "Reconnecting elsewhere"), or because its transport was lost, with
    /// no close code ([`lost`](Self::lost)); or connecting for the first
    /// time, from
    /// [`Device::connect_when_reachable`](super::Device::connect_when_reachable),
    /// until its peer can be reached. That is no error: the connection
    /// goes on once connected, the same [`Peer`].
    /// [`PeerChange::Retrying`](super::PeerChange::Retrying) tells when it
    /// starts, and [`PeerChange::Back`](super::PeerChange::Back) when it
    /// is over.
    pub reconnecting: bool,
    /// How many times it has connected again so.
    pub reconnects: u64,
    /// Why the last transport was lost, while the connection connects
    /// again after it; `None` once one opens or the connection ends.
    /// After a loss the device waits a random time before each attempt,
    /// under a bound that starts at 5 seconds and doubles to a minute, and
    /// starts over at 5 seconds only after a transport that the peer
    /// granted on served for a minute (transport.md, "Connecting again
    /// after a loss").
    pub lost: Option<String>,
    /// How many transports of the connection were lost.
    pub losses: u64,
    /// Why it ended, once it has: [`Peer::close`] or [`Device::close`],
    /// a close of the peer's that is not `reconnect`, or a peer of another
    /// version or revision. A lost transport does not end it.
    /// [`PeerChange::Ended`](super::PeerChange::Ended) tells of an end
    /// that no close made.
    ///
    /// [`Device::close`]: super::Device::close
    pub closed: Option<String>,
    /// The code the peer closed the connection with, as the wire writes it
    /// (transport.md, "Close codes"), when a close of the peer's other than
    /// `reconnect` ended it: such as `credential_refused`, `busy` or
    /// `revision_mismatch`, and `done` for a normal close, which is no
    /// refusal. `None` while it runs, and when it ended otherwise. Compare
    /// it with the constants of
    /// [`refusal`](crate::refusal); [`closed`](Self::closed) keeps the
    /// words.
    pub closed_code: Option<String>,
    /// Whether it ended because the peer runs another protocol
    /// revision ([`crate::Error::OtherRevision`]).
    pub other_revision: bool,
    /// The spaces the peer keeps and syncs on this connection.
    pub spaces: Vec<SpaceId>,
    /// Spaces still waiting to connect: the peer refused a present of each
    /// for now, `rate_limited` or `busy`, or it waits behind such a
    /// refusal. The device presents them again after a wait until the peer
    /// takes them: after `rate_limited` one space at a time, those it has
    /// changes waiting in taking every other turn, and after `busy` each
    /// space on its own (transport.md, "A present refused for now").
    /// Until then the peer neither stores nor syncs them on this
    /// connection, or, for a space also among [`spaces`](Self::spaces),
    /// does not store its changes yet.
    pub waiting: Vec<SpaceId>,
    /// Spaces the peer refused, with its reason code. A space refused
    /// `moved` was handed over to another peer, and is no longer presented
    /// on this connection (peers.md, "Refusal codes").
    pub refused: Vec<(SpaceId, String)>,
    /// How many refusals of this device's changes the peer sent on this
    /// connection, each time it refused one, so a change refused and sent
    /// again counts at each refusal. A refused change stays
    /// unacknowledged, and is offered again.
    pub refused_changes: usize,
    /// How many fetch keys the peer registered as recovery entries on this
    /// connection: a recovery sheet or a passkey reaches the spaces they
    /// serve through this peer.
    pub recovery_entries: usize,
    /// Spaces in which the peer served less than this device knows of
    /// (`Withheld`, units.md, 3.13 "Detected loss"), since the device
    /// opened. The device fetches what it lacks from other replicas.
    pub withheld: Vec<SpaceId>,
    /// Spaces in which the peer no longer held events it acknowledged
    /// (`RolledBack`), since the device opened. This device's own events
    /// among them count as not durable again, and are offered again.
    pub rolled_back: Vec<SpaceId>,
}

impl PeerStatus {
    /// The error a call on an ended connection answers with:
    /// [`Error::OtherRevision`](crate::Error::OtherRevision) for a peer of
    /// another revision, [`Error::PeerRefused`](crate::Error::PeerRefused)
    /// with [`closed_code`](Self::closed_code) for a close of the peer's
    /// that refuses, and [`Error::Connection`](crate::Error::Connection)
    /// otherwise, a normal close (`done`) among them.
    /// `None` while it runs.
    pub(crate) fn ended(&self) -> Option<crate::Error> {
        let closed = self.closed.clone()?;
        Some(if self.other_revision {
            crate::Error::OtherRevision
        } else if self
            .closed_code
            .as_deref()
            .is_some_and(crate::peer::refuses)
        {
            crate::Error::peer_refused(None, self.closed_code.clone(), closed)
        } else {
            crate::Error::Connection(closed)
        })
    }
}

impl Peer {
    pub(super) fn new(url: &str, handle: PeerHandle, presented: Vec<EventId>) -> Self {
        Self {
            link: Arc::new(Link {
                url: url.to_owned(),
                handle,
                presented: Mutex::new(presented.into_iter().collect()),
                collected: Mutex::new(None),
                versions_reported: Mutex::new(BTreeSet::new()),
                record_uploads: Mutex::new(RecordRetries::default()),
                told_away: Arc::new(Mutex::new(false)),
            }),
        }
    }

    /// Whether the last [`Event::PeerConnection`](super::Event::PeerConnection)
    /// of this connection said it is away: a `Retrying` with no `Back`
    /// after it.
    pub(super) fn told_away(&self) -> bool {
        *self
            .link
            .told_away
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Reports of this connection start from a connection told away, as
    /// one it takes the place of was: its first `Back` is raised as soon
    /// as it carries.
    pub(super) fn told_away_already(&self) {
        *self
            .link
            .told_away
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = true;
    }

    pub(super) fn report_versions(&self, device: &super::Device) {
        let status = self.link.handle.status();
        let mut reported = self
            .link
            .versions_reported
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for (space, _, code) in status.refused_events {
            if code == "extension_required" && reported.insert(space) {
                device.report(super::Event::PeerNeedsVersion {
                    space: SpaceId::of(space),
                    peer: self.url().to_owned(),
                });
            }
        }
    }

    /// The URL the device connected to.
    pub fn url(&self) -> &str {
        &self.link.url
    }

    /// Whether `other` is this same connection, a clone of it.
    pub(crate) fn is(&self, other: &Peer) -> bool {
        Arc::ptr_eq(&self.link, &other.link)
    }

    /// Whether the connection runs, presents `space`, and the peer has
    /// neither granted it, nor refused it or an event of it, nor refused
    /// every state the device holds a credential of yet: an answer is
    /// still to come. A refused state is no answer while the device has
    /// another to present.
    pub(crate) fn answering(&self, space: &EventId) -> bool {
        let presented = self
            .link
            .presented
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(space);
        let raw = self.link.handle.status();
        presented
            && raw.closed.is_none()
            && !raw.reconnecting
            && !raw.served.contains(space)
            && !raw.answered.contains(space)
            && !raw.refused.iter().any(|(of, _)| of == space)
            && !raw.refused_events.iter().any(|(of, ..)| of == space)
    }

    /// Whether the peer granted `space` on this connection at any time,
    /// and neither answered `moved` for it nor saw the device stop
    /// following it there since: open, connecting again or closed.
    pub(crate) fn served(&self, space: &EventId) -> bool {
        self.link.handle.status().served.contains(space)
    }

    /// What the connection has done so far.
    pub fn status(&self) -> PeerStatus {
        let raw = self.link.handle.status();
        PeerStatus {
            connected: raw.closed.is_none() && !raw.reconnecting,
            reconnecting: raw.reconnecting,
            reconnects: raw.reconnects,
            lost: raw.transport_lost,
            losses: raw.losses,
            other_revision: raw
                .closed
                .as_deref()
                .is_some_and(crate::peer::is_other_revision),
            closed: raw.closed,
            closed_code: raw.closed_code,
            spaces: raw.granted.keys().map(|id| SpaceId::of(*id)).collect(),
            waiting: raw.waiting.iter().map(|id| SpaceId::of(*id)).collect(),
            refused: raw
                .refused
                .into_iter()
                .map(|(id, code)| (SpaceId::of(id), code))
                .collect(),
            refused_changes: raw.refused_events.len(),
            recovery_entries: raw.registered.len(),
            withheld: raw
                .withheld
                .iter()
                .map(|(space, _)| *space)
                .chain(
                    raw.lost
                        .iter()
                        .filter(|(_, class)| *class == crate::outbox::LossClass::Withheld)
                        .map(|(space, _)| *space),
                )
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .map(SpaceId::of)
                .collect(),
            rolled_back: raw
                .lost
                .iter()
                .filter(|(_, class)| *class == crate::outbox::LossClass::RolledBack)
                .map(|(space, _)| SpaceId::of(*space))
                .collect(),
        }
    }

    /// Closes the connection. One that is attaching a space to a library
    /// ends once that is done, 5 seconds later at most (ext-libraries.md,
    /// 3.3 Attaching). No [`Event::PeerConnection`](super::Event::PeerConnection)
    /// reports the end, nor anything once the call returned.
    pub fn close(&self) {
        // Not while an event of this connection goes out: one is raised
        // before the close or not at all.
        let _told = self
            .link
            .told_away
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.link.handle.close();
    }

    /// The connection underneath.
    pub(crate) fn handle(&self) -> &PeerHandle {
        &self.link.handle
    }

    /// The uploads of waiting checkpoints' record objects on this
    /// connection.
    fn record_uploads(&self) -> std::sync::MutexGuard<'_, RecordRetries> {
        self.link
            .record_uploads
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether a waiting checkpoint's record object goes to this peer now
    /// ([`RecordRetries::due`]), noting the upload when it does.
    fn record_upload_due(
        &self,
        space: EventId,
        record: frasil_adapter::Locator,
        attempts: u64,
        now: u64,
    ) -> bool {
        self.record_uploads().due(space, record, attempts, now)
    }

    /// Keeps only `records` of `space` among the record objects to upload
    /// to this peer.
    fn keep_record_uploads(&self, space: &EventId, records: &[frasil_adapter::Locator]) {
        self.record_uploads().keep(space, records);
    }

    /// Forgets the uploads of `space`'s record objects to this peer, for a
    /// space the device forgot or whose sync resumes: any still to upload
    /// goes at the next upkeep pass, as on a new connection, so that one
    /// the connection did not start while the space was paused waits no
    /// longer.
    pub(super) fn forget_record_uploads(&self, space: &EventId) {
        self.record_uploads().forget(space);
    }

    /// The last item collected from this device's own device mailbox.
    pub(super) fn collected(&self) -> Option<[u8; 16]> {
        *self
            .link
            .collected
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Records the last item collected from this device's own device
    /// mailbox.
    pub(super) fn set_collected(&self, id: [u8; 16]) {
        *self
            .link
            .collected
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(id);
    }

    /// Collects this device's own device mailbox from its start again on
    /// the device's next upkeep, as a fresh connection does.
    pub(super) fn rewind_collected(&self) {
        *self
            .link
            .collected
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// Presents a space on the connection, once, only to find out whether
    /// the peer hosts it ([`PeerHandle::seek`]).
    pub(super) fn seek(&self, space: EventId) {
        let fresh = self
            .link
            .presented
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(space);
        if fresh {
            self.link.handle.seek(space);
        }
    }

    /// Offers again, in each space the connection may store in, the blobs
    /// this device put that no peer is known to hold (at-rest.md,
    /// "Retention", an object the device put).
    pub(super) fn offer_puts(&self) {
        let status = self.link.handle.status();
        if status.closed.is_some() {
            return;
        }
        for (space, rights) in &status.granted {
            if rights.contains(&frasil_transport::codes::Right::Store) {
                self.link.handle.offer_puts(*space);
            }
        }
    }

    /// The space is presented no more, as one the device forgot: once the
    /// device follows it again, presenting it attaches it afresh.
    pub(super) fn unpresent(&self, space: &EventId) {
        self.forget_record_uploads(space);
        let presented = self
            .link
            .presented
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(space);
        if presented {
            self.link.handle.forget(*space);
        }
    }

    /// Presents a space on the connection, once.
    pub(super) fn present(&self, space: EventId) {
        let fresh = self
            .link
            .presented
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(space);
        if fresh {
            self.link.handle.attach(space);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{RECORD_RETRY_CAP, RECORD_RETRY_FIRST, RecordRetries};
    use frasil_events::EventId;

    /// After an administration connection that left what waited as it was,
    /// none opens for the same events at the same peer until the wait it
    /// started has run; the wait doubles with each such connection in a
    /// row, to the longest a connection runs. Another peer, other events
    /// waiting, or a connection that changed what waits open at once.
    #[test]
    fn a_fruitless_administration_connection_holds_the_next_back() {
        use super::{ADMINISTRATION_RETRY_FIRST, AdministrationRetries, Wait};
        use crate::peer::ADMINISTRATION_DEADLINE;
        use std::collections::BTreeSet;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        // A wait that ends when the test says.
        fn wait(due: &Arc<AtomicBool>) -> Wait {
            let due = due.clone();
            Wait::started(Box::pin(std::future::poll_fn(move |_| {
                if due.load(Ordering::Acquire) {
                    std::task::Poll::Ready(())
                } else {
                    std::task::Poll::Pending
                }
            })))
        }
        let retries = AdministrationRetries::default();
        let space = EventId([1; 32]);
        let (here, there) = ("https://a.example", "https://b.example");
        let waiting = BTreeSet::from([EventId([2; 32])]);
        let mut expected = ADMINISTRATION_RETRY_FIRST;
        for _ in 0..8 {
            let next = retries.opening(space, here, &waiting).expect("opens");
            assert_eq!(next, expected);
            let due = Arc::new(AtomicBool::new(false));
            retries.closed(space, here, waiting.clone(), &waiting, wait(&due));
            assert_eq!(retries.opening(space, here, &waiting), None, "held back");
            assert!(retries.opening(space, there, &waiting).is_some());
            let more = BTreeSet::from([EventId([2; 32]), EventId([3; 32])]);
            assert!(retries.opening(space, here, &more).is_some());
            due.store(true, Ordering::Release);
            expected = (expected * 2).min(ADMINISTRATION_DEADLINE);
        }
        assert_eq!(expected, ADMINISTRATION_DEADLINE);
        // A connection that changed what waits ends the waits.
        let due = Arc::new(AtomicBool::new(false));
        retries.closed(space, here, waiting.clone(), &BTreeSet::new(), wait(&due));
        assert_eq!(
            retries.opening(space, here, &waiting),
            Some(ADMINISTRATION_RETRY_FIRST)
        );
    }

    /// The wait is a sleep on the device's tasks that is looked at, not
    /// awaited: it ends on time though nothing runs in the background, as
    /// with tasks that run nothing there.
    #[tokio::test(start_paused = true)]
    async fn the_wait_ends_with_nothing_run_in_the_background() {
        use super::{AdministrationRetries, Wait};
        use std::collections::BTreeSet;
        use std::time::Duration;
        let retries = AdministrationRetries::default();
        let space = EventId([1; 32]);
        let url = "https://a.example";
        let waiting = BTreeSet::from([EventId([2; 32])]);
        let wait = retries.opening(space, url, &waiting).unwrap();
        let sleep = Wait::started(Box::pin(tokio::time::sleep(wait)));
        retries.closed(space, url, waiting.clone(), &waiting, sleep);
        assert_eq!(retries.opening(space, url, &waiting), None);
        tokio::time::advance(wait - Duration::from_millis(1)).await;
        assert_eq!(retries.opening(space, url, &waiting), None);
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(retries.opening(space, url, &waiting).is_some());
    }

    /// The wait runs from when it was made, though its sleep starts its
    /// timer only when first polled, as one in an `async` block does; and
    /// once it has run, it is looked at again without a poll of the
    /// finished sleep, as after a connection that failed and so noted
    /// nothing.
    #[tokio::test(start_paused = true)]
    async fn the_wait_runs_from_when_it_was_made_and_stays_run() {
        use super::{AdministrationRetries, Wait};
        use std::collections::BTreeSet;
        use std::time::Duration;
        let retries = AdministrationRetries::default();
        let space = EventId([1; 32]);
        let url = "https://a.example";
        let waiting = BTreeSet::from([EventId([2; 32])]);
        let wait = retries.opening(space, url, &waiting).unwrap();
        let sleep = Wait::started(Box::pin(async move { tokio::time::sleep(wait).await }));
        // The connection runs for a while before it is noted.
        tokio::time::advance(wait / 2).await;
        retries.closed(space, url, waiting.clone(), &waiting, sleep);
        assert_eq!(retries.opening(space, url, &waiting), None);
        tokio::time::advance(wait / 2 - Duration::from_millis(1)).await;
        assert_eq!(retries.opening(space, url, &waiting), None);
        tokio::time::advance(Duration::from_millis(1)).await;
        for _ in 0..3 {
            assert!(retries.opening(space, url, &waiting).is_some());
        }
    }

    /// A connection that opened with no event waiting, for a vote the
    /// device owes a cut, sent nothing: it holds no other back, so that
    /// the vote goes at the device's next round once the peer reports the
    /// cut.
    #[test]
    fn a_connection_that_sent_nothing_holds_no_other_back() {
        use super::{ADMINISTRATION_RETRY_FIRST, AdministrationRetries, Wait};
        use std::collections::BTreeSet;
        let retries = AdministrationRetries::default();
        let space = EventId([1; 32]);
        let url = "https://a.example";
        let none = BTreeSet::new();
        for _ in 0..3 {
            assert_eq!(
                retries.opening(space, url, &none),
                Some(ADMINISTRATION_RETRY_FIRST)
            );
            let never = Wait::started(Box::pin(std::future::pending()));
            retries.closed(space, url, none.clone(), &none, never);
        }
    }

    /// A record of a waiting checkpoint goes at once on a connection, then
    /// a minute after, and after a wait that doubles with each upload to
    /// at most 16 minutes; on another transport, or once forgotten, at once
    /// again, with the first wait.
    #[test]
    fn a_record_goes_again_after_a_wait_that_doubles_to_its_cap() {
        let space = EventId([1; 32]);
        let record = [2; 64];
        let first = RECORD_RETRY_FIRST.as_secs();
        let cap = RECORD_RETRY_CAP.as_secs();
        assert_eq!((first, cap), (60, 960));
        let mut retries = RecordRetries::default();
        let mut now = 1_000;
        assert!(retries.due(space, record, 0, now));
        assert!(!retries.due(space, record, 0, now));
        for wait in [60, 120, 240, 480, 960, 960, 960] {
            assert!(!retries.due(space, record, 0, now + wait - 1), "{wait}");
            now += wait;
            assert!(retries.due(space, record, 0, now), "{wait}");
            assert!(!retries.due(space, record, 0, now), "{wait}");
        }
        // Another transport: at once, then a minute after.
        assert!(retries.due(space, record, 1, now));
        assert!(!retries.due(space, record, 1, now + first - 1));
        assert!(retries.due(space, record, 1, now + first));
        // Forgotten, as at a resume: at once.
        retries.forget(&space);
        assert!(retries.due(space, record, 1, now + first));
        // A record no longer to upload is dropped; another space's stays.
        let other = EventId([3; 32]);
        assert!(retries.due(other, record, 1, now));
        retries.keep(&space, &[]);
        assert!(retries.0.keys().all(|(of, _)| *of == other));
        assert_eq!(retries.0.len(), 1);
    }
}
