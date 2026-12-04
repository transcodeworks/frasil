//! The device's collecting connections: where it collects its own device
//! mailbox (transport.md, "Collecting a device mailbox").
//!
//! A collection shows the peer the device's Ed25519 key, `kc` and device
//! ID, so it never rides the connection that presents the device's
//! spaces: the peer would link the device, a reader's included, to those
//! spaces (transport.md, 3.12 What a peer learns of a device; overview.md,
//! 4.1). It goes on a connection of the device's own that presents
//! nothing ([`Bare`]), opened as an administration connection is: a fresh
//! transport, no TLS session resumed, no cookie.
//!
//! One such connection per peer, by URL, carries every collection there:
//! the upkeep's, a new device's and a batch admission's. It is opened when
//! a collection first needs it, kept between collections, opened again
//! when it ends (at once the first time, then after a random wait that
//! doubles from `reconnect_wait` to `reconnect_wait_cap` while opening
//! fails), and closed with the device, or once the device holds no open
//! connection to that peer. Opening it has the deadline of any
//! connection of the device's own ([`super::deposits::OPEN_DEADLINE`]), a
//! failure like any other. It carries collections alone: no `Present`, no
//! deposit, which names its recipient and goes on a connection of its own
//! ([`Device::deposit`]), and no draw of deposit tokens. A peer still sees
//! its source address and timing beside the space connection's, which
//! transport.md does not hide (section 4, "Credentials at a peer").
//!
//! **A decline's peers** (admission.md, 3.10 Welcomes, "A declined
//! welcome"), those a pending decline names where the device holds no
//! connection, are collected after the connected peers and off the
//! upkeep: the upkeep starts the collections that are due and does not
//! wait for them ([`Device::collect_at_declines`]). At most
//! [`DECLINE_COLLECTIONS`] run at once, each under a deadline of
//! [`DECLINE_DEADLINE`] from the start of its opening to the peer's
//! answer, and each closes its connection once it ends. A peer is
//! collected again [`DECLINE_EVERY`] seconds after a collection it
//! answered; after one that failed, was refused or met the deadline, after
//! a wait drawn from half to all of a bound that starts at a minute and
//! doubles after each further such collection, to at most an hour
//! ([`decline_wait`]).

use super::Device;
use crate::error::{Error, Result};
use crate::peer::{Bare, MailboxAnswer};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

/// How many collections at a decline's peers run at once, each on a
/// connection of its own.
pub(crate) const DECLINE_COLLECTIONS: usize = 8;

/// The deadline of one collection at a decline's peer, from the start of
/// its opening to the peer's answer.
pub(crate) const DECLINE_DEADLINE: Duration = Duration::from_secs(30);

/// How long, in seconds of the device's timeline, a decline's peer that
/// answered a collection waits before the next.
pub(crate) const DECLINE_EVERY: u64 = 60;

/// The wait, in seconds, before a decline's peer is collected again after
/// `misses` collections in a row that failed, were refused or met the
/// deadline: drawn from 8 random bytes, from half to all of the bound that
/// starts at a minute and doubles after each further one, to at most an
/// hour (the bound of a deposit's wait, [`super::deposits::retry_bound`]).
pub(crate) fn decline_wait(misses: u32, random: [u8; 8]) -> u64 {
    let bound = super::deposits::retry_bound(u64::from(misses));
    let half = bound / 2;
    half + super::deposits::wait_with(bound - half, random)
}

/// The first bound of the random wait before a collecting connection that
/// failed to open is opened again, in seconds: `reconnect_wait`.
fn first_wait() -> u64 {
    frasil_base::time::Timer::ReconnectWait
        .spec()
        .default
        .unwrap_or(5)
}

/// The last bound: `reconnect_wait_cap`.
fn wait_cap() -> u64 {
    frasil_base::time::Timer::ReconnectWaitCap
        .spec()
        .default
        .unwrap_or(60)
}

/// The bound of the wait after `failures` openings in a row that failed:
/// `reconnect_wait`, doubled after each further one, to at most
/// `reconnect_wait_cap`.
pub(crate) fn open_bound(failures: u32) -> u64 {
    let doublings = failures.saturating_sub(1).min(16);
    first_wait().saturating_mul(1 << doublings).min(wait_cap())
}

/// One peer's collecting connection.
#[derive(Default)]
struct Collecting {
    /// The connection, while it runs.
    bare: Option<Bare>,
    /// How many openings in a row failed.
    failures: u32,
    /// The device's timeline reading, in seconds, before which no opening
    /// is attempted after one failed.
    not_before: u64,
    /// How many connections were opened, for [`Device::collecting_opened`].
    opened: u64,
    /// The last item collected there, at a peer the device collects at
    /// with no connection of its own to it, as for a pending decline: a
    /// connected peer keeps its own.
    cursor: Option<[u8; 16]>,
    /// The device's timeline reading, in seconds, before which no
    /// collection at this peer starts as a decline's peer.
    due: u64,
    /// How many collections in a row at this peer, as a decline's, failed,
    /// were refused or met the deadline.
    misses: u32,
}

/// Every peer's collecting connection, by the peer's URL.
#[derive(Default)]
pub(super) struct Collectors {
    by_peer: Mutex<BTreeMap<String, Arc<tokio::sync::Mutex<Collecting>>>>,
    /// How many collections at a decline's peers run now.
    declined: AtomicUsize,
}

impl Collectors {
    /// The peer's collecting connection, made when first named.
    fn of(&self, url: &str) -> Arc<tokio::sync::Mutex<Collecting>> {
        self.by_peer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(key(url))
            .or_default()
            .clone()
    }

    /// Closes the collecting connections of every peer not in `keep`, by
    /// URL. One busy collecting closes once its collection ends.
    pub(super) fn keep_only(&self, keep: &[String]) {
        let keep: Vec<String> = keep.iter().map(|url| key(url)).collect();
        self.by_peer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|url, _| keep.contains(url));
    }

    /// Counts one more collection at a decline's peer as running, unless
    /// [`DECLINE_COLLECTIONS`] run already: whether it was counted.
    fn start_declined(&self) -> bool {
        self.declined
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |running| {
                (running < DECLINE_COLLECTIONS).then_some(running + 1)
            })
            .is_ok()
    }

    /// Counts a collection at a decline's peer off once it ended.
    fn end_declined(&self) {
        self.declined.fetch_sub(1, Ordering::SeqCst);
    }

    /// Closes every collecting connection, with the device.
    pub(super) fn close_all(&self) {
        let all = std::mem::take(&mut *self.by_peer.lock().unwrap_or_else(PoisonError::into_inner));
        for collecting in all.into_values() {
            if let Ok(mut collecting) = collecting.try_lock() {
                collecting.bare = None;
            }
        }
    }
}

/// A peer's URL as the collecting connections are kept by.
fn key(url: &str) -> String {
    url.trim_end_matches('/').to_owned()
}

impl Device {
    /// Collects this device's own device mailbox at the peer at `url`
    /// after the item `after`, on the peer's collecting connection: the
    /// items, or the peer's reason code.
    ///
    /// # Errors
    ///
    /// [`Error::NotAllowed`] once the device is closed;
    /// [`Error::Connection`] when no collecting connection opens, or
    /// while one waits to open again after a failure; as [`Bare::ask`].
    pub(crate) async fn collect_own(
        &self,
        url: &str,
        after: Option<[u8; 16]>,
    ) -> Result<Vec<([u8; 16], Vec<u8>)>> {
        match self.collect_own_answer(url, after).await? {
            Ok(items) => Ok(items),
            Err(code) => Err(Error::Connection(code)),
        }
    }

    async fn collect_own_answer(
        &self,
        url: &str,
        after: Option<[u8; 16]>,
    ) -> Result<MailboxAnswer> {
        let slot = self.inner.collecting.of(url);
        let mut collecting = slot.lock().await;
        self.collect_on(url, &mut collecting, after).await
    }

    /// Collects on the peer's collecting connection, opened if it is not
    /// open, and once more on a fresh one when the kept one fails.
    async fn collect_on(
        &self,
        url: &str,
        collecting: &mut Collecting,
        after: Option<[u8; 16]>,
    ) -> Result<MailboxAnswer> {
        // A connection that ended is dropped: the next one is fresh.
        if collecting.bare.as_ref().is_some_and(|bare| !bare.is_open()) {
            collecting.bare = None;
        }
        let reused = collecting.bare.is_some();
        for _ in 0..2 {
            if collecting.bare.is_none() {
                self.open_collecting(url, collecting).await?;
            }
            let Some(bare) = collecting.bare.as_mut() else {
                return Err(Error::Connection("no collecting connection".into()));
            };
            match bare.collect_own(self.engine(), after).await {
                Ok(answer) => return Ok(answer),
                // A kept connection that the peer closed meanwhile, or that
                // was lost: once more, on a fresh one.
                Err(_) if reused => collecting.bare = None,
                Err(error) => {
                    collecting.bare = None;
                    return Err(error);
                }
            }
        }
        Err(Error::Connection("the collecting connection ended".into()))
    }

    /// Opens the peer's collecting connection, unless a failed opening's
    /// wait has not passed.
    async fn open_collecting(&self, url: &str, collecting: &mut Collecting) -> Result<()> {
        if self.is_closed() {
            return Err(Error::NotAllowed("the device is closed"));
        }
        let now = self.engine().reading().await?.timeline;
        if now < collecting.not_before {
            return Err(Error::Connection(
                "the collecting connection waits to open again".into(),
            ));
        }
        match self.bare(url).await {
            Ok(bare) => {
                collecting.bare = Some(bare);
                collecting.failures = 0;
                collecting.not_before = 0;
                collecting.opened += 1;
                Ok(())
            }
            Err(error) => {
                collecting.failures = collecting.failures.saturating_add(1);
                let random = self.engine().platform().nonce::<8>()?;
                let wait = super::deposits::wait_with(open_bound(collecting.failures), random);
                collecting.not_before = now.saturating_add(wait);
                Err(error)
            }
        }
    }

    /// Starts a collection, off the caller, at each of `urls`, the peers
    /// pending declines name where the device holds no connection, in
    /// their order, that is due and not being collected, while fewer than
    /// [`DECLINE_COLLECTIONS`] run (admission.md, 3.10 Welcomes, "A
    /// declined welcome"). Waits for none of them.
    pub(super) async fn collect_at_declines(&self, urls: &[String]) {
        let Ok(now) = self.engine().reading().await else {
            return;
        };
        for url in urls {
            let slot = self.inner.collecting.of(url);
            // One being collected now is left to end.
            let Ok(collecting) = slot.try_lock_owned() else {
                continue;
            };
            if now.timeline < collecting.due {
                continue;
            }
            if !self.inner.collecting.start_declined() {
                return;
            }
            let device = self.clone();
            let url = url.clone();
            self.spawn(Box::pin(async move {
                device.collect_declined(&url, collecting).await;
                device.inner.collecting.end_declined();
            }));
        }
    }

    /// One collection at a decline's peer, under [`DECLINE_DEADLINE`]: its
    /// items taken, its connection closed, and the peer's next collection
    /// set ([`DECLINE_EVERY`] after one it answered, [`decline_wait`]
    /// after any other). An item whose taking failed in the store is not
    /// passed: it is collected again.
    async fn collect_declined(
        &self,
        url: &str,
        mut collecting: tokio::sync::OwnedMutexGuard<Collecting>,
    ) {
        let after = collecting.cursor;
        let answer = {
            let collect = self.collect_on(url, &mut collecting, after);
            let deadline = self.sleep(DECLINE_DEADLINE);
            tokio::select! {
                answer = collect => answer.ok(),
                () = deadline => None,
            }
        };
        // A decline's peer keeps no connection between collections.
        collecting.bare = None;
        let answered = match answer {
            Some(Ok(items)) => {
                for (id, item) in items {
                    // An acknowledgement, or any other item, is taken as at
                    // a connected peer; a welcome found here is collected
                    // again only at a peer the device connects to.
                    if let Err(Error::Store(_)) = self.engine().take_device_item(&item).await {
                        break;
                    }
                    collecting.cursor = Some(id);
                }
                true
            }
            _ => false,
        };
        let Ok(now) = self.engine().reading().await else {
            return;
        };
        if answered {
            collecting.misses = 0;
            collecting.due = now.timeline.saturating_add(DECLINE_EVERY);
        } else {
            collecting.misses = collecting.misses.saturating_add(1);
            let random = self.engine().platform().nonce::<8>().unwrap_or([0; 8]);
            collecting.due = now
                .timeline
                .saturating_add(decline_wait(collecting.misses, random));
        }
    }

    /// How many collections at a decline's peers run now, for tests.
    #[doc(hidden)]
    pub fn declined_collections(&self) -> usize {
        self.inner.collecting.declined.load(Ordering::SeqCst)
    }

    /// How many collecting connections the device has opened to the peer
    /// at `url`, for tests that a collecting connection is kept and opened
    /// again.
    #[doc(hidden)]
    pub async fn collecting_opened(&self, url: &str) -> u64 {
        self.inner.collecting.of(url).lock().await.opened
    }

    /// Runs what the device's upkeep runs for its own device mailbox at
    /// once: a collection at each connected peer, then the start of those
    /// due at a decline's peers, which it does not wait for. For tests.
    #[doc(hidden)]
    pub async fn mailbox_upkeep(&self) {
        super::collect_mailboxes(self).await;
    }
}

#[cfg(test)]
mod tests {
    use super::{decline_wait, open_bound};

    /// The wait before a decline's peer is collected again after a
    /// collection that failed: from half to all of a bound that starts at
    /// a minute and doubles to an hour (admission.md, 3.10 Welcomes, "A
    /// declined welcome").
    #[test]
    fn a_declines_peer_waits_from_a_minute_to_an_hour() {
        let least: Vec<u64> = (1..=8).map(|n| decline_wait(n, [0; 8])).collect();
        assert_eq!(least, [30, 60, 120, 240, 480, 960, 1800, 1800]);
        for n in 1..=8 {
            assert!(
                decline_wait(n, [0xff; 8]) <= super::super::deposits::retry_bound(u64::from(n))
            );
        }
        assert_eq!(decline_wait(u32::MAX, [0; 8]), 1800);
        assert!(decline_wait(u32::MAX, [0xff; 8]) <= 3_600);
    }

    /// The wait before a collecting connection opens again: from
    /// `reconnect_wait`, doubled after each failure, to
    /// `reconnect_wait_cap` (transport.md, "Reconnecting elsewhere").
    #[test]
    fn the_wait_to_open_again_doubles_to_its_cap() {
        let bounds: Vec<u64> = (1..=6).map(open_bound).collect();
        assert_eq!(bounds, [5, 10, 20, 40, 60, 60]);
        assert_eq!(open_bound(u32::MAX), 60);
    }
}

/// Collecting at a decline's peers (admission.md, 3.10 Welcomes, "A
/// declined welcome"): off the upkeep, at most [`DECLINE_COLLECTIONS`] at
/// once, under a deadline, each closed once it ends, and a peer that
/// failed waits before it is collected again. The device's tasks run its
/// timers twenty times faster, so that the deadlines pass in a test; its
/// timeline is a [`ManualClock`](crate::advanced::ManualClock).
#[cfg(test)]
mod decline_tests {
    use super::DECLINE_COLLECTIONS;
    #[cfg(feature = "server-socket")]
    use super::DECLINE_EVERY;
    use crate::advanced::{AdapterRegistry, Engine, ManualClock, Platform};
    use crate::client::{Device, Options};
    use crate::holding_tests::granted;
    use crate::tasks::Tasks;
    use crate::{Level, WelcomePolicy};
    use frasil_events::EventId;
    use frasil_store::BoxFuture;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    /// The wall clock the devices start at: 2026-10-21.
    const NOW: u64 = 1_792_540_800;

    /// Tokio's tasks, with every timer twenty times faster.
    struct Fast;

    impl Tasks for Fast {
        fn spawn(&self, task: BoxFuture<'static, ()>) {
            drop(tokio::spawn(task));
        }

        fn sleep(&self, duration: Duration) -> BoxFuture<'static, ()> {
            Box::pin(tokio::time::sleep(duration / 20))
        }
    }

    /// The connections a connector has open, the most it had at once, and
    /// how many it opened.
    #[derive(Default)]
    struct Counts {
        open: AtomicUsize,
        most: AtomicUsize,
        opened: AtomicUsize,
    }

    impl Counts {
        fn opening(self: &Arc<Self>) -> Open {
            let now = self.open.fetch_add(1, Ordering::SeqCst) + 1;
            self.most.fetch_max(now, Ordering::SeqCst);
            self.opened.fetch_add(1, Ordering::SeqCst);
            Open(self.clone())
        }

        fn open(&self) -> usize {
            self.open.load(Ordering::SeqCst)
        }

        fn opened(&self) -> usize {
            self.opened.load(Ordering::SeqCst)
        }
    }

    /// One connection open, counted off when it goes.
    struct Open(Arc<Counts>);

    impl Drop for Open {
        fn drop(&mut self) {
            self.0.open.fetch_sub(1, Ordering::SeqCst);
        }
    }

    /// A connector whose connections of the device's own never open: the
    /// peer takes the transport and never answers it.
    struct Stalling(Arc<Counts>);

    impl crate::advanced::Connect for Stalling {
        fn connect(
            &self,
            _: Engine,
            _: String,
            _: Vec<EventId>,
        ) -> BoxFuture<'static, crate::Result<crate::peer::PeerHandle>> {
            Box::pin(std::future::pending())
        }

        fn bare(
            &self,
            _: Engine,
            _: String,
        ) -> BoxFuture<'static, crate::Result<crate::peer::Bare>> {
            let open = self.0.opening();
            Box::pin(async move {
                let _open = open;
                std::future::pending().await
            })
        }
    }

    /// `count` peers a decline names, from the `first`.
    fn peers(first: usize, count: usize) -> Vec<String> {
        (first..first + count)
            .map(|n| format!("https://peer-{n}.example"))
            .collect()
    }

    /// A device that declined a held space for each of `declines`, each
    /// naming its peers, opened with `connect`, on the timeline of
    /// `clock`. The declines' deposits are dropped: what the device opens
    /// to their peers is for collecting alone.
    async fn declined(
        clock: &Arc<ManualClock>,
        declines: &[Vec<String>],
        connect: Arc<dyn crate::advanced::Connect>,
    ) -> Device {
        let platform = || Platform::memory().with_clock(clock.clone());
        let registry = AdapterRegistry::with_builtins;
        let alice = Engine::create(platform(), &[61; 32], registry())
            .await
            .unwrap()
            .0;
        let bob = Engine::create(platform(), &[62; 32], registry())
            .await
            .unwrap()
            .0;
        bob.set_welcome_policy(WelcomePolicy::HoldUnrequested);
        for peers in declines {
            let (space, welcome, taken) = granted(&alice, &bob, Level::Read).await;
            let _ = bob.settle_received(&welcome, &taken, Ok(())).await;
            let kept = bob.decline_held(space, peers).await.unwrap();
            for (id, _) in kept.kept {
                assert!(bob.forget_deposit(&id).await.unwrap());
            }
        }
        Device::from_engine(
            bob,
            Options::new()
                .never_restored()
                .connect_with(connect)
                .tasks(Arc::new(Fast)),
        )
        .unwrap()
    }

    /// Waits, within ten seconds, until `done` holds.
    async fn until(mut done: impl FnMut() -> bool) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while !done() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("in time");
    }

    /// Twelve peers that two declines name, which take the transport and
    /// never answer, delay no upkeep round: the round returns at once, at
    /// most 8 collections run, each ends at its deadline with its
    /// connection closed, the other four follow, and none is opened again
    /// until its wait has passed.
    #[tokio::test]
    async fn peers_that_never_answer_delay_no_round() {
        let clock = Arc::new(ManualClock::new(0, Some(NOW)));
        let counts = Arc::new(Counts::default());
        let device = declined(
            &clock,
            &[peers(0, 8), peers(8, 4)],
            Arc::new(Stalling(counts.clone())),
        )
        .await;

        tokio::time::timeout(Duration::from_secs(1), device.mailbox_upkeep())
            .await
            .expect("a round waits for no decline's peer");
        until(|| counts.opened() >= DECLINE_COLLECTIONS).await;
        until(|| counts.opened() == 12 && counts.open() == 0).await;
        assert!(counts.most.load(Ordering::SeqCst) <= DECLINE_COLLECTIONS);
        assert_eq!(device.declined_collections(), 0);

        // Each waits at least half a minute: none opens within it.
        clock.advance(29);
        for _ in 0..3 {
            device.mailbox_upkeep().await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(counts.opened(), 12);

        // Past an hour, each is due again, still at most 8 at once.
        clock.advance(3_600);
        device.mailbox_upkeep().await;
        until(|| counts.opened() == 24 && counts.open() == 0).await;
        assert!(counts.most.load(Ordering::SeqCst) <= DECLINE_COLLECTIONS);
        device.close().await.unwrap();
    }

    /// What a peer this test stands in for answers a collection.
    #[cfg(feature = "server-socket")]
    #[derive(Clone, Copy)]
    enum Mode {
        /// `Refused`, `rate_limited`.
        Refuse,
        /// Nothing.
        Silent,
        /// An empty mailbox.
        Empty,
    }

    /// A connector whose connections of the device's own reach a peer
    /// that answers the handshake, then each collection as its mode says.
    #[cfg(feature = "server-socket")]
    struct Answering {
        counts: Arc<Counts>,
        mode: Mode,
    }

    #[cfg(feature = "server-socket")]
    impl crate::advanced::Connect for Answering {
        fn connect(
            &self,
            _: Engine,
            _: String,
            _: Vec<EventId>,
        ) -> BoxFuture<'static, crate::Result<crate::peer::PeerHandle>> {
            Box::pin(std::future::pending())
        }

        fn bare(
            &self,
            engine: Engine,
            url: String,
        ) -> BoxFuture<'static, crate::Result<crate::peer::Bare>> {
            let socket = Arc::new(Peer::open(self.counts.opening(), self.mode));
            Box::pin(async move { crate::peer::socket::bare_socket(&engine, &url, socket).await })
        }
    }

    /// The peer's end of one socket.
    #[cfg(feature = "server-socket")]
    struct Peer {
        mode: Mode,
        open: std::sync::Mutex<Option<Open>>,
        to_device: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
        from_peer: tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>>,
    }

    #[cfg(feature = "server-socket")]
    impl Peer {
        fn open(open: Open, mode: Mode) -> Self {
            use frasil_transport::codes::Service;
            use frasil_transport::peer::{Limits, PeerHello};
            let (to_device, from_peer) = tokio::sync::mpsc::unbounded_channel();
            let _ = to_device.send(PeerHello::encode(
                &[9; 32],
                &[Service::Relay, Service::Store, Service::Mailbox],
                &Limits::PROTOCOL,
            ));
            Self {
                mode,
                open: std::sync::Mutex::new(Some(open)),
                to_device,
                from_peer: tokio::sync::Mutex::new(from_peer),
            }
        }
    }

    /// The request of a `MailboxGet`, if `message` is one.
    #[cfg(feature = "server-socket")]
    fn collection(message: &[u8]) -> Option<u64> {
        let value = frasil_base::cbor::decode(message).ok()?;
        let map = value.as_map().ok()?;
        let kind = map.get(&0)?.as_unsigned().ok()?;
        (kind == frasil_transport::frame::MessageType::MailboxGet.code())
            .then(|| map.get(&1)?.as_unsigned().ok())
            .flatten()
    }

    #[cfg(feature = "server-socket")]
    impl crate::peer::socket::ServerSocket for Peer {
        fn send<'a>(&'a self, message: &'a [u8]) -> BoxFuture<'a, Result<(), String>> {
            if let Some(request) = collection(message) {
                let answer = match self.mode {
                    Mode::Refuse => Some(
                        frasil_transport::messages::Refused {
                            request,
                            code: "rate_limited".into(),
                        }
                        .encode(),
                    ),
                    Mode::Silent => None,
                    Mode::Empty => Some(
                        frasil_transport::mailbox::MailboxItems {
                            request,
                            items: Vec::new(),
                        }
                        .encode(),
                    ),
                };
                if let Some(answer) = answer {
                    let _ = self.to_device.send(answer);
                }
            }
            Box::pin(async { Ok(()) })
        }

        fn receive(&self) -> BoxFuture<'_, Result<Vec<u8>, String>> {
            Box::pin(async {
                self.from_peer
                    .lock()
                    .await
                    .recv()
                    .await
                    .ok_or_else(|| "closed".to_owned())
            })
        }

        fn close(&self) {
            self.open
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
        }

        fn request<'a>(
            &'a self,
            _: &'a str,
            _: &'a str,
            _: &'a str,
            _: Option<&'a [u8]>,
            _: &'a crate::peer::socket::Cancel,
        ) -> BoxFuture<'a, Result<(u16, Vec<u8>), String>> {
            Box::pin(async { Err("no HTTP here".to_owned()) })
        }

        fn spawn(&self, task: BoxFuture<'static, ()>) {
            drop(tokio::spawn(task));
        }

        fn sleep(&self, duration: Duration) -> BoxFuture<'static, ()> {
            Box::pin(tokio::time::sleep(duration / 20))
        }
    }

    /// A peer that answers the handshake and then refuses the collection,
    /// or never answers it, waits at least half a minute before it is
    /// collected again; its connection is closed once each collection
    /// ends.
    #[cfg(feature = "server-socket")]
    #[tokio::test]
    async fn a_refused_or_unanswered_collection_waits() {
        for mode in [Mode::Refuse, Mode::Silent] {
            let clock = Arc::new(ManualClock::new(0, Some(NOW)));
            let counts = Arc::new(Counts::default());
            let connect = Arc::new(Answering {
                counts: counts.clone(),
                mode,
            });
            let device = declined(&clock, &[peers(0, 1)], connect).await;
            device.mailbox_upkeep().await;
            until(|| counts.opened() == 1 && counts.open() == 0).await;
            until(|| device.declined_collections() == 0).await;
            clock.advance(29);
            device.mailbox_upkeep().await;
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert_eq!(counts.opened(), 1, "it waits");
            clock.advance(3_600);
            device.mailbox_upkeep().await;
            until(|| counts.opened() == 2 && counts.open() == 0).await;
            device.close().await.unwrap();
        }
    }

    /// A peer that answers a collection is collected again
    /// [`DECLINE_EVERY`] seconds later, on a fresh connection, and keeps
    /// none open between.
    #[cfg(feature = "server-socket")]
    #[tokio::test]
    async fn an_answered_collection_comes_again_a_minute_later() {
        let clock = Arc::new(ManualClock::new(0, Some(NOW)));
        let counts = Arc::new(Counts::default());
        let connect = Arc::new(Answering {
            counts: counts.clone(),
            mode: Mode::Empty,
        });
        let device = declined(&clock, &[peers(0, 1)], connect).await;
        device.mailbox_upkeep().await;
        until(|| counts.opened() == 1 && counts.open() == 0).await;
        until(|| device.declined_collections() == 0).await;
        clock.advance(DECLINE_EVERY - 1);
        device.mailbox_upkeep().await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(counts.opened(), 1);
        clock.advance(1);
        device.mailbox_upkeep().await;
        until(|| counts.opened() == 2 && counts.open() == 0).await;
        device.close().await.unwrap();
    }
}
