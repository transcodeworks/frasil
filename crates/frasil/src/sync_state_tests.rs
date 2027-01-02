//! Where a space stands with its sources, at the engine: against a peer
//! these tests stand in for, on tokio's paused clock, and over a member
//! connection on loopback.

use crate::advanced::{AdapterRegistry, Engine, Platform};
use crate::sync_state::SyncState;
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, Via};
use std::collections::BTreeSet;

async fn engine(key: u8) -> Engine {
    Engine::create(
        Platform::memory(),
        &[key; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .expect("a device")
    .0
}

/// A space Alice makes and grants Bob, which Bob follows and holds whole.
async fn shared(alice: &Engine, bob: &Engine) -> EventId {
    let space = alice.create_space().await.unwrap();
    alice
        .grant_device(
            space,
            bob.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    bob.follow(space).await;
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    space
}

/// Alice writes in `space` after Bob took it: she grants a device of key
/// `key`. Her events that Bob does not hold, in order.
async fn written(alice: &Engine, bob: &Engine, space: EventId, key: u8) -> Vec<Vec<u8>> {
    let other = engine(key).await;
    alice
        .grant_device(
            space,
            other.public_keys().clone(),
            Level::Read,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    let held: BTreeSet<EventId> = bob
        .events(&space)
        .await
        .iter()
        .map(|signed| frasil_events::decode(signed).unwrap().id())
        .collect();
    alice
        .events(&space)
        .await
        .into_iter()
        .filter(|signed| !held.contains(&frasil_events::decode(signed).unwrap().id()))
        .collect()
}

async fn heads(device: &Engine, space: EventId) -> Vec<EventId> {
    device
        .read(&space, |replica| replica.heads())
        .await
        .unwrap()
}

fn state(device: &Engine, space: EventId) -> SyncState {
    device.sync_standing(&space).state
}

#[cfg(feature = "server-socket")]
mod peer {
    use super::{engine, heads, shared, state, written};
    use crate::advanced::Engine;
    use crate::outbox::Acknowledger;
    use crate::peer::PeerHandle;
    use crate::peer::socket::connect_socket;
    use crate::peer_redial_tests::{Peer, until};
    use crate::sync_state::SourceKey;
    use crate::sync_state::SyncState;
    use frasil_events::EventId;
    use frasil_transport::codes::Right;
    use frasil_transport::messages::{EventRefused, Granted, Scope, Sync};
    use frasil_units::messages::{Message, SyncMessage};
    use std::sync::Arc;
    use std::time::Duration;

    const ORIGIN: &str = "https://peer.example";

    /// Every state told since `news` was taken, of `space`.
    fn told(
        news: &mut tokio::sync::broadcast::Receiver<(EventId, SyncState)>,
        space: EventId,
    ) -> Vec<SyncState> {
        let mut states = Vec::new();
        while let Ok((of, state)) = news.try_recv() {
            if of == space {
                states.push(state);
            }
        }
        states
    }

    /// A source is known by its connection and acknowledger.
    fn keys(device: &Engine, space: EventId) -> Vec<SourceKey> {
        device
            .sync_standing(&space)
            .sources
            .into_iter()
            .map(|source| source.key)
            .collect()
    }

    /// Bob connected to `peer` at `origin`, presenting `space`.
    async fn connected(bob: &Engine, peer: &Arc<Peer>, origin: &str, space: EventId) -> PeerHandle {
        connect_socket(bob, origin, peer.open(), vec![space])
            .await
            .unwrap()
    }

    /// The presents of `space` the device sent, on any socket.
    fn presents(peer: &Peer, space: EventId) -> Vec<u64> {
        peer.presents()
            .into_iter()
            .filter(|(of, _)| *of == space)
            .map(|(_, request)| request)
            .collect()
    }

    /// The peer grants, on its newest socket, the first present of `space`
    /// the device sent on it, with `rights`.
    async fn grant(peer: &Peer, space: EventId, rights: &[Right]) {
        grant_after(peer, space, rights, 0).await;
    }

    /// As [`grant`], for the present after the first `before` the device
    /// sent of the space.
    async fn grant_after(peer: &Peer, space: EventId, rights: &[Right], before: usize) {
        until(|| presents(peer, space).len() > before).await;
        let request = presents(peer, space)[before];
        peer.send(Ok(Granted {
            request,
            rights: rights.to_vec(),
            transfer_token: None,
        }
        .encode()));
    }

    /// What a peer that serves a space grants: fetch and live delivery.
    const SERVES: [Right; 2] = [Right::Fetch, Right::Live];

    /// The peer sends a units.md message of `space`.
    fn sync(peer: &Peer, space: EventId, message: Message) {
        peer.send(Ok(Sync {
            scope: Scope::Space(space.0),
            message: SyncMessage { space, message }.encode(),
        }
        .encode()));
    }

    fn list(peer: &Peer, space: EventId, heads: Vec<EventId>) {
        sync(
            peer,
            space,
            Message::Heads {
                heads,
                vector: None,
                streams: Vec::new(),
            },
        );
    }

    async fn becomes(device: &Engine, space: EventId, expected: SyncState) {
        until(|| state(device, space) == expected).await;
    }

    /// A short while on the paused clock: what the driver has to do is done.
    async fn settled() {
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    /// Bob connects with nothing of Alice's latest: not yet, catching up
    /// once the peer grants the space, still while the peer's heads name
    /// what he lacks, then caught up with the peer once its events are
    /// placed. Each change is told once.
    #[tokio::test(start_paused = true)]
    async fn a_peer_source_goes_from_catching_up_to_caught_up() {
        let (alice, bob) = (engine(1).await, engine(2).await);
        let space = shared(&alice, &bob).await;
        let missing = written(&alice, &bob, space, 3).await;
        assert!(!missing.is_empty());
        let mut news = bob.sync_news();
        assert_eq!(state(&bob, space), SyncState::NotYet);

        let peer = Peer::new(false);
        let handle = connected(&bob, &peer, ORIGIN, space).await;
        settled().await;
        assert_eq!(state(&bob, space), SyncState::NotYet, "not granted yet");
        grant(&peer, space, &SERVES).await;
        becomes(&bob, space, SyncState::CatchingUp).await;
        let standing = bob.sync_standing(&space);
        assert_eq!(standing.sources.len(), 1);
        assert!(!standing.sources[0].listed);
        assert_eq!(standing.sources[0].key.by, handle.acknowledger());
        assert_eq!(standing.sources[0].key.link, handle.source_link());

        list(&peer, space, heads(&alice, space).await);
        until(|| bob.sync_standing(&space).sources[0].listed).await;
        assert_eq!(state(&bob, space), SyncState::CatchingUp);
        assert!(!bob.sync_standing(&space).caught_up_with_peer());

        sync(&peer, space, Message::Events { events: missing });
        becomes(&bob, space, SyncState::CaughtUp).await;
        let standing = bob.sync_standing(&space);
        assert!(standing.caught_up_with_peer());
        assert_eq!(standing.caught_up_with, keys(&bob, space));
        assert_eq!(heads(&bob, space).await, heads(&alice, space).await);
        assert_eq!(
            told(&mut news, space),
            vec![SyncState::CatchingUp, SyncState::CaughtUp]
        );
    }

    /// Events that arrive by another route complete a listing, with no
    /// message from the source.
    #[tokio::test(start_paused = true)]
    async fn events_by_another_route_complete_a_listing() {
        let (alice, bob) = (engine(4).await, engine(5).await);
        let space = shared(&alice, &bob).await;
        let missing = written(&alice, &bob, space, 6).await;
        let peer = Peer::new(false);
        let _handle = connected(&bob, &peer, ORIGIN, space).await;
        grant(&peer, space, &SERVES).await;
        list(&peer, space, heads(&alice, space).await);
        until(|| bob.sync_standing(&space).sources.iter().any(|s| s.listed)).await;
        assert_eq!(state(&bob, space), SyncState::CatchingUp);

        bob.ingest(space, missing).await.unwrap();
        assert_eq!(state(&bob, space), SyncState::CaughtUp, "at once");
    }

    /// A head held only pending does not count: it counts once its parent
    /// arrives.
    #[tokio::test(start_paused = true)]
    async fn a_head_held_pending_does_not_count() {
        let (alice, bob) = (engine(7).await, engine(8).await);
        let space = shared(&alice, &bob).await;
        let mut missing = written(&alice, &bob, space, 9).await;
        missing.extend(written(&alice, &bob, space, 10).await);
        let last = missing.pop().unwrap();
        let head = frasil_events::decode(&last).unwrap().id();
        assert_eq!(heads(&alice, space).await, vec![head]);
        let peer = Peer::new(false);
        let _handle = connected(&bob, &peer, ORIGIN, space).await;
        grant(&peer, space, &SERVES).await;
        list(&peer, space, vec![head]);
        sync(&peer, space, Message::Events { events: vec![last] });
        tokio::time::timeout(Duration::from_secs(600), async {
            while bob
                .read(&space, |replica| replica.held_as(head))
                .await
                .unwrap()
                != frasil_units::decisions::HeldAs::Pending
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("held pending");
        settled().await;
        assert_eq!(state(&bob, space), SyncState::CatchingUp, "pending only");

        bob.ingest(space, missing).await.unwrap();
        assert_eq!(state(&bob, space), SyncState::CaughtUp);
    }

    /// Bob caught up with the peer, then its transport is lost: away, with
    /// when and with whom kept. The redial is a new exchange: catching up
    /// once granted again, caught up only once the peer lists again. The
    /// engine's `PeerStatus::caught_up` keeps meaning "at least once".
    #[tokio::test(start_paused = true)]
    async fn a_lost_transport_is_away_until_a_new_exchange() {
        let (alice, bob) = (engine(11).await, engine(12).await);
        let space = shared(&alice, &bob).await;
        let peer = Peer::new(true);
        let handle = connected(&bob, &peer, ORIGIN, space).await;
        grant(&peer, space, &SERVES).await;
        list(&peer, space, heads(&alice, space).await);
        becomes(&bob, space, SyncState::CaughtUp).await;
        let first = bob.sync_standing(&space);
        let mut news = bob.sync_news();
        let before = presents(&peer, space).len();

        peer.dials.send_replace(false);
        peer.cut();
        becomes(&bob, space, SyncState::Away).await;
        let away = bob.sync_standing(&space);
        assert!(away.sources.is_empty());
        assert_eq!(away.caught_up_with, first.caught_up_with);
        assert!(handle.status().caught_up.contains(&space), "at least once");

        peer.dials.send_replace(true);
        until(|| peer.opened() == 2).await;
        grant_after(&peer, space, &SERVES, before).await;
        becomes(&bob, space, SyncState::CatchingUp).await;
        settled().await;
        assert_eq!(state(&bob, space), SyncState::CatchingUp, "no listing yet");
        list(&peer, space, heads(&alice, space).await);
        becomes(&bob, space, SyncState::CaughtUp).await;
        assert_eq!(
            told(&mut news, space),
            vec![SyncState::Away, SyncState::CatchingUp, SyncState::CaughtUp]
        );
    }

    /// Pausing a space's sync with peers drops its peer sources, and what
    /// the peer lists meanwhile is not taken; resuming lists again.
    #[tokio::test(start_paused = true)]
    async fn pausing_drops_peer_sources_until_the_peer_lists_again() {
        let (alice, bob) = (engine(13).await, engine(14).await);
        let space = shared(&alice, &bob).await;
        let peer = Peer::new(false);
        let handle = connected(&bob, &peer, ORIGIN, space).await;
        grant(&peer, space, &SERVES).await;
        list(&peer, space, heads(&alice, space).await);
        becomes(&bob, space, SyncState::CaughtUp).await;

        bob.pause_peer_sync(space);
        assert_eq!(state(&bob, space), SyncState::Away);
        assert!(bob.sync_standing(&space).paused);
        list(&peer, space, heads(&alice, space).await);
        settled().await;
        assert_eq!(state(&bob, space), SyncState::Away, "nothing taken");

        assert!(bob.resume_peer_sync(&space));
        handle.resume(space);
        becomes(&bob, space, SyncState::CatchingUp).await;
        list(&peer, space, heads(&alice, space).await);
        becomes(&bob, space, SyncState::CaughtUp).await;
    }

    /// A space the peer moved, one the device stops following there, and
    /// a connection closed each drop the source.
    #[tokio::test(start_paused = true)]
    async fn a_move_a_forget_and_a_close_drop_the_source() {
        let (alice, bob) = (engine(15).await, engine(16).await);
        let space = shared(&alice, &bob).await;
        let caught_up = async |peer: &Arc<Peer>, origin: &str| {
            let handle = connected(&bob, peer, origin, space).await;
            grant(peer, space, &SERVES).await;
            list(peer, space, heads(&alice, space).await);
            becomes(&bob, space, SyncState::CaughtUp).await;
            handle
        };

        let peer = Peer::new(false);
        let _handle = caught_up(&peer, ORIGIN).await;
        peer.send(Ok(EventRefused {
            space: space.0,
            event: space.0,
            code: "moved".to_owned(),
        }
        .encode()));
        becomes(&bob, space, SyncState::Away).await;

        let peer = Peer::new(false);
        let handle = caught_up(&peer, "https://second.example").await;
        handle.forget(space);
        becomes(&bob, space, SyncState::Away).await;

        let peer = Peer::new(false);
        let handle = caught_up(&peer, "https://third.example").await;
        handle.close();
        becomes(&bob, space, SyncState::Away).await;
    }

    /// A grant without the fetch right, such as catch-up's, makes no
    /// source, and the heads the peer sends under it list nothing.
    #[tokio::test(start_paused = true)]
    async fn a_grant_without_fetch_is_no_source() {
        let (alice, bob) = (engine(17).await, engine(18).await);
        let space = shared(&alice, &bob).await;
        let peer = Peer::new(false);
        let _handle = connected(&bob, &peer, ORIGIN, space).await;
        grant(&peer, space, &[Right::CatchUp]).await;
        list(&peer, space, heads(&alice, space).await);
        settled().await;
        assert_eq!(state(&bob, space), SyncState::NotYet);
        assert!(bob.sync_standing(&space).sources.is_empty());
    }

    /// One source caught up with is enough, and a second that has not
    /// listed yet undoes nothing; a second that lists what the device
    /// lacks holds it catching up, until it holds that too.
    #[tokio::test(start_paused = true)]
    async fn a_second_source_that_lists_more_holds_catching_up() {
        let (alice, bob) = (engine(19).await, engine(20).await);
        let space = shared(&alice, &bob).await;
        let before = heads(&bob, space).await;
        let missing = written(&alice, &bob, space, 21).await;
        let first = Peer::new(false);
        let one = connected(&bob, &first, ORIGIN, space).await;
        grant(&first, space, &SERVES).await;
        list(&first, space, before);
        becomes(&bob, space, SyncState::CaughtUp).await;

        let second = Peer::new(false);
        let two = connected(&bob, &second, "https://second.example", space).await;
        assert_ne!(one.acknowledger(), two.acknowledger());
        grant(&second, space, &SERVES).await;
        until(|| bob.sync_standing(&space).sources.len() == 2).await;
        assert_eq!(state(&bob, space), SyncState::CaughtUp);

        list(&second, space, heads(&alice, space).await);
        becomes(&bob, space, SyncState::CatchingUp).await;
        bob.ingest(space, missing).await.unwrap();
        assert_eq!(state(&bob, space), SyncState::CaughtUp);
        let standing = bob.sync_standing(&space);
        assert!(standing.sources.iter().all(|source| source.caught_up));
        assert_eq!(standing.caught_up_with.len(), 2);
        assert!(
            standing
                .caught_up_with
                .iter()
                .all(|key| matches!(key.by, Acknowledger::Peer(_)))
        );
    }

    /// A source lost before the device was caught up with any leaves the
    /// space not yet, and that change is told.
    #[tokio::test(start_paused = true)]
    async fn a_source_lost_before_any_was_caught_up_with_is_told_as_not_yet() {
        let (alice, bob) = (engine(24).await, engine(25).await);
        let space = shared(&alice, &bob).await;
        let mut news = bob.sync_news();
        let peer = Peer::new(false);
        let _handle = connected(&bob, &peer, ORIGIN, space).await;
        grant(&peer, space, &SERVES).await;
        becomes(&bob, space, SyncState::CatchingUp).await;
        peer.cut();
        becomes(&bob, space, SyncState::NotYet).await;
        assert_eq!(
            told(&mut news, space),
            vec![SyncState::CatchingUp, SyncState::NotYet]
        );
    }

    /// A head the source listed that never arrives keeps the space
    /// catching up, and the source listed and not caught up with.
    #[tokio::test(start_paused = true)]
    async fn a_listed_head_that_never_arrives_keeps_the_space_catching_up() {
        let (alice, bob) = (engine(26).await, engine(27).await);
        let space = shared(&alice, &bob).await;
        let peer = Peer::new(false);
        let _handle = connected(&bob, &peer, ORIGIN, space).await;
        grant(&peer, space, &SERVES).await;
        becomes(&bob, space, SyncState::CatchingUp).await;
        let mut listed = heads(&alice, space).await;
        listed.push(EventId([0xEE; 32]));
        list(&peer, space, listed);
        until(|| bob.sync_standing(&space).sources[0].listed).await;
        sync(
            &peer,
            space,
            Message::Missing {
                ids: vec![EventId([0xEE; 32])],
                carried: Vec::new(),
            },
        );
        settled().await;
        settled().await;
        let standing = bob.sync_standing(&space);
        assert_eq!(standing.state, SyncState::CatchingUp);
        assert!(standing.sources[0].listed && !standing.sources[0].caught_up);
    }

    /// Once the device closed, no change is told, though the sources go.
    #[tokio::test(start_paused = true)]
    async fn nothing_is_told_once_closed() {
        let (alice, bob) = (engine(22).await, engine(23).await);
        let space = shared(&alice, &bob).await;
        let peer = Peer::new(false);
        let handle = connected(&bob, &peer, ORIGIN, space).await;
        grant(&peer, space, &SERVES).await;
        list(&peer, space, heads(&alice, space).await);
        becomes(&bob, space, SyncState::CaughtUp).await;
        let mut news = bob.sync_news();
        let mut changes = bob.sync_changes();
        bob.close_sync();
        assert!(changes.has_changed().unwrap(), "the close wakes every wait");
        assert!(bob.sync_closed());
        changes.mark_unchanged();
        handle.close();
        becomes(&bob, space, SyncState::Away).await;
        assert!(told(&mut news, space).is_empty());
        assert!(!changes.has_changed().unwrap());
    }

    /// The same, through a device's spaces: the status, its waits, its
    /// observer and its event.
    mod client {
        use super::*;
        use crate::peer_redial_tests::device;
        use crate::{Error, Event, Space, SpaceId, SyncSource, SyncStatus};
        use frasil_space::{HistoryMode, Level, Via};
        use std::sync::Mutex;

        const URL: &str = "https://peer.example/";

        /// Every `SyncChanged` the device raises from now on, of `space`.
        fn raised(device: &crate::Device, space: EventId) -> Arc<Mutex<Vec<SyncState>>> {
            let seen = Arc::new(Mutex::new(Vec::new()));
            let mut events = device.events();
            let into = seen.clone();
            tokio::spawn(async move {
                while let Some(event) = events.next().await {
                    if let Event::SyncChanged { space: of, state } = event
                        && of == SpaceId::of(space)
                    {
                        into.lock().unwrap().push(state);
                    }
                }
            });
            seen
        }

        /// A device on `peer`, holding a space Alice (of key `key`) shares
        /// with it, and Alice.
        async fn holding(peer: &Arc<Peer>, key: u8) -> (crate::Device, Engine, Space) {
            let bob = device(peer).await;
            let alice = engine(key).await;
            let space = shared(&alice, bob.engine()).await;
            let handle = bob.space(SpaceId::of(space)).await.unwrap();
            (bob, alice, handle)
        }

        /// Not yet before any source, a timeout for a wait with none;
        /// catching up once the peer grants the space, with the peer named
        /// by its URL; then a wait returns as soon as the device holds what
        /// the peer listed. Each change raises one event, and what the
        /// device has to send stays out of the state.
        #[tokio::test(start_paused = true)]
        async fn a_wait_returns_once_the_device_holds_what_the_peer_listed() {
            let peer = Peer::new(false);
            let (bob, alice, space) = holding(&peer, 30).await;
            let id = space.id().event();
            let missing = written(&alice, bob.engine(), id, 31).await;
            let raised = raised(&bob, id);
            let status = space.sync_status().await;
            assert_eq!(status.state, SyncState::NotYet);
            assert!(status.sources.is_empty());
            assert_eq!(status.caught_up_at, None);
            let waited = space.wait_caught_up(Duration::from_secs(30)).await;
            assert!(matches!(waited, Err(Error::Timeout)), "{waited:?}");

            let link = bob.connect(URL).await.unwrap();
            grant(&peer, id, &SERVES).await;
            becomes(bob.engine(), id, SyncState::CatchingUp).await;
            let status = space.sync_status().await;
            assert_eq!(status.sources.len(), 1);
            assert_eq!(
                status.sources[0].source,
                SyncSource::Peer(link.url().to_owned())
            );
            assert!(!status.sources[0].listed && !status.sources[0].caught_up);

            let (waited, ()) =
                tokio::join!(space.wait_caught_up(Duration::from_secs(600)), async {
                    settled().await;
                    list(&peer, id, heads(&alice, id).await);
                    settled().await;
                    sync(&peer, id, Message::Events { events: missing });
                });
            let status = waited.unwrap();
            assert!(status.is_caught_up());
            assert!(status.sources[0].listed && status.sources[0].caught_up);
            assert_eq!(
                status.caught_up_with,
                [SyncSource::Peer(link.url().to_owned())]
            );
            assert!(status.caught_up_at.is_some());
            assert_eq!(heads(bob.engine(), id).await, heads(&alice, id).await);
            assert_eq!(
                space.is_caught_up().await,
                space.sync_status().await.is_caught_up()
            );
            assert!(space.wait_caught_up_with_peer(Duration::ZERO).await.is_ok());

            assert_eq!(status.pending_changes, 0);

            settled().await;
            assert_eq!(
                *raised.lock().unwrap(),
                [SyncState::CatchingUp, SyncState::CaughtUp]
            );
            bob.close().await.unwrap();
        }

        /// What the device has still to send is no part of the state: a
        /// change of its own, which a peer that takes no store leaves to
        /// send, leaves it caught up.
        #[tokio::test(start_paused = true)]
        async fn changes_to_send_leave_the_state_as_it_is() {
            let peer = Peer::new(false);
            let bob = device(&peer).await;
            let space = bob.create_space().await.unwrap();
            let id = space.id().event();
            let _link = bob.connect(URL).await.unwrap();
            grant(&peer, id, &SERVES).await;
            list(&peer, id, heads(bob.engine(), id).await);
            let status = space
                .wait_caught_up(Duration::from_secs(600))
                .await
                .unwrap();
            let before = status.pending_changes;
            let other = engine(32).await;
            bob.engine()
                .grant_device(
                    id,
                    other.public_keys().clone(),
                    Level::Read,
                    HistoryMode::WithHistory,
                    Via::Code,
                )
                .await
                .unwrap();
            let status = space.sync_status().await;
            assert_eq!(status.pending_changes, before + 1);
            assert_eq!(
                status.pending_changes,
                space.pending_authored_changes().await
            );
            assert_eq!(status.state, SyncState::CaughtUp);
            bob.close().await.unwrap();
        }

        /// A wait ends at once with an error when the device closes, and a
        /// wait on a closed device ends at once.
        #[tokio::test(start_paused = true)]
        async fn a_wait_ends_at_once_when_the_device_closes() {
            let peer = Peer::new(false);
            let (bob, _alice, space) = holding(&peer, 33).await;
            let started = tokio::time::Instant::now();
            let (waited, ()) =
                tokio::join!(space.wait_caught_up(Duration::from_secs(3600)), async {
                    settled().await;
                    bob.close().await.unwrap();
                });
            assert!(matches!(waited, Err(Error::NotAllowed(_))), "{waited:?}");
            assert!(started.elapsed() < Duration::from_secs(60));
            let again = space.wait_caught_up(Duration::from_secs(3600)).await;
            assert!(matches!(again, Err(Error::NotAllowed(_))), "{again:?}");
            assert!(started.elapsed() < Duration::from_secs(60));
        }

        /// A change that falls after a wait read the status, and before it
        /// waits for the next, is not lost: the wait sees it at once.
        #[tokio::test(start_paused = true)]
        async fn no_change_is_lost_between_a_read_and_the_wait() {
            use crate::sync_state::hooks;
            let peer = Peer::new(false);
            let (bob, alice, space) = holding(&peer, 34).await;
            let id = space.id().event();
            let _link = bob.connect(URL).await.unwrap();
            grant(&peer, id, &SERVES).await;
            becomes(bob.engine(), id, SyncState::CatchingUp).await;
            let device = bob.engine().device_id();
            hooks::set(&hooks::HOLD_AFTER_READ, device, true);
            let started = tokio::time::Instant::now();
            let (waited, ()) =
                tokio::join!(space.wait_caught_up(Duration::from_secs(3600)), async {
                    until(|| hooks::has(&hooks::HELD_AFTER_READ, &device)).await;
                    list(&peer, id, heads(&alice, id).await);
                    becomes(bob.engine(), id, SyncState::CaughtUp).await;
                    hooks::set(&hooks::HOLD_AFTER_READ, device, false);
                });
            assert!(waited.unwrap().is_caught_up());
            assert!(started.elapsed() < Duration::from_secs(60), "seen at once");
            bob.close().await.unwrap();
        }

        /// Whom the device was caught up with stays named by its URL once
        /// the connection ended for good.
        #[tokio::test(start_paused = true)]
        async fn a_connection_that_ended_is_still_named() {
            let peer = Peer::new(false);
            let (bob, alice, space) = holding(&peer, 36).await;
            let id = space.id().event();
            let link = bob.connect(URL).await.unwrap();
            let url = link.url().to_owned();
            grant(&peer, id, &SERVES).await;
            list(&peer, id, heads(&alice, id).await);
            becomes(bob.engine(), id, SyncState::CaughtUp).await;
            link.close();
            becomes(bob.engine(), id, SyncState::Away).await;
            settled().await;
            let status = space.sync_status().await;
            assert!(status.sources.is_empty());
            assert_eq!(status.caught_up_with, [SyncSource::Peer(url)]);
            bob.close().await.unwrap();
        }

        /// A holder of the device's events that fell behind more changes
        /// than are kept for it is told where each space stands now: the
        /// one change of a space that it missed among them.
        #[tokio::test(start_paused = true)]
        async fn a_holder_that_fell_behind_is_told_where_each_space_stands() {
            let peer = Peer::new(false);
            let bob = device(&peer).await;
            let first = bob.create_space().await.unwrap().id().event();
            let second = bob.create_space().await.unwrap().id().event();
            let mut events = bob.events();
            let key = SourceKey {
                by: Acknowledger::Peer([7; 32]),
                link: u64::MAX,
            };
            // One change of the first space, then more of the second than
            // a holder is kept.
            bob.engine().source_connected(first, key);
            for _ in 0..200 {
                bob.engine().source_connected(second, key);
                bob.engine().source_gone(second, key);
            }
            bob.engine().source_connected(second, key);
            let mut told = std::collections::BTreeMap::new();
            tokio::time::timeout(Duration::from_secs(600), async {
                while told.len() < 2 {
                    if let Some(Event::SyncChanged { space, state }) = events.next().await {
                        told.insert(space, state);
                    }
                }
            })
            .await
            .expect("both spaces told");
            assert_eq!(told[&SpaceId::of(first)], SyncState::CatchingUp);
            assert_eq!(told[&SpaceId::of(second)], SyncState::CatchingUp);
            bob.close().await.unwrap();
        }

        /// The observed status follows each change.
        #[tokio::test(start_paused = true)]
        async fn observing_follows_the_status() {
            async fn seen(observed: &mut crate::Observed<SyncStatus>, expected: SyncState) {
                tokio::time::timeout(Duration::from_secs(600), async {
                    loop {
                        if observed.ready().await.unwrap().state == expected {
                            return;
                        }
                        observed.changed().await.unwrap();
                    }
                })
                .await
                .expect("observed within ten minutes of the paused clock");
            }
            let peer = Peer::new(false);
            let (bob, alice, space) = holding(&peer, 35).await;
            let id = space.id().event();
            let mut observed = space.observe_sync();
            seen(&mut observed, SyncState::NotYet).await;
            let _link = bob.connect(URL).await.unwrap();
            grant(&peer, id, &SERVES).await;
            seen(&mut observed, SyncState::CatchingUp).await;
            list(&peer, id, heads(&alice, id).await);
            seen(&mut observed, SyncState::CaughtUp).await;
            assert_eq!(*observed.ready().await.unwrap(), space.sync_status().await);
            space.pause_sync();
            seen(&mut observed, SyncState::Away).await;
            assert!(observed.ready().await.unwrap().paused);
            bob.close().await.unwrap();
        }
    }
}

#[cfg(feature = "iroh")]
mod member {
    use super::{engine, heads, shared, state, written};
    use crate::advanced::Engine;
    use crate::advanced::member::run_member;
    use crate::outbox::Acknowledger;
    use crate::sync_state::SyncState;
    use frasil_events::EventId;
    use frasil_iroh::{Alpn, Config, Endpoint};
    use std::time::Duration;

    /// Alice's and Bob's sides of a member connection Alice dials to
    /// attach `spaces`, and the endpoints.
    async fn connect(
        (alice, alice_key): (&Engine, u8),
        (bob, bob_key): (&Engine, u8),
        spaces: Vec<EventId>,
    ) -> (
        tokio::task::JoinHandle<crate::Result<()>>,
        tokio::task::JoinHandle<crate::Result<()>>,
        [Endpoint; 2],
    ) {
        let bob_endpoint = Endpoint::bind(Config::new([bob_key; 32], &[Alpn::Member]).loopback())
            .await
            .unwrap();
        let alice_endpoint =
            Endpoint::bind(Config::new([alice_key; 32], &[Alpn::Member]).loopback())
                .await
                .unwrap();
        let (key, addresses) = (bob_endpoint.key(), bob_endpoint.local_addresses());
        let (accepted, dialed) = tokio::join!(
            bob_endpoint.accept(),
            alice_endpoint.connect(&key, &addresses, &[], Alpn::Member)
        );
        let bobs = tokio::spawn(run_member(
            bob.clone(),
            accepted.unwrap().unwrap(),
            Vec::new(),
        ));
        let alices = tokio::spawn(run_member(alice.clone(), dialed.unwrap(), spaces));
        (alices, bobs, [alice_endpoint, bob_endpoint])
    }

    async fn until(what: &str, done: impl Fn() -> bool) {
        let waited = tokio::time::timeout(Duration::from_secs(20), async {
            while !done() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(waited.is_ok(), "not within 20 seconds: {what}");
    }

    /// With no always-on peer, Bob is caught up with the member he
    /// reaches, once he holds what Alice listed; the connection's end
    /// leaves him away, with Alice named.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_member_is_a_source_once_both_sides_admitted() {
        let (alice, bob) = (engine(231).await, engine(232).await);
        let space = shared(&alice, &bob).await;
        let _ = written(&alice, &bob, space, 233).await;
        assert_eq!(state(&bob, space), SyncState::NotYet);
        let (alices, bobs, _endpoints) = connect((&alice, 231), (&bob, 232), vec![space]).await;
        until("Bob caught up with Alice", || {
            state(&bob, space) == SyncState::CaughtUp
        })
        .await;
        assert_eq!(heads(&bob, space).await, heads(&alice, space).await);
        let standing = bob.sync_standing(&space);
        let alice_member = Acknowledger::Member(alice.device_id().0);
        assert_eq!(standing.sources.len(), 1);
        assert_eq!(standing.sources[0].key.by, alice_member);
        assert!(!standing.caught_up_with_peer());
        assert_eq!(
            state(&alice, space),
            SyncState::CaughtUp,
            "Alice with Bob too"
        );

        alices.abort();
        bobs.abort();
        let _ = alices.await;
        let _ = bobs.await;
        until("Bob away", || state(&bob, space) == SyncState::Away).await;
        let away = bob.sync_standing(&space);
        assert!(away.sources.is_empty());
        assert_eq!(away.caught_up_with.len(), 1);
        assert_eq!(away.caught_up_with[0].by, alice_member);
    }
}
