//! A close of a member connection with `done` reads what the other end
//! still hands over, waits for it to acknowledge what this side sent on the
//! control stream, and takes at most [`CLOSE_WAIT`] (transport.md, 3.16
//! The iroh binding).

use crate::advanced::member::{Further, run_member, run_member_with};
use crate::advanced::{AdapterRegistry, Engine, Platform};
use crate::member::{CLOSE_WAIT, hooks};
use frasil_events::EventId;
use frasil_iroh::{Alpn, Config, Endpoint};
use frasil_space::{HistoryMode, Level, Via};
use std::time::{Duration, Instant};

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

/// Alice and Bob attach a space; then Bob's runtime stops, his endpoint
/// with it, so that nothing Alice sends is acknowledged, as with a device
/// that vanished or withholds its acknowledgements. Alice forgets the
/// space, detaches its attach, and closes with `done`: her side of the
/// connection ends once [`CLOSE_WAIT`] passed, not at the idle timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_close_the_other_end_never_acknowledges_ends_within_its_bound() {
    let alice = engine(101).await;
    let bob = engine(102).await;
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

    // Bob's endpoint and his side of the connection run on a runtime of
    // their own, which then sleeps: it reads and acknowledges nothing.
    let stopped = CLOSE_WAIT + Duration::from_secs(5);
    let (listening, at) = std::sync::mpsc::channel();
    let (stop, stopping) = tokio::sync::oneshot::channel::<()>();
    let listener = bob.clone();
    let bobs = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let endpoint = Endpoint::bind(Config::new([102; 32], &[Alpn::Member]).loopback())
                .await
                .unwrap();
            listening
                .send((endpoint.key(), endpoint.local_addresses()))
                .unwrap();
            let connection = endpoint.accept().await.unwrap().unwrap();
            let _serving = tokio::spawn(run_member(listener, connection, Vec::new()));
            let _ = stopping.await;
            std::thread::sleep(stopped);
        });
    });
    let (key, addresses) = tokio::task::spawn_blocking(move || at.recv().unwrap())
        .await
        .unwrap();
    let endpoint = Endpoint::bind(Config::new([101; 32], &[Alpn::Member]).loopback())
        .await
        .unwrap();
    let connection = endpoint
        .connect(&key, &addresses, &[], Alpn::Member)
        .await
        .unwrap();
    let mut alices = tokio::spawn(run_member(alice.clone(), connection, vec![space]));
    tokio::time::timeout(Duration::from_secs(20), async {
        while alice.attaches_with(&space, &bob.device_id()) == 0
            || bob.attaches_with(&space, &alice.device_id()) == 0
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the space attached on both sides");
    stop.send(()).unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;

    let started = Instant::now();
    alice.forget_space(&space).await.unwrap();
    let ended = tokio::time::timeout(CLOSE_WAIT + Duration::from_secs(3), &mut alices).await;
    let took = started.elapsed();
    assert!(ended.is_ok(), "Alice's side still runs after {took:?}");
    // It did wait: Bob acknowledged nothing.
    assert!(took >= CLOSE_WAIT, "{took:?}");
    tokio::task::spawn_blocking(move || bobs.join().unwrap())
        .await
        .unwrap();
}

/// One side of a member connection, as it runs.
type Side = tokio::task::JoinHandle<crate::Result<()>>;

/// Alice and Bob, with a space Bob is a member of, and their sides of a
/// member connection Alice dialed, once the space is attached on both. The
/// endpoints go last, so that each side's close reaches the other.
async fn attached(keys: (u8, u8)) -> (Engine, Engine, EventId, Side, Side, [Endpoint; 2]) {
    let alice = engine(keys.0).await;
    let space = alice.create_space().await.unwrap();
    attached_in(alice, space, keys).await
}

/// As [`attached`], with a space Alice made.
async fn attached_in(
    alice: Engine,
    space: EventId,
    keys: (u8, u8),
) -> (Engine, Engine, EventId, Side, Side, [Endpoint; 2]) {
    attached_with(alice, space, keys, None).await
}

/// As [`attached_in`], with Alice's side attaching too each space
/// `further` names.
async fn attached_with(
    alice: Engine,
    space: EventId,
    keys: (u8, u8),
    further: Option<Further>,
) -> (Engine, Engine, EventId, Side, Side, [Endpoint; 2]) {
    let bob = engine(keys.1).await;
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
    let bob_endpoint = Endpoint::bind(Config::new([keys.1; 32], &[Alpn::Member]).loopback())
        .await
        .unwrap();
    let alice_endpoint = Endpoint::bind(Config::new([keys.0; 32], &[Alpn::Member]).loopback())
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
    let alices = tokio::spawn(run_member_with(
        alice.clone(),
        dialed.unwrap(),
        vec![space],
        further,
    ));
    tokio::time::timeout(Duration::from_secs(20), async {
        while alice.attaches_with(&space, &bob.device_id()) == 0
            || bob.attaches_with(&space, &alice.device_id()) == 0
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the space attached on both sides");
    (
        alice,
        bob,
        space,
        alices,
        bobs,
        [alice_endpoint, bob_endpoint],
    )
}

/// How long `side` runs on from `started`, at most `bound`.
async fn runs_on(side: &mut Side, started: Instant, bound: Duration) -> Duration {
    let ended = tokio::time::timeout_at((started + bound).into(), side).await;
    let took = started.elapsed();
    assert!(ended.is_ok(), "the side still runs after {took:?}");
    took
}

/// How long each close takes at most, in the tests whose closes need no
/// step to wait for [`CLOSE_WAIT`]: a few round trips on loopback take
/// milliseconds, and a step that waited for the bound would take all of
/// it.
const PROMPT: Duration = Duration::from_secs(1);

/// How long the close `engine` last began took, until `ended`.
fn close_of(engine: &Engine, ended: Instant) -> Duration {
    let began = hooks::closed_at(&engine.device_id()).expect("a close with done");
    ended.saturating_duration_since(began)
}

/// Alice detaches the last attach; Bob, whose side of the connection
/// follows the close, ends his side of the control stream, and Alice hers
/// once she read it: each close ends in a few round trips, and no step of
/// either waits for [`CLOSE_WAIT`].
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_close_both_ends_follow_ends_before_its_bound() {
    let (alice, bob, space, mut alices, mut bobs, _endpoints) = attached((103, 104)).await;
    let started = Instant::now();
    alice.forget_space(&space).await.unwrap();
    runs_on(&mut alices, started, CLOSE_WAIT + Duration::from_secs(3)).await;
    let alice_took = close_of(&alice, Instant::now());
    runs_on(&mut bobs, started, CLOSE_WAIT + Duration::from_secs(3)).await;
    let bob_took = close_of(&bob, Instant::now());
    assert!(alice_took < PROMPT, "{alice_took:?}");
    assert!(bob_took < PROMPT, "{bob_took:?}");
}

/// Alice and Bob each detach the last attach at the same moment, so that
/// each reads the other's `Detach` while it reads what the other hands
/// over: neither waits for the other to end its side first, and neither
/// close waits for [`CLOSE_WAIT`].
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_close_that_crosses_the_other_side_s_ends_before_its_bound() {
    let (alice, bob, space, mut alices, mut bobs, _endpoints) = attached((105, 106)).await;
    let started = Instant::now();
    let (forgot, also) = tokio::join!(alice.forget_space(&space), bob.forget_space(&space));
    forgot.unwrap();
    also.unwrap();
    runs_on(&mut alices, started, CLOSE_WAIT + Duration::from_secs(3)).await;
    let alice_took = close_of(&alice, Instant::now());
    runs_on(&mut bobs, started, CLOSE_WAIT + Duration::from_secs(3)).await;
    let bob_took = close_of(&bob, Instant::now());
    assert!(alice_took < PROMPT, "{alice_took:?}");
    assert!(bob_took < PROMPT, "{bob_took:?}");
}

/// Alice detaches the last attach, and Bob, whose side follows the close,
/// opens a stream as his close begins and sends on it twice, a while
/// apart: Alice reads the stream and leaves what it carries unused, so
/// that his sends do not fail before the close (transport.md, 3.16 The
/// iroh binding).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stream_opened_in_a_close_is_read() {
    let (alice, bob, space, mut alices, mut bobs, _endpoints) = attached((183, 184)).await;
    hooks::add(&hooks::STREAM_AT_CLOSE, bob.device_id());
    let started = Instant::now();
    alice.forget_space(&space).await.unwrap();
    runs_on(&mut alices, started, CLOSE_WAIT + Duration::from_secs(3)).await;
    runs_on(&mut bobs, started, CLOSE_WAIT + Duration::from_secs(3)).await;
    let bob_took = close_of(&bob, Instant::now());
    assert!(hooks::has(
        &hooks::STREAM_AT_CLOSE_SENT,
        &(bob.device_id(), true)
    ));
    assert!(!hooks::has(
        &hooks::STREAM_AT_CLOSE_SENT,
        &(bob.device_id(), false)
    ));
    assert!(bob_took < PROMPT, "{bob_took:?}");
}

/// An unhosted space Alice made.
#[cfg(feature = "ext-unhosted-spaces")]
async fn unhosted(alice: &Engine) -> EventId {
    alice
        .create_space_as(
            frasil_space::Policy::default(),
            frasil_space::Descriptor {
                kind: frasil_space::DescriptorKind::Unhosted,
                parent: None,
                application: None,
            },
        )
        .await
        .unwrap()
}

/// Whether `bob` holds his own removal from `space`.
#[cfg(feature = "ext-unhosted-spaces")]
async fn holds_removal(bob: &Engine, space: &EventId) -> bool {
    matches!(
        bob.standing(space, &bob.device_id()).await,
        frasil_transport::roster::Standing::Ended(_)
    )
}

/// In an unhosted space, Alice removes Bob and detaches him with
/// `membership_ended`, and Bob reads her `Detach` before the removal she
/// sent just before it on the attach's sync stream. Her close waits for
/// him, and his for the removal (ext-unhosted-spaces.md, 3.6 Leaving);
/// once he holds it, his close, made late, is that of the end her `Detach`
/// detached: he ends his side of the control stream at once, and the
/// connection ends at both well before her wait of 5 seconds is over, and
/// without his close waiting for [`CLOSE_WAIT`].
#[cfg(feature = "ext-unhosted-spaces")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_close_of_the_end_detached_ends_its_side_at_once() {
    let alice = engine(185).await;
    let space = unhosted(&alice).await;
    let (alice, bob, space, mut alices, mut bobs, _endpoints) =
        attached_in(alice, space, (185, 186)).await;
    hooks::add(
        &hooks::EVENTS_AFTER_DETACH,
        (bob.device_id(), alice.device_id()),
    );
    let started = Instant::now();
    alice
        .remove(space, frasil_space::MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    runs_on(&mut bobs, started, CLOSE_WAIT + Duration::from_secs(5)).await;
    let bob_took = close_of(&bob, Instant::now());
    runs_on(&mut alices, started, CLOSE_WAIT + Duration::from_secs(5)).await;
    let took = started.elapsed();
    assert!(bob_took < PROMPT, "{bob_took:?}");
    assert!(holds_removal(&bob, &space).await);
    assert!(took < Duration::from_secs(4), "{took:?}");
}

/// In an unhosted space, Alice removes Bob and detaches him with
/// `membership_ended`, and Bob takes the removal she sent just before it
/// on the attach's sync stream before he reads her `Detach`: he detaches
/// himself, and his `Detach` crosses hers. Her close, asked for by her own
/// `Detach`, waits for him (ext-unhosted-spaces.md, 3.6 Leaving); his,
/// asked for by his, begins at once, reads her `Detach` and ends his side
/// of the control stream, and she ends on reading that end. The
/// connection ends at both well before [`CLOSE_WAIT`] has passed since the
/// first close began. When a re-check of Alice's detaches Bob without the
/// removal, as in [`a_late_close_of_the_end_detached_ends_its_side_at_once`],
/// no `Detach` crosses, and only the bound of each side is checked.
#[cfg(feature = "ext-unhosted-spaces")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_close_after_crossed_detaches_ends_before_its_bound() {
    let alice = engine(115).await;
    let space = unhosted(&alice).await;
    let (alice, bob, space, mut alices, mut bobs, _endpoints) =
        attached_in(alice, space, (115, 116)).await;
    hooks::add(&hooks::DETACH_AFTER_REMOVAL, bob.device_id());
    let started = Instant::now();
    alice
        .remove(space, frasil_space::MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    // Each close waits 5 seconds at most, and takes [`CLOSE_WAIT`] at most.
    let bound = Duration::from_secs(5) + CLOSE_WAIT + Duration::from_secs(2);
    runs_on(&mut bobs, started, bound).await;
    runs_on(&mut alices, started, bound).await;
    let ended = Instant::now();
    assert!(holds_removal(&bob, &space).await);
    let first = [&alice, &bob]
        .into_iter()
        .filter_map(|engine| hooks::closed_at(&engine.device_id()))
        .min()
        .expect("a close with done");
    let took = ended.saturating_duration_since(first);
    assert!(took < PROMPT, "{took:?}");
}

/// In an unhosted space, Alice removes Bob, and her side of the connection
/// takes a notice queued before the removal only after the removal is
/// placed, and before the removal's own notice: its re-check finds Bob out
/// first. She still hands him the removal on the attach before her
/// `Detach` (ext-unhosted-spaces.md, 3.6 Leaving), and his side ends with
/// it held, the connection carrying nothing else.
#[cfg(feature = "ext-unhosted-spaces")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_noticed_after_an_earlier_notice_reaches_the_device_removed() {
    let alice = engine(119).await;
    let space = unhosted(&alice).await;
    let (alice, bob, space, mut alices, mut bobs, _endpoints) =
        attached_in(alice, space, (119, 120)).await;
    hooks::add(&hooks::NOTICE_BEFORE_REMOVAL, alice.device_id());
    let started = Instant::now();
    alice
        .remove(space, frasil_space::MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    let bound = Duration::from_secs(5) + CLOSE_WAIT + Duration::from_secs(2);
    runs_on(&mut bobs, started, bound).await;
    assert!(holds_removal(&bob, &space).await);
    runs_on(&mut alices, started, bound).await;
}

/// In an unhosted space Alice made, Bob and Carol members too, Alice is
/// connected to Bob alone, and Bob to Carol, when Alice removes Bob. Bob
/// takes the removal from Alice, and passes it on to Carol on their
/// attach before his re-check detaches him from it: a device that stores a
/// removal sends its space events on each attach of the space before its
/// re-check (ext-unhosted-spaces.md, 3.6 Leaving), its own removal among
/// them.
#[cfg(feature = "ext-unhosted-spaces")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_removed_passes_its_removal_on_before_it_detaches_itself() {
    a_device_removed_passes_its_removal_on([126, 127, 128, 129], false).await;
}

/// As [`a_device_removed_passes_its_removal_on_before_it_detaches_itself`],
/// and Bob's side of his connection to Carol takes a notice queued before
/// the removal only after the removal is placed, and before the removal's
/// own notice: its re-check finds Bob out first. He still passes the
/// removal on to Carol before he detaches himself.
#[cfg(feature = "ext-unhosted-spaces")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_removed_passes_its_removal_on_after_an_earlier_notice() {
    a_device_removed_passes_its_removal_on([132, 133, 134, 135], true).await;
}

/// Alice removes Bob, connected to her and to Carol, from an unhosted
/// space, and Carol comes to hold the removal; the devices' keys are
/// `keys`: Alice's, Bob's, Carol's, and that of Bob's endpoint toward
/// Carol. With `early`, Bob's connections take a notice that places
/// nothing just before the notice of his removal
/// ([`hooks::NOTICE_BEFORE_REMOVAL`]).
#[cfg(feature = "ext-unhosted-spaces")]
async fn a_device_removed_passes_its_removal_on(keys: [u8; 4], early: bool) {
    let alice = engine(keys[0]).await;
    let space = unhosted(&alice).await;
    let carol = engine(keys[2]).await;
    alice
        .grant_device(
            space,
            carol.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    carol.follow(space).await;
    let (alice, bob, space, _alices, _bobs, _endpoints) =
        attached_in(alice, space, (keys[0], keys[1])).await;
    carol
        .ingest(space, alice.events(&space).await)
        .await
        .unwrap();
    let carol_endpoint = Endpoint::bind(Config::new([keys[2]; 32], &[Alpn::Member]).loopback())
        .await
        .unwrap();
    let bob_endpoint = Endpoint::bind(Config::new([keys[3]; 32], &[Alpn::Member]).loopback())
        .await
        .unwrap();
    let (key, addresses) = (carol_endpoint.key(), carol_endpoint.local_addresses());
    let (accepted, dialed) = tokio::join!(
        carol_endpoint.accept(),
        bob_endpoint.connect(&key, &addresses, &[], Alpn::Member)
    );
    let _carols = tokio::spawn(run_member(
        carol.clone(),
        accepted.unwrap().unwrap(),
        Vec::new(),
    ));
    let _bobs_to_carol = tokio::spawn(run_member(bob.clone(), dialed.unwrap(), vec![space]));
    tokio::time::timeout(Duration::from_secs(20), async {
        while bob.attaches_with(&space, &carol.device_id()) == 0
            || carol.attaches_with(&space, &bob.device_id()) == 0
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Bob and Carol attached the space");
    // What the attaches' start placed has been noticed.
    tokio::time::sleep(Duration::from_millis(300)).await;
    if early {
        hooks::add(&hooks::NOTICE_BEFORE_REMOVAL, bob.device_id());
    }
    alice
        .remove(space, frasil_space::MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    let learned = tokio::time::timeout(Duration::from_secs(10), async {
        while !matches!(
            carol.standing(&space, &bob.device_id()).await,
            frasil_transport::roster::Standing::Ended(_)
        ) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(holds_removal(&bob, &space).await);
    assert!(learned.is_ok(), "Carol never came to hold Bob's removal");
    drop((carol_endpoint, bob_endpoint));
}

/// In an unhosted space, Alice removes Bob, and her re-check finds him out
/// on a notice taken before the removal's own, as in
/// [`a_removal_noticed_after_an_earlier_notice_reaches_the_device_removed`];
/// the space events she sends him before her `Detach` never leave, as
/// toward a device that stopped reading, and she answers nothing he sends
/// on the attach once she holds his removal, so that no other send of hers
/// carries it. She drops them once 5 seconds have passed and detaches him,
/// and the connection ends at both within its bounds.
#[cfg(feature = "ext-unhosted-spaces")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_a_device_does_not_read_holds_its_detach_no_longer_than_its_bound() {
    let alice = engine(130).await;
    let space = unhosted(&alice).await;
    let (alice, bob, space, mut alices, mut bobs, _endpoints) =
        attached_in(alice, space, (130, 131)).await;
    hooks::add(&hooks::NOTICE_BEFORE_REMOVAL, alice.device_id());
    hooks::add(&hooks::SYNC_SEND_STALLS, alice.device_id());
    hooks::add(&hooks::SYNC_AFTER_REMOVAL, alice.device_id());
    let started = Instant::now();
    alice
        .remove(space, frasil_space::MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    let detached = tokio::time::timeout(Duration::from_secs(8), async {
        while alice.attaches_with(&space, &bob.device_id()) > 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    let took = started.elapsed();
    assert!(
        detached.is_ok(),
        "Alice has not detached Bob after {took:?}"
    );
    assert!(took >= Duration::from_secs(4), "{took:?}");
    // Her wait after the `Detach`, his for the removal, and a close.
    let bound = Duration::from_secs(5 + 5 + 5) + CLOSE_WAIT;
    runs_on(&mut bobs, started, bound).await;
    runs_on(&mut alices, started, bound).await;
}

/// In an unhosted space Carol founded, Alice and Bob, administrators of
/// one rank, each remove the other at the same moment, and neither takes
/// the other's removal of itself. Each detaches the other for a membership
/// that ended and waits for it to close the connection
/// (ext-unhosted-spaces.md, 3.6 Leaving), and each reads the other's
/// `Detach`, which crossed its own, while it waits. Once a wait is over,
/// that side's close does not wait for a `Detach` of the other's: the
/// connection ends at both well before [`CLOSE_WAIT`] has passed since the
/// first close began. The side whose wait ends second may find the other
/// side's end of the control stream first, and end without a close of its
/// own.
#[cfg(feature = "ext-unhosted-spaces")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_close_after_mutual_removals_crossed_ends_before_its_bound() {
    let carol = engine(123).await;
    let space = unhosted(&carol).await;
    let (alice, bob) = (engine(124).await, engine(125).await);
    for member in [&alice, &bob] {
        carol
            .grant_device_at(
                space,
                member.public_keys().clone(),
                Level::Administer,
                Some(10),
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
    }
    for member in [&alice, &bob] {
        member.follow(space).await;
        member
            .ingest(space, carol.events(&space).await)
            .await
            .unwrap();
    }
    for (one, other) in [(&alice, &bob), (&bob, &alice)] {
        hooks::add(&hooks::DROP_EVENTS, (one.device_id(), other.device_id()));
        hooks::add(&hooks::DETACH_AFTER_REMOVAL, one.device_id());
    }
    let bob_endpoint = Endpoint::bind(Config::new([125; 32], &[Alpn::Member]).loopback())
        .await
        .unwrap();
    let alice_endpoint = Endpoint::bind(Config::new([124; 32], &[Alpn::Member]).loopback())
        .await
        .unwrap();
    let (key, addresses) = (bob_endpoint.key(), bob_endpoint.local_addresses());
    let (accepted, dialed) = tokio::join!(
        bob_endpoint.accept(),
        alice_endpoint.connect(&key, &addresses, &[], Alpn::Member)
    );
    let mut bobs = tokio::spawn(run_member(
        bob.clone(),
        accepted.unwrap().unwrap(),
        Vec::new(),
    ));
    let mut alices = tokio::spawn(run_member(alice.clone(), dialed.unwrap(), vec![space]));
    tokio::time::timeout(Duration::from_secs(20), async {
        while alice.attaches_with(&space, &bob.device_id()) == 0
            || bob.attaches_with(&space, &alice.device_id()) == 0
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the space attached on both sides");
    let started = Instant::now();
    let (removed, also) = tokio::join!(
        alice.remove(space, frasil_space::MemberRef::device(bob.device_id())),
        bob.remove(space, frasil_space::MemberRef::device(alice.device_id()))
    );
    removed.unwrap();
    also.unwrap();
    let bound = Duration::from_secs(5) + CLOSE_WAIT + Duration::from_secs(2);
    runs_on(&mut alices, started, bound).await;
    runs_on(&mut bobs, started, bound).await;
    let ended = Instant::now();
    let (first, closer) = [&alice, &bob]
        .into_iter()
        .filter_map(|engine| hooks::closed_at(&engine.device_id()).map(|at| (at, engine)))
        .min_by_key(|(at, _)| *at)
        .expect("a close with done");
    // Each waited for the other.
    let waited = first.saturating_duration_since(started);
    assert!(waited >= Duration::from_secs(4), "{waited:?}");
    assert!(hooks::has(&hooks::CLOSED_CROSSED, &closer.device_id()));
    let took = ended.saturating_duration_since(first);
    assert!(took < PROMPT, "{took:?}");
    drop((alice_endpoint, bob_endpoint));
}

/// In an unhosted space, Alice removes Bob and detaches him with
/// `membership_ended`, and Bob takes the removal she sent just before it
/// before he reads her `Detach`: he detaches himself. Only the member that
/// removed him waits for the other side to close the connection
/// (ext-unhosted-spaces.md, 3.6 Leaving): his side closes at once, and
/// hers once his has, both well before her wait of 5 seconds is over, and
/// neither close waits for [`CLOSE_WAIT`].
#[cfg(feature = "ext-unhosted-spaces")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_that_detaches_itself_on_its_removal_closes_at_once() {
    let alice = engine(121).await;
    let space = unhosted(&alice).await;
    let (alice, bob, space, mut alices, mut bobs, _endpoints) =
        attached_in(alice, space, (121, 122)).await;
    hooks::add(&hooks::DETACH_AFTER_REMOVAL, bob.device_id());
    // What the attach's start placed has been noticed.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let started = Instant::now();
    alice
        .remove(space, frasil_space::MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    let bound = Duration::from_secs(5) + CLOSE_WAIT + Duration::from_secs(2);
    let bob_took = runs_on(&mut bobs, started, bound).await;
    let alice_took = runs_on(&mut alices, started, bound).await;
    assert!(holds_removal(&bob, &space).await);
    assert!(bob_took < PROMPT, "{bob_took:?}");
    assert!(alice_took < PROMPT, "{alice_took:?}");
}

/// In an unhosted space, Alice removes Bob and detaches him with
/// `membership_ended`, and Bob reads her `Detach` before the removal she
/// sent just before it, and drops the removal: he does not hold it, and
/// each waits on the connection, she for 5 seconds and he for his removal
/// at most as long (ext-unhosted-spaces.md, 3.6 Leaving). Meanwhile she
/// attaches a space he is still a member of: once both waits are over, the
/// connection carries it on, and neither closes it.
#[cfg(feature = "ext-unhosted-spaces")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attach_made_while_a_close_waits_keeps_the_connection() {
    let alice = engine(198).await;
    let unhosted = unhosted(&alice).await;
    let (further, spaces) = tokio::sync::mpsc::unbounded_channel();
    let (alice, bob, unhosted, mut alices, mut bobs, _endpoints) =
        attached_with(alice, unhosted, (198, 199), Some(spaces)).await;
    hooks::add(&hooks::DROP_EVENTS, (bob.device_id(), alice.device_id()));
    hooks::add(
        &hooks::EVENTS_AFTER_DETACH,
        (bob.device_id(), alice.device_id()),
    );
    let started = Instant::now();
    alice
        .remove(unhosted, frasil_space::MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    let attached = |space| {
        alice.attaches_with(&space, &bob.device_id()) > 0
            && bob.attaches_with(&space, &alice.device_id()) > 0
    };
    tokio::time::timeout(Duration::from_secs(2), async {
        while alice.attaches_with(&unhosted, &bob.device_id()) > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("Bob detached");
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
    further.send(space).unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        while !attached(space) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the space attached on both sides");
    // Past both waits.
    tokio::time::sleep_until((started + Duration::from_secs(7)).into()).await;
    assert!(!holds_removal(&bob, &unhosted).await);
    assert!(hooks::closed_at(&alice.device_id()).is_none());
    assert!(hooks::closed_at(&bob.device_id()).is_none());
    assert!(!alices.is_finished() && !bobs.is_finished());
    assert!(attached(space));
    alices.abort();
    bobs.abort();
    let _ = (&mut alices).await;
    let _ = (&mut bobs).await;
}

/// Alice detaches the last attach, and Bob, though his transport
/// acknowledges all she sends, never ends his side of the control stream:
/// she reads what he sends for [`CLOSE_WAIT`] and no longer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_close_whose_other_end_never_ends_its_side_ends_within_its_bound() {
    let (alice, bob, space, mut alices, mut bobs, _endpoints) = attached((107, 108)).await;
    hooks::add(&hooks::NEVER_END, bob.device_id());
    let started = Instant::now();
    alice.forget_space(&space).await.unwrap();
    let took = runs_on(&mut alices, started, CLOSE_WAIT + Duration::from_secs(2)).await;
    assert!(took >= CLOSE_WAIT, "{took:?}");
    // Alice's close ends Bob's side.
    runs_on(&mut bobs, started, CLOSE_WAIT + Duration::from_secs(4)).await;
}

/// Alice detaches the last attach and then never ends her side of the
/// control stream: Bob, whose side follows the close, reads what is left
/// of hers for [`CLOSE_WAIT`] and no longer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_close_followed_on_a_stream_never_ended_ends_within_its_bound() {
    let (alice, _bob, space, mut alices, mut bobs, _endpoints) = attached((109, 110)).await;
    hooks::add(&hooks::NEVER_END, alice.device_id());
    let started = Instant::now();
    alice.forget_space(&space).await.unwrap();
    let took = runs_on(&mut bobs, started, CLOSE_WAIT + Duration::from_secs(2)).await;
    assert!(took >= CLOSE_WAIT, "{took:?}");
    // Bob's close ends Alice's side.
    runs_on(&mut alices, started, CLOSE_WAIT + Duration::from_secs(4)).await;
}
