//! A space the device forgets while its attach starts ends that attach
//! alone: the other side reads a `Detach` with `done`, and the connection
//! carries its other attaches on (transport.md, 3.6 Further attaches).

use crate::advanced::member::run_member;
use crate::advanced::{AdapterRegistry, Engine, Platform};
use crate::member::{CLOSE_WAIT, hooks};
use frasil_events::EventId;
use frasil_iroh::{Alpn, Config, Endpoint};
use frasil_space::{HistoryMode, Level, Via};
use frasil_transport::Code;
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

/// A space Alice makes and grants Bob, which Bob follows.
async fn shared(alice: &Engine, bob: &Engine) -> EventId {
    let space = alice.create_space().await.unwrap();
    granted(alice, bob, space).await
}

/// An unhosted space Alice makes and grants Bob, which Bob follows.
#[cfg(feature = "ext-unhosted-spaces")]
async fn shared_unhosted(alice: &Engine, bob: &Engine) -> EventId {
    let space = alice
        .create_space_as(
            frasil_space::Policy::default(),
            frasil_space::Descriptor {
                kind: frasil_space::DescriptorKind::Unhosted,
                parent: None,
                application: None,
            },
        )
        .await
        .unwrap();
    granted(alice, bob, space).await
}

/// `space`, which Alice grants Bob, and which Bob follows.
async fn granted(alice: &Engine, bob: &Engine, space: EventId) -> EventId {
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

/// One side of a member connection, as it runs.
type Side = tokio::task::JoinHandle<crate::Result<()>>;

/// Alice's and Bob's sides of a member connection Alice dials to attach
/// `spaces`, and the endpoints, which go last.
async fn connect(
    (alice, alice_key): (&Engine, u8),
    (bob, bob_key): (&Engine, u8),
    spaces: Vec<EventId>,
) -> (Side, Side, [Endpoint; 2]) {
    let bob_endpoint = Endpoint::bind(Config::new([bob_key; 32], &[Alpn::Member]).loopback())
        .await
        .unwrap();
    let alice_endpoint = Endpoint::bind(Config::new([alice_key; 32], &[Alpn::Member]).loopback())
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

async fn until(what: &str, done: impl AsyncFn() -> bool) {
    let waited = tokio::time::timeout(Duration::from_secs(20), async {
        while !done().await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(waited.is_ok(), "not within 20 seconds: {what}");
}

fn forgets_at(alice: &Engine, space: EventId, step: &'static str) {
    hooks::FORGET_AT
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert((alice.device_id(), space, step));
}

fn forgot(alice: &Engine, space: EventId, step: &'static str) -> bool {
    !hooks::FORGET_AT
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains(&(alice.device_id(), space, step))
}

/// Alice dials Bob to attach two spaces they share, and forgets the second
/// at `step` of its attach's start, just after she looked whether she
/// follows it. That attach ends alone: Bob reads her `Detach` of it with
/// `done`, and the connection carries the first space on, with no close
/// at either end.
async fn forgetting_one_space_as_its_attach_starts(keys: (u8, u8), step: &'static str) {
    let (alice, bob) = (engine(keys.0).await, engine(keys.1).await);
    if step == "admit" {
        hooks::add(&hooks::ADMIT_AFTER_HEADS, alice.device_id());
    }
    let kept = shared(&alice, &bob).await;
    let gone = shared(&alice, &bob).await;
    forgets_at(&alice, gone, step);
    let (alices, bobs, _endpoints) =
        connect((&alice, keys.0), (&bob, keys.1), vec![kept, gone]).await;
    carries_on_alone(&alice, &bob, (kept, gone), step, (alices, bobs)).await;
}

/// Once Alice forgot `gone` at `step`, Bob reads her `Detach` of its
/// attach with `done`, and the connection carries `kept` on, with no close
/// at either end.
async fn carries_on_alone(
    alice: &Engine,
    bob: &Engine,
    (kept, gone): (EventId, EventId),
    step: &'static str,
    (mut alices, mut bobs): (Side, Side),
) {
    let attached = |space| {
        alice.attaches_with(&space, &bob.device_id()) > 0
            && bob.attaches_with(&space, &alice.device_id()) > 0
    };
    until("Alice forgot the second space", async || {
        forgot(alice, gone, step)
    })
    .await;
    until("Bob read the Detach of the second space", async || {
        hooks::has(&hooks::DETACHED, &(bob.device_id(), gone, Code::Done))
    })
    .await;
    until("the first space attached on both sides", async || {
        attached(kept)
    })
    .await;
    // A while after, the connection still carries the first space.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
        !alices.is_finished(),
        "Alice's side ended: {:?}",
        (&mut alices).await
    );
    assert!(
        !bobs.is_finished(),
        "Bob's side ended: {:?}",
        (&mut bobs).await
    );
    assert!(attached(kept));
    assert_eq!(bob.attaches_with(&gone, &alice.device_id()), 0);
    assert!(!alice.spaces().await.contains(&gone));
    assert!(hooks::closed_at(&alice.device_id()).is_none());
    assert!(hooks::closed_at(&bob.device_id()).is_none());
    alices.abort();
    bobs.abort();
    let _ = (&mut alices).await;
    let _ = (&mut bobs).await;
}

/// Alice's roster check of Bob for the attach begins.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_space_forgotten_as_its_check_begins_detaches_its_attach_alone() {
    forgetting_one_space_as_its_attach_starts((219, 220), "check").await;
}

/// A head statement of Bob's is taken on the attach.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_space_forgotten_as_a_head_statement_is_taken_detaches_its_attach_alone() {
    forgetting_one_space_as_its_attach_starts((221, 222), "statement").await;
}

/// Alice drops the second space for her own erasure as the roster check's
/// outcome starts its attach, and keeps its residue: the attach ends alone
/// all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_space_erased_with_its_residue_as_its_check_ends_detaches_its_attach_alone() {
    let alice = engine(223).await;
    hooks::add(&hooks::ERASES, alice.device_id());
    let bob = engine(224).await;
    let kept = shared(&alice, &bob).await;
    let gone = shared(&alice, &bob).await;
    forgets_at(&alice, gone, "verdict");
    let (alices, bobs, _endpoints) = connect((&alice, 223), (&bob, 224), vec![kept, gone]).await;
    until(
        "Alice dropped the second space, keeping its residue",
        async || alice.erasing().await.contains(&gone),
    )
    .await;
    carries_on_alone(&alice, &bob, (kept, gone), "verdict", (alices, bobs)).await;
}

/// Alice's work on the attach of a space she forgot as its check ended
/// fails otherwise than by finding the space unknown, as when her store
/// fails: the connection ends with that failure.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_failure_on_a_space_forgotten_ends_the_connection() {
    let alice = engine(225).await;
    hooks::add(&hooks::FAILS_OTHERWISE, alice.device_id());
    let bob = engine(226).await;
    let kept = shared(&alice, &bob).await;
    let gone = shared(&alice, &bob).await;
    forgets_at(&alice, gone, "verdict");
    let (mut alices, _bobs, _endpoints) =
        connect((&alice, 225), (&bob, 226), vec![kept, gone]).await;
    let ended = tokio::time::timeout(Duration::from_secs(20), &mut alices).await;
    assert!(
        matches!(ended, Ok(Ok(Err(crate::Error::Store(_))))),
        "{ended:?}"
    );
    assert!(forgot(&alice, gone, "verdict"));
}

/// Alice dials Bob to attach two spaces they share, the second unhosted
/// when `unhosted` says so, and once both are attached, grants a third
/// device the second, her notices lagging when `lags` says so, and forgets
/// that space at `step` of what the grant's notice makes her do: that
/// attach ends alone.
async fn forgetting_one_space_as_it_runs(
    keys: (u8, u8),
    step: &'static str,
    unhosted: bool,
    lags: bool,
) {
    let (alice, bob) = (engine(keys.0).await, engine(keys.1).await);
    let kept = shared(&alice, &bob).await;
    let gone = if unhosted {
        #[cfg(feature = "ext-unhosted-spaces")]
        {
            shared_unhosted(&alice, &bob).await
        }
        #[cfg(not(feature = "ext-unhosted-spaces"))]
        unreachable!("an unhosted space needs ext-unhosted-spaces")
    } else {
        shared(&alice, &bob).await
    };
    let (alices, bobs, _endpoints) =
        connect((&alice, keys.0), (&bob, keys.1), vec![kept, gone]).await;
    until("both spaces attached on both sides", async || {
        [kept, gone].into_iter().all(|space| {
            alice.attaches_with(&space, &bob.device_id()) > 0
                && bob.attaches_with(&space, &alice.device_id()) > 0
        })
    })
    .await;
    // What the attaches' start placed has been noticed.
    tokio::time::sleep(Duration::from_millis(300)).await;
    if lags {
        hooks::add(&hooks::NOTICES_LAG, alice.device_id());
    }
    forgets_at(&alice, gone, step);
    // A space event, placed: Alice grants a third device.
    let carol = engine(keys.0.wrapping_add(100)).await;
    alice
        .grant_device(
            gone,
            carol.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    carries_on_alone(&alice, &bob, (kept, gone), step, (alices, bobs)).await;
}

/// Alice sends Bob what a notice placed, after its re-check.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_space_forgotten_as_a_notice_is_offered_detaches_its_attach_alone() {
    forgetting_one_space_as_it_runs((227, 228), "offer", false, false).await;
}

/// Alice sends Bob the space events a notice placed in an unhosted space,
/// before its re-check.
#[cfg(feature = "ext-unhosted-spaces")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_space_forgotten_as_its_space_events_are_told_detaches_its_attach_alone() {
    forgetting_one_space_as_it_runs((229, 230), "told", true, false).await;
}

/// Alice's notices lag, and she offers each attach everything again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_space_forgotten_as_lagged_notices_resync_detaches_its_attach_alone() {
    forgetting_one_space_as_it_runs((231, 232), "resync", false, true).await;
}

/// Alice's re-check of Bob for the running attach, on the grant's notice,
/// begins.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_space_forgotten_as_its_re_check_begins_detaches_its_attach_alone() {
    forgetting_one_space_as_it_runs((235, 236), "check", false, false).await;
}

/// Bob, who founded an unhosted space, removes Alice from it and detaches
/// her, and Alice reads his `Detach` before the removal he sent just
/// before it. She keeps taking what the attach's sync stream carries, and
/// forgets the space as she takes the removal: the connection carries the
/// first space on, with no close at either end.
#[cfg(feature = "ext-unhosted-spaces")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_space_forgotten_as_an_attach_detached_takes_its_last_events_stays_alone() {
    let (alice, bob) = (engine(233).await, engine(234).await);
    let kept = shared(&alice, &bob).await;
    let gone = shared_unhosted(&bob, &alice).await;
    hooks::add(
        &hooks::EVENTS_AFTER_DETACH,
        (alice.device_id(), bob.device_id()),
    );
    let (mut alices, mut bobs, _endpoints) =
        connect((&alice, 233), (&bob, 234), vec![kept, gone]).await;
    let attached = |space| {
        alice.attaches_with(&space, &bob.device_id()) > 0
            && bob.attaches_with(&space, &alice.device_id()) > 0
    };
    until("both spaces attached on both sides", async || {
        attached(kept) && attached(gone)
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    forgets_at(&alice, gone, "last_ack");
    bob.remove(gone, frasil_space::MemberRef::device(alice.device_id()))
        .await
        .unwrap();
    until(
        "Alice forgot the space as she took her removal",
        async || forgot(&alice, gone, "last_ack"),
    )
    .await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
        !alices.is_finished(),
        "Alice's side ended: {:?}",
        (&mut alices).await
    );
    assert!(
        !bobs.is_finished(),
        "Bob's side ended: {:?}",
        (&mut bobs).await
    );
    assert!(attached(kept));
    assert_eq!(alice.attaches_with(&gone, &bob.device_id()), 0);
    assert!(!alice.spaces().await.contains(&gone));
    alices.abort();
    bobs.abort();
    let _ = (&mut alices).await;
    let _ = (&mut bobs).await;
}

/// The roster check's outcome starts the attach.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_space_forgotten_as_its_check_ends_detaches_its_attach_alone() {
    forgetting_one_space_as_its_attach_starts((211, 212), "verdict").await;
}

/// A message of the attach's sync stream is taken after the check ran.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_space_forgotten_as_its_sync_is_taken_detaches_its_attach_alone() {
    forgetting_one_space_as_its_attach_starts((213, 214), "sync").await;
}

/// The other side's `Admit` of the attach is taken, read once an `Ack`
/// waits for it, after its `Heads` ([`hooks::ADMIT_AFTER_HEADS`]).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_space_forgotten_as_its_admit_is_taken_detaches_its_attach_alone() {
    forgetting_one_space_as_its_attach_starts((215, 216), "admit").await;
}

/// Alice dials Bob to attach one space, and forgets it as she takes a
/// message of its sync stream: its attach was the connection's last, and
/// the connection closes with `done` at both ends, each close within a
/// few round trips (transport.md, 3.16 The iroh binding).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_last_space_forgotten_as_its_sync_is_taken_closes_with_done() {
    let (alice, bob) = (engine(217).await, engine(218).await);
    let space = shared(&alice, &bob).await;
    forgets_at(&alice, space, "sync");
    let (mut alices, mut bobs, _endpoints) = connect((&alice, 217), (&bob, 218), vec![space]).await;
    let bound = CLOSE_WAIT + Duration::from_secs(5);
    let started = Instant::now();
    let ended = tokio::time::timeout(bound, &mut alices).await;
    assert!(
        matches!(ended, Ok(Ok(Ok(())))),
        "Alice's side: {ended:?} after {:?}",
        started.elapsed()
    );
    let ended = tokio::time::timeout(bound, &mut bobs).await;
    assert!(
        matches!(ended, Ok(Ok(Ok(())))),
        "Bob's side: {ended:?} after {:?}",
        started.elapsed()
    );
    let now = Instant::now();
    for side in [&alice, &bob] {
        let began = hooks::closed_at(&side.device_id()).expect("a close with done");
        let took = now.saturating_duration_since(began);
        assert!(took < Duration::from_secs(1), "{took:?}");
    }
    assert!(hooks::has(
        &hooks::DETACHED,
        &(bob.device_id(), space, Code::Done)
    ));
}
