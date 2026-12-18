//! A partial device whose store does not keep the witness a removal rests
//! on, read back before the witness comes again, delivers no keys: neither
//! a key event that only delivers nor the answer to a returning member
//! (units.md, 3.15 Partial replicas, "Keeping what it placed").

use crate::Error;
use crate::advanced::{AdapterRegistry, Engine, Platform};
use crate::writer::Recipient;
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, MemberRef, Via};

async fn device(key: u8) -> Engine {
    Engine::create(
        Platform::memory(),
        &[key; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .unwrap()
    .0
}

async fn carry(from: &Engine, to: &Engine, space: EventId) {
    to.follow(space).await;
    to.ingest(space, from.events(&space).await).await.unwrap();
}

/// Alice removes Bob, citing a unit Carol, a partial administrator whose
/// store keeps no witness, only witnesses; Carol is read back without it,
/// so the removal waits. Returns Alice, Bob, Carol, the space and the
/// removal.
async fn waiting_removal() -> (Engine, Engine, Engine, EventId, EventId) {
    let alice = device(1).await;
    let bob = device(2).await;
    let platform = Platform::memory().holding_streams_only();
    let (carol, sealed) =
        Engine::create(platform.clone(), &[3; 32], AdapterRegistry::with_builtins())
            .await
            .unwrap();
    let sealed = sealed.to_vec();
    carol.keep_witnesses_in_memory(true);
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
    alice
        .grant_device_at(
            space,
            carol.public_keys().clone(),
            Level::Administer,
            Some(10),
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    carry(&alice, &bob, space).await;
    carry(&alice, &carol, space).await;
    let document = alice.new_document().unwrap();
    alice
        .edit_document(space, &document, |d| {
            d.get_text("body").insert(0, "1").unwrap();
        })
        .await
        .unwrap();
    let removal = alice
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    carry(&alice, &carol, space).await;
    assert!(
        carol
            .read(&space, |r| r.log().unwrap().contains(removal))
            .await
            .unwrap()
    );
    drop(carol);

    let carol = Engine::open(
        platform,
        &sealed,
        &[3; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .unwrap();
    carol.keep_witnesses_in_memory(true);
    (alice, bob, carol, space, removal)
}

#[tokio::test]
async fn no_key_is_delivered_while_the_removal_waits() {
    let (_alice, bob, carol, space, _) = waiting_removal().await;
    assert!(!carol.may_sign(&space).await);
    let before = carol.events(&space).await.len();
    let to = Recipient {
        keys: bob.public_keys().clone(),
        writes: true,
        propagates: false,
    };
    assert_eq!(
        carol.deliver_if(space, vec![to], true).await.map(|_| ()),
        Err(Error::SyncBeforeWriting),
        "a key event that only delivers"
    );
    #[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
    assert_eq!(
        carol
            .deliver_returning_member(space, bob.public_keys())
            .await
            .map(|_| ()),
        Err(Error::SyncBeforeWriting),
        "the answer to a returning member"
    );
    assert_eq!(carol.events(&space).await.len(), before);
}

/// A stub of the waiting removal, such as one a carrier names, does not
/// place it: Bob is still a writer in Carol's view, so she still changes no
/// member or key until the removal itself is placed.
#[tokio::test]
async fn a_stub_of_the_waiting_removal_does_not_end_the_wait() {
    let (alice, bob, carol, space, removal) = waiting_removal().await;
    assert!(!carol.may_sign(&space).await);
    let stub = alice
        .read(&space, |r| {
            let log = r.log().unwrap();
            let event = log.event(removal).unwrap();
            frasil_events::Stub {
                id: removal,
                author: *event.author(),
                seq: event.seq(),
                height: log.height(removal).unwrap(),
                kind: event.kind(),
                cuts: frasil_events::Cuts::of(event),
            }
        })
        .await
        .unwrap();
    {
        let mut state = carol.lock().await;
        state.replicas.get_mut(&space).unwrap().add_stub(stub);
    }
    let (placed, level) = carol
        .read(&space, |r| {
            (
                r.log().unwrap().contains(removal),
                r.level_of(&bob.device_id()),
            )
        })
        .await
        .unwrap();
    assert_eq!((placed, level), (false, Some(Level::Write)));
    assert!(!carol.may_sign(&space).await, "the stub ended the wait");
    assert_eq!(
        carol.heal(space).await.map(|_| ()),
        Err(Error::SyncBeforeWriting),
        "a rotation"
    );
    carry(&alice, &carol, space).await;
    assert!(carol.may_sign(&space).await);
    let rotation = carol.heal(space).await.unwrap();
    bob.ingest(space, carol.events(&space).await).await.unwrap();
    assert!(
        !bob.read(&space, |r| r.secrets_held(&rotation))
            .await
            .unwrap(),
        "Bob holds the keys of the rotation"
    );
}

/// A store whose commits of more than two records fail while the test says
/// so, as a settle's may while a reading of the timeline goes through.
struct Failing {
    inner: frasil_store::MemoryStore,
    failing: std::sync::atomic::AtomicBool,
}

impl frasil_store::Store for Failing {
    fn get<'a>(
        &'a self,
        address: &'a [u8],
    ) -> frasil_store::BoxFuture<'a, Result<Option<Vec<u8>>, frasil_store::StoreError>> {
        self.inner.get(address)
    }

    fn scan<'a>(
        &'a self,
        prefix: &'a [u8],
    ) -> frasil_store::BoxFuture<'a, Result<Vec<(Vec<u8>, Vec<u8>)>, frasil_store::StoreError>>
    {
        self.inner.scan(prefix)
    }

    fn commit<'a>(
        &'a self,
        commit: &'a frasil_store::Commit,
    ) -> frasil_store::BoxFuture<'a, Result<bool, frasil_store::StoreError>> {
        if self.failing.load(std::sync::atomic::Ordering::SeqCst) && commit.puts.len() > 2 {
            return Box::pin(async { Err(frasil_store::StoreError::new("failed")) });
        }
        self.inner.commit(commit)
    }
}

/// Carol, a full administrator on a store the test can make fail, who
/// holds Alice's removal of Bob pending: she has its parent, a unit, yet
/// to fetch. Returns Alice, Bob, Carol, the store, Carol's platform and
/// sealed key, the space, the removal and the unit.
#[allow(clippy::type_complexity)]
async fn removal_pending_at(
    key: u8,
) -> (
    Engine,
    Engine,
    Engine,
    std::sync::Arc<Failing>,
    Platform,
    Vec<u8>,
    EventId,
    EventId,
    EventId,
) {
    use std::sync::Arc;
    let alice = device(1).await;
    let bob = device(2).await;
    let store = Arc::new(Failing {
        inner: frasil_store::MemoryStore::new(),
        failing: std::sync::atomic::AtomicBool::new(false),
    });
    let platform = Platform::new(
        Arc::clone(&store) as Arc<dyn frasil_store::Store>,
        Arc::new(crate::advanced::MemorySlot::new()) as Arc<dyn frasil_store::DeviceBoundSlot>,
    );
    let (carol, sealed) = Engine::create(
        platform.clone(),
        &[key; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .unwrap();
    let space = alice.create_space().await.unwrap();
    for (to, level) in [(&bob, Level::Write), (&carol, Level::Administer)] {
        alice
            .grant_device_at(
                space,
                to.public_keys().clone(),
                level,
                (level == Level::Administer).then_some(10),
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
    }
    carry(&alice, &bob, space).await;
    carry(&alice, &carol, space).await;
    let document = alice.new_document().unwrap();
    let unit = alice
        .edit_document(space, &document, |d| {
            d.get_text("body").insert(0, "1").unwrap();
        })
        .await
        .unwrap();
    let removal = alice
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    let only = |id: EventId| {
        let alice = &alice;
        async move {
            alice
                .events(&space)
                .await
                .into_iter()
                .filter(|signed| frasil_events::decode(signed).unwrap().id() == id)
                .collect::<Vec<_>>()
        }
    };
    carol.ingest(space, only(removal).await).await.unwrap();
    assert!(
        !carol
            .read(&space, |r| r.log().unwrap().contains(removal))
            .await
            .unwrap()
    );
    (
        alice,
        bob,
        carol,
        store,
        platform,
        sealed.to_vec(),
        space,
        removal,
        unit,
    )
}

/// Carol stops while she fetches the unit Alice's removal of Bob cites and
/// opens again with no peer: the removal hands her the key of its own
/// rotation, which she does not hold, so she can tell that she never placed
/// it, and does not wait for it as for one she had placed. She cannot
/// judge it yet, so she hands out no keys for a minute (roster.md, 3.18
/// Handing out keys while an event waits), then administers. Once a sync
/// places it, what she signs gives Bob no key.
#[tokio::test]
async fn a_removal_never_placed_here_does_not_hold_the_device_back() {
    let (alice, bob, carol, _store, platform, sealed, space, _, _) = removal_pending_at(3).await;
    drop(carol);
    let wall = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let clock = std::sync::Arc::new(crate::advanced::platform::ManualClock::new(
        1_000,
        Some(wall),
    ));
    let carol = reopened(platform.with_clock(clock.clone()), &sealed, 3).await;
    assert!(!carol.may_sign(&space).await);
    clock.advance(60);
    assert!(carol.may_sign(&space).await);
    carry(&alice, &carol, space).await;
    let rotation = carol.heal(space).await.unwrap();
    bob.ingest(space, carol.events(&space).await).await.unwrap();
    assert!(
        !bob.read(&space, |r| r.secrets_held(&rotation))
            .await
            .unwrap(),
        "Bob holds the keys of the rotation"
    );
}

/// As above, but Carol also holds pending a unit she signed herself, which
/// may rest on the removal: she cannot tell that she never placed it, and
/// changes no member or key until a sync places it.
#[tokio::test]
async fn an_own_event_pending_keeps_a_removal_never_placed_waiting() {
    let (alice, _bob, carol, _store, platform, sealed, space, removal, _) =
        removal_pending_at(3).await;
    let missing = EventId([9; 32]);
    let signer = carol.signer();
    let own = frasil_events::envelope::Envelope {
        kind: frasil_events::kind::UNIT,
        log: Some(space),
        ed: *signer.identity_key(),
        kc: *signer.kc(),
        seq: 1000,
        prev: Some(missing),
        parents: vec![missing],
        cuts: Vec::new(),
        body: b"own".to_vec(),
        scheme: frasil_crypto::schemes::Scheme::Ed25519,
    }
    .sign(signer);
    carol.ingest(space, vec![own]).await.unwrap();
    drop(carol);
    let carol = reopened(platform, &sealed, 3).await;
    let me = carol.device_id();
    assert!(
        carol
            .read(&space, |r| r
                .log()
                .unwrap()
                .pending()
                .any(|event| *event.author() == me))
            .await
            .unwrap(),
        "Carol's own event is not pending"
    );
    assert!(!carol.may_sign(&space).await);
    assert_eq!(
        carol.heal(space).await.map(|_| ()),
        Err(Error::SyncBeforeWriting)
    );
    carry(&alice, &carol, space).await;
    assert!(
        carol
            .read(&space, |r| r.log().unwrap().contains(removal))
            .await
            .unwrap()
    );
    assert!(carol.may_sign(&space).await);
}

/// Carol places Alice's removal of Bob, and the commit that keeps it fails;
/// a later commit of the space's events succeeds before she stops, without
/// the unit the removal cites. Read back, the removal is pending and she
/// holds its key: that later commit kept it, so the removal still counts as
/// placed until a sync places it again.
#[tokio::test]
async fn a_key_a_failed_commit_did_not_keep_is_kept_by_the_next() {
    let (alice, _bob, carol, store, platform, sealed, space, removal, _) =
        removal_pending_at(3).await;
    store
        .failing
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(
        carol
            .ingest(space, alice.events(&space).await)
            .await
            .is_err()
    );
    store
        .failing
        .store(false, std::sync::atomic::Ordering::SeqCst);
    assert!(
        carol
            .read(&space, |r| r.log().unwrap().contains(removal))
            .await
            .unwrap()
    );
    let document = alice.new_document().unwrap();
    let later = alice
        .edit_document(space, &document, |d| {
            d.get_text("body").insert(0, "2").unwrap();
        })
        .await
        .unwrap();
    let events = alice.events(&space).await;
    let later = events
        .into_iter()
        .filter(|signed| frasil_events::decode(signed).unwrap().id() == later)
        .collect();
    carol.ingest(space, later).await.unwrap();
    drop(carol);
    let carol = reopened(platform, &sealed, 3).await;
    assert!(
        !carol
            .read(&space, |r| r.log().unwrap().contains(removal))
            .await
            .unwrap()
    );
    assert!(
        carol
            .read(&space, |r| r.secrets_held(&removal))
            .await
            .unwrap(),
        "the removal's key was not kept"
    );
    assert!(!carol.may_sign(&space).await);
    carry(&alice, &carol, space).await;
    assert!(carol.may_sign(&space).await);
}

/// Whether Carol's store holds a `key` record of a rotation.
async fn stores_key_of(carol: &Engine, space: EventId, rotation: EventId) -> bool {
    let mut item = vec![frasil_store::tables::KeyKind::Rotation.code()];
    item.extend_from_slice(&rotation.0);
    let state = carol.lock().await;
    state
        .vault
        .scan(&space.0, frasil_store::Table::Key)
        .await
        .unwrap()
        .into_iter()
        .any(|(stored, _)| stored == item)
}

/// A store that holds a removal Carol placed without its key, as an older
/// version could leave it, is read back: the load takes the key from the
/// removal's wrap again, and keeps it at rest, so that the removal counts
/// as placed if it is ever pending again after a restart.
#[tokio::test]
async fn a_key_taken_at_load_is_kept_at_rest() {
    let (alice, _bob, carol, _store, platform, sealed, space, removal, _) =
        removal_pending_at(3).await;
    carry(&alice, &carol, space).await;
    assert!(stores_key_of(&carol, space, removal).await);
    {
        let mut item = vec![frasil_store::tables::KeyKind::Rotation.code()];
        item.extend_from_slice(&removal.0);
        let mut state = carol.lock().await;
        let mut batch = crate::at_rest::Batch::default();
        state
            .vault
            .delete(&mut batch, &space.0, frasil_store::Table::Key, &item);
        state.vault.commit(batch).await.unwrap();
    }
    assert!(!stores_key_of(&carol, space, removal).await);
    drop(carol);
    let carol = reopened(platform, &sealed, 3).await;
    assert!(
        carol
            .read(&space, |r| r.secrets_held(&removal))
            .await
            .unwrap()
    );
    assert!(
        stores_key_of(&carol, space, removal).await,
        "the key taken at load is not kept"
    );
}

/// Carol, a full device on a store the test can make fail, writes in a
/// team with Dave and Erin and administers a project the team is granted
/// to. Alice removes Erin from the team, then Dave, and Carol holds Dave's
/// removal pending on Erin's. The commit that places both fails; Carol then
/// rotates the project, leaving Dave out, and stops. Returns Alice, Dave,
/// Carol read back, the team, the project and Dave's removal.
async fn removed_in_a_failed_commit_then_rotated_elsewhere()
-> (Engine, Engine, Engine, EventId, EventId, EventId) {
    use std::sync::Arc;
    use std::sync::atomic::Ordering::SeqCst;
    let alice = device(1).await;
    let dave = device(4).await;
    let erin = device(5).await;
    let store = Arc::new(Failing {
        inner: frasil_store::MemoryStore::new(),
        failing: std::sync::atomic::AtomicBool::new(false),
    });
    let platform = Platform::new(
        Arc::clone(&store) as Arc<dyn frasil_store::Store>,
        Arc::new(crate::advanced::MemorySlot::new()) as Arc<dyn frasil_store::DeviceBoundSlot>,
    );
    let (carol, sealed) =
        Engine::create(platform.clone(), &[3; 32], AdapterRegistry::with_builtins())
            .await
            .unwrap();
    let sealed = sealed.to_vec();
    let team = alice.create_space().await.unwrap();
    let project = alice.create_space().await.unwrap();
    for (space, to, level) in [
        (team, &carol, Level::Write),
        (team, &dave, Level::Write),
        (team, &erin, Level::Write),
        (project, &carol, Level::Administer),
    ] {
        alice
            .grant_device_at(
                space,
                to.public_keys().clone(),
                level,
                (level == Level::Administer).then_some(10),
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
    }
    alice
        .grant_space(project, team, Level::Write)
        .await
        .unwrap();
    for space in [team, project] {
        for to in [&carol, &dave] {
            carry(&alice, to, space).await;
        }
    }
    alice
        .remove(team, MemberRef::device(erin.device_id()))
        .await
        .unwrap();
    let removal = alice
        .remove(team, MemberRef::device(dave.device_id()))
        .await
        .unwrap();
    let only: Vec<Vec<u8>> = alice
        .events(&team)
        .await
        .into_iter()
        .filter(|signed| frasil_events::decode(signed).unwrap().id() == removal)
        .collect();
    carol.ingest(team, only).await.unwrap();
    store.failing.store(true, SeqCst);
    assert!(carol.ingest(team, alice.events(&team).await).await.is_err());
    store.failing.store(false, SeqCst);
    assert!(
        carol
            .read(&team, |r| r.log().unwrap().contains(removal))
            .await
            .unwrap()
    );
    let before = carol.heal(project).await.unwrap();
    dave.ingest(project, carol.events(&project).await)
        .await
        .unwrap();
    assert!(
        !dave
            .read(&project, |r| r.secrets_held(&before))
            .await
            .unwrap(),
        "Dave holds the rotation Carol signed on the removal"
    );
    drop(carol);
    let carol = reopened(platform, &sealed, 3).await;
    (alice, dave, carol, team, project, removal)
}

/// Carol places Dave's removal from a team, and the commit that keeps it
/// fails; she then rotates a project the team is granted to, which
/// succeeds, and stops. Read back, the removal is pending and she holds
/// its key, which the project's commit kept: it counts as placed, and she
/// changes no keys in the project until a sync places it again. Once
/// synced, her rotation gives Dave nothing.
#[tokio::test]
async fn a_key_a_failed_commit_did_not_keep_is_kept_by_a_commit_in_another_space() {
    let (alice, dave, carol, team, project, removal) =
        removed_in_a_failed_commit_then_rotated_elsewhere().await;
    assert!(
        !carol
            .read(&team, |r| r.log().unwrap().contains(removal))
            .await
            .unwrap()
    );
    assert!(
        carol
            .read(&team, |r| r.secrets_held(&removal))
            .await
            .unwrap(),
        "the removal's key was not kept"
    );
    assert!(!carol.may_sign(&project).await);
    assert_eq!(
        carol.heal(project).await.map(|_| ()),
        Err(Error::SyncBeforeWriting)
    );
    carry(&alice, &carol, team).await;
    assert!(carol.may_sign(&project).await);
    let rotation = carol.heal(project).await.unwrap();
    dave.ingest(project, carol.events(&project).await)
        .await
        .unwrap();
    assert!(
        !dave
            .read(&project, |r| r.secrets_held(&rotation))
            .await
            .unwrap(),
        "Dave holds the keys of the rotation"
    );
}

/// Carol read back from her store.
async fn reopened(platform: Platform, sealed: &[u8], key: u8) -> Engine {
    Engine::open(
        platform,
        sealed,
        &[key; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .unwrap()
}

/// 64 space events of 1 MiB each by `signer` in `space`, a chain whose
/// first rests on a parent no one holds: none can be placed, and together
/// they fill [`crate::replica::MAX_PENDING_BYTES`].
fn unplaceable(
    signer: &frasil_crypto::schemes::Signer,
    space: EventId,
    first: u64,
) -> Vec<Vec<u8>> {
    let mut prev = EventId([77; 32]);
    let mut out = Vec::new();
    for n in 0..64u64 {
        let make = |pad: usize| {
            frasil_events::envelope::Envelope {
                kind: frasil_events::kind::SPACE,
                log: Some(space),
                ed: *signer.identity_key(),
                kc: *signer.kc(),
                seq: first + n,
                prev: Some(prev),
                parents: vec![prev],
                cuts: Vec::new(),
                body: vec![0u8; pad],
                scheme: frasil_crypto::schemes::Scheme::Hybrid,
            }
            .sign(signer)
        };
        let over = make(1_000_000).len() - 1_000_000;
        let signed = make((1 << 20) - over);
        assert_eq!(signed.len(), 1 << 20);
        prev = frasil_events::decode(&signed).unwrap().id();
        out.push(signed);
    }
    out
}

/// Of `from`'s events in a space, those with the given IDs.
async fn only(from: &Engine, space: EventId, ids: &[EventId]) -> Vec<Vec<u8>> {
    from.events(&space)
        .await
        .into_iter()
        .filter(|signed| ids.contains(&frasil_events::decode(signed).unwrap().id()))
        .collect()
}

/// Whether Carol's store holds an `event` record of an event.
async fn stores_event(carol: &Engine, space: EventId, id: EventId) -> bool {
    let state = carol.lock().await;
    state
        .vault
        .scan(&space.0, frasil_store::Table::Event)
        .await
        .unwrap()
        .into_iter()
        .any(|(item, _)| item == id.0)
}

/// Who signs the events that fill the pending limit at Carol.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Filler {
    /// Bob, a writer.
    Writer,
    /// A device that was never a member.
    Stranger,
    /// Bob, an administrator.
    Administrator,
}

/// Carol, an administrator, partial or full, holds 64 MiB of space events
/// that cannot be placed, signed as `filler` says, and restarts. Alice then
/// writes a unit and removes Bob, and the removal reaches Carol before the
/// unit it cites, which she asks for by ID. Returns Alice, Bob, Carol, the
/// space and the removal, once Carol fetched what she asked for.
async fn removal_after_the_limit_filled(
    partial: bool,
    filler: Filler,
) -> (Engine, Engine, Engine, EventId, EventId) {
    let alice = device(1).await;
    let bob = device(2).await;
    let platform = if partial {
        Platform::memory().holding_streams_only()
    } else {
        Platform::memory()
    };
    let (carol, sealed) =
        Engine::create(platform.clone(), &[3; 32], AdapterRegistry::with_builtins())
            .await
            .unwrap();
    let sealed = sealed.to_vec();
    let space = alice.create_space().await.unwrap();
    let bobs = if filler == Filler::Administrator {
        Level::Administer
    } else {
        Level::Write
    };
    for (to, level, rank) in [(&bob, bobs, 20), (&carol, Level::Administer, 10)] {
        alice
            .grant_device_at(
                space,
                to.public_keys().clone(),
                level,
                (level == Level::Administer).then_some(rank),
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
    }
    carry(&alice, &bob, space).await;
    carry(&alice, &carol, space).await;
    let stranger = frasil_crypto::schemes::Signer::from_seeds(&[88; 32], &[89; 32], None);
    let signer = if filler == Filler::Stranger {
        &stranger
    } else {
        bob.signer()
    };
    carol
        .ingest(space, unplaceable(signer, space, 50))
        .await
        .unwrap();
    drop(carol);
    let carol = reopened(platform, &sealed, 3).await;
    let document = alice.new_document().unwrap();
    let unit = alice
        .edit_document(space, &document, |d| {
            d.get_text("body").insert(0, "1").unwrap();
        })
        .await
        .unwrap();
    let removal = alice
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    let got = carol
        .ingest(space, only(&alice, space, &[removal]).await)
        .await
        .unwrap();
    assert!(
        carol
            .read(&space, |r| r.event(removal).is_some())
            .await
            .unwrap(),
        "the removal was dropped on arrival"
    );
    assert!(
        got.wanted.contains(&unit),
        "Carol does not ask for the unit"
    );
    // What she asks for, as a peer answers it, until nothing is left.
    for _ in 0..4 {
        let wanted: Vec<EventId> = carol
            .read(&space, |r| r.wanted())
            .await
            .unwrap()
            .into_iter()
            .collect();
        if wanted.is_empty() {
            break;
        }
        carol
            .ingest(space, only(&alice, space, &wanted).await)
            .await
            .unwrap();
    }
    (alice, bob, carol, space, removal)
}

/// A writer's or a stranger's events that cannot be placed fill the
/// pending limit at Carol before a restart; Alice's removal of Bob arrives
/// after it: it is kept, placed once Carol fetched what it cites, and what
/// she signs then gives Bob nothing.
async fn a_removal_is_placed_after_others_filled_the_limit(partial: bool, filler: Filler) {
    let (_alice, bob, carol, space, removal) =
        removal_after_the_limit_filled(partial, filler).await;
    let (placed, level) = carol
        .read(&space, |r| {
            (
                r.log().unwrap().contains(removal),
                r.level_of(&bob.device_id()),
            )
        })
        .await
        .unwrap();
    assert_eq!((placed, level), (true, None));
    assert!(carol.may_sign(&space).await);
    let rotation = carol.heal(space).await.unwrap();
    bob.ingest(space, carol.events(&space).await).await.unwrap();
    assert!(
        !bob.read(&space, |r| r.secrets_held(&rotation))
            .await
            .unwrap(),
        "Bob holds the keys of the rotation"
    );
}

#[tokio::test]
async fn a_removal_is_placed_after_a_writers_events_filled_the_limit_at_a_partial_device() {
    a_removal_is_placed_after_others_filled_the_limit(true, Filler::Writer).await;
}

#[tokio::test]
async fn a_removal_is_placed_after_a_writers_events_filled_the_limit_at_a_full_device() {
    a_removal_is_placed_after_others_filled_the_limit(false, Filler::Writer).await;
}

#[tokio::test]
async fn a_removal_is_placed_after_a_strangers_events_filled_the_limit_at_a_partial_device() {
    a_removal_is_placed_after_others_filled_the_limit(true, Filler::Stranger).await;
}

#[tokio::test]
async fn a_removal_is_placed_after_a_strangers_events_filled_the_limit_at_a_full_device() {
    a_removal_is_placed_after_others_filled_the_limit(false, Filler::Stranger).await;
}

/// Bob, an administrator, fills the pending limit at Carol with events
/// that cannot be placed, and Carol restarts: they keep her from changing
/// members or keys, and are never dropped. Alice's removal of Bob arrives
/// after them: it is kept and placed, so Bob reads none of what Carol
/// writes from then on.
async fn a_removal_of_the_administrator_that_filled_the_limit_is_placed(partial: bool) {
    let (_alice, bob, carol, space, removal) =
        removal_after_the_limit_filled(partial, Filler::Administrator).await;
    let (placed, level) = carol
        .read(&space, |r| {
            (
                r.log().unwrap().contains(removal),
                r.level_of(&bob.device_id()),
            )
        })
        .await
        .unwrap();
    assert_eq!((placed, level), (true, None));
    assert!(!carol.may_sign(&space).await);
    let document = carol.new_document().unwrap();
    carol
        .edit_document(space, &document, |d| {
            d.get_text("body").insert(0, "after").unwrap();
        })
        .await
        .unwrap();
    bob.ingest(space, carol.events(&space).await).await.unwrap();
    let read = bob
        .document(&space, &document.stream())
        .await
        .ok()
        .map(|d| d.get_text("body").to_string());
    assert!(
        read.as_deref().is_none_or(|text| !text.contains("after")),
        "Bob reads Carol's edit: {read:?}"
    );
}

#[tokio::test]
async fn a_removal_of_the_administrator_that_filled_the_limit_is_placed_at_a_partial_device() {
    a_removal_of_the_administrator_that_filled_the_limit_is_placed(true).await;
}

#[tokio::test]
async fn a_removal_of_the_administrator_that_filled_the_limit_is_placed_at_a_full_device() {
    a_removal_of_the_administrator_that_filled_the_limit_is_placed(false).await;
}

/// Bob, an administrator, fills what Carol's store keeps of pending events
/// with events that cannot be placed, and Carol restarts. Alice's removal
/// of Bob then waits for the unit it cites: it is kept in memory only, so
/// that what the store keeps pending does not grow, and once placed it is
/// stored. Had Carol stopped before, the removal, never placed, comes again
/// by a sync. Erin's events that cannot be placed, past the share, are not
/// stored either, and a restart keeps Bob's.
#[tokio::test]
async fn a_pending_event_past_what_the_store_keeps_is_kept_in_memory_only() {
    let alice = device(1).await;
    let bob = device(2).await;
    let erin = device(5).await;
    let platform = Platform::memory();
    let (carol, sealed) =
        Engine::create(platform.clone(), &[3; 32], AdapterRegistry::with_builtins())
            .await
            .unwrap();
    let sealed = sealed.to_vec();
    let space = alice.create_space().await.unwrap();
    for (to, level, rank) in [
        (&bob, Level::Administer, 20),
        (&erin, Level::Administer, 30),
        (&carol, Level::Administer, 10),
    ] {
        alice
            .grant_device_at(
                space,
                to.public_keys().clone(),
                level,
                Some(rank),
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
    }
    carry(&alice, &carol, space).await;
    let bobs = unplaceable(bob.signer(), space, 50);
    let bobs_ids: Vec<EventId> = bobs
        .iter()
        .map(|signed| frasil_events::decode(signed).unwrap().id())
        .collect();
    carol.ingest(space, bobs).await.unwrap();
    drop(carol);
    let carol = reopened(platform.clone(), &sealed, 3).await;
    let pending = |carol: Engine| async move {
        carol
            .read(&space, |r| r.log().unwrap().pending_count())
            .await
            .unwrap()
    };
    assert_eq!(pending(carol.clone()).await, 64);

    // Erin's are held, but not stored.
    let erins = unplaceable(erin.signer(), space, 50);
    let erins_first = frasil_events::decode(&erins[0]).unwrap().id();
    carol.ingest(space, erins).await.unwrap();
    assert_eq!(pending(carol.clone()).await, 128);
    assert!(!stores_event(&carol, space, erins_first).await);

    let document = alice.new_document().unwrap();
    alice
        .edit_document(space, &document, |d| {
            d.get_text("body").insert(0, "1").unwrap();
        })
        .await
        .unwrap();
    let removal = alice
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    carol
        .ingest(space, only(&alice, space, &[removal]).await)
        .await
        .unwrap();
    assert!(
        carol
            .read(&space, |r| r.event(removal).is_some())
            .await
            .unwrap()
    );
    assert!(!stores_event(&carol, space, removal).await);

    // Stopped now, the removal is gone, and a sync brings it again.
    drop(carol);
    let carol = reopened(platform.clone(), &sealed, 3).await;
    assert!(
        carol
            .read(&space, |r| r.event(removal).is_none())
            .await
            .unwrap()
    );
    assert_eq!(pending(carol.clone()).await, 64);
    for id in &bobs_ids {
        assert!(stores_event(&carol, space, *id).await);
    }
    carol
        .ingest(space, only(&alice, space, &[removal]).await)
        .await
        .unwrap();
    assert!(!stores_event(&carol, space, removal).await);
    carol
        .ingest(space, alice.events(&space).await)
        .await
        .unwrap();
    assert!(
        carol
            .read(&space, |r| r.log().unwrap().contains(removal))
            .await
            .unwrap()
    );
    assert!(
        stores_event(&carol, space, removal).await,
        "a placed event is not stored"
    );
    drop(carol);
    let carol = reopened(platform, &sealed, 3).await;
    assert!(
        carol
            .read(&space, |r| r.log().unwrap().contains(removal))
            .await
            .unwrap()
    );
    assert_eq!(pending(carol).await, 64);
}

/// What `device` holds of a space, but its units.
async fn frame_events(device: &Engine, space: EventId) -> Vec<Vec<u8>> {
    device
        .events(&space)
        .await
        .into_iter()
        .filter(|signed| {
            frasil_events::decode(signed)
                .is_ok_and(|event| event.kind() != frasil_events::kind::UNIT)
        })
        .collect()
}

/// A refresh tries the key deliveries of what it placed before it ends,
/// though it also took body keys. Bob, admitted from now on, takes in one
/// batch a body-keys unit he opens and Alice's removal of Carol, which
/// delivers him the key of its rotation: once the batch is in, he opened
/// the event the body key is for and holds the removal's key, and his store
/// keeps it with the removal.
#[tokio::test]
async fn a_refresh_that_takes_body_keys_takes_the_keys_of_what_it_placed() {
    let alice = device(1).await;
    let bob = device(2).await;
    let carol = device(3).await;
    let space = alice.create_space().await.unwrap();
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
    carry(&alice, &carol, space).await;
    // Carol heals beside Bob's break, which he cannot open until a body
    // key comes (admission.md, "Top-ups").
    let heal = carol.heal(space).await.unwrap();
    let admitting = alice
        .grant_device(
            space,
            bob.public_keys().clone(),
            Level::Write,
            HistoryMode::FromNowOn,
            Via::Code,
        )
        .await
        .unwrap();
    let snapshot = alice.newcomer_snapshot(&space, admitting).await.unwrap();
    bob.adopt_snapshot(space, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    bob.ingest(space, frame_events(&alice, space).await)
        .await
        .unwrap();
    bob.ingest(space, frame_events(&carol, space).await)
        .await
        .unwrap();
    alice
        .ingest(space, carol.events(&space).await)
        .await
        .unwrap();
    alice.heal(space).await.unwrap();
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    let sealed = |bob: Engine| async move {
        bob.read(&space, |r| {
            r.status(&heal)
                .and_then(|status| status.class())
                .map(frasil_base::errors::Class::name)
        })
        .await
        .unwrap()
    };
    assert_eq!(sealed(bob.clone()).await, Some("Sealed"));

    alice.publish_body_keys(space, &[heal]).await.unwrap();
    let removal = alice
        .remove(space, MemberRef::device(carol.device_id()))
        .await
        .unwrap();
    bob.ingest(space, alice.events(&space).await).await.unwrap();
    assert_ne!(
        sealed(bob.clone()).await,
        Some("Sealed"),
        "the body key was not taken"
    );
    assert!(
        bob.read(&space, |r| r.log().unwrap().contains(removal))
            .await
            .unwrap()
    );
    assert!(
        bob.read(&space, |r| r.secrets_held(&removal))
            .await
            .unwrap(),
        "the refresh did not take the removal's key"
    );
    assert!(stores_key_of(&bob, space, removal).await);
}

/// What passes the pending limits at Carol while Erin's grant waits.
#[cfg(feature = "partial-replicas")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum Past {
    /// 64 MiB of events Bob signed, whom Erin removes: the limit in all.
    Bob,
    /// More events of Erin's own than one author may have pending.
    Erin,
}

/// Alice makes Erin an administrator and Erin removes Bob; Carol, a partial
/// device whose store keeps no witnesses, places both and restarts, so that
/// the grant and the removal wait again and no record names Erin. Events
/// past a pending limit drop neither: after a second restart, Alice's unit
/// alone places the grant, and Carol still waits for the removal.
#[cfg(feature = "partial-replicas")]
async fn a_removal_whose_authors_grant_waits_is_kept(past: Past) {
    let alice = device(1).await;
    let bob = device(2).await;
    let erin = device(6).await;
    let platform = Platform::memory().holding_streams_only();
    let (carol, sealed) =
        Engine::create(platform.clone(), &[3; 32], AdapterRegistry::with_builtins())
            .await
            .unwrap();
    let sealed = sealed.to_vec();
    carol.keep_witnesses_in_memory(true);
    let space = alice.create_space().await.unwrap();
    let grant = async |to: &Engine, level, rank| {
        alice
            .grant_device_at(
                space,
                to.public_keys().clone(),
                level,
                rank,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
    };
    let write = async |device: &Engine, document: &_| {
        device
            .edit_document(space, document, |d| {
                d.get_text("body").insert(0, "1").unwrap();
            })
            .await
            .unwrap()
    };
    grant(&bob, Level::Write, None).await;
    grant(&carol, Level::Administer, Some(10)).await;
    for other in [&bob, &carol, &erin] {
        carry(&alice, other, space).await;
    }
    let carols = carol.new_document().unwrap();
    write(&carol, &carols).await;
    carry(&carol, &alice, space).await;
    let alices = alice.new_document().unwrap();
    let unit = write(&alice, &alices).await;
    grant(&erin, Level::Administer, Some(10)).await;
    carry(&alice, &erin, space).await;
    if past == Past::Erin {
        // In the document Carol has open, whose units she holds whole. The
        // check of each refresh against a full one takes most of the time
        // of a thousand edits.
        crate::replica::Replica::pause_refresh_checks(true);
        for _ in 0..=crate::replica::MAX_PENDING_PER_AUTHOR {
            write(&erin, &carols).await;
        }
        crate::replica::Replica::pause_refresh_checks(false);
    }
    let erins = erin.new_document().unwrap();
    write(&erin, &erins).await;
    let removal = erin
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    carry(&alice, &carol, space).await;
    carry(&erin, &carol, space).await;
    let placed = async |carol: &Engine| {
        carol
            .read(&space, |r| r.log().unwrap().contains(removal))
            .await
            .unwrap()
    };
    assert!(placed(&carol).await);

    drop(carol);
    let carol = reopened(platform.clone(), &sealed, 3).await;
    carol.keep_witnesses_in_memory(true);
    assert!(!placed(&carol).await);
    assert!(!carol.may_sign(&space).await);
    if past == Past::Bob {
        carol
            .ingest(space, unplaceable(bob.signer(), space, 50))
            .await
            .unwrap();
    }
    // An edit Carol cannot place yet: the limits are kept as it arrives.
    let later = write(&alice, &alices).await;
    carol
        .ingest(space, only(&alice, space, &[later]).await)
        .await
        .unwrap();
    assert!(stores_event(&carol, space, removal).await);

    drop(carol);
    let carol = reopened(platform, &sealed, 3).await;
    carol.keep_witnesses_in_memory(true);
    carol
        .ingest(space, only(&alice, space, &[unit]).await)
        .await
        .unwrap();
    assert_eq!(
        carol
            .read(&space, |r| r.level_of(&erin.device_id()))
            .await
            .unwrap(),
        Some(Level::Administer)
    );
    assert!(!placed(&carol).await);
    assert_eq!(
        carol.heal(space).await.map(|_| ()),
        Err(Error::SyncBeforeWriting)
    );
}

#[cfg(feature = "partial-replicas")]
#[tokio::test]
async fn a_removed_members_events_drop_no_removal_whose_authors_grant_waits() {
    a_removal_whose_authors_grant_waits_is_kept(Past::Bob).await;
}

#[cfg(feature = "partial-replicas")]
#[tokio::test]
async fn an_administrators_own_events_drop_no_removal_while_its_grant_waits() {
    a_removal_whose_authors_grant_waits_is_kept(Past::Erin).await;
}
