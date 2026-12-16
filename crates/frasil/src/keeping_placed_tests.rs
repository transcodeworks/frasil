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
