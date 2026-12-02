//! What a device shows a peer of a space it follows (ext-unhosted-spaces.md,
//! "The client's rule" and "Before the genesis"), in every build, with or
//! without the `ext-unhosted-spaces` feature: a space followed over a
//! member connection is shown to no peer until its genesis is read, unless
//! its welcome names peers and lacks key 10; one followed through peers is,
//! unless its welcome says it is unhosted, after a restart too; once the
//! genesis is read its mark alone decides, and a welcome whose key 10
//! disagrees with the genesis is refused. A grant in an unhosted space
//! needs the feature; the rest runs in every build.

use crate::advanced::{AdapterRegistry, Engine, Platform};
use crate::received::forged;
use frasil_events::EventId;
use frasil_space::{Descriptor, DescriptorKind, HistoryMode, Level, Policy, Via};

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

async fn space(founder: &Engine, unhosted: bool) -> EventId {
    let kind = if unhosted {
        DescriptorKind::Unhosted
    } else {
        DescriptorKind::Space
    };
    founder
        .create_space_unchecked(
            Policy::default(),
            Descriptor {
                kind,
                parent: None,
                application: None,
            },
        )
        .await
        .unwrap()
}

/// `newcomer` follows `space` by a welcome of `founder`'s, by a member
/// connection or through peers, and whether a peer is shown the space
/// before and after its genesis arrives with the newcomer's grant.
async fn shown(unhosted: bool, through_peers: bool, key_10: bool) -> (bool, bool, bool) {
    let founder = engine(1).await;
    let newcomer = engine(2).await;
    let space = space(&founder, unhosted).await;
    let welcome = frasil_admission::welcome::Welcome {
        unhosted: key_10,
        ..forged(&newcomer, space.0, &founder)
    };
    newcomer
        .begin_welcomed(&welcome, through_peers)
        .await
        .unwrap();
    let before = newcomer.spaces_for_peers().await.contains(&space);
    founder
        .grant_device(
            space,
            newcomer.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    newcomer
        .ingest(space, founder.events(&space).await)
        .await
        .unwrap();
    let after = newcomer.spaces_for_peers().await.contains(&space);
    assert_eq!(after, newcomer.shown_to_peers(&space).await);
    let refused = newcomer.check_mark(&space, key_10).await.is_err();
    (before, after, refused)
}

#[tokio::test]
async fn a_space_followed_over_a_member_connection_is_shown_once_its_genesis_reads_hosted() {
    assert_eq!(shown(false, false, false).await, (false, true, false));
}

#[cfg(feature = "ext-unhosted-spaces")]
#[tokio::test]
async fn an_unhosted_space_followed_over_a_member_connection_is_never_shown() {
    assert_eq!(shown(true, false, true).await, (false, false, false));
}

#[tokio::test]
async fn a_space_followed_through_peers_is_shown_before_its_genesis() {
    assert_eq!(shown(false, true, false).await, (true, true, false));
}

#[cfg(feature = "ext-unhosted-spaces")]
#[tokio::test]
async fn a_welcome_that_says_unhosted_keeps_the_space_off_peers_on_any_route() {
    assert_eq!(shown(true, true, true).await, (false, false, false));
}

/// A sender that left key 10 out of a welcome to an unhosted space: the
/// space is shown on a route through peers until the genesis reads, then
/// leaves them, and the welcome is refused.
#[cfg(feature = "ext-unhosted-spaces")]
#[tokio::test]
async fn a_welcome_without_key_10_to_an_unhosted_space_is_refused_once_the_genesis_reads() {
    assert_eq!(shown(true, true, false).await, (true, false, true));
}

/// Key 10 on a welcome to a hosted space: shown to no peer before the
/// genesis, and refused; once the genesis reads hosted, it alone decides,
/// and a space that stays though its welcome was refused is shown.
#[tokio::test]
async fn a_welcome_with_key_10_to_a_hosted_space_is_refused_and_the_genesis_decides() {
    assert_eq!(shown(false, true, true).await, (false, true, true));
    assert_eq!(shown(false, false, true).await, (false, true, true));
}

/// A welcome handed over a member connection is fetched from peers as well
/// when it names peers and lacks key 10, and is shown to them while it is
/// checked; with key 10, or naming no peer, it is shown to none
/// (admission.md, 3.10 Welcomes, "Taking a welcome").
#[tokio::test]
async fn a_welcome_over_a_member_connection_that_names_peers_is_fetched_from_them() {
    use crate::received::Route;
    let peer = "https://peer.example".to_owned();
    for (peers, key_10, presented) in [
        (vec![peer.clone()], false, true),
        (Vec::new(), false, false),
        (vec![peer], true, false),
    ] {
        let founder = engine(20).await;
        let newcomer = engine(21).await;
        let space = space(&founder, false).await;
        let welcome = frasil_admission::welcome::Welcome {
            peers,
            unhosted: key_10,
            ..forged(&newcomer, space.0, &founder)
        };
        newcomer
            .take_received(&welcome, Route::Member)
            .await
            .unwrap()
            .expect("taken");
        assert_eq!(
            newcomer.spaces_for_peers().await.contains(&space),
            presented,
            "{key_10}"
        );
    }
}

/// A space followed by a route that fetches it from peers, whose genesis
/// the device holds but cannot open yet, is shown to peers again after a
/// restart: the route is kept at rest (at-rest.md, "Tables", `state` key
/// 10). One followed by no such route is shown to none, before the
/// restart or after.
#[tokio::test]
async fn a_space_fetched_from_peers_is_shown_to_them_again_after_a_restart() {
    for fetched in [true, false] {
        let store = std::sync::Arc::new(frasil_store::MemoryStore::new());
        let slot = std::sync::Arc::new(frasil_store::MemorySlot::new());
        let platform = || {
            Platform::new(
                std::sync::Arc::clone(&store) as std::sync::Arc<dyn frasil_store::Store>,
                std::sync::Arc::clone(&slot) as std::sync::Arc<dyn frasil_store::DeviceBoundSlot>,
            )
        };
        let founder = engine(22).await;
        let space = space(&founder, false).await;
        let (reader, sealed) =
            Engine::create(platform(), &[23; 32], AdapterRegistry::with_builtins())
                .await
                .unwrap();
        if fetched {
            reader.follow_from_peers(space).await;
        } else {
            reader.follow(space).await;
        }
        reader
            .ingest(space, founder.events(&space).await)
            .await
            .unwrap();
        let mark = |engine: &Engine| {
            let engine = engine.clone();
            async move {
                engine
                    .read(&space, crate::replica::Replica::mark)
                    .await
                    .unwrap()
            }
        };
        assert_eq!(mark(&reader).await, crate::replica::Mark::Unreadable);
        assert_eq!(reader.spaces_for_peers().await.contains(&space), fetched);
        drop(reader);
        let again = Engine::open(
            platform(),
            &sealed,
            &[23; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .unwrap();
        assert_eq!(mark(&again).await, crate::replica::Mark::Unreadable);
        assert_eq!(
            again.spaces_for_peers().await.contains(&space),
            fetched,
            "after a restart"
        );
    }
}

/// A genesis this device holds but cannot open keeps the space off peers,
/// on a route that does not fetch it from them.
#[tokio::test]
async fn a_genesis_that_does_not_open_keeps_the_space_off_peers() {
    let founder = engine(3).await;
    let reader = engine(4).await;
    let space = space(&founder, false).await;
    reader.follow(space).await;
    reader
        .ingest(space, founder.events(&space).await)
        .await
        .unwrap();
    assert_eq!(
        reader
            .read(&space, crate::replica::Replica::mark)
            .await
            .unwrap(),
        crate::replica::Mark::Unreadable
    );
    assert!(!reader.spaces_for_peers().await.contains(&space));
}

/// The founder of an unhosted space shows it to no peer, and reads the
/// mark from the genesis again after a restart, whatever its resolution
/// does; a build without the feature, which holds the space as a later
/// document's, does too.
#[tokio::test]
async fn an_unhosted_space_is_shown_to_no_peer_after_a_restart() {
    let store = std::sync::Arc::new(frasil_store::MemoryStore::new());
    let slot = std::sync::Arc::new(frasil_store::MemorySlot::new());
    let platform = || {
        Platform::new(
            std::sync::Arc::clone(&store) as std::sync::Arc<dyn frasil_store::Store>,
            std::sync::Arc::clone(&slot) as std::sync::Arc<dyn frasil_store::DeviceBoundSlot>,
        )
    };
    let (founder, sealed) = Engine::create(platform(), &[5; 32], AdapterRegistry::with_builtins())
        .await
        .unwrap();
    let unhosted = space(&founder, true).await;
    let hosted = space(&founder, false).await;
    assert!(founder.is_unhosted(&unhosted).await);
    assert_eq!(founder.spaces_for_peers().await, vec![hosted]);
    drop(founder);
    let again = Engine::open(
        platform(),
        &sealed,
        &[5; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .unwrap();
    assert!(
        again.is_unhosted(&unhosted).await,
        "read from the genesis at rest"
    );
    assert_eq!(again.spaces_for_peers().await, vec![hosted]);
    assert!(
        again
            .administration(&unhosted, |_| Vec::new())
            .await
            .is_none()
    );
}

/// A build without the extension makes no unhosted space, which it would
/// hold as a later document's (ext-unhosted-spaces.md, "A core
/// implementation that lacks this extension").
#[cfg(not(feature = "ext-unhosted-spaces"))]
#[tokio::test]
async fn a_build_without_the_extension_makes_no_unhosted_space() {
    let founder = engine(24).await;
    let made = founder
        .create_space_as(
            Policy::default(),
            Descriptor {
                kind: DescriptorKind::Unhosted,
                parent: None,
                application: None,
            },
        )
        .await;
    assert!(matches!(made, Err(crate::Error::Unhosted(_))), "{made:?}");
    assert!(founder.spaces().await.is_empty());
}

/// A device that forgets a space it was leaving no longer counts as
/// leaving it, so that nothing of a later attach of that space is held
/// for a removal (ext-unhosted-spaces.md, "Leaving").
#[tokio::test]
async fn forgetting_a_space_ends_its_leave() {
    let founder = engine(25).await;
    let space = space(&founder, false).await;
    founder.note_leaving(space, &[]).await;
    assert!(founder.is_leaving(&space).await);
    founder.forget_space(&space).await.unwrap();
    assert!(!founder.is_leaving(&space).await);
}
