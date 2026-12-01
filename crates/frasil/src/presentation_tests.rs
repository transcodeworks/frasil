//! What a device shows a peer of a space it follows (ext-unhosted-spaces.md,
//! "The client's rule" and "Before the genesis"), in every build, with or
//! without the `ext-unhosted-spaces` feature: a space followed over a
//! member connection is shown to no peer until its genesis is read; one
//! followed through peers is; an unhosted genesis keeps it off every peer.
//! A grant in an unhosted space needs the feature; the rest runs in every
//! build.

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
        .create_space_as(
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
async fn shown(unhosted: bool, through_peers: bool) -> (bool, bool) {
    let founder = engine(1).await;
    let newcomer = engine(2).await;
    let space = space(&founder, unhosted).await;
    let welcome = forged(&newcomer, space.0, &founder);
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
    (before, after)
}

#[tokio::test]
async fn a_space_followed_over_a_member_connection_is_shown_once_its_genesis_reads_hosted() {
    assert_eq!(shown(false, false).await, (false, true));
}

#[cfg(feature = "ext-unhosted-spaces")]
#[tokio::test]
async fn an_unhosted_space_followed_over_a_member_connection_is_never_shown() {
    assert_eq!(shown(true, false).await, (false, false));
}

#[tokio::test]
async fn a_space_followed_through_peers_is_shown_before_its_genesis() {
    assert_eq!(shown(false, true).await, (true, true));
}

/// A welcome to an unhosted space through peers, from a sender that broke
/// the rule: the space is shown on that route until the genesis reads,
/// then leaves the peers.
#[cfg(feature = "ext-unhosted-spaces")]
#[tokio::test]
async fn an_unhosted_space_followed_through_peers_leaves_them_once_the_genesis_reads() {
    assert_eq!(shown(true, true).await, (true, false));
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
