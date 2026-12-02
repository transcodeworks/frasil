//! The mark of an unhosted space is read straight from the genesis the
//! replica holds, with no resolution of the space, in every build
//! (ext-unhosted-spaces.md, "The client's rule"): a replica whose
//! resolution never ran, or failed, knows it all the same, and one that
//! cannot open the genesis treats the space as shown to no peer.

use super::*;
use crate::advanced::{AdapterRegistry, Engine, Platform};
use frasil_space::{Descriptor, DescriptorKind, Policy};

async fn genesis(unhosted: bool) -> (Event, RotationSecrets) {
    let (engine, _) = Engine::create(
        Platform::memory(),
        &[9; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .unwrap();
    let kind = if unhosted {
        DescriptorKind::Unhosted
    } else {
        DescriptorKind::Space
    };
    let made = crate::writer::new_space(
        engine.platform(),
        engine.signer(),
        engine.public_keys(),
        Policy::default(),
        Descriptor {
            kind,
            parent: None,
            application: None,
        },
    )
    .unwrap();
    let fresh = made.genesis.fresh.as_ref().unwrap();
    let secrets = RotationSecrets {
        content: Some(fresh.content.clone()),
        upload: None,
        grant: None,
    };
    (
        frasil_events::decode(&made.genesis.signed).unwrap(),
        secrets,
    )
}

#[tokio::test]
async fn the_mark_is_read_from_the_genesis_with_no_resolution() {
    for unhosted in [false, true] {
        let (genesis, secrets) = genesis(unhosted).await;
        let mut replica = Replica::new(genesis.id());
        assert_eq!(replica.mark(), Mark::Unknown);
        assert!(!replica.shown_to_peers(), "nothing before the genesis");
        replica.place(vec![genesis.clone()]);
        assert_eq!(replica.mark(), Mark::Unreadable, "no key yet");
        assert!(!replica.shown_to_peers());
        replica.keep_secrets(genesis.id(), secrets);
        let want = if unhosted {
            Mark::Unhosted
        } else {
            Mark::Hosted
        };
        assert_eq!(replica.mark(), want);
        assert_eq!(replica.shown_to_peers(), !unhosted);
    }
}
