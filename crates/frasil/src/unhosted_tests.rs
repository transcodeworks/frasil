//! A blob this device put in an unhosted space may be dropped by the
//! application whatever peers the device has kept for the space: no peer
//! ever holds it there (ext-unhosted-spaces.md, "Retention"). A hosted
//! space that keeps a peer refuses the same drop.

use crate::{Device, Error, Options, Storage};
use frasil_events::EventId;

async fn device(key: u8) -> Device {
    Device::open_with(Storage::Memory, &[key; 32], Options::new().never_restored())
        .await
        .expect("a device")
}

#[tokio::test]
async fn a_put_blob_drops_in_an_unhosted_space_whatever_peers_are_kept() {
    let alice = device(1).await;
    let kept = ["https://peer.example".to_owned()];

    let hosted = alice.create_space().await.unwrap();
    let event = EventId(*hosted.id().as_bytes());
    alice.engine().keep_peer_hints(&event, &kept).await.unwrap();
    let blobs = hosted.create_blobs().unwrap();
    let id = blobs.put(Some("a"), b"bytes").await.unwrap();
    assert!(
        matches!(blobs.drop_local(id).await, Err(Error::NotAllowed(_))),
        "a space with a peer keeps what no peer holds yet"
    );

    let unhosted = alice.create_unhosted_space().await.unwrap();
    let event = EventId(*unhosted.id().as_bytes());
    alice.engine().keep_peer_hints(&event, &kept).await.unwrap();
    let blobs = unhosted.create_blobs().unwrap();
    let id = blobs.put(Some("a"), b"bytes").await.unwrap();
    blobs.drop_local(id).await.unwrap();
    assert_eq!(blobs.local(id).await.unwrap().bytes, 0);
    alice.close().await.unwrap();
}
