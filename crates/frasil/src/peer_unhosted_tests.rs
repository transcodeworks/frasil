//! What a connection to a peer carries of an unhosted space
//! (ext-unhosted-spaces.md, "The client's rule"), against a peer this test
//! stands in for: a socket whose other end sends the peer's `Hello` and
//! records every message the device sends. Nothing of the space is
//! presented, and a mailbox ask of it is answered `unhosted` before
//! anything reaches the peer.

use crate::advanced::{AdapterRegistry, Engine, Platform};
use crate::peer::socket::{Cancel, ServerSocket, connect_socket};
use crate::peer::{MailboxAsk, PeerHandle};
use frasil_events::EventId;
use frasil_space::{Descriptor, DescriptorKind, Policy};
use frasil_store::BoxFuture;
use frasil_transport::codes::Service;
use frasil_transport::peer::{Limits, PeerHello};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;

/// The peer's end of one connection: what the device sent on it.
struct Recording {
    sent: Mutex<Vec<Vec<u8>>>,
    from_peer: tokio::sync::Mutex<mpsc::UnboundedReceiver<Vec<u8>>>,
    /// Keeps the peer's side open.
    _to_device: mpsc::UnboundedSender<Vec<u8>>,
}

impl Recording {
    fn open() -> Arc<Self> {
        let (to_device, from_peer) = mpsc::unbounded_channel();
        let _ = to_device.send(PeerHello::encode(
            &[9; 32],
            &[Service::Relay, Service::Store, Service::Mailbox],
            &Limits::PROTOCOL,
        ));
        Arc::new(Self {
            sent: Mutex::new(Vec::new()),
            from_peer: tokio::sync::Mutex::new(from_peer),
            _to_device: to_device,
        })
    }

    /// Whether any message the device sent carries `bytes`.
    fn carried(&self, bytes: &[u8]) -> bool {
        self.sent
            .lock()
            .unwrap()
            .iter()
            .any(|message| message.windows(bytes.len()).any(|at| at == bytes))
    }
}

impl ServerSocket for Recording {
    fn send<'a>(&'a self, message: &'a [u8]) -> BoxFuture<'a, Result<(), String>> {
        self.sent.lock().unwrap().push(message.to_vec());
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

    fn close(&self) {}

    fn request<'a>(
        &'a self,
        _method: &'a str,
        _url: &'a str,
        _authorization: &'a str,
        _body: Option<&'a [u8]>,
        _abort: &'a Cancel,
    ) -> BoxFuture<'a, Result<(u16, Vec<u8>), String>> {
        Box::pin(async { Err("no HTTP here".to_owned()) })
    }

    fn spawn(&self, task: BoxFuture<'static, ()>) {
        tokio::spawn(task);
    }

    fn sleep(&self, duration: Duration) -> BoxFuture<'static, ()> {
        Box::pin(tokio::time::sleep(duration))
    }
}

async fn engine() -> Engine {
    Engine::create(
        Platform::memory(),
        &[81; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .unwrap()
    .0
}

/// A device that holds a hosted and an unhosted space, connected to the
/// peer with both named: the connection and the peer's record of it.
async fn connected() -> (Engine, EventId, EventId, PeerHandle, Arc<Recording>) {
    let device = engine().await;
    let hosted = device.create_space().await.unwrap();
    let unhosted = device
        .create_space_as(
            Policy::default(),
            Descriptor {
                kind: DescriptorKind::Unhosted,
                parent: None,
                application: None,
            },
        )
        .await
        .unwrap();
    let peer = Recording::open();
    let handle = connect_socket(
        &device,
        "https://peer.example",
        peer.clone(),
        vec![hosted, unhosted],
    )
    .await
    .unwrap();
    (device, hosted, unhosted, handle, peer)
}

/// A connection named both spaces presents the hosted one alone: the peer
/// never receives the unhosted space's ID.
#[tokio::test]
async fn a_connection_presents_no_unhosted_space() {
    let (_device, hosted, unhosted, _handle, peer) = connected().await;
    tokio::time::timeout(Duration::from_secs(10), async {
        while !peer.carried(&hosted.0) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the hosted space presented");
    assert!(!peer.carried(&unhosted.0));
}

/// A mailbox ask of an unhosted space, an invite drop that only a sender
/// that breaks the rule would make, is answered `unhosted` at once, and
/// nothing of it reaches the peer.
#[cfg(feature = "ext-invite-links")]
#[tokio::test]
async fn a_mailbox_ask_of_an_unhosted_space_is_answered_unhosted() {
    let (_device, _, unhosted, handle, peer) = connected().await;
    let address = [0xA7; 32];
    let answer = tokio::time::timeout(
        Duration::from_secs(10),
        handle.mailbox(MailboxAsk::DropPut {
            space: unhosted,
            address,
            drop: vec![0xD5; 48],
            lifetime: 3600,
        }),
    )
    .await
    .expect("answered at once");
    assert_eq!(answer, Err(crate::Error::Connection("unhosted".to_owned())));
    assert!(!peer.carried(&address));
    assert!(!peer.carried(&unhosted.0));
}
