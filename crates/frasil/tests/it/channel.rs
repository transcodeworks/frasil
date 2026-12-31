//! Named live channels between devices over loopback QUIC: typed messages
//! and values, a channel narrowed to a stream apart from the unnarrowed
//! one, the limits of each call, a value set offline or before a member
//! joins, data that is not JSON of the type, and `Space::ephemeral` beside
//! `raw_channel("app")`.
#![cfg(all(feature = "ephemeral", feature = "iroh"))]

use frasil::advanced::ephemeral::{EphemeralChange, EphemeralSlot};
use frasil::advanced::node::Node;
use frasil::advanced::{AdapterRegistry, Engine, Platform};
use frasil::{Device, Error, Level, MemberId, Options, Space, SpaceId, StreamId};
use frasil_crypto::device::DeviceId;
use frasil_events::EventId;
use frasil_space::{HistoryMode, Via};
use frasil_transport::ticket::TicketKind;
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::time::Duration;
use tokio::sync::broadcast;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Cursor {
    x: f32,
    y: f32,
}

const DEADLINE: Duration = Duration::from_secs(20);

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, future)
        .await
        .expect("within the deadline")
}

/// A member of Alice's space: its engine, device, node and copy of the
/// space.
struct Member {
    engine: Engine,
    device: Device,
    node: Node,
    space: Space,
}

impl Member {
    fn id(&self) -> MemberId {
        self.device.id()
    }

    async fn dial(&self, other: &Member) {
        self.node
            .dial(
                &other.node.ticket(TicketKind::Member),
                vec![EventId(*self.space.id().as_bytes())],
            )
            .await
            .unwrap();
    }

    async fn close(self) {
        self.node.close().await;
    }
}

/// Alice and `count` other members of her space, none connected yet.
async fn members(count: usize) -> Vec<Member> {
    let mut engines = Vec::new();
    for _ in 0..=count {
        engines.push(
            Engine::create(
                Platform::memory(),
                &[7; 32],
                AdapterRegistry::with_builtins(),
            )
            .await
            .expect("a device")
            .0,
        );
    }
    let alice = &engines[0];
    let space = alice.create_space().await.unwrap();
    for other in &engines[1..] {
        alice
            .grant_device(
                space,
                other.public_keys().clone(),
                Level::Write,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
    }
    for other in &engines[1..] {
        other.follow(space).await;
        other
            .ingest(space, alice.events(&space).await)
            .await
            .unwrap();
    }
    let mut members = Vec::new();
    for engine in engines {
        let device = Device::from_engine(engine.clone(), Options::new()).unwrap();
        let node = Node::loopback(engine.clone()).await.unwrap();
        let space = device.space(SpaceId::from_bytes(space.0)).await.unwrap();
        members.push(Member {
            engine,
            device,
            node,
            space,
        });
    }
    members
}

/// The first change to the held values that sets `slot`.
async fn set_at(changes: &mut broadcast::Receiver<EphemeralChange>, slot: &EphemeralSlot) {
    within(async {
        loop {
            match changes.recv().await {
                Ok(change) if change.set.contains(slot) => return,
                Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => panic!("the changes ended"),
            }
        }
    })
    .await;
}

fn slot(of: &Member, name: &str, stream: Option<[u8; 16]>) -> EphemeralSlot {
    EphemeralSlot {
        sender: DeviceId(*of.id().as_bytes()),
        name: name.to_owned(),
        stream,
    }
}

/// Watches until the values satisfy `done`, and gives them.
async fn watch_until<T>(
    watch: &mut frasil::Values<T>,
    done: impl Fn(&[frasil::ChannelValue<T>]) -> bool,
) -> Vec<frasil::ChannelValue<T>> {
    within(async {
        loop {
            let values = watch.next().await.expect("the device is open");
            if done(&values) {
                return values;
            }
        }
    })
    .await
}

/// Sends with `send` until `messages` gives one, as the channel is lossy
/// until the connection admits the space.
async fn first_message<T, F, Fut>(messages: &mut frasil::Messages<T>, send: F) -> frasil::Message<T>
where
    F: Fn() -> Fut,
    Fut: Future<Output = ()>,
{
    within(async {
        loop {
            send().await;
            if let Ok(Some(message)) =
                tokio::time::timeout(Duration::from_millis(200), messages.next()).await
            {
                return message;
            }
        }
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_and_a_value_round_trip_typed() {
    let mut members = members(1).await;
    let bob = members.pop().unwrap();
    let alice = members.pop().unwrap();
    let cursor = alice.space.channel::<Cursor>("cursor").unwrap();
    let theirs = bob.space.channel::<Cursor>("cursor").unwrap();
    let mut messages = theirs.subscribe().await.unwrap();
    let mut watch = theirs.watch();
    assert!(watch.next().await.unwrap().is_empty());
    bob.dial(&alice).await;

    let sent = Cursor { x: 1.0, y: 2.0 };
    let message = first_message(&mut messages, || async {
        cursor.send(&sent).await.unwrap();
    })
    .await;
    assert_eq!(message.data, sent);
    assert_eq!(message.from.device, alice.id());
    assert_eq!(message.from.level, Level::Administer);
    assert_eq!(message.from.person, None);

    let value = Cursor { x: 120.0, y: 48.0 };
    cursor.set(&value).await.unwrap();
    assert_eq!(cursor.mine(), Some(value.clone()));
    let values = watch_until(&mut watch, |values| !values.is_empty()).await;
    assert_eq!(values.len(), 1);
    assert_eq!(values[0].from.device, alice.id());
    assert_eq!(values[0].data, value);
    assert!(values[0].age < DEADLINE);
    // Alice lists nobody: never her own value.
    assert!(cursor.values().await.is_empty());

    cursor.clear().await.unwrap();
    watch_until(&mut watch, <[_]>::is_empty).await;
    assert!(theirs.values().await.is_empty());
    alice.close().await;
    bob.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_narrowed_channel_and_the_unnarrowed_one_are_apart() {
    let mut members = members(1).await;
    let bob = members.pop().unwrap();
    let alice = members.pop().unwrap();
    let stream = StreamId::from_bytes([5; 16]);
    let plain = alice.space.channel::<u32>("cursor").unwrap();
    let narrowed = plain.scoped(stream);
    let theirs_plain = bob.space.channel::<u32>("cursor").unwrap();
    let theirs_narrowed = theirs_plain.scoped(stream);
    let mut changes = bob.engine.subscribe_held().await.unwrap();
    plain.set(&1).await.unwrap();
    narrowed.set(&2).await.unwrap();
    bob.dial(&alice).await;
    set_at(&mut changes, &slot(&alice, "cursor", None)).await;
    set_at(&mut changes, &slot(&alice, "cursor", Some([5; 16]))).await;
    let data = |values: Vec<frasil::ChannelValue<u32>>| -> Vec<u32> {
        values.into_iter().map(|value| value.data).collect()
    };
    assert_eq!(data(theirs_plain.values().await), vec![1]);
    assert_eq!(data(theirs_narrowed.values().await), vec![2]);

    // Messages: each subscriber takes only its own channel's, up to a
    // mark sent last on it.
    for (from, to, other) in [
        (&narrowed, &theirs_plain, &plain),
        (&plain, &theirs_narrowed, &narrowed),
    ] {
        let mut messages = to.subscribe().await.unwrap();
        let message = first_message(&mut messages, || async {
            from.send(&7).await.unwrap();
            other.send(&8).await.unwrap();
        })
        .await;
        assert_eq!(message.data, 8);
        while let Ok(Some(message)) =
            tokio::time::timeout(Duration::from_millis(200), messages.next()).await
        {
            assert_eq!(message.data, 8);
        }
    }
    alice.close().await;
    bob.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_call_keeps_to_its_limits() {
    let mut members = members(1).await;
    let bob = members.pop().unwrap();
    let alice = members.pop().unwrap();
    let too_large = |result: frasil::Result<()>| matches!(result, Err(Error::Class("TooLarge")));
    let invalid = |result: &frasil::Result<()>| matches!(result, Err(Error::Invalid(_)));

    // 16,384 bytes of JSON pass, 16,385 do not.
    let text = alice.space.channel::<String>("text").unwrap();
    let fits = "a".repeat(16_382);
    let over = "a".repeat(16_383);
    text.send(&fits).await.unwrap();
    text.set(&fits).await.unwrap();
    assert!(too_large(text.send(&over).await));
    assert!(too_large(text.set(&over).await));
    assert!(too_large(text.send_to(&[bob.id()], &over).await));
    assert_eq!(text.mine(), Some(fits), "the previous value stays");
    let raw = alice.space.raw_channel("raw").unwrap();
    raw.send(&[1; 16_384]).await.unwrap();
    assert!(too_large(raw.send(&[1; 16_385]).await));
    assert!(matches!(raw.set(&[]).await, Err(Error::Invalid(_))));

    // 1 to 16 targets.
    let targets: Vec<MemberId> = (0..17).map(|n| MemberId::from_bytes([n; 32])).collect();
    text.send_to(&targets[..16], &"hi".to_owned())
        .await
        .unwrap();
    assert!(invalid(&text.send_to(&[], &"hi".to_owned()).await));
    assert!(invalid(&text.send_to(&targets, &"hi".to_owned()).await));

    // Names.
    for name in [
        "",
        &"n".repeat(65),
        "a\u{7}b",
        " \t ",
        "frasil/nonce",
        "frasil/cursor",
    ] {
        assert!(
            matches!(alice.space.channel::<u32>(name), Err(Error::Invalid(_))),
            "{name:?}"
        );
        assert!(matches!(
            alice.space.raw_channel(name),
            Err(Error::Invalid(_))
        ));
    }
    alice.space.channel::<u32>(&"n".repeat(64)).unwrap();

    // With a connection open, so that Frasil's own `frasil/nonce` is live:
    // the application's 31st value passes, and the 32nd does not.
    text.clear().await.unwrap();
    let mut changes = bob.engine.subscribe_held().await.unwrap();
    bob.dial(&alice).await;
    set_at(&mut changes, &slot(&alice, "frasil/nonce", None)).await;
    for n in 0..31 {
        let channel = alice.space.channel::<u32>(&format!("value {n}")).unwrap();
        channel.set(&n).await.unwrap();
    }
    let extra = alice.space.channel::<u32>("value 31").unwrap();
    assert!(too_large(extra.set(&31).await));
    assert_eq!(extra.mine(), None);
    // The 31st reaches Bob: the device sent it.
    let last = bob.space.channel::<u32>("value 30").unwrap();
    let mut watch = last.watch();
    let values = watch_until(&mut watch, |values| !values.is_empty()).await;
    assert_eq!(values[0].data, 30);
    alice.close().await;
    bob.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_value_set_offline_arrives_once_the_connection_opens() {
    let mut members = members(1).await;
    let bob = members.pop().unwrap();
    let alice = members.pop().unwrap();
    let cursor = alice.space.channel::<u32>("cursor").unwrap();
    cursor.set(&3).await.unwrap();
    let mut watch = bob.space.channel::<u32>("cursor").unwrap().watch();
    assert!(watch.next().await.unwrap().is_empty());
    bob.dial(&alice).await;
    let values = watch_until(&mut watch, |values| !values.is_empty()).await;
    assert_eq!((values[0].from.device, values[0].data), (alice.id(), 3));
    alice.close().await;
    bob.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_closed_connection_takes_the_value_it_delivered() {
    let mut members = members(1).await;
    let bob = members.pop().unwrap();
    let alice = members.pop().unwrap();
    let cursor = alice.space.channel::<u32>("cursor").unwrap();
    cursor.set(&6).await.unwrap();
    let mut watch = bob.space.channel::<u32>("cursor").unwrap().watch();
    assert!(watch.next().await.unwrap().is_empty());
    bob.dial(&alice).await;
    watch_until(&mut watch, |values| !values.is_empty()).await;
    // Alice's node closes: Bob's only connection to her ends, and her
    // value goes with it, with no frame of hers.
    alice.close().await;
    watch_until(&mut watch, <[_]>::is_empty).await;
    bob.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_joiners_first_watch_holds_the_value() {
    let mut members = members(2).await;
    let carol = members.pop().unwrap();
    let bob = members.pop().unwrap();
    let alice = members.pop().unwrap();
    let cursor = alice.space.channel::<u32>("cursor").unwrap();
    bob.dial(&alice).await;
    cursor.set(&4).await.unwrap();
    let mut at_bob = bob.space.channel::<u32>("cursor").unwrap().watch();
    watch_until(&mut at_bob, |values| !values.is_empty()).await;

    // Carol connects later: once the connection has carried Alice's value,
    // her first watch holds it.
    let mut changes = carol.engine.subscribe_held().await.unwrap();
    carol.dial(&alice).await;
    set_at(&mut changes, &slot(&alice, "cursor", None)).await;
    let values = carol
        .space
        .channel::<u32>("cursor")
        .unwrap()
        .watch()
        .next()
        .await
        .unwrap();
    assert_eq!(values.len(), 1);
    assert_eq!((values[0].from.device, values[0].data), (alice.id(), 4));
    alice.close().await;
    bob.close().await;
    carol.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn data_that_is_not_json_of_the_type_is_skipped_and_counted() {
    let mut members = members(1).await;
    let bob = members.pop().unwrap();
    let alice = members.pop().unwrap();
    let raw = alice.space.raw_channel("cursor").unwrap();
    let typed = alice.space.channel::<Cursor>("cursor").unwrap();
    let theirs = bob.space.channel::<Cursor>("cursor").unwrap();
    let mut changes = bob.engine.subscribe_held().await.unwrap();
    raw.set(b"not json").await.unwrap();
    bob.dial(&alice).await;
    set_at(&mut changes, &slot(&alice, "cursor", None)).await;
    assert!(theirs.values().await.is_empty());
    assert_eq!(theirs.invalid_count(), 1);
    assert!(theirs.values().await.is_empty());
    assert_eq!(theirs.invalid_count(), 1, "a value read again counts once");
    // JSON of another shape is skipped too; a message of the type is not.
    let mut messages = theirs.subscribe().await.unwrap();
    let message = first_message(&mut messages, || async {
        raw.send(b"{\"x\": \"left\"}").await.unwrap();
        typed.send(&Cursor { x: 1.0, y: 1.0 }).await.unwrap();
    })
    .await;
    assert_eq!(message.data, Cursor { x: 1.0, y: 1.0 });
    within(async {
        while theirs.invalid_count() < 2 {
            raw.send(b"[]").await.unwrap();
            let _ = tokio::time::timeout(Duration::from_millis(200), messages.next()).await;
        }
    })
    .await;
    alice.close().await;
    bob.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_spaces_ephemeral_channel_and_raw_channel_app_hear_each_other() {
    let mut members = members(1).await;
    let bob = members.pop().unwrap();
    let alice = members.pop().unwrap();
    bob.dial(&alice).await;
    let mut at_bob = bob
        .space
        .raw_channel("app")
        .unwrap()
        .subscribe()
        .await
        .unwrap();
    let message = first_message(&mut at_bob, || async {
        alice
            .space
            .ephemeral()
            .send(b"from ephemeral")
            .await
            .unwrap();
    })
    .await;
    assert_eq!(message.data, b"from ephemeral");
    assert_eq!(message.from.device, alice.id());

    let mut at_alice = alice.space.ephemeral().subscribe();
    let bobs = bob.space.raw_channel("app").unwrap();
    let (from, data) = within(async {
        loop {
            bobs.send(b"from raw").await.unwrap();
            if let Ok(Some(message)) =
                tokio::time::timeout(Duration::from_millis(200), at_alice.next()).await
            {
                return message;
            }
        }
    })
    .await;
    assert_eq!((from, data), (bob.id(), b"from raw".to_vec()));
    alice.close().await;
    bob.close().await;
}
