//! The channel's timers on tokio's paused clock: the throttle of `set`,
//! the keep-alive, the timeout and the linger. Frames go from one device to
//! another by hand, as a connection would carry them, so that a test drops
//! one, freezes a sender with its connection open, or closes one of two
//! paths.

use super::hub::{KEEP_ALIVE, LINGER, TIMEOUT};
use crate::advanced::{AdapterRegistry, Platform};
use crate::device::Engine;
use crate::{Device, MemberId, Options, Space, SpaceId};
use frasil_ephemeral::replay::Delivery;
use frasil_space::{HistoryMode, Level, Via};
use std::time::Duration;
use tokio::sync::broadcast::{self, error::TryRecvError};

pub(in crate::client) async fn engine(key: u8) -> Engine {
    Engine::create(
        Platform::memory(),
        &[key; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .expect("a device")
    .0
}

/// Alice's space, and Bob's copy of it, each on a device of its own.
async fn alice_and_bob() -> (Space, Space) {
    let alice = engine(1).await;
    let bob = engine(2).await;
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
    let id = SpaceId::of(space);
    let alice = Device::from_engine(alice, Options::new()).unwrap();
    let bob = Device::from_engine(bob, Options::new()).unwrap();
    (alice.space(id).await.unwrap(), bob.space(id).await.unwrap())
}

/// A path from one device to another: the frames the sender sends,
/// delivered to the receiver on each of its connections, numbered as the
/// receiver numbers them, a relaying peer's with an origin.
pub(in crate::client) struct Wire {
    frames: broadcast::Receiver<crate::ephemeral::OutgoingFrame>,
    pub(in crate::client) to: Engine,
    pub(in crate::client) paths: Vec<Delivery>,
}

impl Wire {
    pub(in crate::client) async fn open(from: &Space, to: &Space, paths: Vec<Delivery>) -> Self {
        let frames = from.device.engine().ephemeral_outgoing().await.unwrap();
        Self {
            frames,
            to: to.device.engine().clone(),
            paths,
        }
    }

    /// Carries every frame sent so far on each open path, and gives how
    /// many there were.
    pub(in crate::client) async fn carry(&mut self) -> usize {
        settle().await;
        let mut count = 0;
        loop {
            match self.frames.try_recv() {
                Ok(crate::ephemeral::OutgoingFrame { space, frame, .. }) => {
                    count += 1;
                    for delivery in &self.paths {
                        let _ = self.to.receive_ephemeral(space, &frame, *delivery).await;
                    }
                }
                Err(TryRecvError::Lagged(_)) => {}
                Err(TryRecvError::Empty | TryRecvError::Closed) => break,
            }
        }
        settle().await;
        count
    }

    /// Loses every frame sent so far, and gives how many there were.
    pub(in crate::client) fn lose(&mut self) -> usize {
        let mut count = 0;
        while let Ok(_) | Err(TryRecvError::Lagged(_)) = self.frames.try_recv() {
            count += 1;
        }
        count
    }

    /// One path closes at the receiver.
    pub(in crate::client) async fn close(&mut self, connection: u64) {
        self.paths.retain(|path| path.connection != connection);
        self.to.ephemeral_closed(connection).await;
        settle().await;
    }
}

pub(in crate::client) fn direct(connection: u64) -> Delivery {
    Delivery {
        connection,
        origin: None,
    }
}

pub(in crate::client) fn relayed(connection: u64) -> Delivery {
    Delivery {
        connection,
        origin: Some([7; 8]),
    }
}

/// Lets the background tasks take what has arrived, with no time passing.
pub(in crate::client) async fn settle() {
    for _ in 0..32 {
        tokio::task::yield_now().await;
    }
}

/// The next list a watch yields, within 200 seconds of the paused clock.
async fn next(watch: &mut crate::Values<u32>) -> Vec<crate::ChannelValue<u32>> {
    tokio::time::timeout(Duration::from_secs(200), watch.next())
        .await
        .expect("a list within the deadline")
        .expect("the device is open")
}

/// The devices whose values a channel shows, and their data.
async fn shown(channel: &crate::Channel<u32>) -> Vec<(MemberId, u32)> {
    channel
        .values()
        .await
        .into_iter()
        .map(|value| (value.from.device, value.data))
        .collect()
}

#[tokio::test(start_paused = true)]
async fn two_hundred_sets_in_a_second_send_at_most_31_frames_and_the_last_wins() {
    let (alice, bob) = alice_and_bob().await;
    let mut wire = Wire::open(&alice, &bob, vec![direct(1)]).await;
    let cursor = alice.channel::<u32>("cursor").unwrap();
    let theirs = bob.channel::<u32>("cursor").unwrap();
    let started = tokio::time::Instant::now();
    for x in 0..200 {
        cursor.set(&x).await.unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(started.elapsed() <= Duration::from_secs(1));
    // The last value leaves at the end of its interval, before a keep-alive.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let frames = wire.carry().await;
    assert!((2..=31).contains(&frames), "{frames} frames");
    assert_eq!(cursor.mine(), Some(199));
    assert_eq!(shown(&theirs).await, vec![(alice.device().id(), 199)]);
}

#[tokio::test(start_paused = true)]
async fn a_lost_frame_is_repaired_by_the_keep_alive_within_15_seconds() {
    let (alice, bob) = alice_and_bob().await;
    let mut wire = Wire::open(&alice, &bob, vec![direct(1)]).await;
    let cursor = alice.channel::<u32>("cursor").unwrap();
    let theirs = bob.channel::<u32>("cursor").unwrap();
    let mut watch = theirs.watch();
    assert!(next(&mut watch).await.is_empty());
    let set = tokio::time::Instant::now();
    cursor.set(&5).await.unwrap();
    assert_eq!(wire.lose(), 1, "the frame of the value is lost");
    assert!(shown(&theirs).await.is_empty());
    tokio::time::sleep_until(set + KEEP_ALIVE).await;
    assert_eq!(wire.carry().await, 1, "one frame of the keep-alive");
    let values = next(&mut watch).await;
    assert_eq!(values.len(), 1);
    assert_eq!(values[0].data, 5);
    assert!(set.elapsed() <= KEEP_ALIVE);
}

#[tokio::test(start_paused = true)]
async fn a_frozen_senders_value_goes_at_75_seconds_with_its_connection_open() {
    let (alice, bob) = alice_and_bob().await;
    let mut wire = Wire::open(&alice, &bob, vec![direct(1)]).await;
    let cursor = alice.channel::<u32>("cursor").unwrap();
    let theirs = bob.channel::<u32>("cursor").unwrap();
    let mut watch = theirs.watch();
    assert!(next(&mut watch).await.is_empty());
    cursor.set(&9).await.unwrap();
    wire.carry().await;
    let heard = tokio::time::Instant::now();
    assert_eq!(next(&mut watch).await.len(), 1);
    // Alice freezes: nothing of hers arrives, and the connection stays.
    tokio::time::sleep(TIMEOUT - Duration::from_secs(1)).await;
    let values = theirs.values().await;
    assert_eq!(values.len(), 1);
    assert_eq!(values[0].age, TIMEOUT - Duration::from_secs(1));
    assert!(next(&mut watch).await.is_empty());
    assert_eq!(heard.elapsed(), TIMEOUT);
    assert!(shown(&theirs).await.is_empty());
    // Still held: the next frame of hers shows it again.
    wire.lose();
    cursor.set(&10).await.unwrap();
    wire.carry().await;
    assert_eq!(next(&mut watch).await[0].data, 10);
}

/// A member connection and a relaying peer's connection, both carrying
/// Alice's value of `cursor` to Bob, who watches it.
async fn two_paths() -> (
    Space,
    Wire,
    crate::Channel<u32>,
    crate::Channel<u32>,
    crate::Values<u32>,
) {
    let (alice, bob) = alice_and_bob().await;
    let mut wire = Wire::open(&alice, &bob, vec![direct(1), relayed(2)]).await;
    let cursor = alice.channel::<u32>("cursor").unwrap();
    let theirs = bob.channel::<u32>("cursor").unwrap();
    let mut watch = theirs.watch();
    assert!(next(&mut watch).await.is_empty());
    cursor.set(&1).await.unwrap();
    wire.carry().await;
    assert_eq!(next(&mut watch).await.len(), 1);
    (alice, wire, cursor, theirs, watch)
}

#[tokio::test(start_paused = true)]
async fn with_two_paths_one_closed_the_value_stays() {
    let (alice, mut wire, _cursor, theirs, _watch) = two_paths().await;
    // The member connection that delivered it closes: the peer's may still
    // carry Alice, so her value stays, and her next keep-alive through the
    // peer holds it again.
    wire.close(1).await;
    assert_eq!(shown(&theirs).await, vec![(alice.device().id(), 1)]);
    tokio::time::sleep(KEEP_ALIVE).await;
    assert_eq!(wire.carry().await, 1);
    tokio::time::sleep(LINGER).await;
    wire.carry().await;
    assert_eq!(shown(&theirs).await, vec![(alice.device().id(), 1)]);
}

#[tokio::test(start_paused = true)]
async fn with_two_paths_both_closed_the_value_goes_after_17_seconds() {
    let (alice, mut wire, _cursor, theirs, mut watch) = two_paths().await;
    let lost = tokio::time::Instant::now();
    wire.close(1).await;
    wire.close(2).await;
    assert_eq!(shown(&theirs).await, vec![(alice.device().id(), 1)]);
    tokio::time::sleep(LINGER - Duration::from_secs(1)).await;
    assert_eq!(shown(&theirs).await.len(), 1);
    assert!(next(&mut watch).await.is_empty());
    assert_eq!(lost.elapsed(), LINGER);
    assert!(shown(&theirs).await.is_empty());
}

#[tokio::test(start_paused = true)]
async fn with_one_path_a_lost_connection_takes_the_value_at_once() {
    let (alice, bob) = alice_and_bob().await;
    let mut wire = Wire::open(&alice, &bob, vec![direct(1)]).await;
    let cursor = alice.channel::<u32>("cursor").unwrap();
    let theirs = bob.channel::<u32>("cursor").unwrap();
    cursor.set(&1).await.unwrap();
    wire.carry().await;
    assert_eq!(shown(&theirs).await.len(), 1);
    wire.close(1).await;
    assert!(shown(&theirs).await.is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_clear_goes_at_once_and_ends_the_keep_alive() {
    let (alice, bob) = alice_and_bob().await;
    let mut wire = Wire::open(&alice, &bob, vec![direct(1)]).await;
    let cursor = alice.channel::<u32>("cursor").unwrap();
    let theirs = bob.channel::<u32>("cursor").unwrap();
    cursor.set(&1).await.unwrap();
    cursor.clear().await.unwrap();
    assert_eq!(cursor.mine(), None);
    assert_eq!(wire.carry().await, 2);
    assert!(shown(&theirs).await.is_empty());
    tokio::time::sleep(KEEP_ALIVE * 3).await;
    assert_eq!(wire.carry().await, 0, "nothing is kept alive");
}

#[tokio::test(start_paused = true)]
async fn with_two_paths_a_read_before_the_close_is_taken_keeps_the_value() {
    let (alice, wire, _cursor, theirs, _watch) = two_paths().await;
    // The member connection closes, and Bob reads before the change to
    // the held values is taken: the value is shown, and lingers after.
    wire.to.ephemeral_closed(1).await;
    assert_eq!(shown(&theirs).await, vec![(alice.device().id(), 1)]);
    settle().await;
    assert_eq!(shown(&theirs).await, vec![(alice.device().id(), 1)]);
}

#[tokio::test(start_paused = true)]
async fn a_clear_through_the_other_path_ends_the_linger() {
    let (alice, mut wire, cursor, theirs, mut watch) = two_paths().await;
    wire.close(1).await;
    assert_eq!(shown(&theirs).await, vec![(alice.device().id(), 1)]);
    cursor.clear().await.unwrap();
    assert_eq!(wire.carry().await, 1);
    assert!(next(&mut watch).await.is_empty());
    assert!(shown(&theirs).await.is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_gone_keeps_the_value_17_seconds_while_a_member_connection_carried_its_sender() {
    let (alice, mut wire, cursor, theirs, mut watch) = two_paths().await;
    // The member connection delivered Alice's first value; her next one
    // arrives through the peer first.
    wire.paths.reverse();
    cursor.set(&2).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(wire.carry().await, 1);
    assert_eq!(next(&mut watch).await[0].data, 2);
    // The peer says the connection it came from is gone.
    let gone = tokio::time::Instant::now();
    wire.to.ephemeral_gone(alice.id().event(), 2, [7; 8]).await;
    settle().await;
    assert_eq!(shown(&theirs).await, vec![(alice.device().id(), 2)]);
    // Nothing of hers arrives any more: it goes at 17 seconds.
    assert!(next(&mut watch).await.is_empty());
    assert_eq!(gone.elapsed(), LINGER);
}

#[tokio::test(start_paused = true)]
async fn a_gone_on_the_only_path_takes_the_value_at_once() {
    let (alice, bob) = alice_and_bob().await;
    let mut wire = Wire::open(&alice, &bob, vec![relayed(2)]).await;
    let cursor = alice.channel::<u32>("cursor").unwrap();
    let theirs = bob.channel::<u32>("cursor").unwrap();
    cursor.set(&1).await.unwrap();
    wire.carry().await;
    assert_eq!(shown(&theirs).await.len(), 1);
    wire.to.ephemeral_gone(alice.id().event(), 2, [7; 8]).await;
    settle().await;
    assert!(shown(&theirs).await.is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_value_of_a_space_no_longer_held_is_let_go_at_the_next_keep_alive() {
    let (alice, bob) = alice_and_bob().await;
    let mut wire = Wire::open(&alice, &bob, vec![direct(1)]).await;
    let cursor = alice.channel::<u32>("cursor").unwrap();
    cursor.set(&1).await.unwrap();
    assert_eq!(wire.carry().await, 1);
    let space = alice.id().event();
    alice.device.engine().forget_space(&space).await.unwrap();
    assert_eq!(cursor.mine(), Some(1));
    tokio::time::sleep(KEEP_ALIVE).await;
    settle().await;
    assert_eq!(cursor.mine(), None);
    assert!(matches!(
        cursor.set(&2).await,
        Err(crate::Error::UnknownSpace)
    ));
    tokio::time::sleep(KEEP_ALIVE * 3).await;
    assert_eq!(wire.carry().await, 0, "nothing is kept alive");
}

#[tokio::test(start_paused = true)]
async fn a_removed_members_value_goes_at_once_with_two_paths_open() {
    let (alice, bob) = alice_and_bob().await;
    let mut wire = Wire::open(&bob, &alice, vec![direct(1), relayed(2)]).await;
    let cursor = bob.channel::<u32>("cursor").unwrap();
    let theirs = alice.channel::<u32>("cursor").unwrap();
    let mut watch = theirs.watch();
    assert!(next(&mut watch).await.is_empty());
    cursor.set(&1).await.unwrap();
    wire.carry().await;
    assert_eq!(next(&mut watch).await.len(), 1);
    // Alice removes Bob: his value does not linger, though both paths
    // stay open.
    let removed = tokio::time::Instant::now();
    let bob_id = frasil_crypto::device::DeviceId(*bob.device().id().as_bytes());
    alice
        .device
        .engine()
        .remove(alice.id().event(), frasil_space::MemberRef::device(bob_id))
        .await
        .unwrap();
    assert!(next(&mut watch).await.is_empty());
    assert_eq!(removed.elapsed(), Duration::ZERO);
}

#[tokio::test(start_paused = true)]
async fn a_message_that_arrives_after_subscribe_waits_for_the_first_next() {
    let (alice, bob) = alice_and_bob().await;
    let mut wire = Wire::open(&alice, &bob, vec![direct(1)]).await;
    let ping = alice.channel::<u32>("ping").unwrap();
    let theirs = bob.channel::<u32>("ping").unwrap();
    // Sent before the subscription: not kept.
    ping.send(&1).await.unwrap();
    assert_eq!(wire.carry().await, 1);
    let mut messages = theirs.subscribe().await.unwrap();
    ping.send(&2).await.unwrap();
    assert_eq!(wire.carry().await, 1);
    let message = tokio::time::timeout(Duration::from_secs(1), messages.next())
        .await
        .expect("the message waits for the reader")
        .unwrap();
    assert_eq!(message.data, 2);
    assert_eq!(message.from.device, alice.device().id());
}

#[tokio::test(start_paused = true)]
async fn a_raw_channels_own_entry_is_its_value_with_this_device_as_sender() {
    let (_alice, bob) = alice_and_bob().await;
    let raw = bob.raw_channel("presence").unwrap();
    assert!(raw.me().await.is_none(), "nothing set");
    raw.set(b"{\"name\":\"Bob\"}").await.unwrap();
    let me = raw.me().await.expect("set");
    assert_eq!(me.from.device, bob.device().id());
    assert_eq!(me.from.level, Level::Write);
    assert_eq!(me.from.person, None);
    assert_eq!(me.data, b"{\"name\":\"Bob\"}");
    assert_eq!(me.age, Duration::ZERO);
    // The typed presence of the same name gives the same entry.
    let typed = bob
        .presence::<std::collections::BTreeMap<String, String>>()
        .me()
        .await
        .expect("the same value");
    assert_eq!(typed.from, me.from);
    assert_eq!(typed.data.get("name").map(String::as_str), Some("Bob"));
    raw.clear().await.unwrap();
    assert!(raw.me().await.is_none(), "cleared");
}
