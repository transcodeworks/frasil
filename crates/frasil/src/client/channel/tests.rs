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
    /// Every frame carried, in order, as a relaying peer holds them.
    carried: Vec<(frasil_events::EventId, Vec<u8>)>,
}

impl Wire {
    pub(in crate::client) async fn open(from: &Space, to: &Space, paths: Vec<Delivery>) -> Self {
        let frames = from.device.engine().ephemeral_outgoing().await.unwrap();
        Self {
            frames,
            to: to.device.engine().clone(),
            paths,
            carried: Vec::new(),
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
                    self.carried.push((space, frame));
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

    /// Delivers a frame carried before again on a path, as a peer sends
    /// what it holds to a connection that joins, and says whether it was
    /// accepted.
    async fn again(&self, frame: usize, delivery: Delivery) -> bool {
        let (space, frame) = &self.carried[frame];
        let accepted = self.to.receive_ephemeral(*space, frame, delivery).await;
        settle().await;
        accepted.is_ok()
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

/// Alice's value of `cursor`, set once and carried to Bob through a peer
/// on connection 2, which then closes; Alice is heard of no more. Gives
/// the index of the frame of the value among those carried and when Bob
/// first heard it.
async fn dropped_with_its_connection() -> (
    Space,
    Wire,
    crate::Channel<u32>,
    crate::Values<u32>,
    usize,
    tokio::time::Instant,
) {
    let (alice, bob) = alice_and_bob().await;
    let mut wire = Wire::open(&alice, &bob, vec![relayed(2)]).await;
    let cursor = alice.channel::<u32>("cursor").unwrap();
    let theirs = bob.channel::<u32>("cursor").unwrap();
    let mut watch = theirs.watch();
    assert!(next(&mut watch).await.is_empty());
    cursor.set(&7).await.unwrap();
    assert_eq!(wire.carry().await, 1);
    let frame = wire.carried.len() - 1;
    let heard = tokio::time::Instant::now();
    assert_eq!(next(&mut watch).await.len(), 1);
    // Ten seconds on, the only path closes: nothing lingers.
    tokio::time::sleep(Duration::from_secs(10)).await;
    wire.lose();
    wire.close(2).await;
    assert!(next(&mut watch).await.is_empty());
    (alice, wire, theirs, watch, frame, heard)
}

#[tokio::test(start_paused = true)]
async fn a_value_taken_again_after_a_close_is_as_old_as_its_frame() {
    let (alice, mut wire, theirs, mut watch, frame, heard) = dropped_with_its_connection().await;
    // A new connection joins the peer's channel, and the peer sends the
    // frame it holds: the value is held again at once, 10 seconds old.
    wire.paths = vec![relayed(3)];
    assert!(wire.again(frame, relayed(3)).await);
    let values = next(&mut watch).await;
    assert_eq!(values.len(), 1);
    assert_eq!(values[0].data, 7);
    assert_eq!(values[0].age, Duration::from_secs(10));
    assert_eq!(shown(&theirs).await, vec![(alice.device().id(), 7)]);
    // Alice is gone: it goes 75 seconds after Bob first heard it, not 75
    // after it was taken again.
    wire.lose();
    assert!(next(&mut watch).await.is_empty());
    assert_eq!(heard.elapsed(), TIMEOUT);
}

#[tokio::test(start_paused = true)]
async fn a_value_taken_again_at_every_close_goes_75_seconds_after_it_was_heard() {
    let (_alice, mut wire, theirs, _watch, frame, heard) = dropped_with_its_connection().await;
    // The connection closes and another joins every 10 seconds, each sent
    // the frame the peer holds, long after Alice was last heard.
    let mut connection = 3;
    while heard.elapsed() < TIMEOUT * 3 {
        assert!(wire.again(frame, relayed(connection)).await);
        let shown_now = !shown(&theirs).await.is_empty();
        assert_eq!(
            shown_now,
            heard.elapsed() < TIMEOUT,
            "at {:?}",
            heard.elapsed()
        );
        tokio::time::sleep(Duration::from_secs(10)).await;
        wire.lose();
        wire.close(connection).await;
        connection += 1;
    }
    // A `Gone` leaves no slot open again: the held copy is refused after
    // one.
    let (_alice, wire, theirs, _watch, frame, _heard) = dropped_with_its_connection().await;
    assert!(wire.again(frame, relayed(3)).await);
    let space = theirs.core.space.id().event();
    wire.to.ephemeral_gone(space, 3, [7; 8]).await;
    settle().await;
    assert!(shown(&theirs).await.is_empty());
    assert!(!wire.again(frame, relayed(3)).await);
    assert!(shown(&theirs).await.is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_value_taken_again_keeps_its_age_when_read_before_its_change_or_after_a_lag() {
    let (_alice, wire, theirs, _watch, frame, _heard) = dropped_with_its_connection().await;
    // Read before the hub takes the change: the age kept at the close.
    let (space, bytes) = wire.carried[frame].clone();
    wire.to
        .receive_ephemeral(space, &bytes, relayed(3))
        .await
        .unwrap();
    let values = theirs.values().await;
    assert_eq!(values.len(), 1);
    assert_eq!(values[0].age, Duration::from_secs(10));
    settle().await;
    assert_eq!(theirs.values().await[0].age, Duration::from_secs(10));
    // Missed changes make other values heard now, not this one.
    theirs.core.hub().lagged();
    assert_eq!(theirs.values().await[0].age, Duration::from_secs(10));
}

#[tokio::test(start_paused = true)]
async fn a_change_names_the_value_taken_again() {
    let (alice, bob) = alice_and_bob().await;
    let mut wire = Wire::open(&alice, &bob, vec![relayed(2)]).await;
    let mut changes = bob.device.engine().subscribe_held().await.unwrap();
    let cursor = alice.channel::<u32>("cursor").unwrap();
    cursor.set(&7).await.unwrap();
    assert_eq!(wire.carry().await, 1);
    let first = changes.try_recv().unwrap();
    assert_eq!(first.cause, crate::ephemeral::ChangeCause::Frame);
    assert_eq!(first.set.len(), 1);
    assert!(first.retaken.is_empty(), "first accepted, not taken again");
    let slot = first.set[0].clone();
    wire.close(2).await;
    let closed = changes.try_recv().unwrap();
    assert_eq!(closed.cause, crate::ephemeral::ChangeCause::Closed);
    assert_eq!(closed.dropped, vec![slot.clone()]);
    assert!(wire.again(0, relayed(3)).await);
    let again = changes.try_recv().unwrap();
    assert_eq!(again.cause, crate::ephemeral::ChangeCause::Frame);
    assert_eq!(
        (again.set.clone(), again.retaken),
        (vec![slot.clone()], vec![slot])
    );
    // The keep-alive is a newer frame: set, not taken again.
    tokio::time::sleep(KEEP_ALIVE).await;
    wire.paths = vec![relayed(3)];
    assert_eq!(wire.carry().await, 1);
    let kept = changes.try_recv().unwrap();
    assert_eq!(kept.set.len(), 1);
    assert!(kept.retaken.is_empty());
}

/// Makes the hub at the wire's far end miss changes. The frame at
/// `filler`, a value of another channel delivered on connection 100, goes
/// with its connection and is taken again on the next 150 times: 300
/// changes, past the 256 a device keeps for a reader behind, with no task
/// switch among them. `first` runs before them, in the same stretch.
async fn missed(wire: &Wire, filler: usize, first: impl std::future::Future<Output = ()>) {
    let (space, frame) = wire.carried[filler].clone();
    tokio::task::unconstrained(async {
        first.await;
        for connection in 100..250 {
            wire.to.ephemeral_closed(connection).await;
            wire.to
                .receive_ephemeral(space, &frame, relayed(connection + 1))
                .await
                .unwrap();
        }
    })
    .await;
    settle().await;
}

/// Alice sets a value of another channel, carried on connection 100 alone.
/// Gives the index of its frame among those carried.
async fn filler(alice: &Space, wire: &mut Wire) -> usize {
    let was = std::mem::replace(&mut wire.paths, vec![relayed(100)]);
    alice
        .channel::<u32>("other")
        .unwrap()
        .set(&1)
        .await
        .unwrap();
    assert_eq!(wire.carry().await, 1);
    wire.paths = was;
    wire.carried.len() - 1
}

#[tokio::test(start_paused = true)]
async fn a_time_assumed_when_changes_were_missed_is_not_kept_across_a_close() {
    let (alice, bob) = alice_and_bob().await;
    let mut wire = Wire::open(&alice, &bob, vec![relayed(2)]).await;
    let cursor = alice.channel::<u32>("cursor").unwrap();
    let theirs = bob.channel::<u32>("cursor").unwrap();
    let mut watch = theirs.watch();
    assert!(next(&mut watch).await.is_empty());
    cursor.set(&7).await.unwrap();
    assert_eq!(wire.carry().await, 1);
    let frame = wire.carried.len() - 1;
    let heard = tokio::time::Instant::now();
    assert_eq!(next(&mut watch).await.len(), 1);
    let filler = filler(&alice, &mut wire).await;
    wire.paths.clear();
    // Ten seconds on, the connection closes and the value is taken again
    // from the frame the peer holds, and Bob's hub misses both changes: it
    // counts the value it held as heard at that moment.
    tokio::time::sleep(Duration::from_secs(10)).await;
    let (space, bytes) = wire.carried[frame].clone();
    missed(&wire, filler, async {
        wire.to.ephemeral_closed(2).await;
        wire.to
            .receive_ephemeral(space, &bytes, relayed(3))
            .await
            .unwrap();
    })
    .await;
    // Alice is heard of no more. 70 seconds on the connection closes again
    // and the same frame comes once more: the time assumed when changes
    // were missed is not the frame's, and the value is not shown.
    tokio::time::sleep(Duration::from_secs(70)).await;
    wire.lose();
    wire.close(3).await;
    assert!(wire.again(frame, relayed(4)).await);
    assert!(heard.elapsed() >= TIMEOUT);
    assert!(shown(&theirs).await.is_empty());
    // Her next frame shows it again.
    cursor.set(&8).await.unwrap();
    wire.paths = vec![relayed(4)];
    assert_eq!(wire.carry().await, 1);
    assert_eq!(shown(&theirs).await, vec![(alice.device().id(), 8)]);
}

#[tokio::test(start_paused = true)]
async fn a_newer_frame_whose_change_was_missed_is_heard_now_not_when_the_old_frame_was() {
    let (alice, mut wire, theirs, _watch, frame, _heard) = dropped_with_its_connection().await;
    assert!(wire.again(frame, relayed(3)).await);
    assert_eq!(theirs.values().await[0].age, Duration::from_secs(10));
    let filler = filler(&alice, &mut wire).await;
    // 70 seconds on, the value taken again is no longer shown.
    tokio::time::sleep(Duration::from_secs(70)).await;
    assert!(shown(&theirs).await.is_empty());
    // Its connection closes and Alice's newer value comes on another, and
    // Bob's hub misses both changes: the newer value is heard now.
    wire.lose();
    alice
        .channel::<u32>("cursor")
        .unwrap()
        .set(&8)
        .await
        .unwrap();
    assert_eq!(wire.carry().await, 1);
    let (space, bytes) = wire.carried[wire.carried.len() - 1].clone();
    missed(&wire, filler, async {
        wire.to.ephemeral_closed(3).await;
        wire.to
            .receive_ephemeral(space, &bytes, relayed(4))
            .await
            .unwrap();
    })
    .await;
    let values = theirs.values().await;
    assert_eq!(values.len(), 1);
    assert_eq!(values[0].data, 8);
    assert_eq!(values[0].age, Duration::ZERO);
}

#[tokio::test(start_paused = true)]
async fn a_lingering_value_taken_again_is_held_past_the_linger_as_old_as_its_frame() {
    let (alice, mut wire, _cursor, theirs, _watch) = two_paths().await;
    let heard = tokio::time::Instant::now();
    // Ten seconds on, the connection that delivered the value closes while
    // the peer's may still carry Alice: her value lingers.
    tokio::time::sleep(Duration::from_secs(10)).await;
    wire.lose();
    wire.close(1).await;
    assert_eq!(theirs.values().await[0].age, Duration::from_secs(10));
    // The same frame comes on a connection that joins: held again, as old
    // as it was.
    assert!(wire.again(0, relayed(3)).await);
    assert_eq!(theirs.values().await[0].age, Duration::from_secs(10));
    // It is held, not lingering: shown past the linger's 17 seconds, and
    // until 75 seconds after it was first heard, with Alice heard no more.
    tokio::time::sleep(LINGER + Duration::from_secs(1)).await;
    wire.lose();
    assert_eq!(shown(&theirs).await, vec![(alice.device().id(), 1)]);
    tokio::time::sleep_until(heard + TIMEOUT - Duration::from_secs(1)).await;
    assert_eq!(shown(&theirs).await.len(), 1);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(shown(&theirs).await.is_empty());
}
