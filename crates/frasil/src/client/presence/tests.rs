//! Presence between two and three devices on tokio's paused clock, frames
//! carried by hand as a connection would carry them: entering, listing,
//! watching and leaving; entering again; presence narrowed to a stream;
//! and a removed member, gone with no frame from it.

use crate::client::channel::tests::{Wire, direct, engine, settle};
use crate::{ChannelValue, Device, Level, MemberId, Options, Presence, Space, SpaceId, StreamId};
use frasil_space::{HistoryMode, MemberRef, Via};
use std::time::Duration;

/// Alice's space and the copies of `others` more members, granted
/// `write`, each on a device of its own.
async fn members(others: u8) -> Vec<Space> {
    let alice = engine(1).await;
    let space = alice.create_space().await.unwrap();
    let mut engines = vec![alice.clone()];
    for key in 2..=others + 1 {
        let other = engine(key).await;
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
        engines.push(other);
    }
    for other in &engines[1..] {
        other.follow(space).await;
        other
            .ingest(space, alice.events(&space).await)
            .await
            .unwrap();
    }
    let id = SpaceId::of(space);
    let mut spaces = Vec::new();
    for engine in engines {
        let device = Device::from_engine(engine, Options::new()).unwrap();
        spaces.push(device.space(id).await.unwrap());
    }
    spaces
}

/// A member connection each way between every two of `spaces`.
async fn mesh(spaces: &[Space]) -> Vec<Wire> {
    let mut wires = Vec::new();
    let mut connection = 0;
    for from in spaces {
        for to in spaces {
            if from.device.id() != to.device.id() {
                connection += 1;
                wires.push(Wire::open(from, to, vec![direct(connection)]).await);
            }
        }
    }
    wires
}

/// Carries every frame sent so far on every wire.
async fn carry(wires: &mut [Wire]) {
    for wire in wires {
        wire.carry().await;
    }
}

/// Who is here, as `presence` lists it, with each value.
async fn here(presence: &Presence<String>) -> Vec<(MemberId, String)> {
    presence
        .list()
        .await
        .into_iter()
        .map(|entry| (entry.from.device, entry.data))
        .collect()
}

/// The next list a watch yields, within 200 seconds of the paused clock.
async fn next(watch: &mut crate::Values<String>) -> Vec<ChannelValue<String>> {
    tokio::time::timeout(Duration::from_secs(200), watch.next())
        .await
        .expect("a list within the deadline")
        .expect("the device is open")
}

fn id(space: &Space) -> MemberId {
    space.device.id()
}

/// The pairs of `entries`, in device ID order.
fn sorted(mut entries: Vec<(MemberId, String)>) -> Vec<(MemberId, String)> {
    entries.sort();
    entries
}

#[tokio::test(start_paused = true)]
async fn two_devices_enter_list_and_watch_each_other_and_leave_at_once() {
    let spaces = members(1).await;
    let (alice, bob) = (&spaces[0], &spaces[1]);
    let mut wires = mesh(&spaces).await;
    let hers = alice.presence::<String>();
    let his = bob.presence::<String>();
    let mut watch = his.watch();
    assert!(next(&mut watch).await.is_empty());

    hers.enter(&"Alice".to_owned()).await.unwrap();
    his.enter(&"Bob".to_owned()).await.unwrap();
    assert_eq!(hers.mine().as_deref(), Some("Alice"));
    carry(&mut wires).await;
    // Each lists the other, never itself.
    assert_eq!(here(&hers).await, vec![(id(bob), "Bob".to_owned())]);
    let seen = next(&mut watch).await;
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].from.device, id(alice));
    assert_eq!(seen[0].from.level, Level::Administer);
    assert_eq!(seen[0].from.person, None);
    assert_eq!(seen[0].data, "Alice");
    assert_eq!(seen[0].age, Duration::ZERO);
    let theirs = hers.list().await;
    assert_eq!(theirs[0].from.level, Level::Write);

    // Leaving takes Alice from Bob's list at once.
    let left = tokio::time::Instant::now();
    hers.leave().await.unwrap();
    assert_eq!(hers.mine(), None);
    carry(&mut wires).await;
    assert!(next(&mut watch).await.is_empty());
    assert_eq!(left.elapsed(), Duration::ZERO);
    assert!(here(&his).await.is_empty());
    // Bob is still here for Alice.
    assert_eq!(here(&hers).await, vec![(id(bob), "Bob".to_owned())]);
}

#[tokio::test(start_paused = true)]
async fn three_devices_list_the_two_others_and_a_leave_reaches_both() {
    let spaces = members(2).await;
    let (alice, bob, carol) = (&spaces[0], &spaces[1], &spaces[2]);
    let mut wires = mesh(&spaces).await;
    let presences: Vec<Presence<String>> = spaces.iter().map(Space::presence).collect();
    for (presence, name) in presences.iter().zip(["Alice", "Bob", "Carol"]) {
        presence.enter(&name.to_owned()).await.unwrap();
    }
    carry(&mut wires).await;
    let everyone = [
        (id(alice), "Alice".to_owned()),
        (id(bob), "Bob".to_owned()),
        (id(carol), "Carol".to_owned()),
    ];
    for (at, presence) in presences.iter().enumerate() {
        let others: Vec<_> = everyone
            .iter()
            .enumerate()
            .filter(|(of, _)| *of != at)
            .map(|(_, entry)| entry.clone())
            .collect();
        assert_eq!(here(presence).await, sorted(others), "device {at}");
    }

    let mut bobs = presences[1].watch();
    let mut carols = presences[2].watch();
    assert_eq!(next(&mut bobs).await.len(), 2);
    assert_eq!(next(&mut carols).await.len(), 2);
    presences[0].leave().await.unwrap();
    carry(&mut wires).await;
    let at_bob: Vec<MemberId> = next(&mut bobs)
        .await
        .iter()
        .map(|e| e.from.device)
        .collect();
    let at_carol: Vec<MemberId> = next(&mut carols)
        .await
        .iter()
        .map(|e| e.from.device)
        .collect();
    assert_eq!(at_bob, vec![id(carol)]);
    assert_eq!(at_carol, vec![id(bob)]);
}

#[tokio::test(start_paused = true)]
async fn entering_again_replaces_the_value() {
    let spaces = members(1).await;
    let (alice, bob) = (&spaces[0], &spaces[1]);
    let mut wires = mesh(&spaces).await;
    let hers = alice.presence::<String>();
    let his = bob.presence::<String>();
    let mut watch = his.watch();
    assert!(next(&mut watch).await.is_empty());
    hers.enter(&"reading".to_owned()).await.unwrap();
    carry(&mut wires).await;
    assert_eq!(next(&mut watch).await[0].data, "reading");

    hers.enter(&"writing".to_owned()).await.unwrap();
    assert_eq!(hers.mine().as_deref(), Some("writing"));
    // Within the throttle's interval, the newer value leaves at its end.
    tokio::time::sleep(Duration::from_millis(100)).await;
    carry(&mut wires).await;
    let seen = next(&mut watch).await;
    assert_eq!(seen.len(), 1, "one entry per device");
    assert_eq!(seen[0].data, "writing");
    assert_eq!(here(&his).await, vec![(id(alice), "writing".to_owned())]);
}

#[tokio::test(start_paused = true)]
async fn presence_narrowed_to_a_stream_is_apart_from_the_spaces() {
    let spaces = members(1).await;
    let (alice, bob) = (&spaces[0], &spaces[1]);
    let mut wires = mesh(&spaces).await;
    let stream = StreamId::from_bytes([5; 16]);
    let other = StreamId::from_bytes([6; 16]);
    let in_space = alice.presence::<String>();
    let in_note = in_space.scoped(stream);
    in_note.enter(&"in the note".to_owned()).await.unwrap();
    carry(&mut wires).await;
    let his = bob.presence::<String>();
    assert!(here(&his).await.is_empty(), "not here in the space");
    assert!(here(&his.scoped(other)).await.is_empty(), "nor elsewhere");
    assert_eq!(
        here(&his.scoped(stream)).await,
        vec![(id(alice), "in the note".to_owned())]
    );

    in_space.enter(&"in the space".to_owned()).await.unwrap();
    carry(&mut wires).await;
    assert_eq!(
        here(&his).await,
        vec![(id(alice), "in the space".to_owned())]
    );
    // Leaving the note leaves the space's presence as it was.
    in_note.leave().await.unwrap();
    carry(&mut wires).await;
    assert!(here(&his.scoped(stream)).await.is_empty());
    assert_eq!(
        here(&his).await,
        vec![(id(alice), "in the space".to_owned())]
    );
    assert_eq!(in_space.mine().as_deref(), Some("in the space"));
    assert_eq!(in_note.mine(), None);
}

#[tokio::test(start_paused = true)]
async fn a_removed_member_is_here_no_more_with_no_frame_from_it() {
    let spaces = members(2).await;
    let (alice, bob, carol) = (&spaces[0], &spaces[1], &spaces[2]);
    let mut wires = mesh(&spaces).await;
    bob.presence::<String>()
        .enter(&"Bob".to_owned())
        .await
        .unwrap();
    carry(&mut wires).await;
    let at_alice = alice.presence::<String>();
    let at_carol = carol.presence::<String>();
    let mut alices = at_alice.watch();
    let mut carols = at_carol.watch();
    assert_eq!(next(&mut alices).await.len(), 1);
    assert_eq!(next(&mut carols).await.len(), 1);

    // Alice removes Bob. From here on nothing of Bob's is carried: his
    // connections stay open, and every frame he sends is lost.
    let removed = tokio::time::Instant::now();
    let bob_id = frasil_crypto::device::DeviceId(*id(bob).as_bytes());
    alice
        .device
        .engine()
        .remove(alice.id().event(), MemberRef::device(bob_id))
        .await
        .unwrap();
    assert!(next(&mut alices).await.is_empty());
    assert_eq!(removed.elapsed(), Duration::ZERO);
    assert_eq!(here(&at_carol).await.len(), 1, "Carol has not heard yet");

    // Carol takes the removal from Alice's events, and drops Bob.
    let space = alice.id().event();
    carol
        .device
        .engine()
        .ingest(space, alice.device.engine().events(&space).await)
        .await
        .unwrap();
    settle().await;
    assert!(next(&mut carols).await.is_empty());
    assert_eq!(removed.elapsed(), Duration::ZERO);
    for wire in &mut wires {
        wire.lose();
    }
    assert!(here(&at_carol).await.is_empty());
}

#[tokio::test(start_paused = true)]
async fn this_devices_own_entry_is_there_at_once_and_in_no_list_of_its_own() {
    let spaces = members(1).await;
    let (alice, bob) = (&spaces[0], &spaces[1]);
    let mut wires = mesh(&spaces).await;
    let his = bob.presence::<String>();
    assert!(his.me().await.is_none(), "not entered");

    // Before any frame is carried.
    his.enter(&"Bob".to_owned()).await.unwrap();
    let me = his.me().await.expect("entered");
    assert_eq!(me.from.device, id(bob));
    assert_eq!(me.from.level, Level::Write);
    assert_eq!(me.from.person, None);
    assert_eq!(me.data, "Bob");
    assert_eq!(me.age, Duration::ZERO);

    // It is the entry the other device lists, and no list of Bob's holds it.
    carry(&mut wires).await;
    let at_alice = alice.presence::<String>().list().await;
    assert_eq!(at_alice.len(), 1);
    assert_eq!(at_alice[0].from, me.from);
    assert_eq!(at_alice[0].data, me.data);
    assert!(here(&his).await.is_empty());

    his.leave().await.unwrap();
    assert!(his.me().await.is_none(), "left");
}

#[tokio::test(start_paused = true)]
async fn a_device_stays_entered_once_every_handle_is_dropped() {
    let spaces = members(1).await;
    let (alice, bob) = (&spaces[0], &spaces[1]);
    let mut wires = mesh(&spaces).await;
    // The handle is dropped as the statement ends.
    alice
        .presence::<String>()
        .enter(&"Alice".to_owned())
        .await
        .unwrap();
    carry(&mut wires).await;
    let his = bob.presence::<String>();
    assert_eq!(here(&his).await, vec![(id(alice), "Alice".to_owned())]);

    // Past the 75 seconds a value not heard is shown: the device goes on
    // sending it.
    for _ in 0..6 {
        tokio::time::sleep(Duration::from_secs(15)).await;
        carry(&mut wires).await;
    }
    assert_eq!(here(&his).await, vec![(id(alice), "Alice".to_owned())]);
    let again = alice.presence::<String>();
    assert_eq!(again.mine().as_deref(), Some("Alice"));

    // A handle made anew leaves for the device.
    again.leave().await.unwrap();
    carry(&mut wires).await;
    assert!(here(&his).await.is_empty());
}

#[tokio::test(start_paused = true)]
async fn another_type_under_the_name_presence_is_skipped_and_counted() {
    let spaces = members(1).await;
    let (alice, bob) = (&spaces[0], &spaces[1]);
    let mut wires = mesh(&spaces).await;
    // Another application's value under the same name: a number.
    alice
        .channel::<u32>("presence")
        .unwrap()
        .set(&7)
        .await
        .unwrap();
    carry(&mut wires).await;

    let his = bob.presence::<String>();
    assert_eq!(his.invalid_count(), 0, "nothing read yet");
    assert!(here(&his).await.is_empty());
    assert_eq!(his.invalid_count(), 1);
    // The same value read again counts once, on a clone too.
    assert!(here(&his.clone()).await.is_empty());
    assert_eq!(his.invalid_count(), 1);
    // The count is the handle's: one made anew starts at 0.
    assert_eq!(bob.presence::<String>().invalid_count(), 0);
    // It is the channel of that name.
    let numbers = bob.channel::<u32>("presence").unwrap().values().await;
    assert_eq!(numbers.len(), 1);
    assert_eq!(numbers[0].data, 7);
}
