//! Presents a peer refuses for now, `rate_limited` past its presents per
//! connection or `busy`, at the device (transport.md, "A present refused
//! for now"; peers.md, 3.20 Quotas and rates): they go again after a wait
//! until the peer takes them, those refused `rate_limited` through one
//! queue of the connection, one space at a time, and a space refused
//! `busy` on its own. The peer's clock stands still unless a test advances
//! it, so its minute ends only when the test says so.

use frasil::{Device, Level, Options, PeerStatus, Space, SpaceId, Storage};
use frasil_conformance::options;
use frasil_relay::testing::{TestPeer, refuse_presents, refuse_read_presents, spawn_with};
use frasil_transport::frame::MessageType;
use std::future::Future;
use std::time::{Duration, Instant};

/// How long a test waits for what it expects.
const DEADLINE: Duration = Duration::from_secs(60);

async fn memory(key: u8) -> Device {
    Device::open_with(Storage::Memory, &[key; 32], Options::new().loopback())
        .await
        .unwrap()
}

/// A peer that takes `presents` presents a minute on a connection.
async fn peer_taking(presents: usize) -> TestPeer {
    let mut options = options();
    options.settings.rates.presents_per_minute = presents;
    spawn_with(options).await.unwrap()
}

/// Waits until `done`, for at most [`DEADLINE`].
async fn until<F: Future<Output = bool>>(what: &str, mut done: impl FnMut() -> F) {
    let start = Instant::now();
    while !done().await {
        assert!(start.elapsed() < DEADLINE, "never: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Waits until `done`, the peer's minute passing every half second.
async fn until_minutes_pass<F: Future<Output = bool>>(
    peer: &TestPeer,
    what: &str,
    mut done: impl FnMut() -> F,
) {
    let start = Instant::now();
    while !done().await {
        assert!(start.elapsed() < DEADLINE, "never: {what}");
        peer.advance(61).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Writes a note in `space`.
async fn edit(space: &Space, text: &str) {
    space
        .create_document()
        .unwrap()
        .edit(|doc| doc.get_text("body").insert(0, text))
        .await
        .unwrap();
}

/// Admits `newcomer` to `space` at `write` by an invitation, and returns
/// its view of the space.
async fn admit(space: &Space, newcomer: &Device) -> Space {
    let invitation = space
        .invite(Level::Write, "Laptop", |_, _| async { true })
        .await
        .unwrap();
    let joined = tokio::time::timeout(
        DEADLINE,
        newcomer.join(invitation.text(), "Newcomer", |_, _| async { true }),
    )
    .await
    .expect("joined in time")
    .unwrap();
    tokio::time::timeout(DEADLINE, invitation.admitted())
        .await
        .expect("admitted in time")
        .unwrap();
    joined
}

async fn all_durable(spaces: &[Space]) -> bool {
    for space in spaces {
        if !space.is_durable().await {
            return false;
        }
    }
    true
}

/// A rate refusal is no refusal of the space: none is listed refused.
fn none_refused_for_now(status: &PeerStatus) {
    assert!(
        !status
            .refused
            .iter()
            .any(|(_, code)| code == "rate_limited" || code == "busy"),
        "{status:?}"
    );
}

/// Each space created past the peer's presents of a minute, at once, is
/// stored once the minute passes, with nothing asked of the application;
/// meanwhile the connection shows which spaces still wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn spaces_created_past_the_rate_are_stored_once_it_allows() {
    // A create costs four presents: two refused `no_library`, then two
    // granted.
    let peer = peer_taking(8).await;
    let alice = memory(1).await;
    let link = alice.connect(&peer.origin).await.unwrap();
    let mut spaces = Vec::new();
    for _ in 0..6 {
        spaces.push(alice.create_space().await.unwrap());
    }
    until("a space waits for the peer's rate", || async {
        !link.status().waiting.is_empty()
    })
    .await;
    none_refused_for_now(&link.status());
    until_minutes_pass(&peer, "every space stored", || all_durable(&spaces)).await;
    until_minutes_pass(&peer, "no space waits", || async {
        link.status().waiting.is_empty()
    })
    .await;
    let status = link.status();
    none_refused_for_now(&status);
    assert_eq!(status.spaces.len(), 6, "{status:?}");
    alice.close().await.unwrap();
    peer.shutdown().await;
}

/// A device whose spaces the peer hosts, more than it takes presents for
/// in a minute: each is synced at every start, and may be written in; a
/// space with changes waiting goes before the others.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_with_more_spaces_than_the_rate_syncs_them_all_at_each_start() {
    let peer = peer_taking(8).await;
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("client-presents-for-now");
    let _ = std::fs::remove_dir_all(&dir);
    let open = || async {
        Device::open_with(
            Storage::directory(&dir),
            &[7; 32],
            Options::new().loopback(),
        )
        .await
        .unwrap()
    };
    let alice = open().await;
    alice.connect(&peer.origin).await.unwrap();
    for _ in 0..10 {
        let space = alice.create_space().await.unwrap();
        until_minutes_pass(&peer, "the space stored", || space.is_durable()).await;
    }
    alice.close().await.unwrap();
    let mut edited: Option<SpaceId> = None;
    for _ in 1..=2 {
        peer.advance(61).await;
        let alice = open().await;
        let link = alice.connect(&peer.origin).await.unwrap();
        // Eight presents grant four spaces of ten; the rest wait.
        until("spaces wait for the peer's rate", || async {
            link.status().waiting.len() == 6
        })
        .await;
        none_refused_for_now(&link.status());
        if let Some(edited) = edited {
            // Its change waits in the outbox: it goes first, before the
            // five others that wait with it.
            assert!(link.status().waiting.contains(&edited));
            peer.advance(61).await;
            until("the edited space granted", || async {
                link.status().spaces.contains(&edited)
            })
            .await;
            assert!(link.status().waiting.len() >= 2, "{:?}", link.status());
        }
        let waited: Vec<SpaceId> = link.status().waiting;
        until_minutes_pass(&peer, "every space write-ready and granted", || async {
            for space in alice.spaces().await {
                if !space.is_write_ready().await {
                    return false;
                }
            }
            link.status().spaces.len() == 10
        })
        .await;
        until_minutes_pass(&peer, "no space waits", || async {
            link.status().waiting.is_empty()
        })
        .await;
        // A change made offline, in a space that waited.
        link.close();
        let space = alice.space(waited[waited.len() / 2]).await.unwrap();
        let note = space.create_document().unwrap();
        note.edit(|doc| doc.get_text("body").insert(0, "written"))
            .await
            .unwrap();
        edited = Some(space.id());
        alice.close().await.unwrap();
    }
    peer.shutdown().await;
}

/// The peer's rate may end between a space's read credential and its
/// upload key: the space is read and not written until the upload key is
/// presented again, which it is once the minute passes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upload_key_refused_alone_is_presented_again() {
    let peer = peer_taking(5).await;
    let alice = memory(1).await;
    let link = alice.connect(&peer.origin).await.unwrap();
    let mut spaces = Vec::new();
    for _ in 0..3 {
        let space = alice.create_space().await.unwrap();
        until_minutes_pass(&peer, "the space stored", || space.is_durable()).await;
        spaces.push(space);
    }
    link.close();
    peer.advance(61).await;
    // Three hosted spaces are six presents, of which the peer takes five.
    let link = alice.connect(&peer.origin).await.unwrap();
    until("one space waits", || async {
        link.status().waiting.len() == 1 && link.status().spaces.len() == 3
    })
    .await;
    for space in &spaces {
        space
            .create_document()
            .unwrap()
            .edit(|doc| doc.get_text("body").insert(0, "x"))
            .await
            .unwrap();
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    let missing = {
        let mut missing = 0;
        for space in &spaces {
            missing += usize::from(!space.is_durable().await);
        }
        missing
    };
    assert_eq!(
        missing,
        1,
        "one space waits for the rate: {:?}",
        link.status()
    );
    until_minutes_pass(&peer, "every change stored", || all_durable(&spaces)).await;
    assert!(link.status().waiting.is_empty());
    alice.close().await.unwrap();
    peer.shutdown().await;
}

/// While the peer's minute does not pass, the queue asks again for one
/// space at a time, after a random wait whose bound doubles: a few
/// presents in seconds, not one per space each time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_queue_asks_at_a_bounded_rate_while_the_peer_refuses() {
    let peer = peer_taking(4).await;
    let watch = peer.peer.watch();
    let alice = memory(1).await;
    let link = alice.connect(&peer.origin).await.unwrap();
    for _ in 0..20 {
        alice.create_space().await.unwrap();
    }
    until("spaces wait", || async {
        link.status().waiting.len() >= 18
    })
    .await;
    let presents = || -> usize {
        watch
            .connections()
            .iter()
            .map(|shown| shown.presented.len())
            .sum()
    };
    let before = presents();
    // Waits below bounds of 1, 2, 4, 8 and 16 seconds, then 30: more than
    // eight turns of one space each in 6 seconds only with draws near
    // nothing, where one present of each space would be 36.
    tokio::time::sleep(Duration::from_secs(6)).await;
    let asked = presents() - before;
    assert!(asked <= 8 * 2, "{asked} presents in 6 seconds");
    // The next turn may be 30 seconds away, after a slow start.
    until("the queue asked again", || async { presents() > before }).await;
    none_refused_for_now(&link.status());
    alice.close().await.unwrap();
    peer.shutdown().await;
}

/// The queue ends with what it carries: a space forgotten while it waits
/// leaves it, and a closed connection waits for nothing and presents
/// nothing more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_queue_ends_with_its_spaces_and_its_connection() {
    let peer = peer_taking(4).await;
    let watch = peer.peer.watch();
    let alice = memory(1).await;
    let link = alice.connect(&peer.origin).await.unwrap();
    let mut spaces = Vec::new();
    for _ in 0..4 {
        spaces.push(alice.create_space().await.unwrap());
    }
    until("spaces wait", || async { link.status().waiting.len() >= 2 }).await;
    let gone = link.status().waiting[0];
    alice.space(gone).await.unwrap().forget().await.unwrap();
    until("the forgotten space leaves the queue", || async {
        !link.status().waiting.contains(&gone)
    })
    .await;
    link.close();
    until("the connection ends", || async {
        link.status().closed.is_some()
    })
    .await;
    assert!(link.status().waiting.is_empty(), "{:?}", link.status());
    let presents = || -> usize {
        watch
            .connections()
            .iter()
            .map(|shown| shown.presented.len())
            .sum()
    };
    let after = presents();
    peer.advance(61).await;
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(presents(), after, "nothing presented after the close");
    alice.close().await.unwrap();
    peer.shutdown().await;
}

/// The read credential alone refused for now, and the upload key sent
/// behind it granted: the sync starts again once the read credential is
/// granted, so that what others wrote meanwhile arrives.
async fn a_read_credential_refused_alone(code: &'static str) {
    let peer = spawn_with(options()).await.unwrap();
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("read-refused-alone-{code}"));
    let _ = std::fs::remove_dir_all(&dir);
    let open = || async {
        Device::open_with(
            Storage::directory(&dir),
            &[7; 32],
            Options::new().loopback(),
        )
        .await
        .unwrap()
    };
    let alice = open().await;
    let bob = memory(2).await;
    alice.connect(&peer.origin).await.unwrap();
    bob.connect(&peer.origin).await.unwrap();
    let space = alice.create_space().await.unwrap();
    let bobs_space = admit(&space, &bob).await;
    until("both stored", || async {
        space.is_durable().await && bobs_space.is_durable().await
    })
    .await;
    let id = space.id();
    alice.close().await.unwrap();
    let note = bobs_space.create_document().unwrap();
    note.edit(|doc| doc.get_text("body").insert(0, "while away"))
        .await
        .unwrap();
    until("bob's note stored", || bobs_space.is_durable()).await;
    let note = note.id();
    bob.close().await.unwrap();

    let alice = open().await;
    let space = alice.space(id).await.unwrap();
    let refusals = refuse_read_presents(*id.as_bytes(), code, 1);
    let link = alice.connect(&peer.origin).await.unwrap();
    until("bob's note arrives", || async {
        match space.document(note).await {
            Ok(note) => note
                .read()
                .await
                .is_ok_and(|doc| doc.get_text("body").to_string() == "while away"),
            Err(_) => false,
        }
    })
    .await;
    assert_eq!(refusals.refused().len(), 1);
    space.wait_write_ready(DEADLINE).await.unwrap();
    edit(&space, "mine").await;
    until("alice's note stored", || space.is_durable()).await;
    none_refused_for_now(&link.status());
    alice.close().await.unwrap();
    peer.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_space_syncs_after_its_read_credential_alone_was_refused_busy() {
    a_read_credential_refused_alone("busy").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_space_syncs_after_its_read_credential_alone_was_refused_rate_limited() {
    a_read_credential_refused_alone("rate_limited").await;
}

/// The key changes twice while the space waits: once the peer grants the
/// newest read credential, the two older ones that it refused again before
/// it are dropped, and none is presented after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_older_read_credential_never_goes_after_the_newest() {
    let peer = spawn_with(options()).await.unwrap();
    let watch = peer.peer.watch();
    let alice = memory(1).await;
    let link = alice.connect(&peer.origin).await.unwrap();
    let space = alice.create_space().await.unwrap();
    until("the space stored", || space.is_durable()).await;
    link.close();
    let event = frasil_events::EventId(*space.id().as_bytes());
    let reads = || -> usize {
        watch
            .connections()
            .iter()
            .flat_map(|shown| shown.presented.iter())
            .filter(|(of, credential)| *of == event.0 && *credential == 1)
            .count()
    };
    let earlier = reads();
    let refusals = refuse_read_presents(event.0, "busy", usize::MAX);
    let link = alice.connect(&peer.origin).await.unwrap();
    until("the space waits", || async {
        link.status().waiting.contains(&space.id())
    })
    .await;
    // Each new key's read credential joins the waiting ones once its event
    // is stored, under the upload key the peer granted.
    for _ in 0..2 {
        alice.engine().heal(event).await.unwrap();
        until("the new key stored", || space.is_durable()).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    // Between two turns: the next one presents the three in order, and the
    // peer refuses the two older and takes the newest.
    let mut seen = usize::MAX;
    until("a pause between turns", || {
        let refused = refusals.refused().len();
        let same = std::mem::replace(&mut seen, refused) == refused;
        async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            same
        }
    })
    .await;
    refusals.set_remaining(2);
    until("no space waits", || async {
        link.status().waiting.is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        reads() - earlier,
        refusals.refused().len() + 1,
        "the peer granted one read credential, the newest"
    );
    edit(&space, "x").await;
    until("the change stored", || space.is_durable()).await;
    alice.close().await.unwrap();
    peer.shutdown().await;
}

/// A present the peer refuses `busy`, as while the machine that serves
/// the space changes, goes again: the space is granted once the peer
/// takes it, and was never listed refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_present_refused_busy_goes_again() {
    let peer = spawn_with(options()).await.unwrap();
    let alice = memory(1).await;
    let link = alice.connect(&peer.origin).await.unwrap();
    let space = alice.create_space().await.unwrap();
    until("the space stored", || space.is_durable()).await;
    link.close();
    let refusals = refuse_presents(*space.id().as_bytes(), "busy", 3);
    let link = alice.connect(&peer.origin).await.unwrap();
    until("the space waits", || async {
        link.status().waiting.contains(&space.id())
    })
    .await;
    until("the space granted", || async {
        link.status().spaces.contains(&space.id())
    })
    .await;
    assert_eq!(refusals.refused().len(), 3);
    until("no space waits", || async {
        link.status().waiting.is_empty()
    })
    .await;
    none_refused_for_now(&link.status());
    space
        .create_document()
        .unwrap()
        .edit(|doc| doc.get_text("body").insert(0, "x"))
        .await
        .unwrap();
    until("the change stored", || space.is_durable()).await;
    alice.close().await.unwrap();
    peer.shutdown().await;
}

/// A space the peer keeps refusing `busy`, which has a change waiting and
/// so would go first, holds back no other space: one created and one
/// joined meanwhile reach the peer, and the credentials of a new key go
/// at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_space_refused_busy_holds_back_no_other() {
    let peer = spawn_with(options()).await.unwrap();
    let (alice, bob, carol) = (memory(1).await, memory(2).await, memory(3).await);
    let link = alice.connect(&peer.origin).await.unwrap();
    bob.connect(&peer.origin).await.unwrap();
    carol.connect(&peer.origin).await.unwrap();
    let stuck = alice.create_space().await.unwrap();
    let keyed = alice.create_space().await.unwrap();
    let bobs = admit(&keyed, &bob).await;
    let carols = admit(&keyed, &carol).await;
    let others = bob.create_space().await.unwrap();
    until("the spaces stored", || async {
        stuck.is_durable().await && keyed.is_durable().await && others.is_durable().await
    })
    .await;
    until("bob's view complete", || async {
        bobs.members().await.unwrap().len() == 3
    })
    .await;
    link.close();
    edit(&stuck, "offline").await;
    let refusals = refuse_presents(*stuck.id().as_bytes(), "busy", 1_000_000);
    let watch = peer.peer.watch();
    let link = alice.connect(&peer.origin).await.unwrap();
    // The presents of `keyed` on alice's new connection, the one watched
    // from its `Hello`.
    let presents_of_keyed = || {
        watch
            .connections()
            .iter()
            .filter(|shown| shown.kinds.first() == Some(&MessageType::Hello))
            .flat_map(|shown| shown.presented.iter())
            .filter(|(space, _)| space == keyed.id().as_bytes())
            .count()
    };
    until("the busy space waits", || async {
        link.status().waiting.contains(&stuck.id())
    })
    .await;
    // Created.
    let created = alice.create_space().await.unwrap();
    until("the created space stored", || created.is_durable()).await;
    // Joined.
    let joined = admit(&others, &alice).await;
    until("the joined space granted", || async {
        link.status().spaces.contains(&joined.id())
    })
    .await;
    // Re-keyed: alice presents the new key's credentials, and what carol
    // writes under it reaches her.
    until("keyed granted", || async {
        link.status().spaces.contains(&keyed.id())
    })
    .await;
    let before = presents_of_keyed();
    keyed.remove(bob.id()).await.unwrap();
    until("the new key presented", || async {
        presents_of_keyed() > before
    })
    .await;
    until("carol at the new key", || async {
        carols.members().await.unwrap().len() == 2
    })
    .await;
    let note = carols.create_document().unwrap();
    note.edit(|doc| doc.get_text("body").insert(0, "rekeyed"))
        .await
        .unwrap();
    until("carol's note reaches alice", || async {
        match keyed.document(note.id()).await {
            Ok(doc) => doc
                .read()
                .await
                .is_ok_and(|text| text.get_text("body").to_string() == "rekeyed"),
            Err(_) => false,
        }
    })
    .await;
    let status = link.status();
    assert!(status.waiting.contains(&stuck.id()), "{status:?}");
    assert!(!refusals.refused().is_empty());
    none_refused_for_now(&status);
    for device in [alice, bob, carol] {
        device.close().await.unwrap();
    }
    peer.shutdown().await;
}

/// A space with a change waiting, which goes before the others, that the
/// peer keeps refusing `rate_limited` does not shut out the spaces that
/// wait without one: the two kinds take turns.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn spaces_with_changes_do_not_shut_out_the_rest() {
    let peer = spawn_with(options()).await.unwrap();
    let alice = memory(1).await;
    let link = alice.connect(&peer.origin).await.unwrap();
    let edited = alice.create_space().await.unwrap();
    let mut others = Vec::new();
    for _ in 0..3 {
        others.push(alice.create_space().await.unwrap());
    }
    until("the spaces stored", || async {
        edited.is_durable().await && all_durable(&others).await
    })
    .await;
    link.close();
    edit(&edited, "offline").await;
    refuse_presents(*edited.id().as_bytes(), "rate_limited", 1_000_000);
    for other in &others {
        // Its read credential and its upload key.
        refuse_presents(*other.id().as_bytes(), "rate_limited", 2);
    }
    let link = alice.connect(&peer.origin).await.unwrap();
    until("the spaces without changes granted", || async {
        let status = link.status();
        others
            .iter()
            .all(|other| status.spaces.contains(&other.id()))
    })
    .await;
    let status = link.status();
    assert_eq!(status.waiting, [edited.id()], "{status:?}");
    none_refused_for_now(&status);
    alice.close().await.unwrap();
    peer.shutdown().await;
}

/// A `LibraryAttach` refused `rate_limited`, past the peer's messages a
/// minute for spaces the connection holds no grant in, keeps its ticket
/// and goes again: the space is created in its library once the minute
/// passes.
#[cfg(feature = "ext-libraries")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_library_attach_refused_for_now_goes_again_with_its_ticket() {
    use frasil_libraries::{Issuer, LibraryId, Purpose, Ticket, TrustedIssuers};
    use frasil_relay::Clock;
    use frasil_relay::libraries::LibrarySettings;
    // No open library: a space is hosted only once its ticket attached it.
    let issuer = Issuer::from_seed(&[7; 32]);
    let mut options = options();
    options.settings.libraries = LibrarySettings {
        issuers: TrustedIssuers::new([*issuer.public()]).unwrap(),
        ..LibrarySettings::default()
    };
    options.settings.connections.ungranted_per_minute = 1;
    let peer = spawn_with(options).await.unwrap();
    let wall = peer.clock.now().wall.expect("the wall clock");
    let library = LibraryId::new("project:sheets").unwrap();
    let ticket = |id: u8| {
        issuer.sign(&Ticket {
            library: library.clone(),
            id: [id; 16],
            purpose: Purpose::Create,
            not_after: wall + 3600,
            issuer: *issuer.public(),
            tokens: None,
        })
    };
    let alice = memory(5).await;
    let link = alice.connect(&peer.origin).await.unwrap();
    let mut spaces = Vec::new();
    for id in 1..=2 {
        alice.set_library_ticket(ticket(id)).unwrap();
        let space = alice.create_space().await.unwrap();
        // The device takes its ticket when the peer answers `no_library`.
        until("the ticket taken", || async {
            link.status().waiting.contains(&space.id()) || !link.status().spaces.is_empty()
        })
        .await;
        spaces.push(space);
    }
    until("the second attach waits", || async {
        link.status().waiting.contains(&spaces[1].id())
    })
    .await;
    until_minutes_pass(&peer, "both spaces stored", || all_durable(&spaces)).await;
    none_refused_for_now(&link.status());
    let ledger = peer.peer.ledger(&library).expect("the library's ledger");
    assert_eq!(ledger.spaces.len(), 2);
    alice.close().await.unwrap();
    peer.shutdown().await;
}
