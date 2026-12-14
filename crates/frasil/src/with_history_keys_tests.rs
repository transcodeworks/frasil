//! What a member admitted "with history" receives beside the current
//! state: every state it is entitled to and would not derive from it, the
//! states a break cut off and the inputs of a merge among them (keys.md,
//! 3.13 Deliveries, items 2 and 5, and 3.7 Entitlement and the link gate,
//! rule 3). A member admitted "from now on" receives none of them.

use crate::advanced::{AdapterRegistry, Engine, Platform};
use frasil_events::EventId;
use frasil_keys::RotationSet;
use frasil_space::{Change, HistoryMode, Level, MemberRef, Via};
use frasil_units::stream::Opening;

async fn device(key: u8) -> Engine {
    Engine::create(
        Platform::memory(),
        &[key; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .expect("a device")
    .0
}

async fn carry(from: &Engine, to: &Engine, space: EventId) {
    to.ingest(space, from.events(&space).await).await.unwrap();
}

/// A new document holding `text`, and the unit that wrote it.
async fn note(engine: &Engine, space: EventId, text: &str) -> (Opening, EventId) {
    let doc = engine.new_document().unwrap();
    let unit = engine
        .edit_document(space, &doc, |d| {
            d.get_text("body").insert(0, text).unwrap();
        })
        .await
        .unwrap();
    (doc, unit)
}

/// The document's text as `engine` reads it, or `None`.
async fn text(engine: &Engine, space: EventId, doc: &Opening) -> Option<String> {
    engine
        .document(&space, &doc.stream())
        .await
        .ok()
        .map(|d| d.get_text("body").to_string())
}

async fn current(engine: &Engine, space: EventId) -> RotationSet {
    engine
        .read(&space, |r| r.current().cloned())
        .await
        .unwrap()
        .expect("a current state")
}

/// Whether `engine` resolves the space, judges `grant` valid and opens
/// `unit`.
async fn admitted_and_reads(
    engine: &Engine,
    space: EventId,
    grant: EventId,
    unit: EventId,
) -> bool {
    engine
        .read(&space, |r| {
            r.unresolved().is_none()
                && r.status(&grant).is_some_and(|s| s.is_valid())
                && r.status(&unit).is_some_and(|s| s.is_valid())
        })
        .await
        .unwrap()
}

/// How a newcomer is admitted "with history".
#[derive(Debug, Clone, Copy)]
enum By {
    /// A direct device grant.
    Device,
    /// A grant of the newcomer's person, whose one device it is.
    Person,
    /// An invite link the newcomer claims.
    #[cfg(feature = "ext-invite-links")]
    Link,
    /// An invite link for a person, which the newcomer claims as its
    /// person's one device.
    #[cfg(feature = "ext-invite-links")]
    PersonLink,
}

const ALL: &[By] = &[
    By::Device,
    By::Person,
    #[cfg(feature = "ext-invite-links")]
    By::Link,
    #[cfg(feature = "ext-invite-links")]
    By::PersonLink,
];

/// `admin` admits `newcomer` "with history" `by` one path, and the
/// newcomer takes every event `admin` holds: the event that admits it.
async fn admit(
    admin: &Engine,
    space: EventId,
    newcomer: &Engine,
    by: By,
    person_seed: u8,
) -> EventId {
    match by {
        By::Device => {
            let grant = admin
                .grant_device(
                    space,
                    newcomer.public_keys().clone(),
                    Level::Write,
                    HistoryMode::WithHistory,
                    Via::Code,
                )
                .await
                .unwrap();
            newcomer.follow(space).await;
            carry(admin, newcomer, space).await;
            grant
        }
        By::Person => {
            let person = newcomer
                .make_person(&[person_seed; 32])
                .await
                .unwrap()
                .person;
            admin
                .receive_list(newcomer.list_events(&person).await)
                .await
                .unwrap();
            let grant = admin
                .grant_person(
                    space,
                    person,
                    Level::Write,
                    HistoryMode::WithHistory,
                    Via::Code,
                )
                .await
                .unwrap();
            newcomer.follow(space).await;
            carry(admin, newcomer, space).await;
            grant
        }
        #[cfg(feature = "ext-invite-links")]
        By::Link | By::PersonLink => {
            use crate::invite_links::{ClaimStatus, Claimant};
            let claimant = if matches!(by, By::PersonLink) {
                newcomer.make_person(&[person_seed; 32]).await.unwrap();
                Claimant::Person
            } else {
                Claimant::Device
            };
            let made = admin
                .make_invite(
                    space,
                    Level::Write,
                    HistoryMode::WithHistory,
                    claimant,
                    3600,
                    Vec::new(),
                )
                .await
                .unwrap();
            newcomer
                .begin_claim(&made.fragment, &made.drop)
                .await
                .unwrap();
            carry(admin, newcomer, space).await;
            assert!(
                matches!(
                    newcomer.claim_status(&space).await,
                    Ok(ClaimStatus::Ready(_))
                ),
                "{by:?}: {:?}",
                newcomer.claim_status(&space).await
            );
            newcomer.claim(space).await.unwrap();
            made.entry
        }
    }
}

/// One device writes a note, then admits a device "from now on" that
/// never takes part, a break: a newcomer admitted "with history" after it
/// receives the state the break cut off, and reads the note.
#[tokio::test]
async fn a_newcomer_with_history_after_a_break_reads_what_came_before() {
    for (i, &by) in ALL.iter().enumerate() {
        let alice = device(1).await;
        let absent = device(2).await;
        let dave = device(4).await;
        let space = alice.create_space().await.unwrap();
        let (doc, unit) = note(&alice, space, "before the break").await;
        let before = current(&alice, space).await;
        alice
            .grant_device(
                space,
                absent.public_keys().clone(),
                Level::Read,
                HistoryMode::FromNowOn,
                Via::Code,
            )
            .await
            .unwrap();
        // One wrap covers the history: the state the break cut off links
        // back to everything before it.
        let owed = alice.read(&space, |r| r.with_history_owed()).await.unwrap();
        assert_eq!(owed, vec![before.clone()], "{by:?}");
        let grant = admit(&alice, space, &dave, by, 40 + i as u8).await;
        assert!(
            admitted_and_reads(&dave, space, grant, unit).await,
            "{by:?}"
        );
        assert_eq!(
            text(&dave, space, &doc).await.as_deref(),
            Some("before the break"),
            "{by:?}"
        );
        assert!(
            dave.read(&space, |r| r.state_key(&before).is_some())
                .await
                .unwrap(),
            "{by:?}"
        );
    }
}

/// The case as a link makes it: an invite link "from now on" that nobody
/// opens, then a link "with history", whose claimant reads the note
/// written before the first.
#[cfg(feature = "ext-invite-links")]
#[tokio::test]
async fn a_claimant_with_history_after_an_unopened_link_from_now_on_reads_what_came_before() {
    use crate::invite_links::Claimant;
    let alice = device(1).await;
    let dave = device(4).await;
    let space = alice.create_space().await.unwrap();
    let (doc, unit) = note(&alice, space, "a row").await;
    alice
        .make_invite(
            space,
            Level::Read,
            HistoryMode::FromNowOn,
            Claimant::Device,
            3600,
            Vec::new(),
        )
        .await
        .unwrap();
    let grant = admit(&alice, space, &dave, By::Link, 0).await;
    assert!(admitted_and_reads(&dave, space, grant, unit).await);
    assert_eq!(text(&dave, space, &doc).await.as_deref(), Some("a row"));
}

/// Two writers each change the key while out of touch, then meet: the
/// current state is a merge. A newcomer admitted "with history" receives
/// both inputs, opens the events sealed under each, and reads what each
/// writer wrote; a second newcomer after it does too, and the writers
/// judge both admissions valid.
#[tokio::test]
async fn newcomers_with_history_after_a_merge_read_everything() {
    for (i, &by) in ALL.iter().enumerate() {
        let alice = device(1).await;
        let carol = device(3).await;
        let dave = device(4).await;
        let erin = device(5).await;
        let space = alice.create_space().await.unwrap();
        alice
            .grant_device(
                space,
                carol.public_keys().clone(),
                Level::Write,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
        carol.follow(space).await;
        carry(&alice, &carol, space).await;
        let a = alice.heal(space).await.unwrap();
        let c = carol.heal(space).await.unwrap();
        let (alices, alices_unit) = note(&alice, space, "under alice's key").await;
        let (carols, carols_unit) = note(&carol, space, "under carol's key").await;
        carry(&carol, &alice, space).await;
        carry(&alice, &carol, space).await;
        let merged = current(&alice, space).await;
        assert_eq!(merged.ids().len(), 2, "{by:?}");
        let mut owed = alice.read(&space, |r| r.with_history_owed()).await.unwrap();
        owed.sort();
        let mut inputs = vec![RotationSet::single(a), RotationSet::single(c)];
        inputs.sort();
        assert_eq!(owed, inputs, "{by:?}");

        let first = admit(&alice, space, &dave, by, 40 + i as u8).await;
        carry(&carol, &dave, space).await;
        for (doc, unit, written) in [
            (&alices, alices_unit, "under alice's key"),
            (&carols, carols_unit, "under carol's key"),
        ] {
            assert!(
                admitted_and_reads(&dave, space, first, unit).await,
                "{by:?}"
            );
            assert_eq!(
                text(&dave, space, doc).await.as_deref(),
                Some(written),
                "{by:?}"
            );
        }

        // A later newcomer, once the space has moved on.
        alice.heal(space).await.unwrap();
        let second = admit(&alice, space, &erin, by, 50 + i as u8).await;
        carry(&carol, &erin, space).await;
        for (doc, unit, written) in [
            (&alices, alices_unit, "under alice's key"),
            (&carols, carols_unit, "under carol's key"),
        ] {
            assert!(
                admitted_and_reads(&erin, space, second, unit).await,
                "{by:?}"
            );
            assert_eq!(
                text(&erin, space, doc).await.as_deref(),
                Some(written),
                "{by:?}"
            );
        }

        // The members that held every key already judge both admissions
        // valid, and still resolve.
        for member in [&alice, &carol, &dave, &erin] {
            for engine in [&alice, &carol, &dave, &erin] {
                carry(engine, member, space).await;
            }
            assert!(
                admitted_and_reads(member, space, first, alices_unit).await,
                "{by:?}"
            );
            assert!(
                admitted_and_reads(member, space, second, carols_unit).await,
                "{by:?}"
            );
        }
    }
}

/// A member admitted "from now on" holds no key from before its break, and
/// a newcomer admitted "with history" after it changes nothing there: the
/// states delivered to the newcomer are wrapped for the newcomer alone.
#[tokio::test]
async fn a_member_from_now_on_still_holds_nothing_from_before_its_break() {
    let alice = device(1).await;
    let bob = device(2).await;
    let dave = device(4).await;
    let space = alice.create_space().await.unwrap();
    let (doc, unit) = note(&alice, space, "before bob").await;
    let before = current(&alice, space).await;
    let admitting = alice
        .grant_device(
            space,
            bob.public_keys().clone(),
            Level::Write,
            HistoryMode::FromNowOn,
            Via::Code,
        )
        .await
        .unwrap();
    let snapshot = alice.newcomer_snapshot(&space, admitting).await.unwrap();
    bob.adopt_snapshot(space, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    carry(&alice, &bob, space).await;
    let (after, after_unit) = note(&alice, space, "after bob").await;

    let grant = admit(&alice, space, &dave, By::Device, 0).await;
    assert!(admitted_and_reads(&dave, space, grant, unit).await);
    assert_eq!(
        text(&dave, space, &doc).await.as_deref(),
        Some("before bob")
    );

    carry(&alice, &bob, space).await;
    carry(&dave, &bob, space).await;
    let (holds_before, holds_genesis_key, unresolved, grant_valid, after_valid) = bob
        .read(&space, |r| {
            (
                r.state_key(&before).is_some(),
                r.secrets_held(&space),
                r.unresolved(),
                r.status(&grant).is_some_and(|s| s.is_valid()),
                r.status(&after_unit).is_some_and(|s| s.is_valid()),
            )
        })
        .await
        .unwrap();
    assert!(!holds_before);
    assert!(!holds_genesis_key);
    assert_eq!(unresolved, None);
    assert!(grant_valid);
    assert!(after_valid);
    assert_eq!(
        text(&bob, space, &after).await.as_deref(),
        Some("after bob")
    );
}

/// A roster event that rotates and admits "with history" delivers only its
/// own state: the states the newcomer would not derive from it follow in a
/// key event that only delivers.
#[tokio::test]
async fn a_newcomer_with_history_in_an_event_that_rotates_reads_what_came_before() {
    let alice = device(1).await;
    let absent = device(2).await;
    let leaver = device(3).await;
    let dave = device(4).await;
    let space = alice.create_space().await.unwrap();
    alice
        .grant_device(
            space,
            leaver.public_keys().clone(),
            Level::Read,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    let (doc, unit) = note(&alice, space, "before the break").await;
    alice
        .grant_device(
            space,
            absent.public_keys().clone(),
            Level::Read,
            HistoryMode::FromNowOn,
            Via::Code,
        )
        .await
        .unwrap();
    let grant = alice
        .sign_roster(
            space,
            vec![
                Change::grant_device(
                    dave.public_keys().clone(),
                    Level::Write,
                    HistoryMode::WithHistory,
                    Via::Code,
                ),
                Change::remove(MemberRef::device(leaver.device_id())),
            ],
        )
        .await
        .unwrap();
    dave.follow(space).await;
    carry(&alice, &dave, space).await;
    assert!(admitted_and_reads(&dave, space, grant, unit).await);
    assert_eq!(
        text(&dave, space, &doc).await.as_deref(),
        Some("before the break")
    );
}

/// A key history of several breaks: one wrap per break, the state each
/// cut off, and the newcomer reads what came before every one.
#[tokio::test]
async fn a_newcomer_with_history_after_several_breaks_reads_everything() {
    const BREAKS: usize = 8;
    let alice = device(1).await;
    let absent = device(2).await;
    let dave = device(4).await;
    let space = alice.create_space().await.unwrap();
    let mut notes = Vec::new();
    let mut cut_off = Vec::new();
    for i in 0..BREAKS {
        notes.push(note(&alice, space, &format!("note {i}")).await);
        cut_off.push(current(&alice, space).await);
        alice
            .grant_device(
                space,
                absent.public_keys().clone(),
                Level::Read,
                HistoryMode::FromNowOn,
                Via::Code,
            )
            .await
            .unwrap();
        alice
            .sign_roster(
                space,
                vec![Change::remove(MemberRef::device(absent.device_id()))],
            )
            .await
            .unwrap();
    }
    cut_off.sort();
    let owed = alice.read(&space, |r| r.with_history_owed()).await.unwrap();
    assert_eq!(owed, cut_off);
    let events_before = alice.events(&space).await.len();
    let grant = admit(&alice, space, &dave, By::Device, 0).await;
    // Every state fits the grant itself.
    assert_eq!(alice.events(&space).await.len(), events_before + 1);
    for (i, (doc, unit)) in notes.iter().enumerate() {
        assert!(
            admitted_and_reads(&dave, space, grant, *unit).await,
            "note {i}"
        );
        assert_eq!(
            text(&dave, space, doc).await,
            Some(format!("note {i}")),
            "note {i}"
        );
    }
}

/// More states than one event may deliver go in as many key events as
/// the limits on deliveries and wraps require (keys.md, "Labels and
/// limits"), each valid, and the recipient takes every state from them.
/// The recipient here is a member admitted "from now on", which holds
/// none of these keys on its own.
#[tokio::test]
async fn deliveries_of_many_states_split_across_key_events() {
    const ROTATIONS: usize = 70;
    let alice = device(1).await;
    let dave = device(4).await;
    let space = alice.create_space().await.unwrap();
    let mut states = vec![RotationSet::single(space)];
    for _ in 1..ROTATIONS {
        states.push(RotationSet::single(alice.heal(space).await.unwrap()));
    }
    let admitting = alice
        .grant_device(
            space,
            dave.public_keys().clone(),
            Level::Write,
            HistoryMode::FromNowOn,
            Via::Code,
        )
        .await
        .unwrap();
    let snapshot = alice.newcomer_snapshot(&space, admitting).await.unwrap();
    dave.adopt_snapshot(space, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    carry(&alice, &dave, space).await;
    let held = |engine: &Engine| {
        let states = states.clone();
        let engine = engine.clone();
        async move {
            engine
                .read(&space, |r| {
                    states.iter().filter(|s| r.state_key(s).is_some()).count()
                })
                .await
                .unwrap()
        }
    };
    assert_eq!(held(&dave).await, 0);
    let recipient = crate::writer::Recipient {
        keys: dave.public_keys().clone(),
        writes: true,
        propagates: true,
    };
    let per_event = crate::writer::states_per_event(0, 1);
    let made = alice
        .deliver_states(space, states.clone(), vec![recipient])
        .await
        .unwrap();
    assert_eq!(made.len(), ROTATIONS.div_ceil(per_event));
    let valid = alice
        .read(&space, |r| {
            made.iter()
                .all(|id| r.status(id).is_some_and(|s| s.is_valid()))
        })
        .await
        .unwrap();
    assert!(valid);
    carry(&alice, &dave, space).await;
    assert_eq!(held(&dave).await, ROTATIONS);
}

/// The bound on states per event: 61 deliveries beside the three an event
/// keeps for its own state, and 768 wraps in all, shared by the
/// recipients.
#[test]
fn states_per_event_keeps_to_the_limits() {
    use crate::writer::states_per_event;
    assert_eq!(states_per_event(0, 1), 61);
    assert_eq!(states_per_event(2, 1), 61);
    assert_eq!(states_per_event(2, 12), 61);
    assert_eq!(states_per_event(2, 13), 766 / 13);
    assert_eq!(states_per_event(2, 20), 766 / 20);
    assert_eq!(states_per_event(768, 1), 0);
    assert_eq!(states_per_event(0, 769), 0);
}

/// `admin` makes a document holding `text`, then admits a device "from now
/// on" and removes it: a break, which cuts the state before it off.
async fn note_then_break(
    admin: &Engine,
    space: EventId,
    absent: &Engine,
    text: &str,
) -> (Opening, EventId) {
    let written = note(admin, space, text).await;
    admin
        .grant_device(
            space,
            absent.public_keys().clone(),
            Level::Read,
            HistoryMode::FromNowOn,
            Via::Code,
        )
        .await
        .unwrap();
    admin
        .sign_roster(
            space,
            vec![Change::remove(MemberRef::device(absent.device_id()))],
        )
        .await
        .unwrap();
    written
}

/// One roster event grants 64 devices "with history" after 12 breaks: its
/// changes and its wraps of the current state leave room for fewer of the
/// 12 cut-off states than the counts alone would, so the event carries
/// what fits in bytes and key events that only deliver carry the rest.
/// Every event stays within a space event's size, and a newcomer reads
/// what came before every break.
#[tokio::test]
async fn a_grant_of_many_devices_with_history_after_many_breaks_fits() {
    const BREAKS: usize = 12;
    const DEVICES: u8 = 64;
    let alice = device(1).await;
    let absent = device(2).await;
    let space = alice.create_space().await.unwrap();
    let mut notes = Vec::new();
    for i in 0..BREAKS {
        notes.push(note_then_break(&alice, space, &absent, &format!("note {i}")).await);
    }
    assert_eq!(
        alice
            .read(&space, |r| r.with_history_owed())
            .await
            .unwrap()
            .len(),
        BREAKS
    );
    let dave = device(100).await;
    let mut changes = vec![Change::grant_device(
        dave.public_keys().clone(),
        Level::Write,
        HistoryMode::WithHistory,
        Via::Code,
    )];
    for i in 1..DEVICES {
        let other = device(100 + i).await;
        changes.push(Change::grant_device(
            other.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        ));
    }
    let before = alice.events(&space).await.len();
    let grant = alice.sign_roster(space, changes).await.unwrap();
    let events = alice.events(&space).await;
    let added = &events[before..];
    let limit = frasil_events::kind::limits(frasil_events::kind::SPACE).bytes;
    let sizes: Vec<usize> = added.iter().map(Vec::len).collect();
    assert!(sizes.iter().all(|&n| n <= limit), "{sizes:?}");
    // The grant, then at least one key event that only delivers.
    assert!(added.len() >= 2, "{sizes:?}");
    // The grant carries some of the states itself.
    let grant_size = added
        .iter()
        .find(|e| frasil_events::decode(e).is_ok_and(|e| e.id() == grant))
        .map(Vec::len)
        .unwrap();
    assert!(
        grant_size > 64 * 2 * frasil_keys::limits::WRAP_BYTES,
        "{sizes:?}"
    );
    assert!(
        alice
            .read(&space, |r| r.unresolved().is_none()
                && r.status(&grant).is_some_and(|s| s.is_valid()))
            .await
            .unwrap()
    );
    dave.follow(space).await;
    carry(&alice, &dave, space).await;
    for (i, (doc, unit)) in notes.iter().enumerate() {
        assert!(
            admitted_and_reads(&dave, space, grant, *unit).await,
            "note {i}"
        );
        assert_eq!(
            text(&dave, space, doc).await,
            Some(format!("note {i}")),
            "note {i}"
        );
    }
}

/// One event admits one device "with history" and another "from now on":
/// the first reads what came before; the second receives nothing more
/// than the current state.
#[tokio::test]
async fn a_batch_with_history_and_from_now_on_delivers_history_to_the_first_only() {
    let alice = device(1).await;
    let absent = device(2).await;
    let eve = device(3).await;
    let dave = device(4).await;
    let space = alice.create_space().await.unwrap();
    let (doc, unit) = note_then_break(&alice, space, &absent, "before").await;
    let cut_off = alice.read(&space, |r| r.with_history_owed()).await.unwrap();
    assert_eq!(cut_off.len(), 1);
    let grant = alice
        .sign_roster(
            space,
            vec![
                Change::grant_device(
                    dave.public_keys().clone(),
                    Level::Write,
                    HistoryMode::WithHistory,
                    Via::Code,
                ),
                Change::grant_device(
                    eve.public_keys().clone(),
                    Level::Write,
                    HistoryMode::FromNowOn,
                    Via::Code,
                ),
            ],
        )
        .await
        .unwrap();
    let snapshot = alice.newcomer_snapshot(&space, grant).await.unwrap();
    eve.adopt_snapshot(space, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    carry(&alice, &eve, space).await;
    dave.follow(space).await;
    carry(&alice, &dave, space).await;
    carry(&dave, &eve, space).await;
    assert!(admitted_and_reads(&dave, space, grant, unit).await);
    assert_eq!(text(&dave, space, &doc).await.as_deref(), Some("before"));
    let (holds_cut_off, holds_genesis, grant_valid) = eve
        .read(&space, |r| {
            (
                r.state_key(&cut_off[0]).is_some(),
                r.secrets_held(&space),
                r.status(&grant).is_some_and(|s| s.is_valid()),
            )
        })
        .await
        .unwrap();
    // Eve may read the note from her snapshot, but holds no key before her
    // break.
    assert!(grant_valid);
    assert!(!holds_cut_off);
    assert!(!holds_genesis);
}

/// A person with two devices is admitted "with history" after a break:
/// both devices receive the state the break cut off and read the note.
#[tokio::test]
async fn a_person_of_several_devices_with_history_reads_on_each() {
    let alice = device(1).await;
    let absent = device(2).await;
    let laptop = device(5).await;
    let phone = device(6).await;
    let person = laptop.make_person(&[50; 32]).await.unwrap().person;
    let (keys, proof) = phone.list_keys(&person, &laptop.device_id());
    laptop.add_device(keys, proof).await.unwrap();
    phone
        .adopt_person(person, laptop.list_events(&person).await, &[6; 32])
        .await
        .unwrap();
    let space = alice.create_space().await.unwrap();
    let (doc, unit) = note_then_break(&alice, space, &absent, "before").await;
    alice
        .receive_list(laptop.list_events(&person).await)
        .await
        .unwrap();
    let grant = alice
        .grant_person(
            space,
            person,
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    for member in [&laptop, &phone] {
        member.follow(space).await;
        carry(&alice, member, space).await;
        assert!(admitted_and_reads(member, space, grant, unit).await);
        assert_eq!(text(member, space, &doc).await.as_deref(), Some("before"));
    }
}

/// An invite "with history" at `read`: its key receives the current
/// state's upload seed, as a claimant needs it to store its successor, and
/// the states before it without one, as a reader receives them; at
/// `write`, with one.
#[cfg(feature = "ext-invite-links")]
#[tokio::test]
async fn an_invite_with_history_carries_earlier_upload_seeds_only_at_write() {
    use crate::invite_links::Claimant;
    for (level, writes) in [(Level::Read, false), (Level::Write, true)] {
        let alice = device(1).await;
        let absent = device(2).await;
        let dave = device(4).await;
        let space = alice.create_space().await.unwrap();
        let (doc, _) = note_then_break(&alice, space, &absent, "before").await;
        let cut_off = alice.read(&space, |r| r.with_history_owed()).await.unwrap();
        assert_eq!(cut_off.len(), 1);
        let made = alice
            .make_invite(
                space,
                level,
                HistoryMode::WithHistory,
                Claimant::Device,
                3600,
                Vec::new(),
            )
            .await
            .unwrap();
        let delivered = current(&alice, space).await;
        dave.begin_claim(&made.fragment, &made.drop).await.unwrap();
        carry(&alice, &dave, space).await;
        dave.claim(space).await.unwrap();
        assert_eq!(text(&dave, space, &doc).await.as_deref(), Some("before"));
        let (earlier_key, earlier_upload, delivered_upload) = dave
            .read(&space, |r| {
                (
                    r.state_key(&cut_off[0]).is_some(),
                    r.state_upload(&cut_off[0]).is_some(),
                    r.state_upload(&delivered).is_some(),
                )
            })
            .await
            .unwrap();
        assert!(earlier_key, "{level:?}");
        assert_eq!(earlier_upload, writes, "{level:?}");
        assert!(delivered_upload, "{level:?}");
    }
}

/// States a grant "with history" left owed, because the key events after
/// it could not be made, are delivered by the granter's next upkeep to the
/// recipients still inside, and reported as its delivery.
#[tokio::test]
async fn upkeep_delivers_what_a_grant_with_history_left_owed() {
    let alice = device(1).await;
    let absent = device(2).await;
    let dave = device(4).await;
    let space = alice.create_space().await.unwrap();
    let (doc, _) = note_then_break(&alice, space, &absent, "before").await;
    let cut_off = alice.read(&space, |r| r.with_history_owed()).await.unwrap();
    // Dave is admitted "from now on", so he holds none of these keys, and
    // the batch stands for one a failed key event left behind.
    let admitting = alice
        .grant_device(
            space,
            dave.public_keys().clone(),
            Level::Write,
            HistoryMode::FromNowOn,
            Via::Code,
        )
        .await
        .unwrap();
    let snapshot = alice.newcomer_snapshot(&space, admitting).await.unwrap();
    dave.adopt_snapshot(space, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    carry(&alice, &dave, space).await;
    let recipient = |engine: &Engine| crate::writer::Recipient {
        keys: engine.public_keys().clone(),
        writes: true,
        propagates: true,
    };
    {
        let mut state = alice.lock().await;
        let owed = state.undelivered.entry(space).or_default();
        // A batch for a device no longer inside is dropped.
        owed.push((cut_off.clone(), vec![recipient(&absent)]));
        owed.push((cut_off.clone(), vec![recipient(&dave)]));
    }
    let maintained = alice.maintain(space).await.unwrap();
    let delivery = maintained.delivery.expect("a delivery");
    assert!(
        alice
            .read(&space, |r| r
                .status(&delivery)
                .is_some_and(|s| s.is_valid()))
            .await
            .unwrap()
    );
    assert!(!alice.lock().await.undelivered.contains_key(&space));
    carry(&alice, &dave, space).await;
    assert!(
        dave.read(&space, |r| r.state_key(&cut_off[0]).is_some())
            .await
            .unwrap()
    );
    assert_eq!(text(&dave, space, &doc).await.as_deref(), Some("before"));
    assert_eq!(alice.maintain(space).await.unwrap().delivery, None);
}
