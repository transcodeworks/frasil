//! What a parent gives an event's cuts (events.md, 3.11 Cuts): itself when
//! it is a checkpoint, and each cut it hands down, which is every cut it
//! declares when each is one that one of its own parents gave it, and none
//! otherwise. An event that declares an ID no parent gave it is void and
//! hands down nothing, so the ID stops there: the events after it do not
//! declare it (`following`).
//!
//! An event that declares such an ID is signed here by hand, with the
//! device's own keys, since a writer declares the maximal checkpoints
//! alone.

use crate::CheckpointPolicy;
use crate::advanced::{AdapterRegistry, Engine, Platform};
use frasil_crypto::schemes::{Scheme, Signer};
use frasil_events::{EventId, kind};
use frasil_peers::body::StorageBody;
use frasil_space::{HistoryMode, Level, MemberRef, Via};
use frasil_units::stream::Opening;
use frasil_units::types;

async fn device(key: u8) -> Engine {
    let (device, _) = Engine::create(
        Platform::memory(),
        &[key; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .unwrap();
    device.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    device
}

async fn carry(from: &Engine, to: &Engine, space: EventId) {
    to.follow(space).await;
    to.ingest(space, from.events(&space).await).await.unwrap();
    for locator in to.missing_objects(&space).await {
        if let Some(object) = from.stored_object(&space, &locator).await {
            to.receive_object(space, &locator, &object).await.unwrap();
        }
    }
}

async fn write(device: &Engine, space: EventId, doc: &Opening) -> crate::Result<EventId> {
    device
        .edit_document(space, doc, |doc| {
            doc.get_text("body").insert(0, "a").unwrap();
        })
        .await
}

async fn in_effect(device: &Engine, space: EventId) -> Option<EventId> {
    let status = device.checkpoint_status(&space).await.unwrap();
    status.in_effect.map(|id| EventId(*id.as_bytes()))
}

async fn heads(at: &Engine, space: EventId) -> Vec<EventId> {
    at.read(&space, |replica| replica.log().unwrap().heads())
        .await
        .unwrap()
}

/// A signer that is no member of any space.
fn no_member(seed: u8) -> Signer {
    Signer::from_seeds(&[seed; 32], &[seed.wrapping_add(100); 32], None)
}

/// An event of `kind` by `signer` at `seq` 1, on `parents`, that declares
/// `cuts`.
fn signed_event(
    space: EventId,
    signer: &Signer,
    kind: u8,
    parents: Vec<EventId>,
    cuts: &[EventId],
) -> (EventId, Vec<u8>) {
    let mut cuts = cuts.to_vec();
    cuts.sort_unstable();
    let signed = frasil_events::envelope::Envelope {
        kind,
        log: Some(space),
        ed: *signer.identity_key(),
        kc: *signer.kc(),
        seq: 1,
        prev: None,
        parents,
        cuts,
        body: match kind {
            kind::ANCHOR => Vec::new(),
            _ => b"no body".to_vec(),
        },
        scheme: match kind {
            kind::UNIT => Scheme::Ed25519,
            _ => Scheme::Hybrid,
        },
    }
    .sign(signer);
    (frasil_events::decode(&signed).unwrap().id(), signed)
}

/// A unit of no member on `on` that declares `cuts`, placed and void at
/// each device.
async fn void_unit(
    at: &[&Engine],
    space: EventId,
    on: Vec<EventId>,
    seed: u8,
    cuts: &[EventId],
) -> EventId {
    let (id, signed) = signed_event(space, &no_member(seed), kind::UNIT, on, cuts);
    for device in at {
        device.ingest(space, vec![signed.clone()]).await.unwrap();
        let (placed, valid) = device
            .read(&space, |replica| {
                (
                    replica.log().unwrap().contains(id),
                    replica.status(&id).is_some_and(|s| s.is_valid()),
                )
            })
            .await
            .unwrap();
        assert!(placed && !valid);
    }
    id
}

/// A unit by `device` at the next place of its chain, on its parents there,
/// that declares `cuts` as they are: a key-set statement whose content
/// fails the check, which is no error (crypto.md, 2.7 "Key sets").
async fn unit_declaring(device: &Engine, space: EventId, cuts: &[EventId]) -> EventId {
    unit_on_and_declaring(device, space, &[], cuts).await
}

/// The same, on `also` beside its parents: what a device from before the
/// rule of what a device cites (roster.md, 3.15.5) signs on an event it
/// holds and refuses.
async fn unit_on_and_declaring(
    device: &Engine,
    space: EventId,
    also: &[EventId],
    cuts: &[EventId],
) -> EventId {
    let mut cuts = cuts.to_vec();
    cuts.sort_unstable();
    let me = device.device_id();
    let mut state = device.lock().await;
    let (key_reference, key) = device.sealing(&state, &space).unwrap();
    let replica = state.replicas.get(&space).unwrap();
    let stream = replica.system_stream().unwrap();
    let (seq, prev) = Engine::next(&state, &space, &me);
    let mut parents = replica.parents(prev);
    for id in also {
        if !parents.contains(id) {
            parents.push(*id);
        }
    }
    let draft = frasil_units::unit::Draft {
        log: space,
        seq,
        prev,
        parents,
        scheme: Scheme::Ed25519,
        stream,
        key_reference,
        stream_prev: replica.last_unit_in(&stream, &me),
        objects: Vec::new(),
        compacts: None,
        supersedes: Vec::new(),
    };
    let inner = frasil_units::Inner::new(types::KEY_SET, vec![0xff; 10]);
    let signed = draft
        .write_with_cuts(
            device.signer(),
            &key,
            &inner.encode(),
            &device.platform().nonce::<24>().unwrap(),
            &cuts,
        )
        .signed;
    device
        .commit_own(&mut state, space, &signed, None)
        .await
        .unwrap()
}

/// An acknowledgement by `device`'s last pseudonym in `space`, on
/// `parents`, that declares `cuts`.
async fn pseudonym_ack(
    device: &Engine,
    space: EventId,
    parents: Vec<EventId>,
    cuts: &[EventId],
) -> Vec<u8> {
    let state = device.lock().await;
    let (_, pseudonym) = state.pseudonyms[&space].last().unwrap();
    let author = *pseudonym.device_id();
    let (seq, prev) = Engine::next(&state, &space, &author);
    let mut cuts = cuts.to_vec();
    cuts.sort_unstable();
    crate::writer::storage_event(
        pseudonym,
        space,
        seq,
        prev,
        parents,
        cuts,
        &StorageBody::Ack,
    )
}

async fn cites(device: &Engine, space: EventId, id: EventId) -> bool {
    device
        .read(&space, |replica| replica.parents(None).contains(&id))
        .await
        .unwrap()
}

/// The cuts `id` declares at `device`, and whether it judges it valid.
async fn cuts_of(device: &Engine, space: EventId, id: EventId) -> (Vec<EventId>, bool) {
    device
        .read(&space, |replica| {
            (
                replica.log().unwrap().event(id).unwrap().cuts().to_vec(),
                replica.status(&id).is_some_and(|status| status.is_valid()),
            )
        })
        .await
        .unwrap()
}

async fn parents_of(device: &Engine, space: EventId, id: EventId) -> Vec<EventId> {
    device
        .read(&space, |replica| {
            replica.log().unwrap().event(id).unwrap().parents().to_vec()
        })
        .await
        .unwrap()
}

/// Alice's space with Bob admitted at `write`, and a unit by Alice.
async fn space_of_two() -> (Engine, Engine, EventId, Opening) {
    let alice = device(1).await;
    let bob = device(2).await;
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
    let doc = alice.new_document().unwrap();
    write(&alice, space, &doc).await.unwrap();
    carry(&alice, &bob, space).await;
    (alice, bob, space, doc)
}

/// A checkpoint by Alice in effect at her device, a unit by her after it,
/// and both at Bob's.
async fn checkpoint(alice: &Engine, bob: &Engine, space: EventId, doc: &Opening) -> EventId {
    alice.propose_checkpoint(space).await.unwrap();
    alice.acknowledge_checkpoint(space).await.unwrap();
    let c = in_effect(alice, space).await.expect("in effect");
    write(alice, space, doc).await.unwrap();
    carry(alice, bob, space).await;
    c
}

/// Alice and Carol administer, and a checkpoint is in effect at both.
async fn two_administrators() -> (Engine, Engine, EventId, Opening, EventId) {
    let alice = device(1).await;
    let carol = device(3).await;
    let space = alice.create_space().await.unwrap();
    let doc = alice.new_document().unwrap();
    write(&alice, space, &doc).await.unwrap();
    alice
        .grant_administrator(
            space,
            carol.public_keys().clone(),
            10,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    carry(&alice, &carol, space).await;
    carol.enrol(&space).await.unwrap();
    carry(&carol, &alice, space).await;
    alice.propose_checkpoint(space).await.unwrap();
    carry(&alice, &carol, space).await;
    carol.acknowledge_checkpoint(space).await.unwrap();
    carry(&carol, &alice, space).await;
    alice.acknowledge_checkpoint(space).await.unwrap();
    carry(&alice, &carol, space).await;
    let c = in_effect(&alice, space).await.expect("in effect");
    assert_eq!(in_effect(&carol, space).await, Some(c));
    write(&alice, space, &doc).await.unwrap();
    carry(&alice, &carol, space).await;
    (alice, carol, space, doc, c)
}

/// The next checkpoint `alice` proposes takes effect at her device, and
/// she grants `administer` to a new device.
async fn the_next_checkpoint_and_administrator(
    alice: &Engine,
    space: EventId,
    was: Option<EventId>,
) {
    alice.propose_checkpoint(space).await.expect("proposes");
    alice.acknowledge_checkpoint(space).await.unwrap();
    let next = in_effect(alice, space).await;
    assert!(next.is_some() && next != was, "the next is in effect");
    let dave = device(40).await;
    alice
        .grant_administrator(
            space,
            dave.public_keys().clone(),
            10,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .expect("grants administer");
}

/// An ID that is no event of the space.
const NOWHERE: EventId = EventId([0xEE; 32]);

/// A void unit declares the checkpoint in effect and an ID no parent gives
/// it, and is cited. Every event after it declares the checkpoint alone and
/// is valid at both devices, the unit is no head for long, and the next
/// checkpoint and administrator follow.
#[tokio::test]
async fn an_id_no_parent_gives_stops_at_a_void_unit() {
    let (alice, bob, space, doc) = space_of_two().await;
    let c = checkpoint(&alice, &bob, space, &doc).await;
    let on = heads(&alice, space).await;
    let void = void_unit(&[&alice], space, on, 9, &[c, NOWHERE]).await;
    assert!(cites(&alice, space, void).await, "Alice cites it");
    let hers = write(&alice, space, &doc).await.unwrap();
    assert!(parents_of(&alice, space, hers).await.contains(&void));
    assert_eq!(cuts_of(&alice, space, hers).await, (vec![c], true));
    carry(&alice, &bob, space).await;
    let his = write(&bob, space, &doc).await.unwrap();
    assert_eq!(cuts_of(&bob, space, his).await, (vec![c], true));
    carry(&bob, &alice, space).await;
    assert_eq!(cuts_of(&alice, space, his).await, (vec![c], true));
    assert_eq!(heads(&alice, space).await.len(), 1, "it is no head");
    the_next_checkpoint_and_administrator(&alice, space, Some(c)).await;
}

/// Five IDs no parent gives, in two void units, with no checkpoint: the
/// events after them declare none of them at either device, and the next
/// checkpoint and administrator follow.
#[tokio::test]
async fn ids_no_parent_gives_in_two_units_are_declared_by_no_event_after_them() {
    let (alice, bob, space, doc) = space_of_two().await;
    let on = heads(&alice, space).await;
    let three: Vec<EventId> = (1..=3u8).map(|i| EventId([0xA0 + i; 32])).collect();
    let two: Vec<EventId> = (1..=2u8).map(|i| EventId([0xB0 + i; 32])).collect();
    void_unit(&[&alice], space, on.clone(), 9, &three).await;
    void_unit(&[&alice], space, on, 10, &two).await;
    let hers = write(&alice, space, &doc).await.expect("Alice writes");
    assert_eq!(cuts_of(&alice, space, hers).await, (Vec::new(), true));
    carry(&alice, &bob, space).await;
    let his = write(&bob, space, &doc).await.expect("Bob writes");
    carry(&bob, &alice, space).await;
    assert_eq!(cuts_of(&alice, space, his).await, (Vec::new(), true));
    the_next_checkpoint_and_administrator(&alice, space, None).await;
}

/// An anchor, or an event of an ignorable kind, on the void unit, that
/// declares what it declares: the event is void for its cuts and cited,
/// and gives the ID to nothing.
#[tokio::test]
async fn an_id_no_parent_gives_stops_at_an_anchor_and_at_an_ignorable_event() {
    for kind in [kind::ANCHOR, kind::FIRST_IGNORABLE] {
        let (alice, bob, space, doc) = space_of_two().await;
        let reader = device(3).await;
        alice
            .grant_device(
                space,
                reader.public_keys().clone(),
                Level::Read,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
        let c = checkpoint(&alice, &bob, space, &doc).await;
        let on = heads(&alice, space).await;
        let void = void_unit(&[&alice], space, on, 9, &[c, NOWHERE]).await;
        let (on_it, signed) = signed_event(space, reader.signer(), kind, vec![void], &[c, NOWHERE]);
        alice.ingest(space, vec![signed]).await.unwrap();
        assert!(
            !cuts_of(&alice, space, on_it).await.1,
            "kind {kind} is void"
        );
        assert!(cites(&alice, space, on_it).await);
        let hers = write(&alice, space, &doc).await.unwrap();
        assert_eq!(cuts_of(&alice, space, hers).await, (vec![c], true));
        carry(&alice, &bob, space).await;
        let his = write(&bob, space, &doc).await.unwrap();
        assert_eq!(cuts_of(&bob, space, his).await, (vec![c], true));
        the_next_checkpoint_and_administrator(&alice, space, Some(c)).await;
    }
}

/// An acknowledgement by a pseudonym, on the void unit and declaring what
/// it declares, where the void unit is concurrent with the removal of the
/// pseudonym's administrator and where it follows it: a storage event
/// void for its cuts, cited, and it gives the ID to nothing.
#[tokio::test]
async fn an_id_no_parent_gives_stops_at_a_storage_event() {
    for after_it in [false, true] {
        let (alice, carol, space, doc, c) = two_administrators().await;
        let before = heads(&alice, space).await;
        alice
            .remove(space, MemberRef::device(carol.device_id()))
            .await
            .unwrap();
        let on = match after_it {
            true => heads(&alice, space).await,
            false => before,
        };
        let void = void_unit(&[&alice], space, on, 9, &[c, NOWHERE]).await;
        let signed = pseudonym_ack(&carol, space, vec![void], &[c, NOWHERE]).await;
        let ack = frasil_events::decode(&signed).unwrap().id();
        alice.ingest(space, vec![signed]).await.unwrap();
        assert!(!cuts_of(&alice, space, ack).await.1, "the ack is void");
        assert!(cites(&alice, space, ack).await);
        let hers = write(&alice, space, &doc).await.unwrap();
        assert_eq!(cuts_of(&alice, space, hers).await, (vec![c], true));
        the_next_checkpoint_and_administrator(&alice, space, Some(c)).await;
    }
}

/// A unit on the void unit declares the ID: Dave, who does not hold its
/// author's removal, holds it void for its cuts, and cites it. Dave's units
/// declare nothing, before and after the removal arrives, and the next
/// checkpoint and administrator follow.
#[tokio::test]
async fn an_id_no_parent_gives_stops_at_a_unit_held_as_valid() {
    let alice = device(1).await;
    let bob = device(2).await;
    let dave = device(4).await;
    let space = alice.create_space().await.unwrap();
    for other in [&bob, &dave] {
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
    let doc = alice.new_document().unwrap();
    write(&alice, space, &doc).await.unwrap();
    carry(&alice, &bob, space).await;
    carry(&alice, &dave, space).await;
    let on = heads(&alice, space).await;
    alice
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    let void = void_unit(&[&alice, &bob, &dave], space, on, 9, &[NOWHERE]).await;
    let his = unit_declaring(&bob, space, &[NOWHERE]).await;
    assert!(parents_of(&bob, space, his).await.contains(&void));
    carry(&bob, &dave, space).await;
    assert!(!cuts_of(&dave, space, his).await.1, "void at Dave");
    let first = write(&dave, space, &doc).await.unwrap();
    assert!(parents_of(&dave, space, first).await.contains(&his));
    assert_eq!(cuts_of(&dave, space, first).await, (Vec::new(), true));
    carry(&alice, &dave, space).await;
    let second = write(&dave, space, &doc).await.unwrap();
    carry(&dave, &alice, space).await;
    assert_eq!(cuts_of(&alice, space, second).await, (Vec::new(), true));
    let hers = write(&alice, space, &doc).await.unwrap();
    assert_eq!(cuts_of(&alice, space, hers).await, (Vec::new(), true));
    the_next_checkpoint_and_administrator(&alice, space, None).await;
}

/// The successor of an invite at `read`, signed by the claimant on the
/// void unit and declaring what it declares, with and without a checkpoint
/// in effect: it is void for its cuts at the inviter and cited, and gives
/// the ID to nothing.
#[cfg(feature = "ext-invite-links")]
#[tokio::test]
async fn an_id_no_parent_gives_stops_at_an_invite_successor() {
    use crate::invite_links::Claimant;
    use frasil_admission::ext_invite_links::{open_drop, read_fragment};
    for with_checkpoint in [false, true] {
        let alice = device(1).await;
        let bob = device(2).await;
        let space = alice.create_space().await.unwrap();
        let doc = alice.new_document().unwrap();
        write(&alice, space, &doc).await.unwrap();
        let mut real = Vec::new();
        if with_checkpoint {
            alice.propose_checkpoint(space).await.unwrap();
            alice.acknowledge_checkpoint(space).await.unwrap();
            real.push(in_effect(&alice, space).await.expect("in effect"));
            write(&alice, space, &doc).await.unwrap();
        }
        let mut cuts = real.clone();
        cuts.push(NOWHERE);
        let made = alice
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
        let link = read_fragment(&made.fragment).unwrap();
        let snapshot = open_drop(&link.secret, &made.drop).unwrap().snapshot;
        bob.begin_claim(&made.fragment, &made.drop).await.unwrap();
        if let Some(snapshot) = snapshot {
            let stored = alice.stored_object(&space, &snapshot).await.unwrap();
            bob.receive_object(space, &snapshot, &stored).await.unwrap();
        }
        bob.ingest(space, alice.events(&space).await).await.unwrap();
        for locator in bob.missing_objects(&space).await {
            if let Some(object) = alice.stored_object(&space, &locator).await {
                bob.receive_object(space, &locator, &object).await.unwrap();
            }
        }
        let on = heads(&alice, space).await;
        let (void, signed) = signed_event(space, &no_member(9), kind::UNIT, on, &cuts);
        alice.ingest(space, vec![signed.clone()]).await.unwrap();
        bob.ingest(space, vec![signed]).await.unwrap();
        let (successor, signed) = claim_declaring(&bob, space, &cuts).await;
        assert!(parents_of_signed(&signed).contains(&void));
        alice.ingest(space, vec![signed]).await.unwrap();
        assert!(!cuts_of(&alice, space, successor).await.1, "void at Alice");
        assert!(cites(&alice, space, successor).await);
        let hers = write(&alice, space, &doc).await.unwrap();
        assert_eq!(cuts_of(&alice, space, hers).await, (real.clone(), true));
        the_next_checkpoint_and_administrator(&alice, space, real.first().copied()).await;
    }
}

#[cfg(feature = "ext-invite-links")]
fn parents_of_signed(signed: &[u8]) -> Vec<EventId> {
    frasil_events::decode(signed).unwrap().parents().to_vec()
}

/// The successor `bob` signs for the invite it is claiming in `space`, on
/// its parents there, declaring `cuts` as they are, as the claim does
/// (ext-invite-links.md, "Claiming").
#[cfg(feature = "ext-invite-links")]
async fn claim_declaring(bob: &Engine, space: EventId, cuts: &[EventId]) -> (EventId, Vec<u8>) {
    use crate::writer::{Recipient, Sealing, SpaceEventPlan};
    use frasil_crypto::device::DeviceId;
    use frasil_space::ext_invite_links::{invite_member, successor};
    let state = bob.lock().await;
    let claiming = &state.invites.claiming[&space];
    let key = claiming.keys.device_id().0;
    let replica = state.replicas.get(&space).unwrap();
    let invite = replica
        .roster()
        .state(&invite_member(key))
        .cloned()
        .unwrap();
    let propagates = invite.propagates();
    let grant = match propagates {
        true => Engine::held_grant(replica),
        false => None,
    };
    let (seq, prev) = Engine::next(&state, &space, &DeviceId(key));
    let mut cuts = cuts.to_vec();
    cuts.sort_unstable();
    let plan = SpaceEventPlan {
        space,
        seq,
        prev,
        parents: replica.parents(prev),
        cuts,
        checkpoint: None,
        refs: Vec::new(),
        changes: Some(vec![successor(
            MemberRef::device(bob.device_id()),
            Some(bob.public_keys().clone()),
        )]),
        sealing: Sealing::Under {
            state: Engine::held_state(replica).unwrap(),
            grant,
            recipients: vec![Recipient {
                keys: bob.public_keys().clone(),
                writes: invite.level >= Level::Write,
                propagates,
            }],
            others: Vec::new(),
        },
        twin: None,
        notices: Vec::new(),
        principals: Vec::new(),
        grantless: false,
    };
    let signed = crate::writer::space_event(bob.platform(), &claiming.keys.signer, plan)
        .unwrap()
        .signed;
    (frasil_events::decode(&signed).unwrap().id(), signed)
}

/// Both devices signed units that declare the checkpoint and an ID no
/// parent gives. Those units are void for their cuts at both; each
/// device's next unit declares the checkpoint alone, though its `prev`
/// declares the ID, and is valid at the other; and the next grant,
/// checkpoint and administrator follow.
#[tokio::test]
async fn a_devices_own_units_that_declare_such_an_id_are_void_and_its_next_is_valid() {
    let (alice, bob, space, doc) = space_of_two().await;
    let c = checkpoint(&alice, &bob, space, &doc).await;
    let on = heads(&alice, space).await;
    void_unit(&[&alice], space, on, 9, &[c, NOWHERE]).await;
    let hers = unit_declaring(&alice, space, &[c, NOWHERE]).await;
    carry(&alice, &bob, space).await;
    let his = unit_declaring(&bob, space, &[c, NOWHERE]).await;
    carry(&bob, &alice, space).await;
    for at in [&alice, &bob] {
        for id in [hers, his] {
            let (cuts, valid) = cuts_of(at, space, id).await;
            assert!(!valid && cuts.len() == 2, "void for its cuts");
        }
    }
    let next = write(&alice, space, &doc).await.unwrap();
    let prev = alice
        .read(&space, |replica| {
            replica.log().unwrap().event(next).unwrap().prev()
        })
        .await
        .unwrap();
    assert_eq!(prev, Some(hers), "its prev declares the ID");
    assert_eq!(cuts_of(&alice, space, next).await, (vec![c], true));
    carry(&alice, &bob, space).await;
    assert!(cuts_of(&bob, space, next).await.1, "valid at Bob");
    let then = write(&bob, space, &doc).await.unwrap();
    assert_eq!(cuts_of(&bob, space, then).await, (vec![c], true));
    carry(&bob, &alice, space).await;
    assert_eq!(cuts_of(&alice, space, then).await, (vec![c], true));
    let erin = device(41).await;
    alice
        .grant_device(
            space,
            erin.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .expect("grants write");
    the_next_checkpoint_and_administrator(&alice, space, Some(c)).await;
}

async fn text(device: &Engine, space: EventId, doc: &Opening) -> String {
    match device.document(&space, &doc.stream()).await {
        Ok(doc) => doc.get_text("body").to_string(),
        Err(_) => String::new(),
    }
}

/// What a device holds of `id` in `space`, as text.
async fn status(device: &Engine, space: EventId, id: EventId) -> String {
    device
        .read(&space, |replica| format!("{:?}", replica.status(&id)))
        .await
        .unwrap()
}

/// A device admitted "from now on" on a unit that declares the checkpoint
/// and an ID no parent gives holds that unit as a stub of its base, which
/// carries the cuts the unit hands down, which are none (units.md, 2.10
/// Stubs, and 3.10). The admission declares the checkpoint alone, and is
/// valid there.
#[tokio::test]
async fn a_space_snapshots_stub_carries_the_cuts_its_event_hands_down() {
    let (alice, bob, space, doc) = space_of_two().await;
    let c = checkpoint(&alice, &bob, space, &doc).await;
    let on = heads(&alice, space).await;
    void_unit(&[&alice], space, on, 9, &[c, NOWHERE]).await;
    let carrier = unit_declaring(&alice, space, &[c, NOWHERE]).await;
    let dave = device(4).await;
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
    assert!(
        parents_of(&alice, space, admitting)
            .await
            .contains(&carrier)
    );
    assert_eq!(cuts_of(&alice, space, admitting).await, (vec![c], true));
    let snapshot = alice.newcomer_snapshot(&space, admitting).await.unwrap();
    dave.follow(space).await;
    dave.adopt_snapshot(space, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    carry(&alice, &dave, space).await;
    let stub = dave
        .read(&space, |replica| {
            let log = replica.log().unwrap();
            (
                log.stub(carrier)
                    .map(|stub| stub.cuts.iter().copied().collect::<Vec<_>>()),
                log.event(carrier).is_some(),
            )
        })
        .await
        .unwrap();
    assert_eq!(
        stub,
        (Some(Vec::new()), false),
        "a stub of what it hands down"
    );
    assert_eq!(cuts_of(&dave, space, admitting).await, (vec![c], true));
}

/// A member removed before a checkpoint holds the checkpoint without its
/// key (roster.md, 3.9 Space events a replica cannot open). The checkpoint
/// is held there, and so is every event after it, child or later: each
/// waits as `Pending` until the checkpoint opens, which for a removed
/// member is never. What the member reads stays what it read before.
#[tokio::test]
async fn events_after_a_checkpoint_a_removed_member_cannot_open_wait_there() {
    let (alice, bob, space, doc) = space_of_two().await;
    let carol = device(3).await;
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
    write(&alice, space, &doc).await.unwrap();
    carry(&alice, &bob, space).await;
    carry(&alice, &carol, space).await;
    let read = text(&carol, space, &doc).await;
    let before = in_effect(&carol, space).await;
    let removal = alice
        .remove(space, MemberRef::device(carol.device_id()))
        .await
        .unwrap();
    let c = checkpoint(&alice, &bob, space, &doc).await;
    let child = heads(&alice, space).await[0];
    let grandchild = write(&bob, space, &doc).await.unwrap();
    assert_eq!(cuts_of(&bob, space, grandchild).await, (vec![c], true));
    carry(&bob, &alice, space).await;
    let later = write(&alice, space, &doc).await.unwrap();
    assert_eq!(cuts_of(&alice, space, later).await, (vec![c], true));
    carry(&alice, &carol, space).await;
    assert!(
        cuts_of(&carol, space, removal).await.1,
        "she opens her removal"
    );
    let held = status(&carol, space, c).await;
    assert!(held.contains("Sealed"), "the checkpoint is held: {held}");
    for id in [child, grandchild, later] {
        let after = status(&carol, space, id).await;
        assert!(after.contains("Pending"), "it waits: {after}");
    }
    assert_eq!(in_effect(&carol, space).await, before);
    assert_eq!(text(&carol, space, &doc).await, read);
}

/// A space event by `by` at its next place whose body is another space
/// event's that `holder` holds, so that its commitment matches no key and
/// nobody opens it (roster.md, 3.9 Space events a replica cannot open).
async fn space_event_nobody_opens(
    holder: &Engine,
    by: &Engine,
    space: EventId,
) -> (EventId, Vec<u8>) {
    let body = holder
        .read(&space, |replica| {
            replica
                .log()
                .unwrap()
                .events()
                .find(|event| event.kind() == kind::SPACE && event.id() != space)
                .unwrap()
                .unverified_body()
                .to_vec()
        })
        .await
        .unwrap();
    let me = by.device_id();
    let state = by.lock().await;
    let (seq, prev) = Engine::next(&state, &space, &me);
    let mut parents = state.replicas.get(&space).unwrap().parents(prev);
    parents.sort_unstable();
    let signed = frasil_events::envelope::Envelope {
        kind: kind::SPACE,
        log: Some(space),
        ed: *by.signer().identity_key(),
        kc: *by.signer().kc(),
        seq,
        prev,
        parents,
        cuts: Vec::new(),
        body,
        scheme: Scheme::Hybrid,
    }
    .sign(by.signer());
    (frasil_events::decode(&signed).unwrap().id(), signed)
}

/// A unit on a space event that nobody opens, which the unit declares, is
/// one whose reading waits (units.md, 2.10 Stubs). Bob signs both, the unit
/// as a device from before the rule of what a device cites does. They
/// reach the sender after it signs an admission, which so cites neither
/// (roster.md, 3.9: a replica never cites a held event), and the unit is a
/// head of its base. The sender makes its space snapshot all the same and lists no
/// stub of the unit (3.10). Its newcomer takes the snapshot and judges the
/// admission as the sender does, valid, and once it holds the unit it
/// judges it as the sender does.
#[tokio::test]
async fn a_sender_lists_no_stub_of_a_unit_whose_reading_waits() {
    let (alice, bob, space, doc) = space_of_two().await;
    write(&bob, space, &doc).await.unwrap();
    carry(&bob, &alice, space).await;
    let (sealed, signed_sealed) = space_event_nobody_opens(&alice, &bob, space).await;
    bob.ingest(space, vec![signed_sealed.clone()])
        .await
        .unwrap();
    let unit = unit_on_and_declaring(&bob, space, &[sealed], &[sealed]).await;
    assert!(parents_of(&bob, space, unit).await.contains(&sealed));
    let signed_unit = bob
        .events(&space)
        .await
        .into_iter()
        .find(|signed| frasil_events::decode(signed).unwrap().id() == unit)
        .unwrap();
    let dave = device(4).await;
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
    alice
        .ingest(space, vec![signed_sealed, signed_unit.clone()])
        .await
        .unwrap();
    let (heads, unread, reading) = alice
        .read(&space, |replica| {
            let log = replica.log().unwrap();
            (
                log.heads(),
                replica.unread_bodies.contains(&sealed),
                log.event(unit)
                    .and_then(|event| replica.hands_down_all(event)),
            )
        })
        .await
        .unwrap();
    assert!(heads.contains(&unit), "the unit is a head");
    assert!(unread, "the space event stays unopened");
    assert_eq!(reading, None, "the reading of the unit waits");
    let cited = parents_of(&alice, space, admitting).await;
    assert!(
        !cited.contains(&unit) && !cited.contains(&sealed),
        "the admission cites neither"
    );
    let snapshot = alice
        .newcomer_snapshot(&space, admitting)
        .await
        .expect("the sender makes its snapshot");
    dave.follow(space).await;
    dave.adopt_snapshot(space, &snapshot.signed, snapshot.parts())
        .await
        .expect("the newcomer takes it");
    let events: Vec<Vec<u8>> = alice
        .events(&space)
        .await
        .into_iter()
        .filter(|signed| frasil_events::decode(signed).unwrap().id() != unit)
        .collect();
    dave.ingest(space, events).await.unwrap();
    let stubbed = dave
        .read(&space, |replica| {
            replica.log().unwrap().stub(unit).is_some()
        })
        .await
        .unwrap();
    assert!(!stubbed, "no stub of the unit");
    let judged = status(&alice, space, admitting).await;
    assert!(judged.contains("Valid"), "the sender: {judged}");
    assert_eq!(
        status(&dave, space, admitting).await,
        judged,
        "the newcomer judges the admission as its sender does"
    );
    dave.ingest(space, vec![signed_unit]).await.unwrap();
    assert_eq!(
        status(&dave, space, unit).await,
        status(&alice, space, unit).await,
        "the newcomer judges the unit as its sender does"
    );
}

mod chain_side;
mod following;
mod without_the_past;
