//! A device cites no space event it holds and refuses: one void as
//! `BadSeal`, or as `BadSignature` with its body not opened (events.md, 3.4
//! "Accepted in full, and what is cited"; roster.md, 3.9 "Space events a
//! replica cannot open"). A space event whose body opened and whose
//! signature fails is void alone, and is cited as any void event is. With a
//! checkpoint in effect, a held event in its past keeps nothing after the
//! checkpoint out of what a device cites (roster.md, 3.15.5 The world after
//! a checkpoint; 3.15.6 "Dropped parents").
//!
//! Alice founds a space, admits Bob and Carol. A space event signed over
//! Alice's heads has a body no replica opens (`BadSeal`), or also a failed
//! ML-DSA-65 half (`BadSignature`), and reaches Alice and Carol. Neither
//! names it as a parent; what they sign afterwards is valid, and the
//! space's own remedies take effect.

use crate::CheckpointPolicy;
use crate::advanced::sync::SyncSession;
use crate::advanced::{Acknowledger, AdapterRegistry, Engine, Platform};
use frasil_crypto::schemes::Scheme;
use frasil_events::{EventId, kind};
use frasil_keys::body::{RotationKeys, Seal, VisiblePart};
use frasil_space::{Change, HistoryMode, Level, MemberRef, Via};
use frasil_units::stream::Opening;

/// A scheme-2 signature: the Ed25519 half, then the ML-DSA-65 half.
const SIGNATURE: usize = 3_373;
const ED25519_HALF: usize = 64;

async fn device(key: u8) -> Engine {
    kept(key).await.0
}

/// A device, its platform and its sealed identity, to open it again.
async fn kept(key: u8) -> (Engine, Platform, Vec<u8>) {
    let platform = Platform::memory();
    let (device, sealed) = Engine::create(
        platform.clone(),
        &[key; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .unwrap();
    device.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    (device, platform, sealed.to_vec())
}

async fn carry(from: &Engine, to: &Engine, space: EventId) {
    to.follow(space).await;
    let _ = to.ingest(space, from.events(&space).await).await;
    for locator in to.missing_objects(&space).await {
        if let Some(object) = from.stored_object(&space, &locator).await {
            let _ = to.receive_object(space, &locator, &object).await;
        }
    }
}

async fn write(device: &Engine, space: EventId, doc: &Opening, line: &str) -> EventId {
    device
        .edit_document(space, doc, |doc| {
            doc.get_text("body").insert(0, line).unwrap();
        })
        .await
        .unwrap()
}

async fn text(device: &Engine, space: EventId, doc: &Opening) -> String {
    device
        .document(&space, &doc.stream())
        .await
        .unwrap()
        .get_text("body")
        .to_string()
}

/// The class an event is void with at `device`, `valid`, or `none`.
async fn class_of(device: &Engine, space: EventId, id: EventId) -> String {
    device
        .read(&space, |replica| match replica.status(&id) {
            Some(frasil_space::Status::Valid(_)) => "valid".to_owned(),
            Some(frasil_space::Status::Void { class, .. }) => class.to_string(),
            None => "none".to_owned(),
        })
        .await
        .unwrap()
}

/// A text's characters in order: what two runs of one scene agree on,
/// whatever order concurrent inserts merged in.
fn letters(text: &str) -> String {
    let mut letters: Vec<char> = text.chars().collect();
    letters.sort_unstable();
    letters.into_iter().collect()
}

/// Whether `id` at `device` names `parent` as a parent.
async fn names(device: &Engine, space: EventId, id: EventId, parent: EventId) -> bool {
    device
        .read(&space, |replica| {
            let log = replica.log().unwrap();
            log.event(id)
                .or_else(|| log.pending_event(id))
                .is_some_and(|event| event.parents().contains(&parent))
        })
        .await
        .unwrap()
}

/// Whether `id` is in `device`'s past of what it cites next.
async fn cited(device: &Engine, space: EventId, id: EventId) -> bool {
    device
        .read(&space, |replica| {
            let log = replica.log().unwrap();
            replica
                .parents(None)
                .iter()
                .any(|&head| head == id || log.precedes(id, head))
        })
        .await
        .unwrap()
}

/// How the body of the refused space event is made.
#[derive(Clone, Copy, Debug)]
enum Body {
    /// Another space event's body, as it is: sealed under a state the
    /// replicas hold, with a commitment that state's key does not meet.
    Copied,
    /// Sealed under the genesis's state, with a commitment and a sealed
    /// part of fixed bytes.
    UnderGenesis,
    /// A rotation whose keys reach nobody: held `Sealed`.
    Rotation,
}

/// Why the replica refuses it.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Refusal {
    /// Its body: `BadSeal`.
    Seal,
    /// Its body, and its ML-DSA-65 half: `BadSignature`, held.
    Signature,
}

const AUTHORS: [Author; 5] = [
    Author::Writer,
    Author::Reader,
    Author::Administrator,
    Author::Removed,
    Author::Stranger,
];

/// Who signs it.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Author {
    /// Bob, at `write`.
    Writer,
    /// Bob, at `read`.
    Reader,
    /// Bob, at `administer`.
    Administrator,
    /// Bob, after Alice removed him.
    Removed,
    /// A device the space never admitted.
    Stranger,
}

impl Author {
    /// Whether the author is a member Alice can remove.
    fn member(self) -> bool {
        matches!(self, Self::Writer | Self::Reader | Self::Administrator)
    }
}

struct Scene {
    alice: Engine,
    bob: Engine,
    carol: Engine,
    carol_kept: (Platform, Vec<u8>),
    stranger: Engine,
    author: Author,
    space: EventId,
    doc: Opening,
}

impl Scene {
    /// Alice founds the space and admits Bob at the author's level, then
    /// Carol at `write`, or at `administer` when `carol_administers`; each
    /// holds everything. Alice removes Bob when he is the removed author.
    async fn new(author: Author, carol_administers: bool) -> Self {
        let alice = device(1).await;
        let bob = device(2).await;
        let (carol, platform, sealed) = kept(3).await;
        let stranger = device(9).await;
        let space = alice.create_space().await.unwrap();
        let level = match author {
            Author::Reader => Level::Read,
            Author::Administrator => Level::Administer,
            _ => Level::Write,
        };
        alice
            .grant_device_at(
                space,
                bob.public_keys().clone(),
                level,
                (level == Level::Administer).then_some(10),
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
        let carol_level = if carol_administers {
            Level::Administer
        } else {
            Level::Write
        };
        alice
            .grant_device_at(
                space,
                carol.public_keys().clone(),
                carol_level,
                carol_administers.then_some(10),
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
        let doc = alice.new_document().unwrap();
        write(&alice, space, &doc, "a").await;
        carry(&alice, &bob, space).await;
        if level != Level::Read {
            write(&bob, space, &doc, "b").await;
            carry(&bob, &alice, space).await;
        }
        if author == Author::Removed {
            alice
                .remove(space, MemberRef::device(bob.device_id()))
                .await
                .unwrap();
            for _ in 0..3 {
                let _ = alice.maintain(space).await;
            }
        }
        carry(&alice, &carol, space).await;
        carry(&alice, &bob, space).await;
        Self {
            alice,
            bob,
            carol,
            carol_kept: (platform, sealed),
            stranger,
            author,
            space,
            doc,
        }
    }

    fn author_device(&self) -> &Engine {
        if self.author == Author::Stranger {
            &self.stranger
        } else {
            &self.bob
        }
    }

    /// A space event the author signs over Alice's heads, with a body
    /// nobody opens, and its ML-DSA-65 half altered for `Signature`.
    async fn refused(&self, body: Body, refusal: Refusal) -> (EventId, Vec<u8>) {
        let parents = {
            let state = self.alice.lock().await;
            state.replicas.get(&self.space).unwrap().parents(None)
        };
        self.refused_over(parents, body, refusal).await
    }

    /// [`Self::refused`], over `parents`.
    async fn refused_over(
        &self,
        mut parents: Vec<EventId>,
        body: Body,
        refusal: Refusal,
    ) -> (EventId, Vec<u8>) {
        let space = self.space;
        let by = self.author_device();
        let (source, genesis) = self
            .alice
            .read(&space, |replica| {
                let log = replica.log().unwrap();
                let source = log
                    .events()
                    .find(|event| event.kind() == kind::SPACE && event.id() != space)
                    .unwrap();
                let first = log.event(space).unwrap();
                let founded =
                    VisiblePart::read(first.unverified_body(), first.author(), first.seq())
                        .unwrap();
                (
                    (
                        source.unverified_body().to_vec(),
                        *source.author(),
                        source.seq(),
                    ),
                    (first.id(), *founded.rotation().unwrap()),
                )
            })
            .await
            .unwrap();
        let mut visible = VisiblePart::read(&source.0, &source.1, source.2).unwrap();
        let body = match body {
            Body::Copied => source.0,
            Body::UnderGenesis => {
                visible.seal = Seal::Under(frasil_keys::RotationSet::new([genesis.0]).unwrap());
                visible.deliveries.clear();
                visible.twin = None;
                visible.commitment = [7; 32];
                visible.sealed = vec![9; 64];
                visible.encode()
            }
            Body::Rotation => {
                visible.seal = Seal::Rotation(RotationKeys {
                    grant_commitment: [3; 32],
                    ..genesis.1
                });
                visible.deliveries.clear();
                visible.twin = None;
                visible.commitment = [7; 32];
                visible.sealed = vec![9; 64];
                visible.encode()
            }
        };
        let me = by.device_id();
        let (seq, prev) = {
            let state = by.lock().await;
            if state.replicas.contains_key(&space) {
                Engine::next(&state, &space, &me)
            } else {
                (1, None)
            }
        };
        parents.extend(prev);
        parents.sort_unstable();
        parents.dedup();
        let mut signed = frasil_events::envelope::Envelope {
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
        if refusal == Refusal::Signature {
            alter_ml_dsa_half(&mut signed);
        }
        (frasil_events::decode(&signed).unwrap().id(), signed)
    }

    /// The class Alice and Carol hold a refused event with: `BadSignature`
    /// when its ML-DSA-65 half fails under the author's keys they hold;
    /// they hold none of a device never admitted, so that half is not
    /// checked and the event stays `BadSeal`.
    fn expected(&self, refusal: Refusal) -> &'static str {
        match refusal {
            Refusal::Signature if self.author != Author::Stranger => "bad_signature",
            _ => "bad_seal",
        }
    }
}

fn alter_ml_dsa_half(signed: &mut [u8]) {
    let len = signed.len();
    signed[len - SIGNATURE + ED25519_HALF + 5] ^= 1;
}

/// Sets `device`'s replica of `space` to cite a space event it holds and
/// refuses, as a device that takes every final class as accepted in full
/// does. Before the event is placed; `device` follows `space`.
async fn cite_held_refused(device: &Engine, space: EventId) {
    device.follow(space).await;
    device
        .lock()
        .await
        .replicas
        .get_mut(&space)
        .unwrap()
        .cites_held_refused_space_events = true;
}

/// Alice proposes a checkpoint; every device of `voters` takes it and
/// acknowledges it, and Alice takes their votes.
async fn checkpoint(alice: &Engine, voters: &[&Engine], space: EventId) {
    alice.propose_checkpoint(space).await.unwrap();
    let _ = alice.acknowledge_checkpoint(space).await;
    for voter in voters {
        carry(alice, voter, space).await;
        let _ = voter.acknowledge_checkpoint(space).await;
        carry(voter, alice, space).await;
    }
    for voter in voters {
        carry(alice, voter, space).await;
    }
}

async fn in_effect(device: &Engine, space: EventId) -> bool {
    device
        .checkpoint_status(&space)
        .await
        .unwrap()
        .in_effect
        .is_some()
}

/// A device admitted "from now on" by Alice, from her snapshot; it
/// writes, and its unit is valid at Alice.
async fn a_newcomer_writes(scene: &Scene, key: u8) {
    let space = scene.space;
    let dave = device(key).await;
    let admission = scene
        .alice
        .grant_device(
            space,
            dave.public_keys().clone(),
            Level::Write,
            HistoryMode::FromNowOn,
            Via::Code,
        )
        .await
        .unwrap();
    let snapshot = scene
        .alice
        .newcomer_snapshot(&space, admission)
        .await
        .unwrap();
    dave.follow(space).await;
    dave.adopt_snapshot(space, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    carry(&scene.alice, &dave, space).await;
    assert_eq!(class_of(&scene.alice, space, admission).await, "valid");
    assert_eq!(class_of(&dave, space, admission).await, "valid");
    let unit = write(&dave, space, &scene.doc, "e").await;
    assert_eq!(class_of(&dave, space, unit).await, "valid");
    carry(&dave, &scene.alice, space).await;
    assert_eq!(class_of(&scene.alice, space, unit).await, "valid");
}

/// One sync session between `a` and `b`, until neither has more to say.
async fn sync(a: &Engine, b: &Engine, space: EventId) {
    let (mut sa, mut sb) = (SyncSession::new(space), SyncSession::new(space));
    let mut to_b = a.sync_start(&mut sa).await.unwrap();
    let mut to_a = b.sync_start(&mut sb).await.unwrap();
    for _ in 0..256 {
        if to_a.is_empty() && to_b.is_empty() {
            break;
        }
        for message in std::mem::take(&mut to_b) {
            let by = Acknowledger::Member(a.device_id().0);
            to_a.extend(b.sync_receive(&mut sb, by, message).await.unwrap());
        }
        for message in std::mem::take(&mut to_a) {
            let by = Acknowledger::Member(b.device_id().0);
            to_b.extend(a.sync_receive(&mut sa, by, message).await.unwrap());
        }
    }
}

/// Sync sessions both ways, with the objects beside them.
async fn meet(a: &Engine, b: &Engine, space: EventId) {
    sync(a, b, space).await;
    sync(b, a, space).await;
    for (from, to) in [(a, b), (b, a)] {
        for locator in to.missing_objects(&space).await {
            if let Some(object) = from.stored_object(&space, &locator).await {
                let _ = to.receive_object(space, &locator, &object).await;
            }
        }
    }
    sync(a, b, space).await;
}

/// The copy of `id` that `device` holds.
async fn signed_of(device: &Engine, space: EventId, id: EventId) -> Vec<u8> {
    device
        .events(&space)
        .await
        .into_iter()
        .find(|signed| frasil_events::decode(signed).is_ok_and(|e| e.id() == id))
        .unwrap()
}

/// Bob, an administrator, grants a fourth device `read`: the event, as he
/// signed it and with its ML-DSA-65 half altered. Its body opens.
async fn grant_and_altered(scene: &Scene, key: u8) -> (EventId, Vec<u8>, Vec<u8>) {
    let dave = device(key).await;
    let x = scene
        .bob
        .sign_roster(
            scene.space,
            vec![Change::grant_device(
                dave.public_keys().clone(),
                Level::Read,
                HistoryMode::WithHistory,
                Via::Code,
            )],
        )
        .await
        .unwrap();
    let good = signed_of(&scene.bob, scene.space, x).await;
    let mut bad = good.clone();
    alter_ml_dsa_half(&mut bad);
    (x, good, bad)
}

/// The rule, through what follows: Alice and Carol place the refused
/// event and cite it nowhere; the next unit of each is valid at both; a
/// removal of the author, a heal and a checkpoint take effect; a newcomer
/// writes.
async fn cites_none_and_the_space_goes_on(author: Author, refusal: Refusal) {
    let scene = Scene::new(author, false).await;
    let space = scene.space;
    let (alice, carol) = (&scene.alice, &scene.carol);
    let (x, signed) = scene.refused(Body::Copied, refusal).await;
    let case = format!("{author:?} {refusal:?}");
    for at in [alice, carol] {
        at.ingest(space, vec![signed.clone()]).await.unwrap();
        assert_eq!(
            class_of(at, space, x).await,
            scene.expected(refusal),
            "{case}"
        );
        assert!(!cited(at, space, x).await, "{case}: events.md, 3.4");
    }
    // The next unit of each device.
    let u = write(alice, space, &scene.doc, "c").await;
    let v = write(carol, space, &scene.doc, "v").await;
    carry(alice, carol, space).await;
    carry(carol, alice, space).await;
    for at in [alice, carol] {
        for unit in [u, v] {
            assert!(!names(at, space, unit, x).await, "{case}");
            assert_eq!(class_of(at, space, unit).await, "valid", "{case}");
        }
        let text = text(at, space, &scene.doc).await;
        assert!(text.contains('c') && text.contains('v'), "{case}: {text:?}");
    }
    // A removal of the author.
    if author.member() {
        let removal = alice
            .remove(space, MemberRef::device(scene.bob.device_id()))
            .await
            .unwrap();
        assert!(!names(alice, space, removal, x).await, "{case}");
        assert_eq!(class_of(alice, space, removal).await, "valid", "{case}");
        let level = alice
            .read(&space, |r| r.level_of(&scene.bob.device_id()))
            .await
            .unwrap();
        assert_eq!(level, None, "{case}");
        carry(alice, carol, space).await;
        assert_eq!(class_of(carol, space, removal).await, "valid", "{case}");
    }
    // A heal.
    let heal = alice.heal(space).await.unwrap();
    assert_eq!(class_of(alice, space, heal).await, "valid", "{case}");
    carry(alice, carol, space).await;
    assert_eq!(class_of(carol, space, heal).await, "valid", "{case}");
    // A checkpoint: Bob votes while he is a member.
    let mut voters = vec![carol];
    if !author.member() && author != Author::Removed {
        voters.push(&scene.bob);
    }
    checkpoint(alice, &voters, space).await;
    for at in [alice, carol] {
        assert!(in_effect(at, space).await, "{case}");
        assert_eq!(class_of(at, space, x).await, "late", "{case}");
        for unit in [u, v] {
            assert_eq!(class_of(at, space, unit).await, "valid", "{case}");
        }
        let text = text(at, space, &scene.doc).await;
        assert!(text.contains('c') && text.contains('v'), "{case}: {text:?}");
    }
    let after = write(carol, space, &scene.doc, "w").await;
    carry(carol, alice, space).await;
    assert_eq!(class_of(alice, space, after).await, "valid", "{case}");
    // A newcomer.
    a_newcomer_writes(&scene, 4).await;
}

#[tokio::test]
async fn a_device_cites_no_space_event_it_refuses_for_its_seal() {
    for author in AUTHORS {
        cites_none_and_the_space_goes_on(author, Refusal::Seal).await;
    }
}

#[tokio::test]
async fn a_device_cites_no_held_space_event_whose_signature_fails() {
    for author in AUTHORS {
        cites_none_and_the_space_goes_on(author, Refusal::Signature).await;
    }
}

/// Every body, with and without the altered half, whoever signs it: a
/// held and refused event is never cited, a `Sealed` one neither, and
/// Alice's next unit is valid and in her text.
#[tokio::test]
async fn a_device_cites_no_space_event_it_holds_whatever_its_body() {
    for author in AUTHORS {
        for body in [Body::Copied, Body::UnderGenesis, Body::Rotation] {
            for refusal in [Refusal::Seal, Refusal::Signature] {
                let scene = Scene::new(author, false).await;
                let (alice, space) = (&scene.alice, scene.space);
                let (x, signed) = scene.refused(body, refusal).await;
                alice.ingest(space, vec![signed]).await.unwrap();
                let held = class_of(alice, space, x).await;
                let expected = match (body, refusal) {
                    (Body::Rotation, Refusal::Seal) => "sealed",
                    (Body::Rotation, Refusal::Signature) if author == Author::Stranger => "sealed",
                    (Body::Rotation, Refusal::Signature) => "bad_signature",
                    _ => scene.expected(refusal),
                };
                let case = format!("{author:?} {body:?} {refusal:?}");
                assert_eq!(held, expected, "{case}");
                let unit = write(alice, space, &scene.doc, "c").await;
                assert!(!names(alice, space, unit, x).await, "{case}");
                assert_eq!(class_of(alice, space, unit).await, "valid", "{case}");
                assert!(text(alice, space, &scene.doc).await.contains('c'), "{case}");
            }
        }
    }
}

/// A newcomer admitted "from now on" while a held and refused event is in
/// the log, before any checkpoint, writes.
#[tokio::test]
async fn a_newcomer_writes_beside_a_held_and_refused_space_event_before_any_checkpoint() {
    for refusal in [Refusal::Seal, Refusal::Signature] {
        let scene = Scene::new(Author::Writer, false).await;
        let (x, signed) = scene.refused(Body::Copied, refusal).await;
        scene.alice.ingest(scene.space, vec![signed]).await.unwrap();
        assert_eq!(
            class_of(&scene.alice, scene.space, x).await,
            scene.expected(refusal)
        );
        a_newcomer_writes(&scene, 4).await;
    }
}

/// A space event held and refused records no first sight: none is "the
/// device's reading when it first accepted the event with every check
/// passed" (overview.md, 6.5 First sight).
#[tokio::test]
async fn a_held_and_refused_space_event_has_no_first_sight() {
    for refusal in [Refusal::Seal, Refusal::Signature] {
        let scene = Scene::new(Author::Writer, false).await;
        let (alice, space) = (&scene.alice, scene.space);
        let (x, signed) = scene.refused(Body::Copied, refusal).await;
        alice.ingest(space, vec![signed]).await.unwrap();
        let (accepted, sight) = alice
            .read(&space, |r| (r.accepted(&x), r.first_sight(&x).copied()))
            .await
            .unwrap();
        assert!(!accepted, "{refusal:?}");
        assert_eq!(sight, None, "{refusal:?}");
    }
}

/// A space event whose body opens and whose ML-DSA-65 half fails is void
/// alone (roster.md, 3.4.1 The event alone, step 11) and not held: it holds
/// nothing after it, a device cites it, and its next unit is valid.
#[tokio::test]
async fn a_device_cites_an_opened_space_event_whose_signature_fails() {
    let scene = Scene::new(Author::Administrator, false).await;
    let (alice, space) = (&scene.alice, scene.space);
    let (grant, _, bad) = grant_and_altered(&scene, 4).await;
    alice.ingest(space, vec![bad]).await.unwrap();
    assert_eq!(class_of(alice, space, grant).await, "bad_signature");
    assert!(alice.read(&space, |r| r.accepted(&grant)).await.unwrap());
    assert!(cited(alice, space, grant).await);
    let u = write(alice, space, &scene.doc, "c").await;
    assert!(names(alice, space, u, grant).await);
    assert_eq!(class_of(alice, space, u).await, "valid");
}

/// What one run of [`opened_beside_a_device_that_cites_it`] ends with:
/// the text Alice and Carol agree on (its [`letters`]), the events late at
/// each, Erin's level at each, and the class of Carol's grant of Erin and
/// of Erin's unit at each.
type Outcome = (
    String,
    [usize; 2],
    [Option<Level>; 2],
    [String; 2],
    [String; 2],
);

/// An opened space event whose signature fails reaches every device: Bob's
/// grant, with its ML-DSA-65 half altered, after Alice removed him. Carol,
/// an administrator, writes and grants Erin; Erin writes; Alice writes;
/// then Alice, or Carol when `carol_proposes`, proposes a checkpoint. With
/// `citing_all` every device cites as one that takes every final class as
/// accepted in full; otherwise Carol alone does.
async fn opened_beside_a_device_that_cites_it(citing_all: bool, carol_proposes: bool) -> Outcome {
    let scene = Scene::new(Author::Administrator, true).await;
    let (alice, bob, carol, space) = (&scene.alice, &scene.bob, &scene.carol, scene.space);
    let (x, _, bad) = grant_and_altered(&scene, 4).await;
    alice
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    for _ in 0..3 {
        let _ = alice.maintain(space).await;
    }
    let _ = alice.heal(space).await;
    carry(alice, carol, space).await;
    let erin = device(6).await;
    cite_held_refused(carol, space).await;
    if citing_all {
        cite_held_refused(alice, space).await;
        cite_held_refused(&erin, space).await;
    }
    alice.ingest(space, vec![bad.clone()]).await.unwrap();
    carol.ingest(space, vec![bad]).await.unwrap();
    let w = write(carol, space, &scene.doc, "w").await;
    carry(carol, alice, space).await;
    let u = write(alice, space, &scene.doc, "u").await;
    carry(alice, carol, space).await;
    let g = carol
        .grant_device(
            space,
            erin.public_keys().clone(),
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    carry(carol, alice, space).await;
    carry(carol, &erin, space).await;
    let e = write(&erin, space, &scene.doc, "e").await;
    carry(&erin, alice, space).await;
    carry(&erin, carol, space).await;
    for at in [alice, carol] {
        assert_eq!(class_of(at, space, x).await, "bad_signature");
        for event in [w, u] {
            assert_eq!(class_of(at, space, event).await, "valid");
        }
    }
    let (proposer, voter) = if carol_proposes {
        (carol, alice)
    } else {
        (alice, carol)
    };
    proposer.propose_checkpoint(space).await.unwrap();
    let _ = proposer.acknowledge_checkpoint(space).await;
    for other in [voter, &erin] {
        carry(proposer, other, space).await;
        let _ = other.acknowledge_checkpoint(space).await;
        carry(other, proposer, space).await;
    }
    for other in [voter, &erin] {
        carry(proposer, other, space).await;
    }
    for at in [alice, carol] {
        assert!(in_effect(at, space).await);
    }
    let u2 = write(alice, space, &scene.doc, "v").await;
    carry(alice, carol, space).await;
    let w2 = write(carol, space, &scene.doc, "z").await;
    carry(carol, alice, space).await;
    for at in [alice, carol] {
        for unit in [u2, w2] {
            assert_eq!(class_of(at, space, unit).await, "valid");
        }
    }
    assert!(cited(alice, space, w2).await);
    let mut outcome: Outcome = Default::default();
    let texts = [
        text(alice, space, &scene.doc).await,
        text(carol, space, &scene.doc).await,
    ];
    assert_eq!(texts[0], texts[1]);
    outcome.0 = letters(&texts[0]);
    for (i, at) in [alice, carol].into_iter().enumerate() {
        outcome.1[i] = at.checkpoint_status(&space).await.unwrap().late.len();
        outcome.2[i] = at
            .read(&space, |r| r.level_of(&erin.device_id()))
            .await
            .unwrap();
        outcome.3[i] = class_of(at, space, g).await;
        outcome.4[i] = class_of(at, space, e).await;
    }
    outcome
}

/// Beside a device that cites an opened space event whose signature fails,
/// whoever proposes the checkpoint, every device ends as on a space where
/// all cite it: the same texts, nothing late, Carol's grant of Erin valid
/// and Erin a writer.
#[tokio::test]
async fn an_opened_space_event_whose_signature_fails_is_cited_whoever_proposes_the_checkpoint() {
    for carol_proposes in [false, true] {
        let with_rule = opened_beside_a_device_that_cites_it(false, carol_proposes).await;
        let citing_all = opened_beside_a_device_that_cites_it(true, carol_proposes).await;
        assert_eq!(with_rule, citing_all, "carol proposes: {carol_proposes}");
        let (text, late, levels, grant, erin) = with_rule;
        for line in ["u", "w", "e", "v", "z"] {
            assert!(text.contains(line), "{text:?}");
        }
        assert_eq!(late, [0, 0]);
        assert_eq!(levels, [Some(Level::Write); 2]);
        assert_eq!(grant, ["valid", "valid"]);
        assert_eq!(erin, ["valid", "valid"]);
    }
}

/// How Carol, who holds the copy whose half fails, meets Alice next.
#[derive(Clone, Copy, Debug)]
enum Next {
    /// A sync session while Carol's own unit is her head.
    Session,
    /// Carol is first handed a unit of Alice's that follows the event and
    /// writes again, then a sync session.
    LaterUnitThenSession,
}

/// What one run of [`copy_whose_half_fails`] ends with: the class of the
/// event at Carol after the first session, and the text Alice and Carol
/// agree on (its [`letters`]) after it, and after a checkpoint and one unit
/// of each.
type CopyOutcome = (String, String, String);

/// A genuine space event reaches Carol with its ML-DSA-65 half altered,
/// before any copy that verifies; Alice holds it as Bob signed it. Carol
/// writes, then meets Alice by sync sessions only. With `citing_all`, Carol
/// cites as a device that takes every final class as accepted in full.
async fn copy_whose_half_fails(citing_all: bool, next: Next) -> CopyOutcome {
    let scene = Scene::new(Author::Administrator, false).await;
    let (alice, bob, carol, space) = (&scene.alice, &scene.bob, &scene.carol, scene.space);
    if citing_all {
        cite_held_refused(carol, space).await;
    }
    let (s, _, bad) = grant_and_altered(&scene, 4).await;
    meet(bob, alice, space).await;
    carol.ingest(space, vec![bad]).await.unwrap();
    assert_eq!(class_of(carol, space, s).await, "bad_signature");
    // Opened: void alone, and cited.
    let w1 = write(carol, space, &scene.doc, "1").await;
    assert!(names(carol, space, w1, s).await);
    let u = write(alice, space, &scene.doc, "u").await;
    match next {
        Next::Session => sync(alice, carol, space).await,
        Next::LaterUnitThenSession => {
            carol
                .ingest(space, vec![signed_of(alice, space, u).await])
                .await
                .unwrap();
            assert!(cited(carol, space, u).await);
            write(carol, space, &scene.doc, "2").await;
            sync(alice, carol, space).await;
        }
    }
    sync(carol, alice, space).await;
    let replaced = class_of(carol, space, s).await;
    let w3 = write(carol, space, &scene.doc, "3").await;
    meet(carol, alice, space).await;
    for at in [alice, carol] {
        for unit in [w1, w3] {
            assert_eq!(class_of(at, space, unit).await, "valid");
        }
    }
    let before = text(alice, space, &scene.doc).await;
    assert_eq!(text(carol, space, &scene.doc).await, before);
    // A checkpoint, by sync sessions only.
    alice.propose_checkpoint(space).await.unwrap();
    let _ = alice.acknowledge_checkpoint(space).await;
    for voter in [carol, bob] {
        meet(alice, voter, space).await;
        let _ = voter.acknowledge_checkpoint(space).await;
        meet(voter, alice, space).await;
    }
    meet(alice, carol, space).await;
    assert!(in_effect(alice, space).await && in_effect(carol, space).await);
    let w4 = write(carol, space, &scene.doc, "4").await;
    meet(carol, alice, space).await;
    let u2 = write(alice, space, &scene.doc, "v").await;
    meet(alice, carol, space).await;
    for at in [alice, carol] {
        for unit in [w4, u2] {
            assert_eq!(class_of(at, space, unit).await, "valid");
        }
    }
    let after = text(alice, space, &scene.doc).await;
    assert_eq!(text(carol, space, &scene.doc).await, after);
    (replaced, letters(&before), letters(&after))
}

/// A device handed a genuine space event with its ML-DSA-65 half altered
/// cites it, as the body opened; at its first session after its own write
/// the copy its author signed takes the place of the other, and what
/// follows is as on a space where it cites as before.
#[tokio::test]
async fn a_copy_whose_half_fails_is_replaced_at_the_first_session_after_the_device_writes() {
    for next in [Next::Session, Next::LaterUnitThenSession] {
        let with_rule = copy_whose_half_fails(false, next).await;
        let citing_all = copy_whose_half_fails(true, next).await;
        assert_eq!(with_rule, citing_all, "{next:?}");
        let (replaced, before, after) = with_rule;
        assert_eq!(replaced, "valid", "{next:?}");
        for line in ["u", "1", "3"] {
            assert!(before.contains(line), "{next:?}: {before:?}");
        }
        for line in ["u", "1", "3", "4", "v"] {
            assert!(after.contains(line), "{next:?}: {after:?}");
        }
    }
}

/// What one run of [`held_then_opened`] records: the class of the event
/// at Bob while held, whether he cites it then, the class of his unit then
/// at Bob and at Alice; the class at Bob once its body opens, whether he
/// cites it then; the class once the signed copy arrives; and at the end
/// the classes of Bob's two units at Bob and at Alice, and both texts.
#[derive(Debug, PartialEq)]
struct HeldThenOpened {
    held: String,
    cited_held: bool,
    first_unit: [String; 2],
    opened: String,
    cited_opened: bool,
    signed: String,
    units: [[String; 2]; 2],
    texts: [String; 2],
}

/// Carol heals beside Bob's admission "from now on", so Bob cannot open
/// her rotation until a body key comes (admission.md, "Top-ups"); he holds
/// her keys from the record. He is handed the rotation with its ML-DSA-65
/// half altered: held, and void as `BadSignature`. He writes; Alice then
/// heals and publishes the rotation's body key; he writes again; then the
/// copy Carol signed reaches him. With `citing_all` Bob cites as a device
/// that takes every final class as accepted in full.
async fn held_then_opened(citing_all: bool) -> HeldThenOpened {
    let alice = device(1).await;
    let bob = device(2).await;
    let carol = device(3).await;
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
    carry(&alice, &carol, space).await;
    let heal = carol.heal(space).await.unwrap();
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
    bob.follow(space).await;
    bob.adopt_snapshot(space, &snapshot.signed, snapshot.parts())
        .await
        .unwrap();
    if citing_all {
        cite_held_refused(&bob, space).await;
    }
    let frames = |events: Vec<Vec<u8>>| {
        events
            .into_iter()
            .filter(|signed| {
                frasil_events::decode(signed)
                    .is_ok_and(|event| event.kind() != kind::UNIT && event.id() != heal)
            })
            .collect::<Vec<_>>()
    };
    let good = signed_of(&carol, space, heal).await;
    let mut bad = good.clone();
    alter_ml_dsa_half(&mut bad);
    bob.ingest(space, frames(alice.events(&space).await))
        .await
        .unwrap();
    bob.ingest(space, vec![bad]).await.unwrap();
    alice
        .ingest(space, carol.events(&space).await)
        .await
        .unwrap();
    let held = class_of(&bob, space, heal).await;
    let cited_held = cited(&bob, space, heal).await;
    let doc = alice.new_document().unwrap();
    let u1 = write(&bob, space, &doc, "1").await;
    alice.ingest(space, bob.events(&space).await).await.unwrap();
    let first_unit = [
        class_of(&bob, space, u1).await,
        class_of(&alice, space, u1).await,
    ];
    // The key arrives, in a unit sealed under a state of Alice's that
    // delivers to Bob.
    alice.heal(space).await.unwrap();
    alice.publish_body_keys(space, &[heal]).await.unwrap();
    bob.ingest(space, frames_and_units(alice.events(&space).await, heal))
        .await
        .unwrap();
    let opened = class_of(&bob, space, heal).await;
    let cited_opened = cited(&bob, space, heal).await;
    let u2 = write(&bob, space, &doc, "2").await;
    alice.ingest(space, bob.events(&space).await).await.unwrap();
    // The copy Carol signed.
    bob.ingest(space, vec![good]).await.unwrap();
    let signed = class_of(&bob, space, heal).await;
    let mut units: [[String; 2]; 2] = Default::default();
    for (i, unit) in [u1, u2].into_iter().enumerate() {
        units[i] = [
            class_of(&bob, space, unit).await,
            class_of(&alice, space, unit).await,
        ];
    }
    HeldThenOpened {
        held,
        cited_held,
        first_unit,
        opened,
        cited_opened,
        signed,
        units,
        texts: [
            text(&bob, space, &doc).await,
            text(&alice, space, &doc).await,
        ],
    }
}

/// `events` less the event `but`.
fn frames_and_units(events: Vec<Vec<u8>>, but: EventId) -> Vec<Vec<u8>> {
    events
        .into_iter()
        .filter(|signed| frasil_events::decode(signed).is_ok_and(|event| event.id() != but))
        .collect()
}

/// A genuine space event held unopened with its ML-DSA-65 half altered is
/// held and refused: not cited. Once its body key arrives it opens, is void
/// alone and is cited as any void event; a copy that verifies then takes
/// its place. Every device ends as on a space where it was cited all along.
#[tokio::test]
async fn a_held_space_event_whose_signature_fails_is_cited_once_its_body_opens() {
    let with_rule = held_then_opened(false).await;
    let citing_all = held_then_opened(true).await;
    // Held: refused, and not cited; Bob's own unit stands at once.
    assert_eq!(with_rule.held, "bad_signature");
    assert!(!with_rule.cited_held);
    assert_eq!(with_rule.first_unit, ["valid", "valid"]);
    assert_eq!(citing_all.held, with_rule.held);
    assert!(citing_all.cited_held);
    assert_eq!(citing_all.first_unit, ["pending", "valid"]);
    // Opened: void alone, and cited at both.
    for run in [&with_rule, &citing_all] {
        assert_eq!(run.opened, "bad_signature");
        assert!(run.cited_opened);
        assert_eq!(run.signed, "valid");
    }
    // Nothing ends worse than where Bob cites it throughout.
    assert_eq!(with_rule.units, citing_all.units);
    assert_eq!(with_rule.units, [["valid", "valid"], ["valid", "valid"]]);
    assert_eq!(with_rule.texts, citing_all.texts);
    assert_eq!(with_rule.texts[0], with_rule.texts[1]);
}

/// Carol cites the event as a device that takes every final class as
/// accepted in full, and so writes units that wait behind it everywhere,
/// herself included. Reopened citing as the rule says, her next unit still
/// waits, since her chain runs through the event. Alice, who
/// never cited it, proposes a checkpoint: it takes effect, Carol's units
/// from the meantime are listed as late, and both write validly and cite
/// each other's units after it, through a second checkpoint too.
async fn another_devices_checkpoint_brings_it_back(refusal: Refusal, carol_administers: bool) {
    let case = format!("{refusal:?} carol administers: {carol_administers}");
    let scene = Scene::new(Author::Writer, carol_administers).await;
    let (alice, space) = (&scene.alice, scene.space);
    let (x, signed) = scene.refused(Body::Copied, refusal).await;
    alice.ingest(space, vec![signed.clone()]).await.unwrap();
    cite_held_refused(&scene.carol, space).await;
    scene.carol.ingest(space, vec![signed]).await.unwrap();
    let w = write(&scene.carol, space, &scene.doc, "w").await;
    assert!(names(&scene.carol, space, w, x).await, "{case}");
    assert_eq!(class_of(&scene.carol, space, w).await, "pending", "{case}");
    let u = write(alice, space, &scene.doc, "u").await;
    assert!(!names(alice, space, u, x).await, "{case}");
    carry(&scene.carol, alice, space).await;
    carry(alice, &scene.carol, space).await;
    assert_eq!(class_of(alice, space, w).await, "pending", "{case}");
    assert_eq!(class_of(alice, space, u).await, "valid", "{case}");
    assert_eq!(class_of(&scene.carol, space, u).await, "valid", "{case}");
    let w2 = write(&scene.carol, space, &scene.doc, "y").await;
    carry(&scene.carol, alice, space).await;
    assert_eq!(class_of(alice, space, w2).await, "pending", "{case}");
    // Carol reopens: her chain still runs through the event.
    let (platform, sealed) = scene.carol_kept.clone();
    drop(scene.carol);
    let carol = Engine::open(
        platform,
        &sealed,
        &[3; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .unwrap();
    carol.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    carol.follow(space).await;
    carry(alice, &carol, space).await;
    let w3 = write(&carol, space, &scene.doc, "z").await;
    assert!(!names(&carol, space, w3, x).await, "{case}");
    carry(&carol, alice, space).await;
    assert_eq!(class_of(&carol, space, w3).await, "pending", "{case}");
    assert_eq!(class_of(alice, space, w3).await, "pending", "{case}");
    // A checkpoint by Alice.
    checkpoint(alice, &[&carol, &scene.bob], space).await;
    assert!(in_effect(alice, space).await, "{case}");
    assert!(in_effect(&carol, space).await, "{case}");
    let late = carol.checkpoint_status(&space).await.unwrap().late;
    for unit in [w, w2, w3] {
        assert_eq!(class_of(&carol, space, unit).await, "late", "{case}");
        assert!(late.iter().any(|c| *c.as_bytes() == unit.0), "{case}");
    }
    let q = write(&carol, space, &scene.doc, "q").await;
    carry(&carol, alice, space).await;
    let u2 = write(alice, space, &scene.doc, "v").await;
    carry(alice, &carol, space).await;
    for at in [alice, &carol] {
        for unit in [q, u2] {
            assert_eq!(class_of(at, space, unit).await, "valid", "{case}");
        }
    }
    assert!(names(alice, space, u2, q).await, "{case}");
    let text_before = text(alice, space, &scene.doc).await;
    assert_eq!(text(&carol, space, &scene.doc).await, text_before, "{case}");
    // A second checkpoint loses nothing.
    for _ in 0..3 {
        for at in [alice, &carol, &scene.bob] {
            let _ = at.maintain(space).await;
        }
        carry(alice, &carol, space).await;
        carry(&carol, alice, space).await;
        carry(alice, &scene.bob, space).await;
        carry(&scene.bob, alice, space).await;
    }
    checkpoint(alice, &[&carol, &scene.bob], space).await;
    assert_eq!(
        alice.checkpoint_status(&space).await.unwrap().epoch,
        2,
        "{case}"
    );
    for unit in [q, u2] {
        assert_eq!(class_of(alice, space, unit).await, "valid", "{case}");
    }
    assert_eq!(text(alice, space, &scene.doc).await, text_before, "{case}");
}

#[tokio::test]
async fn a_device_that_cited_a_held_and_refused_space_event_writes_validly_after_another_devices_checkpoint()
 {
    for (refusal, carol_administers) in [
        (Refusal::Seal, false),
        (Refusal::Seal, true),
        (Refusal::Signature, false),
    ] {
        another_devices_checkpoint_brings_it_back(refusal, carol_administers).await;
    }
}

/// Alice, Bob and Carol: Alice founds the space and is its only
/// administrator; Bob and Carol write. Bob signs a space event refused as
/// `BadSeal`. Alice when `alice_cites`, and Carol when `carol_cites`, cite
/// it as a device that takes every final class as accepted in full; Alice
/// and Carol write one unit each, then reopen citing as the rule says. Returns Alice, Bob,
/// Carol, the space, the document, the event and the units of Alice and
/// Carol.
async fn cited_by(
    alice_cites: bool,
    carol_cites: bool,
) -> (
    Engine,
    Engine,
    Engine,
    EventId,
    Opening,
    EventId,
    EventId,
    EventId,
) {
    cited_by_at(alice_cites, carol_cites, Level::Write).await
}

/// [`cited_by`], with Carol at `carol_level`.
async fn cited_by_at(
    alice_cites: bool,
    carol_cites: bool,
    carol_level: Level,
) -> (
    Engine,
    Engine,
    Engine,
    EventId,
    Opening,
    EventId,
    EventId,
    EventId,
) {
    let (alice, ap, asealed) = kept(1).await;
    let bob = device(2).await;
    let (carol, cp, cs) = kept(3).await;
    let space = alice.create_space().await.unwrap();
    for (other, level) in [(&bob, Level::Write), (&carol, carol_level)] {
        alice
            .grant_device_at(
                space,
                other.public_keys().clone(),
                level,
                (level == Level::Administer).then_some(10),
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
    }
    let doc = alice.new_document().unwrap();
    write(&alice, space, &doc, "a").await;
    carry(&alice, &bob, space).await;
    write(&bob, space, &doc, "b").await;
    carry(&bob, &alice, space).await;
    carry(&alice, &carol, space).await;
    let scene = Scene {
        alice,
        bob,
        carol,
        carol_kept: (cp.clone(), cs.clone()),
        stranger: device(9).await,
        author: Author::Writer,
        space,
        doc,
    };
    let (x, signed) = scene.refused(Body::Copied, Refusal::Seal).await;
    if alice_cites {
        cite_held_refused(&scene.alice, space).await;
    }
    if carol_cites {
        cite_held_refused(&scene.carol, space).await;
    }
    for at in [&scene.alice, &scene.carol] {
        at.ingest(space, vec![signed.clone()]).await.unwrap();
    }
    let wa = write(&scene.alice, space, &scene.doc, "1").await;
    let wc = write(&scene.carol, space, &scene.doc, "2").await;
    carry(&scene.alice, &scene.carol, space).await;
    carry(&scene.carol, &scene.alice, space).await;
    for (unit, cites) in [(wa, alice_cites), (wc, carol_cites)] {
        let expected = if cites { "pending" } else { "valid" };
        assert_eq!(class_of(&scene.alice, space, unit).await, expected);
    }
    let Scene {
        alice,
        bob,
        carol,
        doc,
        ..
    } = scene;
    drop(alice);
    drop(carol);
    let alice = Engine::open(ap, &asealed, &[1; 32], AdapterRegistry::with_builtins())
        .await
        .unwrap();
    let carol = Engine::open(cp, &cs, &[3; 32], AdapterRegistry::with_builtins())
        .await
        .unwrap();
    for at in [&alice, &carol] {
        at.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
        at.follow(space).await;
    }
    (alice, bob, carol, space, doc, x, wa, wc)
}

/// [`cited_by`], then the space's only administrator, Alice, proposes a
/// checkpoint. An administrator whose own chain runs through the event has
/// it in the past of every event it signs, its checkpoint included. The
/// checkpoint takes effect either way. With the event in its past, the
/// event and the administrator's units from before it keep the verdicts
/// that past gives them; without it, the event is late. Carol's units from
/// before are late when she cited the event, and valid otherwise. After it
/// each device cites the other's units, and a second checkpoint takes
/// effect.
async fn a_checkpoint_by_the_only_administrator_brings_the_space_back(
    alice_cites: bool,
    carol_cites: bool,
) {
    let case = format!("alice cites {alice_cites}, carol cites {carol_cites}");
    let (alice, bob, carol, space, doc, x, wa, wc) = cited_by(alice_cites, carol_cites).await;
    let c = alice.propose_checkpoint(space).await.unwrap();
    let past = alice
        .read(&space, |r| r.log().unwrap().precedes(x, c))
        .await
        .unwrap();
    assert_eq!(past, alice_cites, "{case}");
    let _ = alice.acknowledge_checkpoint(space).await;
    for voter in [&carol, &bob] {
        carry(&alice, voter, space).await;
        let _ = voter.acknowledge_checkpoint(space).await;
        carry(voter, &alice, space).await;
    }
    carry(&alice, &carol, space).await;
    assert!(in_effect(&alice, space).await && in_effect(&carol, space).await);
    let (x_class, wa_class) = if alice_cites {
        ("bad_seal", "pending")
    } else {
        ("late", "valid")
    };
    let wc_class = if carol_cites { "late" } else { "valid" };
    for at in [&alice, &carol] {
        assert_eq!(class_of(at, space, x).await, x_class, "{case}");
        assert_eq!(class_of(at, space, wa).await, wa_class, "{case}");
        assert_eq!(class_of(at, space, wc).await, wc_class, "{case}");
        let late = at.checkpoint_status(&space).await.unwrap().late;
        let listed = |id: EventId| late.iter().any(|l| *l.as_bytes() == id.0);
        assert_eq!(listed(wc), carol_cites, "{case}");
        assert!(!listed(wa), "{case}");
    }
    for _ in 0..2 {
        let a = write(&alice, space, &doc, "p").await;
        carry(&alice, &carol, space).await;
        let k = write(&carol, space, &doc, "q").await;
        carry(&carol, &alice, space).await;
        for at in [&alice, &carol] {
            for unit in [a, k] {
                assert_eq!(class_of(at, space, unit).await, "valid", "{case}");
            }
        }
        assert!(names(&carol, space, k, a).await, "{case}");
        assert!(cited(&alice, space, k).await, "{case}");
    }
    let before = text(&alice, space, &doc).await;
    assert_eq!(text(&carol, space, &doc).await, before);
    for _ in 0..3 {
        for at in [&alice, &carol] {
            let _ = at.maintain(space).await;
        }
        carry(&alice, &carol, space).await;
        carry(&carol, &alice, space).await;
    }
    checkpoint(&alice, &[&carol, &bob], space).await;
    assert_eq!(
        alice.checkpoint_status(&space).await.unwrap().epoch,
        2,
        "{case}"
    );
    assert_eq!(text(&alice, space, &doc).await, before, "{case}");
    let k = write(&carol, space, &doc, "r").await;
    carry(&carol, &alice, space).await;
    assert_eq!(class_of(&alice, space, k).await, "valid", "{case}");
    assert!(cited(&alice, space, k).await, "{case}");
}

/// With a checkpoint in effect, a held event in its past keeps nothing
/// after the checkpoint out of what a device cites (roster.md, 3.15.5 The
/// world after a checkpoint; 3.15.6 "Dropped parents"): the space's only
/// administrator cited the event, alone or with every other device that
/// writes.
#[tokio::test]
async fn after_a_checkpoint_in_effect_a_held_event_in_its_past_keeps_nothing_after_it_uncited() {
    for carol_cites in [false, true] {
        a_checkpoint_by_the_only_administrator_brings_the_space_back(true, carol_cites).await;
    }
}

/// Two administrators. Alice cited the event, and Carol did or did not.
/// Alice's checkpoint has the event in its past; Carol judges it valid and
/// votes for it by an event that names it, and it takes effect. Each then
/// cites the other's units, and a second checkpoint, which Carol proposes,
/// takes effect.
#[tokio::test]
async fn an_administrator_votes_for_a_checkpoint_with_a_held_event_in_its_past() {
    for carol_cites in [false, true] {
        let case = format!("carol cites {carol_cites}");
        let (alice, bob, carol, space, doc, x, _, _) =
            cited_by_at(true, carol_cites, Level::Administer).await;
        let c = alice.propose_checkpoint(space).await.unwrap();
        let _ = alice.acknowledge_checkpoint(space).await;
        carry(&alice, &carol, space).await;
        assert!(
            carol
                .read(&space, |r| r.log().unwrap().precedes(x, c))
                .await
                .unwrap(),
            "{case}"
        );
        assert_eq!(class_of(&carol, space, c).await, "valid", "{case}");
        assert!(!in_effect(&carol, space).await, "{case}");
        let vote = carol.acknowledge_checkpoint(space).await.unwrap().unwrap();
        assert!(names(&carol, space, vote, c).await, "{case}");
        carry(&carol, &alice, space).await;
        carry(&alice, &carol, space).await;
        carry(&alice, &bob, space).await;
        for at in [&alice, &carol] {
            assert!(in_effect(at, space).await, "{case}");
            assert_eq!(class_of(at, space, x).await, "bad_seal", "{case}");
        }
        let a = write(&alice, space, &doc, "p").await;
        carry(&alice, &carol, space).await;
        let k = write(&carol, space, &doc, "q").await;
        carry(&carol, &alice, space).await;
        for at in [&alice, &carol] {
            for unit in [a, k] {
                assert_eq!(class_of(at, space, unit).await, "valid", "{case}");
            }
        }
        assert!(names(&carol, space, k, a).await, "{case}");
        assert!(cited(&alice, space, k).await, "{case}");
        for _ in 0..3 {
            for at in [&alice, &carol] {
                let _ = at.maintain(space).await;
            }
            carry(&alice, &carol, space).await;
            carry(&carol, &alice, space).await;
        }
        checkpoint(&carol, &[&alice, &bob], space).await;
        for at in [&alice, &carol] {
            assert_eq!(
                at.checkpoint_status(&space).await.unwrap().epoch,
                2,
                "{case}"
            );
        }
    }
}

/// Carol cited the event and the only administrator did not: its
/// checkpoint does not have the event in its past, and the event is late.
#[tokio::test]
async fn a_checkpoint_by_an_administrator_that_never_cited_the_event_makes_it_late() {
    a_checkpoint_by_the_only_administrator_brings_the_space_back(false, true).await;
}

/// Without a checkpoint, a device whose chain runs through a held and
/// refused event signs only events that wait behind it, after a session
/// and a restart too; the device that never cited it writes validly, and
/// cites none of the other's units.
#[tokio::test]
async fn without_a_checkpoint_a_device_whose_chain_runs_through_the_event_signs_only_pending_events()
 {
    let (alice, _bob, carol, space, doc, x, wa, wc) = cited_by(false, true).await;
    for _ in 0..2 {
        let a = write(&alice, space, &doc, "p").await;
        meet(&alice, &carol, space).await;
        let k = write(&carol, space, &doc, "q").await;
        meet(&carol, &alice, space).await;
        for at in [&alice, &carol] {
            assert_eq!(class_of(at, space, a).await, "valid");
            assert_eq!(class_of(at, space, k).await, "pending");
            assert_eq!(class_of(at, space, wc).await, "pending");
        }
        assert_eq!(class_of(&alice, space, wa).await, "valid");
        assert!(!cited(&alice, space, k).await);
        assert!(!cited(&alice, space, x).await);
        assert!(!text(&alice, space, &doc).await.contains('q'));
    }
}

/// Whether a welcome's recipient acted in the space after the welcome's
/// event looks at the newest event of its chain accepted in full
/// (admission.md, 3.10 Welcomes, "A welcome that waits"): a space event
/// of the recipient held and refused is not one, and an earlier event of
/// its chain is.
#[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
#[tokio::test]
async fn a_welcome_looks_past_a_held_and_refused_space_event_of_its_recipient() {
    for (author, acted) in [(Author::Reader, false), (Author::Writer, true)] {
        for refusal in [Refusal::Seal, Refusal::Signature] {
            let scene = Scene::new(author, false).await;
            let (alice, space) = (&scene.alice, scene.space);
            let (x, signed) = scene.refused(Body::Copied, refusal).await;
            alice.ingest(space, vec![signed]).await.unwrap();
            let mut welcome = crate::links::Waiting {
                recipient: scene.bob.device_id(),
                space,
                event: space,
                sealed: vec![1],
                since: 0,
                deposited: Vec::new(),
                looked: None,
            };
            let (latest, looked) = alice
                .read(&space, |replica| {
                    let latest = replica.log().unwrap().latest(&scene.bob.device_id());
                    let mut walks = 1;
                    (
                        latest,
                        crate::welcomes::look(replica, &mut welcome, &mut walks),
                    )
                })
                .await
                .unwrap();
            assert_eq!(latest, Some(x), "{author:?} {refusal:?}");
            assert_eq!(looked, Some(acted), "{author:?} {refusal:?}");
        }
    }
}

/// An approver shows that a device took nothing of its grant only from
/// the device's events above the grant that it accepts in full
/// (admission.md, 3.2 The approver, "A device in the roster already",
/// step 5): a space event of the device held and refused, whose past
/// avoids the grant, shows nothing, and the approver signs no second
/// grant.
#[cfg(feature = "iroh")]
#[tokio::test]
async fn an_approver_takes_no_held_and_refused_space_event_as_evidence_of_nothing_taken() {
    for refusal in [Refusal::Seal, Refusal::Signature] {
        let alice = device(1).await;
        let bob = device(2).await;
        let (carol, platform, sealed) = kept(3).await;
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
        let doc = alice.new_document().unwrap();
        write(&alice, space, &doc, "a").await;
        carry(&alice, &carol, space).await;
        // Bob's grant, and Carol's units beside it, higher than it.
        let offer = Change::grant_device(
            bob.public_keys().clone(),
            Level::Read,
            HistoryMode::WithHistory,
            Via::Code,
        );
        let grant = alice.sign_roster(space, vec![offer.clone()]).await.unwrap();
        let mut beside = None;
        for line in ["1", "2", "3", "4"] {
            beside = Some(write(&carol, space, &doc, line).await);
        }
        let beside = beside.unwrap();
        carry(&carol, &alice, space).await;
        carry(&alice, &bob, space).await;
        assert_eq!(alice.check_code_grant(space, &offer).await.ok(), Some(()));
        let scene = Scene {
            alice,
            bob,
            carol,
            carol_kept: (platform, sealed),
            stranger: device(9).await,
            author: Author::Reader,
            space,
            doc,
        };
        let (x, signed) = scene
            .refused_over(vec![beside], Body::Copied, refusal)
            .await;
        scene.alice.ingest(space, vec![signed]).await.unwrap();
        let (above, avoids) = scene
            .alice
            .read(&space, |replica| {
                let log = replica.log().unwrap();
                (log.height(x) > log.height(grant), !log.precedes(grant, x))
            })
            .await
            .unwrap();
        assert!(above && avoids, "{refusal:?}");
        assert_eq!(
            class_of(&scene.alice, space, x).await,
            scene.expected(refusal),
            "{refusal:?}"
        );
        assert!(
            matches!(
                scene.alice.check_code_grant(space, &offer).await,
                Err(crate::Error::Class("AlreadyMember"))
            ),
            "{refusal:?}"
        );
    }
}
