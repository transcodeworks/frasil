//! A vote stands for its author's chain (roster.md, 3.15.4): once an event
//! of a device's chain follows a checkpoint, no later event of that chain
//! is a vote for a checkpoint concurrent with it, whatever the events
//! between them declare. Read at a replica that holds everything, at one
//! that forgot under the checkpoint in effect and opened again from its
//! store, and at a newcomer that starts from a space snapshot.

use super::without_the_past::{Stored, durable};
use super::*;
use crate::advanced::ManualClock;
use std::sync::Arc;

/// Alice founds a space and grants Bob `administer`, Carol and Erin
/// `write`; Carol keeps her store. Alice and Bob are cut off: Alice removes
/// Bob, checkpoints (`cp`, whose electorate is Alice alone) and writes
/// after it; Carol holds that, forgets under `cp` and opens again. Bob
/// checkpoints (`ca`, whose electorate is both) and writes after it (`ua`).
/// Alice then holds Bob's branch and signs `e`, a unit with the cuts
/// `wrong`, and `f`, an anchor on `e` and `ua` that declares `ca`, which
/// those give it. Erin and Carol then receive everything.
struct Chain {
    alice: Engine,
    carol: Engine,
    erin: Engine,
    space: EventId,
    cp: EventId,
    ca: EventId,
    e: EventId,
    f: EventId,
}

impl Chain {
    async fn new(key: u8, wrong: impl Fn(EventId) -> Vec<EventId>) -> Self {
        let clock = Arc::new(ManualClock::new(100, Some(1_800_000_000)));
        let alice = device(key).await;
        let bob = device(key + 1).await;
        let (carol, at) = Stored::create(key + 2, &clock).await;
        let erin = device(key + 3).await;
        let space = alice.create_space().await.unwrap();
        let doc = alice.new_document().unwrap();
        write(&alice, space, &doc).await.unwrap();
        alice
            .grant_administrator(
                space,
                bob.public_keys().clone(),
                10,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
        for member in [&carol, &erin] {
            alice
                .grant_device(
                    space,
                    member.public_keys().clone(),
                    Level::Write,
                    HistoryMode::WithHistory,
                    Via::Code,
                )
                .await
                .unwrap();
        }
        carry(&alice, &bob, space).await;
        bob.enrol(&space).await.unwrap();
        carry(&bob, &alice, space).await;
        carry(&alice, &bob, space).await;

        alice
            .remove(space, MemberRef::device(bob.device_id()))
            .await
            .unwrap();
        let cp = alice.propose_checkpoint(space).await.unwrap();
        alice.acknowledge_checkpoint(space).await.unwrap();
        assert_eq!(in_effect(&alice, space).await, Some(cp), "cp in effect");
        write(&alice, space, &doc).await.unwrap();
        carry(&alice, &carol, space).await;
        assert_eq!(in_effect(&carol, space).await, Some(cp));
        durable(&carol, space).await;
        assert!(carol.forget_before_checkpoint(space).await.unwrap() > 0);
        drop(carol);
        let carol = at.open().await;
        assert!(carol.checkpoint_status(&space).await.unwrap().forgot);

        let ca = bob.propose_checkpoint(space).await.unwrap();
        bob.acknowledge_checkpoint(space).await.unwrap();
        let ua = write(&bob, space, &doc).await.unwrap();
        assert_eq!(cuts_of(&bob, space, ua).await.0, [ca], "ua follows ca");

        carry(&bob, &alice, space).await;
        let e = unit_on_and_declaring(&alice, space, &[], &wrong(ca)).await;
        let f = anchor_declaring(&alice, space, vec![e, ua], &[ca]).await;
        assert!(!cuts_of(&alice, space, e).await.1, "e is void");
        assert!(parents_of(&alice, space, f).await.contains(&ua));
        assert_eq!(cuts_of(&alice, space, f).await.0, [ca], "f follows ca");
        carry(&alice, &erin, space).await;
        carry(&alice, &carol, space).await;
        for _ in 0..4 {
            serve_wanted(&alice, &carol, space).await;
        }
        Self {
            alice,
            carol,
            erin,
            space,
            cp,
            ca,
            e,
            f,
        }
    }

    /// The first history for `wrong` where `ca` has the smaller ID.
    async fn smaller(wrong: impl Fn(EventId) -> Vec<EventId> + Copy) -> Self {
        for attempt in 0..32u8 {
            let x = Self::new(10 + attempt * 5, wrong).await;
            if x.ca < x.cp {
                return x;
            }
        }
        panic!("no history where ca has the smaller ID");
    }
}

/// An anchor by `device` at the next place of its chain, on `parents`,
/// that declares `cuts` as they are.
async fn anchor_declaring(
    device: &Engine,
    space: EventId,
    parents: Vec<EventId>,
    cuts: &[EventId],
) -> EventId {
    let mut cuts = cuts.to_vec();
    cuts.sort_unstable();
    let me = device.device_id();
    let mut state = device.lock().await;
    let (seq, prev) = Engine::next(&state, &space, &me);
    let signer = device.signer();
    let signed = frasil_events::envelope::Envelope {
        kind: kind::ANCHOR,
        log: Some(space),
        ed: *signer.identity_key(),
        kc: *signer.kc(),
        seq,
        prev,
        parents,
        cuts,
        body: Vec::new(),
        scheme: Scheme::Hybrid,
    }
    .sign(signer);
    device
        .commit_own(&mut state, space, &signed, None)
        .await
        .unwrap()
}

/// `from` serves `to` the events `to` asks for.
async fn serve_wanted(from: &Engine, to: &Engine, space: EventId) {
    let wanted = to.read(&space, |r| r.wanted()).await.unwrap();
    let served: Vec<Vec<u8>> = from
        .read(&space, |r| {
            let log = r.log().unwrap();
            wanted
                .iter()
                .filter_map(|id| log.event(*id).map(|e| e.signed()))
                .collect()
        })
        .await
        .unwrap();
    to.ingest(space, served).await.unwrap();
}

/// What a device reads of the checkpoints: the one in effect, and how
/// many rivals the one it kept has.
async fn reading(device: &Engine, space: EventId) -> (Option<EventId>, usize) {
    let status = device.checkpoint_status(&space).await.unwrap();
    (
        status.in_effect.map(|id| EventId(*id.as_bytes())),
        status.rivals.len(),
    )
}

async fn verdicts(device: &Engine, space: EventId, ids: &[EventId]) -> Vec<String> {
    let mut out = Vec::new();
    for &id in ids {
        out.push(status(device, space, id).await);
    }
    out
}

/// Alice's chain took `cp`'s side; `e`, void for its cuts (declaring no
/// cut, or `ca` alone, which no parent gives it), frees no later event of
/// it, so `f` is no vote for `ca`, which never becomes stable and is void
/// as late. `cp` stays in effect, with no rival, at Alice, at Erin, at
/// Carol, who forgot under `cp` and opened again before `ca` reached her,
/// and at a newcomer that starts from a snapshot; Carol judges `ca`, `e`
/// and `f` as Erin does.
#[tokio::test]
async fn a_vote_stands_for_its_authors_chain() {
    for kind in ["no cut", "ca alone"] {
        let x = Chain::smaller(|ca| match kind {
            "no cut" => Vec::new(),
            _ => vec![ca],
        })
        .await;
        let space = x.space;
        let expected = (Some(x.cp), 0);
        assert_eq!(reading(&x.alice, space).await, expected, "{kind}: alice");
        assert_eq!(reading(&x.erin, space).await, expected, "{kind}: erin");
        let ca = status(&x.erin, space, x.ca).await;
        assert!(ca.contains("Late"), "{kind}: ca at erin: {ca}");
        assert_eq!(
            reading(&x.carol, space).await,
            expected,
            "{kind}: carol, who forgot under cp"
        );
        let ids = [x.ca, x.e, x.f];
        assert_eq!(
            verdicts(&x.carol, space, &ids).await,
            verdicts(&x.erin, space, &ids).await,
            "{kind}: carol judges as erin does"
        );

        let dave = device(250).await;
        let admitting = x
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
        let snapshot = x.alice.newcomer_snapshot(&space, admitting).await.unwrap();
        dave.follow(space).await;
        dave.adopt_snapshot(space, &snapshot.signed, snapshot.parts())
            .await
            .unwrap();
        carry(&x.alice, &dave, space).await;
        let admission = status(&dave, space, admitting).await;
        assert!(
            admission.contains("Valid"),
            "{kind}: dave's admission: {admission}"
        );
        assert_eq!(reading(&dave, space).await, expected, "{kind}: dave");
    }
}
