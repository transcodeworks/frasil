//! A device that compacted a stream and collected its cover in a space with
//! checkpoints (units.md, 3.7 Collecting, "A checkpoint's past"): opened
//! again, offline, it reads every stream whole, under the verdicts, the
//! roster and the checkpoints it had, and what it writes then reaches a
//! member that holds everything.
#![cfg(feature = "adapter-loro")]

use crate::compacted_reopen::{Stored, append, carry, clock, durable, grant, objects, read};
use frasil::advanced::{
    AdapterRegistry, Clock, Engine, ManualClock, MemorySlot, MemoryStore, Platform,
};
use frasil::{Author, CheckpointPolicy, UnitId};
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, MemberRef, Roster, Status, Via};
use frasil_store::store::{BoxFuture, Commit, Records, StoreError};
use frasil_store::{DeviceBoundSlot, Store};
use frasil_units::stream::Opening;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

const DAY: u64 = 86_400;

async fn both(a: &Engine, b: &Engine, space: EventId) {
    carry(a, b, space).await;
    carry(b, a, space).await;
}

/// The status of every event the device holds, and its roster.
async fn judged(device: &Engine, space: EventId) -> (BTreeMap<EventId, Option<Status>>, Roster) {
    device
        .read(&space, |r| {
            let log = r.log().unwrap();
            let statuses = log
                .canonical()
                .into_iter()
                .map(|id| (id, r.status(&id).copied()))
                .collect();
            (statuses, r.roster().clone())
        })
        .await
        .unwrap()
}

/// The last checkpoint in effect at the device, its epoch, and the
/// checkpoints it holds void.
async fn chain(device: &Engine, space: EventId) -> String {
    let status = device.checkpoint_status(&space).await.unwrap();
    format!("{:?} {} {:?}", status.in_effect, status.epoch, status.bad)
}

/// What came before the first checkpoint, as members write in turn.
#[derive(Debug, Clone, Copy)]
enum Before {
    /// Alice writes the other document.
    AloneOther,
    /// Nothing more.
    Alone,
    /// Bob writes, then Alice writes both documents.
    BobThenAlice,
    /// Bob writes, then Alice writes the other document.
    BobOther,
    /// Bob's edit is the tip of the document.
    BobTip,
    /// A grant, then Alice writes both documents.
    GrantBetween,
}

const BEFORE: [Before; 6] = [
    Before::AloneOther,
    Before::Alone,
    Before::BobThenAlice,
    Before::BobOther,
    Before::BobTip,
    Before::GrantBetween,
];

/// When Alice forgets what came before the checkpoint in effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Forget {
    /// Never.
    Never,
    /// Once she collected, before she opens again.
    BeforeOpening,
    /// Once she opened again; then she opens once more.
    AfterOpening,
}

/// One case: Alice, who administers, and Bob, who writes, edit two
/// documents with `checkpoints` taking effect between their edits; Alice
/// compacts the first document, collects its cover once it settled, may
/// forget what came before the checkpoint in effect, and opens again.
/// Returns what went wrong, if anything.
async fn case(before: Before, checkpoints: usize, forget: Forget) -> Option<String> {
    let clock = clock();
    let (alice, at) = Stored::create(1, &clock).await;
    let (bob, _) = Stored::create(2, &clock).await;
    let space = alice.create_space().await.unwrap();
    grant(&alice, space, &bob).await;
    let (doc, other) = (alice.new_document().unwrap(), alice.new_document().unwrap());
    append(&alice, space, &doc, "0").await;
    both(&alice, &bob, space).await;
    match before {
        Before::AloneOther => append(&alice, space, &other, "o").await,
        Before::Alone => {}
        Before::BobThenAlice => {
            append(&bob, space, &doc, " b").await;
            both(&alice, &bob, space).await;
            append(&alice, space, &doc, " a").await;
            append(&alice, space, &other, "o").await;
        }
        Before::BobOther => {
            append(&bob, space, &doc, " b").await;
            both(&alice, &bob, space).await;
            append(&alice, space, &other, "o").await;
        }
        Before::BobTip => {
            append(&bob, space, &doc, " b").await;
            both(&alice, &bob, space).await;
        }
        Before::GrantBetween => {
            let (carol, _) = Stored::create(3, &clock).await;
            alice
                .grant_device(
                    space,
                    carol.public_keys().clone(),
                    Level::Read,
                    HistoryMode::WithHistory,
                    Via::Code,
                )
                .await
                .unwrap();
            append(&alice, space, &doc, " g").await;
            append(&alice, space, &other, "o").await;
        }
    }
    for i in 1..=checkpoints {
        if i > 1 {
            alice.acknowledge_checkpoint(space).await.unwrap();
        }
        alice.propose_checkpoint(space).await.unwrap();
        both(&alice, &bob, space).await;
        append(&bob, space, &doc, &format!(" {i}")).await;
        both(&alice, &bob, space).await;
        append(&alice, space, &other, "o").await;
    }
    append(&alice, space, &doc, " 2").await;
    alice.compact(space, doc.stream()).await.unwrap();
    append(&alice, space, &doc, " 3").await;
    both(&alice, &bob, space).await;
    durable(&alice, space).await;
    let (statuses, roster) = judged(&alice, space).await;
    let in_effect = chain(&alice, space).await;
    let wrote = writers(&alice, space, [&doc, &other]).await;
    clock.advance(8 * DAY);
    if alice.collect(space).await.unwrap().is_empty() {
        return Some("nothing collected".into());
    }
    if forget == Forget::BeforeOpening {
        alice.forget_before_checkpoint(space).await.unwrap();
    }
    let texts = (
        read(&alice, space, &doc).await,
        read(&alice, space, &other).await,
    );
    drop(alice);

    let mut alice = at.open().await;
    let mut wrong = Vec::new();
    let again = (
        read(&alice, space, &doc).await,
        read(&alice, space, &other).await,
    );
    if again != texts {
        wrong.push(format!("read {again:?}, had {texts:?}"));
    }
    if forget == Forget::AfterOpening {
        // What it holds of the checkpoint's past, it holds through units
        // it collected: forgetting keeps it there, and still drops what
        // came before.
        if alice.forget_before_checkpoint(space).await.unwrap() == 0 {
            wrong.push("forgot nothing once opened again".into());
        }
        let forgotten = (
            read(&alice, space, &doc).await,
            read(&alice, space, &other).await,
        );
        if forgotten != texts {
            wrong.push(format!("read {forgotten:?} once it forgot, had {texts:?}"));
        }
        wrong.extend(
            same_writers(&wrote, &writers(&alice, space, [&doc, &other]).await)
                .map(|differs| format!("once it forgot, {differs}")),
        );
        drop(alice);
        alice = at.open().await;
        let reopened = (
            read(&alice, space, &doc).await,
            read(&alice, space, &other).await,
        );
        if reopened != texts {
            wrong.push(format!(
                "read {reopened:?} opened again after forgetting, had {texts:?}"
            ));
        }
    }
    wrong.extend(
        same_writers(&wrote, &writers(&alice, space, [&doc, &other]).await)
            .map(|differs| format!("opened again, {differs}")),
    );
    if chain(&alice, space).await != in_effect {
        wrong.push("another chain in effect".into());
    }
    if forget == Forget::Never {
        let (statuses_again, roster_again) = judged(&alice, space).await;
        let changed: Vec<_> = statuses_again
            .iter()
            .filter(|(id, status)| statuses.get(id) != Some(status))
            .collect();
        if !changed.is_empty() {
            wrong.push(format!("verdicts changed: {changed:?}"));
        }
        if roster_again != roster {
            wrong.push("another roster".into());
        }
    }
    // What it writes now, offline, follows the checkpoint in effect: Bob,
    // who holds everything, takes it, and both read alike.
    append(&alice, space, &doc, " !").await;
    both(&alice, &bob, space).await;
    for (name, opening) in [("document", &doc), ("other document", &other)] {
        let (at_alice, at_bob) = (
            read(&alice, space, opening).await,
            read(&bob, space, opening).await,
        );
        if at_alice != at_bob {
            wrong.push(format!("{name}: {at_alice:?} where Bob reads {at_bob:?}"));
        }
    }
    if read(&bob, space, &doc).await != format!("{} !", texts.0) {
        wrong.push("Bob lacks the edit written after opening again".into());
    }
    (!wrong.is_empty()).then(|| wrong.join("; "))
}

/// Who wrote each unit of the documents the device still lists, as its
/// history shows them.
async fn writers<const N: usize>(
    device: &Engine,
    space: EventId,
    docs: [&Opening; N],
) -> BTreeMap<UnitId, Author> {
    let mut wrote = BTreeMap::new();
    for doc in docs {
        // A document nobody wrote yet has no stream.
        let history = device.stream_history(space, doc.stream()).await;
        for change in history.unwrap_or_default() {
            wrote.insert(change.id, change.author);
        }
    }
    wrote
}

/// Where a unit listed both times shows another writer the second time.
fn same_writers(
    before: &BTreeMap<UnitId, Author>,
    now: &BTreeMap<UnitId, Author>,
) -> Option<String> {
    let differs: Vec<String> = now
        .iter()
        .filter_map(|(id, author)| {
            let had = before.get(id)?;
            (had != author).then(|| format!("{id:?} by {author:?}, had {had:?}"))
        })
        .collect();
    (!differs.is_empty()).then(|| format!("who wrote a unit differs: {}", differs.join(", ")))
}

async fn cases(checkpoints: usize, forget: Forget) {
    let mut failed = Vec::new();
    for before in BEFORE {
        if let Some(wrong) = case(before, checkpoints, forget).await {
            failed.push(format!("{before:?}: {wrong}"));
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

#[tokio::test]
async fn every_document_reads_whole_after_opening_again_with_no_checkpoint() {
    cases(0, Forget::Never).await;
}

#[tokio::test]
async fn every_document_reads_whole_after_opening_again_with_a_checkpoint() {
    cases(1, Forget::Never).await;
}

#[tokio::test]
async fn every_document_reads_whole_after_forgetting_and_opening_again() {
    cases(1, Forget::BeforeOpening).await;
}

#[tokio::test]
async fn every_document_reads_whole_after_opening_again_and_forgetting() {
    cases(1, Forget::AfterOpening).await;
}

#[tokio::test]
async fn every_document_reads_whole_after_opening_again_with_two_checkpoints() {
    cases(2, Forget::Never).await;
}

/// Alice compacts a document before her checkpoint, so that the other
/// document's edits lie in its past only through units of the cover, and
/// after it grants Carol and writes the other document again. She collects
/// the cover and opens again: her record places her events up to her tip
/// there in its past, and none after it. Carol stays in, the documents read
/// as before, and so after forgetting and opening again, as at Bob.
#[tokio::test]
async fn what_follows_the_checkpoint_stays_after_it_once_its_past_is_collected() {
    let clock = clock();
    let (alice, at) = Stored::create(1, &clock).await;
    let (bob, _) = Stored::create(2, &clock).await;
    let (carol, _) = Stored::create(3, &clock).await;
    let space = alice.create_space().await.unwrap();
    grant(&alice, space, &bob).await;
    let (doc, other) = (alice.new_document().unwrap(), alice.new_document().unwrap());
    append(&alice, space, &doc, "0").await;
    both(&alice, &bob, space).await;
    append(&bob, space, &other, "B").await;
    both(&alice, &bob, space).await;
    append(&alice, space, &other, "o").await;
    append(&alice, space, &doc, " a").await;
    alice.compact(space, doc.stream()).await.unwrap();
    append(&alice, space, &doc, " z").await;
    alice.propose_checkpoint(space).await.unwrap();
    grant(&alice, space, &carol).await;
    append(&alice, space, &other, "p").await;
    both(&alice, &bob, space).await;
    durable(&alice, space).await;
    let (statuses, roster) = judged(&alice, space).await;
    let texts = (
        read(&alice, space, &doc).await,
        read(&alice, space, &other).await,
    );
    assert_eq!(texts, ("0 a z".to_owned(), "Bop".to_owned()));
    clock.advance(8 * DAY);
    assert!(!alice.collect(space).await.unwrap().is_empty());
    drop(alice);

    let mut alice = at.open().await;
    let carol_in = |roster: &Roster| roster.is_in(&MemberRef::device(carol.device_id()));
    let now = async |alice: &Engine| {
        (
            read(alice, space, &doc).await,
            read(alice, space, &other).await,
        )
    };
    assert_eq!(now(&alice).await, texts);
    let (again, roster_again) = judged(&alice, space).await;
    for (id, status) in &again {
        assert_eq!(Some(status), statuses.get(id), "{id:?}");
    }
    assert_eq!(roster_again, roster);
    assert!(carol_in(&roster_again));
    assert!(alice.forget_before_checkpoint(space).await.unwrap() > 0);
    assert_eq!(now(&alice).await, texts, "once it forgot");
    assert!(carol_in(&judged(&alice, space).await.1), "once it forgot");
    drop(alice);
    alice = at.open().await;
    assert_eq!(now(&alice).await, texts, "opened again after forgetting");
    assert!(carol_in(&judged(&alice, space).await.1));
    both(&alice, &bob, space).await;
    assert_eq!(now(&bob).await, texts);
    assert_eq!(now(&alice).await, texts);
}

/// As above, with Bob on a person's list: his unit lies in the past of the
/// checkpoint only through the cover Alice collects, as the record places
/// it. Once she opened again and forgot that past, the unit is frozen as
/// the judgement read it, so it still names Bob's person, as before.
#[tokio::test]
async fn a_unit_placed_by_the_record_keeps_its_person_once_forgotten() {
    let clock = clock();
    let (alice, at) = Stored::create(1, &clock).await;
    let (bob, _) = Stored::create(2, &clock).await;
    let person = bob.make_person(&[12; 32]).await.unwrap().person;
    let space = alice.create_space().await.unwrap();
    alice
        .receive_list(bob.list_events(&person).await)
        .await
        .unwrap();
    alice
        .grant_person(
            space,
            person,
            Level::Write,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    alice.publish_list(space, &person).await.unwrap();
    let (doc, other) = (alice.new_document().unwrap(), alice.new_document().unwrap());
    both(&alice, &bob, space).await;
    append(&bob, space, &other, "B").await;
    both(&alice, &bob, space).await;
    append(&alice, space, &doc, "0").await;
    append(&alice, space, &other, "o").await;
    append(&alice, space, &doc, " a").await;
    alice.compact(space, doc.stream()).await.unwrap();
    append(&alice, space, &doc, " z").await;
    alice.propose_checkpoint(space).await.unwrap();
    both(&alice, &bob, space).await;
    durable(&alice, space).await;
    let persons = async |alice: &Engine| -> Vec<Vec<[u8; 32]>> {
        alice
            .stream_history(space, other.stream())
            .await
            .unwrap()
            .iter()
            .map(|change| {
                change
                    .author
                    .persons
                    .iter()
                    .map(|p| *p.as_bytes())
                    .collect()
            })
            .collect()
    };
    let had = persons(&alice).await;
    assert!(had.contains(&vec![person]), "{had:?}");
    clock.advance(8 * DAY);
    assert!(!alice.collect(space).await.unwrap().is_empty());
    drop(alice);

    let mut alice = at.open().await;
    assert_eq!(persons(&alice).await, had, "opened again");
    assert!(alice.forget_before_checkpoint(space).await.unwrap() > 0);
    assert_eq!(persons(&alice).await, had, "once it forgot");
    drop(alice);
    alice = at.open().await;
    assert_eq!(persons(&alice).await, had, "opened again after forgetting");
    assert_eq!(read(&alice, space, &other).await, "Bo");
}

/// Alice compacts a document and collects its cover before any checkpoint,
/// and opens again. She proposes no first checkpoint on what is left, which
/// Bob, who holds everything, would find bad: she asks for what she
/// collected, gets it from Bob, and proposes then. The checkpoint is valid
/// at both. Once she collected again and opened again, it keeps the verdict
/// she reached, she asks for nothing, and both documents read as before.
#[tokio::test]
async fn a_first_checkpoint_waits_for_what_was_collected_and_keeps_its_verdict() {
    let clock = clock();
    let (alice, at) = Stored::create(1, &clock).await;
    let (bob, _) = Stored::create(2, &clock).await;
    let space = alice.create_space().await.unwrap();
    grant(&alice, space, &bob).await;
    let (doc, other) = (alice.new_document().unwrap(), alice.new_document().unwrap());
    append(&alice, space, &doc, "0").await;
    both(&alice, &bob, space).await;
    append(&bob, space, &other, "B").await;
    both(&alice, &bob, space).await;
    append(&alice, space, &other, "o").await;
    append(&alice, space, &doc, " a").await;
    alice.compact(space, doc.stream()).await.unwrap();
    append(&alice, space, &doc, " z").await;
    both(&alice, &bob, space).await;
    durable(&alice, space).await;
    let texts = (
        read(&alice, space, &doc).await,
        read(&alice, space, &other).await,
    );
    clock.advance(8 * DAY);
    let gone = alice.collect(space).await.unwrap();
    assert!(!gone.is_empty());
    drop(alice);

    let alice = at.open().await;
    assert!(alice.propose_checkpoint(space).await.is_err());
    let wanted = alice.read(&space, |r| r.wanted()).await.unwrap();
    assert!(
        !wanted.is_empty() && wanted.iter().all(|id| gone.contains(id)),
        "{wanted:?}"
    );
    carry_new(&bob, &alice, space, &gone).await;
    assert_eq!(alice.read(&space, |r| r.wanted()).await.unwrap(), []);
    let checkpoint = alice.propose_checkpoint(space).await.unwrap();
    let valid = async |device: &Engine| {
        judged(device, space).await.0[&checkpoint].is_some_and(|status| status.is_valid())
    };
    assert!(valid(&alice).await);
    carry(&alice, &bob, space).await;
    assert!(
        valid(&bob).await,
        "Bob, who holds everything, finds it valid"
    );
    durable(&alice, space).await;
    clock.advance(8 * DAY);
    assert!(!alice.collect(space).await.unwrap().is_empty());
    drop(alice);

    let alice = at.open().await;
    assert!(valid(&alice).await, "it keeps the verdict it reached");
    assert_eq!(alice.read(&space, |r| r.wanted()).await.unwrap(), []);
    assert_eq!(
        (
            read(&alice, space, &doc).await,
            read(&alice, space, &other).await,
        ),
        texts
    );
}

/// A store whose commits fail once `left` runs out: a device stopped
/// between two commits.
struct Stopping {
    inner: MemoryStore,
    left: Mutex<Option<usize>>,
}

impl Store for Stopping {
    fn get<'a>(&'a self, address: &'a [u8]) -> BoxFuture<'a, Result<Option<Vec<u8>>, StoreError>> {
        self.inner.get(address)
    }

    fn scan<'a>(&'a self, prefix: &'a [u8]) -> BoxFuture<'a, Result<Records, StoreError>> {
        self.inner.scan(prefix)
    }

    fn commit<'a>(&'a self, commit: &'a Commit) -> BoxFuture<'a, Result<bool, StoreError>> {
        let mut left = self.left.lock().unwrap();
        match left.as_mut() {
            Some(0) => return Box::pin(async { Err(StoreError::new("stopped")) }),
            Some(n) => *n -= 1,
            None => {}
        }
        self.inner.commit(commit)
    }
}

/// Alice compacts a document, collects its cover before any checkpoint and
/// opens again, then proposes a checkpoint, fetching first what she
/// collected if she is refused for it. The device stops after the commit
/// that keeps the checkpoint, before the settle that writes the verdict it
/// reached: each stop in the proposal is tried. Opened again and synced
/// with Bob, who holds everything, Alice keeps the checkpoint as Bob judges
/// it, and both read the document alike: a record no settle wrote is no
/// verdict she reached.
#[tokio::test]
async fn a_checkpoint_kept_before_its_settle_is_judged_as_others_judge_it() {
    for allow in 0.. {
        let clock = clock();
        let store = Arc::new(Stopping {
            inner: MemoryStore::new(),
            left: Mutex::new(None),
        });
        let slot: Arc<dyn DeviceBoundSlot> = Arc::new(MemorySlot::new());
        let platform = Platform::new(store.clone() as Arc<dyn Store>, slot)
            .with_clock(clock.clone() as Arc<dyn Clock>);
        let (alice, sealed) =
            Engine::create(platform.clone(), &[1; 32], AdapterRegistry::with_builtins())
                .await
                .unwrap();
        let open = async || {
            let engine = Engine::open(
                platform.clone(),
                &sealed,
                &[1; 32],
                AdapterRegistry::with_builtins(),
            )
            .await
            .unwrap();
            engine.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
            engine
        };
        alice.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
        let (bob, _) = Stored::create(2, &clock).await;
        let space = alice.create_space().await.unwrap();
        grant(&alice, space, &bob).await;
        let (doc, other) = (alice.new_document().unwrap(), alice.new_document().unwrap());
        append(&alice, space, &doc, "0").await;
        both(&alice, &bob, space).await;
        append(&bob, space, &doc, " b").await;
        carry(&bob, &alice, space).await;
        append(&alice, space, &other, "o").await;
        append(&alice, space, &doc, " a").await;
        alice.compact(space, doc.stream()).await.unwrap();
        append(&alice, space, &doc, " z").await;
        both(&alice, &bob, space).await;
        durable(&alice, space).await;
        clock.advance(8 * DAY);
        let gone = alice.collect(space).await.unwrap();
        assert!(!gone.is_empty());
        drop(alice);

        let alice = open().await;
        if alice.propose_checkpoint(space).await.is_err() {
            carry_new(&bob, &alice, space, &gone).await;
        }
        *store.left.lock().unwrap() = Some(allow);
        let proposed = alice.propose_checkpoint(space).await;
        *store.left.lock().unwrap() = None;
        drop(alice);

        let alice = open().await;
        carry_new(&bob, &alice, space, &gone).await;
        carry(&alice, &bob, space).await;
        let _ = bob.acknowledge_checkpoint(space).await;
        carry_new(&bob, &alice, space, &gone).await;
        assert_eq!(
            chain(&alice, space).await,
            chain(&bob, space).await,
            "stopped after {allow} commits"
        );
        assert_eq!(agree(&alice, &bob, space).await, Vec::<String>::new());
        assert_eq!(
            read(&alice, space, &doc).await,
            read(&bob, space, &doc).await
        );
        if proposed.is_ok() {
            break;
        }
    }
}

/// Alice, who administers, and Bob edit a document, with another
/// document's edits between theirs and after a checkpoint, so that events
/// the cover does not hold rest on events it does; Alice compacts the first
/// document, and Bob holds none of what follows. With `administers`, Bob
/// administers too and has voted.
async fn compacted(alice: &Engine, bob: &Engine, administers: bool) -> (EventId, Opening, String) {
    let space = alice.create_space().await.unwrap();
    if administers {
        alice
            .grant_device_at(
                space,
                bob.public_keys().clone(),
                Level::Administer,
                Some(200),
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
    } else {
        grant(alice, space, bob).await;
    }
    let (doc, other) = (alice.new_document().unwrap(), alice.new_document().unwrap());
    append(alice, space, &doc, "0").await;
    both(alice, bob, space).await;
    if administers {
        bob.enrol(&space).await.unwrap();
        both(alice, bob, space).await;
    }
    append(bob, space, &doc, " b").await;
    both(alice, bob, space).await;
    append(alice, space, &other, "o").await;
    alice.propose_checkpoint(space).await.unwrap();
    both(alice, bob, space).await;
    if administers {
        bob.acknowledge_checkpoint(space).await.unwrap();
        both(alice, bob, space).await;
    }
    append(bob, space, &doc, " 1").await;
    both(alice, bob, space).await;
    append(alice, space, &other, "o").await;
    append(alice, space, &doc, " a").await;
    alice.compact(space, doc.stream()).await.unwrap();
    append(alice, space, &doc, " z").await;
    let text = read(alice, space, &doc).await;
    (space, doc, text)
}

/// A membership event after the checkpoint rests on the snapshot. A member
/// that placed the snapshot on its own stubs, then receives a unit they
/// stand for, gives the membership event the height a replica that holds
/// every event gives it (roster.md, 3.15.5, "Heights").
#[tokio::test]
async fn a_unit_held_as_a_stub_raises_what_rests_on_it_once_it_arrives() {
    let clock = clock();
    let (alice, _) = Stored::create(1, &clock).await;
    let (bob, _) = Stored::create(2, &clock).await;
    let (carol, _) = Stored::create(3, &clock).await;
    let (space, _, _) = compacted(&alice, &bob, false).await;
    grant(&alice, space, &carol).await;
    durable(&alice, space).await;
    let every = alice.events(&space).await;
    clock.advance(8 * DAY);
    let gone = alice.collect(space).await.unwrap();
    assert!(!gone.is_empty());
    // Bob receives what Alice keeps, then what she collected, which he
    // lacked in part: Alice's last edit before the snapshot.
    let (late, first): (Vec<_>, Vec<_>) = every
        .into_iter()
        .partition(|e| gone.contains(&frasil_events::decode(e).unwrap().id()));
    bob.ingest(space, first).await.unwrap();
    objects(&alice, &bob, space).await;
    bob.ingest(space, late).await.unwrap();
    let seniority = |roster: &Roster| {
        roster
            .state(&MemberRef::device(carol.device_id()))
            .map(|state| state.seniority)
    };
    let (at_alice, at_bob) = (
        seniority(&judged(&alice, space).await.1),
        seniority(&judged(&bob, space).await.1),
    );
    assert!(at_alice.is_some());
    assert_eq!(at_alice, at_bob);
}

/// A member admitted after the checkpoint counts its seniority over units
/// the device collected since: opened again, the device proposes no
/// checkpoint on what is left, which every other member would find bad. It
/// asks for those units instead, gets them from Bob at the next sync, which
/// serves only what is new to it and what it asks for, and proposes then.
#[tokio::test]
async fn a_checkpoint_waits_for_the_units_collected_since_the_last() {
    let clock = clock();
    let (alice, at) = Stored::create(1, &clock).await;
    let (bob, _) = Stored::create(2, &clock).await;
    let (carol, _) = Stored::create(3, &clock).await;
    let (space, doc, text) = compacted(&alice, &bob, false).await;
    grant(&alice, space, &carol).await;
    both(&alice, &bob, space).await;
    durable(&alice, space).await;
    clock.advance(8 * DAY);
    let gone = alice.collect(space).await.unwrap();
    assert!(!gone.is_empty());
    drop(alice);

    let alice = at.open().await;
    assert_eq!(read(&alice, space, &doc).await, text);
    alice.acknowledge_checkpoint(space).await.unwrap();
    // Nothing asks for what it collected while it is not to propose.
    let wanted = alice.read(&space, |r| r.wanted()).await.unwrap();
    assert!(wanted.iter().all(|id| !gone.contains(id)), "{wanted:?}");
    assert!(alice.propose_checkpoint(space).await.is_err());
    let wanted = alice.read(&space, |r| r.wanted()).await.unwrap();
    assert!(
        !wanted.is_empty() && wanted.iter().all(|id| gone.contains(id)),
        "{wanted:?}"
    );

    carry_new(&bob, &alice, space, &gone).await;
    assert!(alice.read(&space, |r| r.wanted()).await.unwrap().is_empty());
    let next = alice.propose_checkpoint(space).await.unwrap();
    carry(&alice, &bob, space).await;
    let (statuses, roster) = judged(&bob, space).await;
    assert!(statuses[&next].is_some_and(|status| status.is_valid()));
    assert_eq!(roster, judged(&alice, space).await.1);
}

/// The statuses two devices give the events both hold.
async fn agree(a: &Engine, b: &Engine, space: EventId) -> Vec<String> {
    let (at_a, _) = judged(a, space).await;
    let (at_b, _) = judged(b, space).await;
    at_a.iter()
        .filter_map(|(id, status)| {
            let other = at_b.get(id)?;
            (other != status).then(|| format!("{id:?}: {status:?} where the other has {other:?}"))
        })
        .collect()
}

/// Both administer. After Alice collected and opened again, Bob proposes
/// the next checkpoint, whose past holds the units she collected: she
/// judges it as Bob does, votes for it, and both read the document whole.
#[tokio::test]
async fn a_checkpoint_proposed_after_opening_again_is_judged_as_the_proposer_judges_it() {
    let clock = clock();
    let (alice, at) = Stored::create(1, &clock).await;
    let (bob, _) = Stored::create(2, &clock).await;
    let (space, doc, text) = compacted(&alice, &bob, true).await;
    both(&alice, &bob, space).await;
    durable(&alice, space).await;
    clock.advance(8 * DAY);
    assert!(!alice.collect(space).await.unwrap().is_empty());
    drop(alice);

    let alice = at.open().await;
    assert_eq!(read(&alice, space, &doc).await, text);
    alice.acknowledge_checkpoint(space).await.unwrap();
    both(&alice, &bob, space).await;
    bob.acknowledge_checkpoint(space).await.unwrap();
    let next = bob.propose_checkpoint(space).await.unwrap();
    both(&alice, &bob, space).await;
    alice.acknowledge_checkpoint(space).await.unwrap();
    both(&alice, &bob, space).await;
    assert_eq!(agree(&alice, &bob, space).await, Vec::<String>::new());
    let (statuses, _) = judged(&alice, space).await;
    assert!(statuses[&next].is_some_and(|status| status.is_valid()));
    assert_eq!(chain(&alice, space).await, chain(&bob, space).await);
    assert_eq!(read(&alice, space, &doc).await, text);
    assert_eq!(read(&bob, space, &doc).await, text);
}

/// Both administer. A second checkpoint of Alice's, whose past holds the
/// units she collects, waits for Bob while she collects and opens again:
/// she keeps every verdict she had. With `rival`, Bob has meanwhile
/// proposed one of his own instead, which neither has seen; without, Bob
/// votes for hers once she opened again. Then both sync: they end with the
/// same chain and verdicts, and read the document whole.
async fn second_checkpoint_after_opening_again(rival: bool) {
    let clock = clock();
    let (alice, at) = Stored::create(1, &clock).await;
    let (bob, _) = Stored::create(2, &clock).await;
    let (space, doc, _) = compacted(&alice, &bob, true).await;
    both(&alice, &bob, space).await;
    alice.acknowledge_checkpoint(space).await.unwrap();
    bob.acknowledge_checkpoint(space).await.unwrap();
    both(&alice, &bob, space).await;
    if rival {
        bob.propose_checkpoint(space).await.unwrap();
    }
    alice.propose_checkpoint(space).await.unwrap();
    if !rival {
        carry(&alice, &bob, space).await;
    }
    append(&alice, space, &doc, " y").await;
    let text = read(&alice, space, &doc).await;
    durable(&alice, space).await;
    let (statuses, roster) = judged(&alice, space).await;
    clock.advance(8 * DAY);
    assert!(!alice.collect(space).await.unwrap().is_empty());
    drop(alice);

    let alice = at.open().await;
    assert_eq!(read(&alice, space, &doc).await, text);
    let (again, roster_again) = judged(&alice, space).await;
    for (id, status) in &again {
        assert_eq!(Some(status), statuses.get(id), "{id:?}");
    }
    assert_eq!(roster_again, roster);
    if !rival {
        bob.acknowledge_checkpoint(space).await.unwrap();
    }
    carry(&bob, &alice, space).await;
    assert_eq!(read(&alice, space, &doc).await, text);
    for _ in 0..2 {
        alice.acknowledge_checkpoint(space).await.unwrap();
        bob.acknowledge_checkpoint(space).await.unwrap();
        both(&alice, &bob, space).await;
    }
    assert_eq!(agree(&alice, &bob, space).await, Vec::<String>::new());
    assert_eq!(chain(&alice, space).await, chain(&bob, space).await);
    assert_eq!(read(&bob, space, &doc).await, text);
    assert_eq!(read(&alice, space, &doc).await, text);
}

#[tokio::test]
async fn a_vote_that_arrives_after_opening_again() {
    second_checkpoint_after_opening_again(false).await;
}

#[tokio::test]
async fn a_rival_checkpoint_that_arrives_after_opening_again() {
    second_checkpoint_after_opening_again(true).await;
}

/// Both administer, and Carol, who writes, last wrote a unit of the cover
/// Alice collects: her tip in the past of the next checkpoint, which Bob
/// proposes after Alice opened again, is one Alice no longer holds. Alice
/// does not judge that checkpoint on what she has left: she judges it as
/// Bob does once she holds Carol's unit again.
#[tokio::test]
async fn a_checkpoint_whose_past_holds_a_collected_tip_is_judged_on_its_whole_past() {
    let clock = clock();
    let (alice, at) = Stored::create(1, &clock).await;
    let (bob, _) = Stored::create(2, &clock).await;
    let (carol, _) = Stored::create(3, &clock).await;
    let space = alice.create_space().await.unwrap();
    alice
        .grant_device_at(
            space,
            bob.public_keys().clone(),
            Level::Administer,
            Some(200),
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    grant(&alice, space, &carol).await;
    let doc = alice.new_document().unwrap();
    append(&alice, space, &doc, "0").await;
    both(&alice, &bob, space).await;
    bob.enrol(&space).await.unwrap();
    both(&alice, &bob, space).await;
    alice.propose_checkpoint(space).await.unwrap();
    both(&alice, &bob, space).await;
    bob.acknowledge_checkpoint(space).await.unwrap();
    both(&alice, &bob, space).await;
    carry(&alice, &carol, space).await;
    append(&carol, space, &doc, " c").await;
    let carols: Vec<EventId> = carol
        .events(&space)
        .await
        .iter()
        .map(|e| frasil_events::decode(e).unwrap())
        .filter(|e| e.author() == &carol.device_id())
        .map(|e| e.id())
        .collect();
    carry(&carol, &alice, space).await;
    append(&alice, space, &doc, " a").await;
    alice.compact(space, doc.stream()).await.unwrap();
    append(&alice, space, &doc, " z").await;
    both(&alice, &bob, space).await;
    let text = read(&alice, space, &doc).await;
    durable(&alice, space).await;
    clock.advance(8 * DAY);
    let gone = alice.collect(space).await.unwrap();
    assert!(!gone.is_empty());
    drop(alice);

    let alice = at.open().await;
    assert_eq!(read(&alice, space, &doc).await, text);
    alice.acknowledge_checkpoint(space).await.unwrap();
    carry(&alice, &bob, space).await;
    carry_new(&bob, &alice, space, &gone).await;
    bob.acknowledge_checkpoint(space).await.unwrap();
    let next = bob.propose_checkpoint(space).await.unwrap();
    // Bob sends what is new to Alice; she holds the checkpoint, and asks
    // for what she collected of its past, down to Carol's unit.
    let fresh: Vec<Vec<u8>> = bob
        .events(&space)
        .await
        .into_iter()
        .filter(|e| !gone.contains(&frasil_events::decode(e).unwrap().id()))
        .collect();
    alice.ingest(space, fresh).await.unwrap();
    objects(&bob, &alice, space).await;
    // Carol's key-set and feature statement units, of the system stream,
    // are held; her unit of the document is not.
    assert_eq!(holds(&alice, space, &carols).await, [true, true, false]);
    let (statuses, _) = judged(&alice, space).await;
    let held = format!("{:?}", statuses[&next]);
    assert!(held.contains("Pending"), "{held}");
    let wanted = alice.read(&space, |r| r.wanted()).await.unwrap();
    assert!(!wanted.is_empty() && wanted.iter().all(|id| gone.contains(id)));
    carry_new(&bob, &alice, space, &gone).await;
    assert_eq!(holds(&alice, space, &carols).await, [true, true, true]);
    let (statuses, _) = judged(&alice, space).await;
    assert!(statuses[&next].is_some_and(|status| status.is_valid()));
    alice.acknowledge_checkpoint(space).await.unwrap();
    both(&alice, &bob, space).await;
    assert_eq!(agree(&alice, &bob, space).await, Vec::<String>::new());
    assert_eq!(chain(&alice, space).await, chain(&bob, space).await);
    assert_eq!(read(&alice, space, &doc).await, text);
}

async fn holds(e: &Engine, space: EventId, ids: &[EventId]) -> Vec<bool> {
    let ids = ids.to_vec();
    e.read(&space, move |r| {
        ids.iter()
            .map(|id| r.log().unwrap().contains(*id))
            .collect::<Vec<_>>()
    })
    .await
    .unwrap()
}

/// What `from` holds but the events `to` collected, then what `to` asks
/// for by ID, as a sync serves it: a member does not send again, unasked,
/// what the other once held.
pub(crate) async fn carry_new(from: &Engine, to: &Engine, space: EventId, gone: &[EventId]) {
    let signed = from.events(&space).await;
    let by_id: BTreeMap<EventId, Vec<u8>> = signed
        .iter()
        .filter_map(|s| frasil_events::decode(s).ok().map(|e| (e.id(), s.clone())))
        .collect();
    let fresh = by_id
        .iter()
        .filter(|(id, _)| !gone.contains(id))
        .map(|(_, signed)| signed.clone())
        .collect();
    to.ingest(space, fresh).await.unwrap();
    for _ in 0..20 {
        objects(from, to, space).await;
        let wanted: Vec<EventId> = to.read(&space, |r| r.wanted()).await.unwrap();
        let have: Vec<Vec<u8>> = wanted
            .iter()
            .filter_map(|id| by_id.get(id).cloned())
            .collect();
        if have.is_empty() {
            break;
        }
        to.ingest(space, have).await.unwrap();
    }
    objects(from, to, space).await;
}

/// Alice proposes a checkpoint that waits for Bob's vote. Bob, who has not
/// seen it, compacts the document, so his snapshot is not in its past.
/// Alice collects the cover under that snapshot, which is valid for her
/// then, and opens again. Once Bob votes, the checkpoint takes effect and
/// makes his snapshot late, so its state no longer stands for the units
/// Alice collected. Those units are in the checkpoint's past and valid. She
/// asks for them, compacts nothing while she lacks them, and once Carol,
/// who holds everything, serves them, she reads the document as Carol does.
#[tokio::test]
async fn units_collected_under_a_snapshot_a_checkpoint_makes_late_are_fetched_again() {
    let clock = clock();
    let (alice, at) = Stored::create(1, &clock).await;
    let (bob, _) = Stored::create(2, &clock).await;
    let (carol, _) = Stored::create(3, &clock).await;
    let space = alice.create_space().await.unwrap();
    alice
        .grant_device_at(
            space,
            bob.public_keys().clone(),
            Level::Administer,
            Some(200),
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    grant(&alice, space, &carol).await;
    let doc = alice.new_document().unwrap();
    append(&alice, space, &doc, "0").await;
    both(&alice, &bob, space).await;
    bob.enrol(&space).await.unwrap();
    both(&alice, &bob, space).await;
    append(&bob, space, &doc, " b").await;
    both(&alice, &bob, space).await;
    append(&alice, space, &doc, " a").await;
    append(&alice, space, &doc, " z").await;
    both(&alice, &bob, space).await;
    both(&alice, &carol, space).await;

    alice.propose_checkpoint(space).await.unwrap();
    carry(&alice, &carol, space).await;
    bob.compact(space, doc.stream()).await.unwrap();
    append(&bob, space, &doc, " d").await;
    carry(&bob, &alice, space).await;
    carry(&bob, &carol, space).await;
    assert_eq!(read(&alice, space, &doc).await, "0 b a z d");
    durable(&alice, space).await;
    clock.advance(8 * DAY);
    let gone = alice.collect(space).await.unwrap();
    assert!(!gone.is_empty());
    drop(alice);

    let alice = at.open().await;
    carry(&alice, &bob, space).await;
    bob.acknowledge_checkpoint(space).await.unwrap();
    // Bob's vote reaches Alice, with nothing she collected.
    let fresh: Vec<Vec<u8>> = bob
        .events(&space)
        .await
        .into_iter()
        .filter(|signed| !gone.contains(&frasil_events::decode(signed).unwrap().id()))
        .collect();
    alice.ingest(space, fresh).await.unwrap();
    assert_eq!(chain(&alice, space).await, chain(&bob, space).await);
    let wanted = alice.read(&space, |r| r.wanted()).await.unwrap();
    assert!(
        !wanted.is_empty() && wanted.iter().all(|id| gone.contains(id)),
        "{wanted:?}"
    );
    assert!(alice.compact(space, doc.stream()).await.is_err());

    carry(&bob, &carol, space).await;
    carry_new(&carol, &alice, space, &gone).await;
    assert_eq!(alice.read(&space, |r| r.wanted()).await.unwrap(), []);
    assert_eq!(
        read(&alice, space, &doc).await,
        read(&carol, space, &doc).await
    );
    assert_eq!(read(&alice, space, &doc).await, "0 b a z");
    assert_eq!(agree(&alice, &carol, space).await, Vec::<String>::new());
    alice.compact(space, doc.stream()).await.unwrap();
    assert_eq!(read(&alice, space, &doc).await, "0 b a z");
}

/// As above, with two documents: Alice writes the first, then the second
/// on top of it. Bob compacts the second before Alice's checkpoint, which
/// keeps that snapshot valid, and the first after it, which makes that one
/// late. Alice collects under both. The unit of the first document she
/// asks for again lies in the checkpoint's past only through the unit of
/// the second that she collected under the valid snapshot: she fetches
/// that one too, so the first is judged where Carol judges it, and both
/// documents read as Carol reads them.
#[tokio::test]
async fn a_unit_fetched_again_is_placed_through_what_was_collected_above_it() {
    let clock = clock();
    let (alice, at) = Stored::create(1, &clock).await;
    let (bob, _) = Stored::create(2, &clock).await;
    let (carol, _) = Stored::create(3, &clock).await;
    let space = alice.create_space().await.unwrap();
    alice
        .grant_device_at(
            space,
            bob.public_keys().clone(),
            Level::Administer,
            Some(200),
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    grant(&alice, space, &carol).await;
    let (first, second) = (alice.new_document().unwrap(), alice.new_document().unwrap());
    append(&alice, space, &first, "0").await;
    append(&alice, space, &second, "x").await;
    both(&alice, &bob, space).await;
    bob.enrol(&space).await.unwrap();
    both(&alice, &bob, space).await;
    append(&alice, space, &first, " a").await;
    append(&alice, space, &second, " y").await;
    append(&alice, space, &second, " w").await;
    both(&alice, &bob, space).await;
    bob.compact(space, second.stream()).await.unwrap();
    both(&alice, &bob, space).await;
    both(&alice, &carol, space).await;
    append(&alice, space, &second, " v").await;

    alice.propose_checkpoint(space).await.unwrap();
    carry(&alice, &carol, space).await;
    bob.compact(space, first.stream()).await.unwrap();
    carry(&bob, &alice, space).await;
    carry(&bob, &carol, space).await;
    durable(&alice, space).await;
    clock.advance(8 * DAY);
    let gone = alice.collect(space).await.unwrap();
    assert!(gone.len() > 1, "{gone:?}");
    drop(alice);

    let alice = at.open().await;
    carry(&alice, &bob, space).await;
    bob.acknowledge_checkpoint(space).await.unwrap();
    carry(&bob, &carol, space).await;
    carry_new(&bob, &alice, space, &gone).await;
    carry_new(&carol, &alice, space, &gone).await;
    assert_eq!(alice.read(&space, |r| r.wanted()).await.unwrap(), []);
    assert_eq!(chain(&alice, space).await, chain(&carol, space).await);
    assert_eq!(agree(&alice, &carol, space).await, Vec::<String>::new());
    assert_eq!(read(&carol, space, &first).await, "0 a");
    assert_eq!(read(&alice, space, &first).await, "0 a");
    assert_eq!(
        read(&alice, space, &second).await,
        read(&carol, space, &second).await
    );
}

/// Alice writes on Bob's unit, compacts the document and proposes a
/// checkpoint, which waits for Bob's vote and keeps her snapshot valid. She
/// collects the cover under that snapshot and opens again; her own unit
/// stays as a stub, since her later events cite it. Bob then writes again,
/// citing his collected unit, so Alice fetches it back as a missing
/// parent. Once Bob's vote makes the checkpoint take effect, that unit lies
/// in its past only through Alice's own unit, which she holds only as a
/// stub: she asks for that one too, judges as Bob does, and reads the
/// document as he does.
#[tokio::test]
async fn a_unit_fetched_back_as_a_parent_is_placed_through_what_was_collected_above_it() {
    let clock = clock();
    let (alice, at) = Stored::create(1, &clock).await;
    let (bob, _) = Stored::create(2, &clock).await;
    let space = alice.create_space().await.unwrap();
    alice
        .grant_device_at(
            space,
            bob.public_keys().clone(),
            Level::Administer,
            Some(200),
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    let doc = alice.new_document().unwrap();
    append(&alice, space, &doc, "0").await;
    both(&alice, &bob, space).await;
    bob.enrol(&space).await.unwrap();
    both(&alice, &bob, space).await;
    append(&bob, space, &doc, " b").await;
    both(&alice, &bob, space).await;
    append(&alice, space, &doc, " a").await;
    alice.compact(space, doc.stream()).await.unwrap();
    alice.propose_checkpoint(space).await.unwrap();
    both(&alice, &bob, space).await;
    durable(&alice, space).await;
    clock.advance(8 * DAY);
    let gone = alice.collect(space).await.unwrap();
    assert!(gone.len() > 1, "{gone:?}");
    drop(alice);

    let alice = at.open().await;
    assert_eq!(read(&alice, space, &doc).await, "0 b a");
    append(&bob, space, &doc, " c").await;
    bob.acknowledge_checkpoint(space).await.unwrap();
    carry_new(&bob, &alice, space, &gone).await;
    assert_eq!(chain(&alice, space).await, chain(&bob, space).await);
    assert_eq!(agree(&alice, &bob, space).await, Vec::<String>::new());
    assert_eq!(alice.read(&space, |r| r.wanted()).await.unwrap(), []);
    assert_eq!(read(&bob, space, &doc).await, "0 b a c");
    assert_eq!(read(&alice, space, &doc).await, "0 b a c");
}

/// The IDs `a` asks `b` for in one member session, carried until neither
/// side sends more.
async fn session_asks(a: &Engine, b: &Engine, space: EventId) -> Vec<EventId> {
    use frasil::advanced::Acknowledger;
    use frasil::advanced::sync::SyncSession;
    use frasil_units::messages::Message;
    let (mut sa, mut sb) = (SyncSession::new(space), SyncSession::new(space));
    let mut to_b = a.sync_start(&mut sa).await.unwrap();
    let mut to_a = b.sync_start(&mut sb).await.unwrap();
    let mut asked = Vec::new();
    for _ in 0..256 {
        if to_a.is_empty() && to_b.is_empty() {
            break;
        }
        for message in std::mem::take(&mut to_b) {
            if let Message::Want { ids, .. } = &message.message {
                asked.extend(ids.iter().copied());
            }
            let by = Acknowledger::Member(a.device_id().0);
            to_a.extend(b.sync_receive(&mut sb, by, message).await.unwrap());
        }
        for message in std::mem::take(&mut to_a) {
            let by = Acknowledger::Member(b.device_id().0);
            to_b.extend(a.sync_receive(&mut sa, by, message).await.unwrap());
        }
    }
    asked
}

/// Alice collects under Bob's snapshot, as in
/// `units_collected_under_a_snapshot_a_checkpoint_makes_late_are_fetched_again`,
/// opens again, and Bob's vote then reaches her. Eve joins from Alice
/// afterwards and holds none of what Alice collected.
async fn late_live() -> Scene {
    let clock = clock();
    let (alice, at) = Stored::create(1, &clock).await;
    let (bob, _) = Stored::create(2, &clock).await;
    let (eve, _) = Stored::create(5, &clock).await;
    let space = alice.create_space().await.unwrap();
    alice
        .grant_device_at(
            space,
            bob.public_keys().clone(),
            Level::Administer,
            Some(200),
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    let doc = alice.new_document().unwrap();
    append(&alice, space, &doc, "0").await;
    both(&alice, &bob, space).await;
    bob.enrol(&space).await.unwrap();
    both(&alice, &bob, space).await;
    append(&bob, space, &doc, " b").await;
    both(&alice, &bob, space).await;
    append(&alice, space, &doc, " a").await;
    append(&alice, space, &doc, " z").await;
    both(&alice, &bob, space).await;
    alice.propose_checkpoint(space).await.unwrap();
    bob.compact(space, doc.stream()).await.unwrap();
    append(&bob, space, &doc, " d").await;
    carry(&bob, &alice, space).await;
    durable(&alice, space).await;
    clock.advance(8 * DAY);
    let gone = alice.collect(space).await.unwrap();
    assert!(!gone.is_empty());
    drop(alice);
    let alice = at.open().await;
    carry(&alice, &bob, space).await;
    bob.acknowledge_checkpoint(space).await.unwrap();
    let fresh: Vec<Vec<u8>> = bob
        .events(&space)
        .await
        .into_iter()
        .filter(|signed| !gone.contains(&frasil_events::decode(signed).unwrap().id()))
        .collect();
    alice.ingest(space, fresh).await.unwrap();
    assert_eq!(chain(&alice, space).await, chain(&bob, space).await);
    grant(&alice, space, &eve).await;
    eve.follow(space).await;
    carry_new(&alice, &eve, space, &[]).await;
    Scene {
        alice,
        at,
        bob,
        eve,
        space,
        doc,
        gone,
    }
}

struct Scene {
    alice: Engine,
    at: Stored,
    bob: Engine,
    eve: Engine,
    space: EventId,
    doc: Opening,
    gone: Vec<EventId>,
}

/// Nobody Alice meets serves the units: she asks Eve for them in one
/// session and not again in the next ones, and does not compact while Bob,
/// who holds them, has not answered. She opens again before he is back:
/// she still asks for them, and once Bob serves them she reads the
/// document as he does and compacts it.
#[tokio::test]
async fn units_nobody_serves_are_asked_once_of_each_side_until_one_serves_them() {
    let Scene {
        alice,
        at,
        bob,
        eve,
        space,
        doc,
        gone,
    } = late_live().await;
    let mut asked = Vec::new();
    for _ in 0..4 {
        asked.extend(
            session_asks(&alice, &eve, space)
                .await
                .into_iter()
                .filter(|id| gone.contains(id)),
        );
        append(&alice, space, &doc, " e").await;
    }
    asked.sort_unstable();
    let once = asked.len();
    asked.dedup();
    assert!(!asked.is_empty());
    assert_eq!(once, asked.len(), "asked Eve again: {asked:?}");
    assert!(alice.compact(space, doc.stream()).await.is_err());
    drop(alice);

    let alice = at.open().await;
    let wanted = alice.read(&space, |r| r.wanted()).await.unwrap();
    assert!(
        !wanted.is_empty() && wanted.iter().any(|id| gone.contains(id)),
        "{wanted:?}"
    );
    assert!(alice.compact(space, doc.stream()).await.is_err());
    let from_bob = session_asks(&alice, &bob, space).await;
    assert!(from_bob.iter().any(|id| gone.contains(id)));
    assert_eq!(alice.read(&space, |r| r.wanted()).await.unwrap(), []);
    session_asks(&bob, &alice, space).await;
    assert_eq!(
        read(&alice, space, &doc).await,
        read(&bob, space, &doc).await
    );
    alice.compact(space, doc.stream()).await.unwrap();
}

/// Bob, who holds the units, is removed, so Eve is the only other device
/// of the space. Alice does not compact the document until Eve answered
/// that she lacks them, and compacts it then: her snapshot unit lists them
/// in `excluded`. After she opens again she asks for none of them and
/// compacts the document with no answer from Eve.
#[tokio::test]
async fn a_stream_compacts_once_every_other_device_lacks_what_a_void_snapshot_stood_for() {
    let Scene {
        alice,
        at,
        eve,
        bob,
        space,
        doc,
        gone,
    } = late_live().await;
    alice
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    assert!(
        alice
            .read(&space, |r| r.wanted())
            .await
            .unwrap()
            .iter()
            .any(|id| gone.contains(id))
    );
    assert!(alice.compact(space, doc.stream()).await.is_err());
    let asked = session_asks(&alice, &eve, space).await;
    assert!(asked.iter().any(|id| gone.contains(id)));
    alice.compact(space, doc.stream()).await.unwrap();
    let text = read(&alice, space, &doc).await;
    drop(alice);

    let alice = at.open().await;
    let wanted = alice.read(&space, |r| r.wanted()).await.unwrap();
    assert!(!wanted.iter().any(|id| gone.contains(id)), "{wanted:?}");
    append(&alice, space, &doc, " q").await;
    alice.compact(space, doc.stream()).await.unwrap();
    let asked = session_asks(&alice, &eve, space).await;
    assert!(!asked.iter().any(|id| gone.contains(id)), "{asked:?}");
    assert_eq!(read(&alice, space, &doc).await, format!("{text} q"));
}

/// As above, and the units then arrive after all, from Bob's store. Alice
/// places them, and her stream applies them over the state of her
/// snapshot, which lists them in `excluded` (units.md, 3.6 "Using"): she
/// reads the document as Bob does, also after opening again, and asks for
/// none of them.
#[tokio::test]
async fn units_a_compaction_left_out_for_want_of_them_are_read_once_they_arrive() {
    let Scene {
        alice,
        at,
        eve,
        bob,
        space,
        doc,
        gone,
    } = late_live().await;
    alice
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    session_asks(&alice, &eve, space).await;
    alice.compact(space, doc.stream()).await.unwrap();
    let whole = read(&bob, space, &doc).await;
    assert_ne!(read(&alice, space, &doc).await, whole);
    alice.ingest(space, bob.events(&space).await).await.unwrap();
    assert_eq!(holds(&alice, space, &gone).await, vec![true; gone.len()]);
    assert_eq!(read(&alice, space, &doc).await, whole);
    drop(alice);

    let alice = at.open().await;
    assert_eq!(read(&alice, space, &doc).await, whole);
    let wanted = alice.read(&space, |r| r.wanted()).await.unwrap();
    assert!(!wanted.iter().any(|id| gone.contains(id)), "{wanted:?}");
    append(&alice, space, &doc, " q").await;
    alice.compact(space, doc.stream()).await.unwrap();
    assert_eq!(read(&alice, space, &doc).await, format!("{whole} q"));
}

/// Alice does not forget the checkpoint's past while she fetches what
/// Bob's late snapshot stood for and Bob has not answered: that past is
/// not judged on its whole yet. Once Bob serves it, she forgets, and
/// reads the document after opening again as she read it before.
#[tokio::test]
async fn forgetting_waits_for_what_a_void_snapshot_stood_for() {
    let Scene {
        alice,
        at,
        bob,
        eve,
        space,
        doc,
        gone,
    } = late_live().await;
    session_asks(&alice, &eve, space).await;
    assert_eq!(alice.forget_before_checkpoint(space).await.unwrap(), 0);
    assert!(
        alice
            .read(&space, |r| r.wanted())
            .await
            .unwrap()
            .iter()
            .any(|id| gone.contains(id))
    );
    session_asks(&alice, &bob, space).await;
    session_asks(&bob, &alice, space).await;
    let whole = read(&bob, space, &doc).await;
    assert_eq!(read(&alice, space, &doc).await, whole);
    assert!(alice.forget_before_checkpoint(space).await.unwrap() > 0);
    drop(alice);
    let alice = at.open().await;
    assert_eq!(read(&alice, space, &doc).await, whole);
}

/// Bob is removed and Eve lacks the units, so Alice forgets without them.
/// What she kept of the checkpoint's past cites stubs that only Bob's late
/// snapshot carried: she keeps them as dropped parents at their heights,
/// and opens again into the document as she read it, which she still
/// edits, and asks for none of them again.
#[tokio::test]
async fn forgetting_after_a_snapshot_turned_void_keeps_its_stubs_as_dropped_parents() {
    let Scene {
        alice,
        at,
        bob,
        eve,
        space,
        doc,
        gone,
    } = late_live().await;
    alice
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    session_asks(&alice, &eve, space).await;
    let before = read(&alice, space, &doc).await;
    assert!(alice.forget_before_checkpoint(space).await.unwrap() > 0);
    assert_eq!(read(&alice, space, &doc).await, before);
    drop(alice);
    let alice = at.open().await;
    assert_eq!(read(&alice, space, &doc).await, before);
    let wanted = alice.read(&space, |r| r.wanted()).await.unwrap();
    assert!(!wanted.iter().any(|id| gone.contains(id)), "{wanted:?}");
    let asked = session_asks(&alice, &eve, space).await;
    assert!(!asked.iter().any(|id| gone.contains(id)), "{asked:?}");
    append(&alice, space, &doc, " f").await;
    assert_eq!(read(&alice, space, &doc).await, format!("{before} f"));
}

/// A first checkpoint is in effect and Alice's second waits for Bob's
/// vote. Bob, who has not seen the second, compacts the document, and
/// Alice collects under his snapshot units of the first checkpoint's past.
/// She does not forget that past while his snapshot, valid for her, stands
/// for them: once Bob votes, the second checkpoint makes the snapshot late,
/// and she fetches the units from Carol, who holds everything, and reads
/// the document as Carol does, also after opening again.
#[tokio::test]
async fn forgetting_waits_while_a_valid_snapshot_after_the_checkpoint_stands_for_its_past() {
    let clock = clock();
    let (alice, at) = Stored::create(1, &clock).await;
    let (bob, _) = Stored::create(2, &clock).await;
    let (carol, _) = Stored::create(3, &clock).await;
    let space = alice.create_space().await.unwrap();
    alice
        .grant_device_at(
            space,
            bob.public_keys().clone(),
            Level::Administer,
            Some(200),
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    grant(&alice, space, &carol).await;
    let doc = alice.new_document().unwrap();
    append(&alice, space, &doc, "0").await;
    both(&alice, &bob, space).await;
    bob.enrol(&space).await.unwrap();
    both(&alice, &bob, space).await;
    append(&bob, space, &doc, " b").await;
    both(&alice, &bob, space).await;
    append(&alice, space, &doc, " a").await;
    both(&alice, &bob, space).await;
    alice.propose_checkpoint(space).await.unwrap();
    for _ in 0..2 {
        both(&alice, &bob, space).await;
        alice.acknowledge_checkpoint(space).await.unwrap();
        bob.acknowledge_checkpoint(space).await.unwrap();
    }
    both(&alice, &bob, space).await;
    let first = chain(&alice, space).await;
    assert_eq!(first, chain(&bob, space).await);
    both(&alice, &carol, space).await;

    alice.propose_checkpoint(space).await.unwrap();
    carry(&alice, &carol, space).await;
    bob.compact(space, doc.stream()).await.unwrap();
    append(&bob, space, &doc, " d").await;
    carry(&bob, &alice, space).await;
    carry(&bob, &carol, space).await;
    assert_eq!(read(&alice, space, &doc).await, "0 b a d");
    durable(&alice, space).await;
    clock.advance(8 * DAY);
    let gone = alice.collect(space).await.unwrap();
    assert!(!gone.is_empty());
    drop(alice);
    let alice = at.open().await;
    assert_eq!(read(&alice, space, &doc).await, "0 b a d");
    assert_eq!(alice.forget_before_checkpoint(space).await.unwrap(), 0);
    assert_eq!(chain(&alice, space).await, first);

    for _ in 0..2 {
        carry(&alice, &bob, space).await;
        bob.acknowledge_checkpoint(space).await.unwrap();
        carry_new(&bob, &alice, space, &gone).await;
        alice.acknowledge_checkpoint(space).await.unwrap();
    }
    carry(&alice, &bob, space).await;
    assert_eq!(chain(&alice, space).await, chain(&bob, space).await);
    assert_ne!(chain(&alice, space).await, first);
    carry(&bob, &carol, space).await;
    carry_new(&carol, &alice, space, &gone).await;
    assert_eq!(alice.read(&space, |r| r.wanted()).await.unwrap(), []);
    let whole = read(&carol, space, &doc).await;
    assert_eq!(whole, "0 b a");
    assert_eq!(read(&alice, space, &doc).await, whole);
    drop(alice);
    let alice = at.open().await;
    assert_eq!(read(&alice, space, &doc).await, whole);
    assert_eq!(alice.read(&space, |r| r.wanted()).await.unwrap(), []);
}

/// What happens to Bob, the other administrator, once Carol's snapshot
/// reached Alice and before his proposal does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Since {
    /// Nothing: both still administer.
    Nothing,
    /// Alice removes him.
    Removed,
    /// Alice lowers him to `write`.
    Lowered,
    /// He is a device of Alice's person: she revokes him from its list and
    /// removes his grant, as a revocation from a client does.
    Revoked,
}

/// Alice and Bob administer, Carol writes. The first checkpoint is in
/// effect and Bob is away. Carol compacts the document after it; once her
/// snapshot reached Alice, Alice may remove Bob, lower him or revoke him.
/// Alice collects units of the checkpoint's past under the snapshot and
/// opens again.
struct Away {
    clock: Arc<ManualClock>,
    alice: Engine,
    at: Stored,
    bob: Engine,
    carol: Engine,
    space: EventId,
    doc: Opening,
    gone: Vec<EventId>,
    first: String,
}

async fn away(since: Since) -> Away {
    let clock = clock();
    let (alice, at) = Stored::create(1, &clock).await;
    let (bob, _) = Stored::create(2, &clock).await;
    let (carol, _) = Stored::create(3, &clock).await;
    let space = alice.create_space().await.unwrap();
    if since == Since::Revoked {
        let person = alice.make_person(&[7; 32]).await.unwrap().person;
        let (keys, proof) = bob.list_keys(&person, &alice.device_id());
        alice.add_device(keys, proof).await.unwrap();
        bob.adopt_person(person, alice.list_events(&person).await, &[7; 32])
            .await
            .unwrap();
        alice
            .grant_person(
                space,
                person,
                Level::Write,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
        alice.publish_list(space, &person).await.unwrap();
    }
    alice
        .grant_device_at(
            space,
            bob.public_keys().clone(),
            Level::Administer,
            Some(200),
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    grant(&alice, space, &carol).await;
    let doc = alice.new_document().unwrap();
    append(&alice, space, &doc, "0").await;
    both(&alice, &bob, space).await;
    bob.enrol(&space).await.unwrap();
    both(&alice, &bob, space).await;
    append(&bob, space, &doc, " b").await;
    both(&alice, &bob, space).await;
    append(&alice, space, &doc, " a").await;
    both(&alice, &bob, space).await;
    alice.propose_checkpoint(space).await.unwrap();
    for _ in 0..2 {
        both(&alice, &bob, space).await;
        alice.acknowledge_checkpoint(space).await.unwrap();
        bob.acknowledge_checkpoint(space).await.unwrap();
    }
    both(&alice, &bob, space).await;
    both(&alice, &carol, space).await;
    let first = chain(&alice, space).await;
    assert_eq!(first, chain(&bob, space).await);

    // Bob is away from here on.
    carol.compact(space, doc.stream()).await.unwrap();
    append(&carol, space, &doc, " d").await;
    carry(&carol, &alice, space).await;
    let bob_ref = MemberRef::device(bob.device_id());
    match since {
        Since::Nothing => {}
        Since::Removed => {
            alice.remove(space, bob_ref).await.unwrap();
        }
        Since::Lowered => {
            alice.set_level(space, bob_ref, Level::Write).await.unwrap();
        }
        Since::Revoked => {
            alice.revoke_device(bob.device_id()).await.unwrap();
            let _ = alice.maintain(space).await;
            alice.remove(space, bob_ref).await.unwrap();
        }
    }
    let level = alice
        .read(&space, |r| r.level_of(&bob.device_id()))
        .await
        .unwrap();
    assert_eq!(
        level == Some(Level::Administer),
        since == Since::Nothing,
        "{since:?}"
    );
    carry(&alice, &carol, space).await;
    durable(&alice, space).await;
    clock.advance(8 * DAY);
    let gone = alice.collect(space).await.unwrap();
    assert!(!gone.is_empty());
    drop(alice);
    let alice = at.open().await;
    assert_eq!(read(&alice, space, &doc).await, "0 b a d");
    Away {
        clock,
        alice,
        at,
        bob,
        carol,
        space,
        doc,
        gone,
        first,
    }
}

/// Whatever Alice did to Bob, she does not forget the checkpoint's past
/// while he may still propose without Carol's snapshot. He then proposes,
/// having seen neither the snapshot nor what Alice did. With both
/// administering, his checkpoint takes effect at Alice and makes the
/// snapshot late; otherwise Alice contests it, since it leaves out what
/// she did to him. Either way she reads the document as Carol does, with
/// nothing asked for, also after opening again.
async fn a_proposal_made_without_the_snapshot(since: Since) {
    let Away {
        alice,
        at,
        bob,
        carol,
        space,
        doc,
        gone,
        first,
        ..
    } = away(since).await;
    assert_eq!(
        alice.forget_before_checkpoint(space).await.unwrap(),
        0,
        "{since:?}"
    );
    bob.propose_checkpoint(space).await.unwrap();
    for _ in 0..3 {
        carry_new(&bob, &alice, space, &gone).await;
        let _ = alice.acknowledge_checkpoint(space).await;
        carry(&alice, &bob, space).await;
        let _ = bob.acknowledge_checkpoint(space).await;
    }
    carry_new(&bob, &alice, space, &gone).await;
    assert_eq!(
        chain(&alice, space).await != first,
        since == Since::Nothing,
        "{since:?}"
    );
    carry(&alice, &carol, space).await;
    carry(&bob, &carol, space).await;
    for _ in 0..2 {
        carry_new(&carol, &alice, space, &gone).await;
    }
    let whole = read(&carol, space, &doc).await;
    assert!(whole.starts_with("0 b a"), "{since:?}: {whole:?}");
    assert_eq!(read(&alice, space, &doc).await, whole, "{since:?}");
    assert_eq!(alice.read(&space, |r| r.wanted()).await.unwrap(), []);
    drop(alice);
    let alice = at.open().await;
    carry_new(&carol, &alice, space, &gone).await;
    assert_eq!(read(&alice, space, &doc).await, whole, "{since:?}");
    assert_eq!(alice.read(&space, |r| r.wanted()).await.unwrap(), []);
}

#[tokio::test]
async fn forgetting_waits_for_a_proposal_of_another_administrator_without_the_snapshot() {
    a_proposal_made_without_the_snapshot(Since::Nothing).await;
}

#[tokio::test]
async fn forgetting_waits_for_a_proposal_of_an_administrator_removed_since() {
    a_proposal_made_without_the_snapshot(Since::Removed).await;
}

#[tokio::test]
async fn forgetting_waits_for_a_proposal_of_an_administrator_lowered_since() {
    a_proposal_made_without_the_snapshot(Since::Lowered).await;
}

#[tokio::test]
async fn forgetting_waits_for_a_proposal_of_an_administrators_device_revoked_since() {
    a_proposal_made_without_the_snapshot(Since::Revoked).await;
}

/// The wait does not end when Bob, still an administrator, has the snapshot
/// in his past: Alice holds an event he wrote after it and still does not
/// forget, since nothing she holds shows whether his device also signs on
/// another branch of its chain. Bob proposes; his checkpoint has the
/// snapshot in its past and keeps it valid, and once it takes effect Alice
/// forgets.
#[tokio::test]
async fn forgetting_resumes_once_another_administrators_checkpoint_with_the_snapshot_takes_effect()
{
    let Away {
        alice,
        at,
        bob,
        carol,
        space,
        doc,
        gone,
        first,
        ..
    } = away(Since::Nothing).await;
    assert_eq!(alice.forget_before_checkpoint(space).await.unwrap(), 0);
    carry(&carol, &bob, space).await;
    append(&bob, space, &doc, " e").await;
    carry_new(&bob, &alice, space, &gone).await;
    assert_eq!(alice.forget_before_checkpoint(space).await.unwrap(), 0);
    assert_eq!(read(&alice, space, &doc).await, "0 b a d e");
    bob.propose_checkpoint(space).await.unwrap();
    for _ in 0..3 {
        carry_new(&bob, &alice, space, &gone).await;
        let _ = alice.acknowledge_checkpoint(space).await;
        carry(&alice, &bob, space).await;
        let _ = bob.acknowledge_checkpoint(space).await;
    }
    carry_new(&bob, &alice, space, &gone).await;
    assert_ne!(chain(&alice, space).await, first);
    assert_eq!(chain(&alice, space).await, chain(&bob, space).await);
    durable(&alice, space).await;
    assert!(alice.forget_before_checkpoint(space).await.unwrap() > 0);
    carry(&bob, &carol, space).await;
    carry_new(&carol, &alice, space, &gone).await;
    for device in [&alice, &bob, &carol] {
        assert_eq!(read(device, space, &doc).await, "0 b a d e");
    }
    assert_eq!(alice.read(&space, |r| r.wanted()).await.unwrap(), []);
    drop(alice);
    let alice = at.open().await;
    assert_eq!(read(&alice, space, &doc).await, "0 b a d e");
    assert_eq!(alice.read(&space, |r| r.wanted()).await.unwrap(), []);
}

/// Bob, an administrator, has Carol's snapshot and wrote after it, and
/// Alice holds that event. His device then comes back from a backup taken
/// before the snapshot and proposes from there, on a second branch of its
/// chain: the checkpoint is valid on its own past, which holds neither the
/// snapshot nor his later event. Alice has not forgotten the first
/// checkpoint's past, so once his checkpoint takes effect and makes the
/// snapshot late she reads the units she collected again, from Carol, and
/// reads the document as Carol does, also after opening again.
#[tokio::test]
async fn forgetting_waits_for_a_proposal_of_an_administrator_restored_from_a_backup() {
    let clock = clock();
    let (alice, at) = Stored::create(1, &clock).await;
    let (carol, _) = Stored::create(3, &clock).await;
    let store = Arc::new(MemoryStore::new());
    let slot: Arc<dyn DeviceBoundSlot> = Arc::new(MemorySlot::new());
    let registry = AdapterRegistry::with_builtins();
    let (bob, sealed) = Engine::create(
        Platform::new(store.clone(), slot.clone()).with_clock(clock.clone() as Arc<dyn Clock>),
        &[2; 32],
        registry.clone(),
    )
    .await
    .unwrap();
    bob.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    let space = alice.create_space().await.unwrap();
    alice
        .grant_device_at(
            space,
            bob.public_keys().clone(),
            Level::Administer,
            Some(200),
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    grant(&alice, space, &carol).await;
    let doc = alice.new_document().unwrap();
    append(&alice, space, &doc, "0").await;
    both(&alice, &bob, space).await;
    bob.enrol(&space).await.unwrap();
    both(&alice, &bob, space).await;
    append(&bob, space, &doc, " b").await;
    both(&alice, &bob, space).await;
    append(&alice, space, &doc, " a").await;
    both(&alice, &bob, space).await;
    alice.propose_checkpoint(space).await.unwrap();
    for _ in 0..2 {
        both(&alice, &bob, space).await;
        alice.acknowledge_checkpoint(space).await.unwrap();
        bob.acknowledge_checkpoint(space).await.unwrap();
    }
    both(&alice, &bob, space).await;
    both(&alice, &carol, space).await;
    let first = chain(&alice, space).await;
    assert_eq!(first, chain(&bob, space).await);
    // The backup: Bob's store as it is now.
    let saved = store.scan(&[]).await.unwrap();

    carol.compact(space, doc.stream()).await.unwrap();
    append(&carol, space, &doc, " d").await;
    carry(&carol, &alice, space).await;
    carry(&carol, &bob, space).await;
    append(&bob, space, &doc, " e").await;
    carry(&bob, &alice, space).await;
    carry(&bob, &carol, space).await;
    durable(&alice, space).await;
    clock.advance(8 * DAY);
    let gone = alice.collect(space).await.unwrap();
    assert!(!gone.is_empty());
    drop(alice);
    let alice = at.open().await;
    assert_eq!(read(&alice, space, &doc).await, "0 b a d e");
    assert_eq!(alice.forget_before_checkpoint(space).await.unwrap(), 0);

    // Bob comes back from the backup and proposes before he syncs.
    drop(bob);
    let restored = Arc::new(MemoryStore::new());
    assert!(
        restored
            .commit(&Commit::new(saved, Vec::new()))
            .await
            .unwrap()
    );
    let bob = Engine::open(
        Platform::new(restored, slot).with_clock(clock.clone() as Arc<dyn Clock>),
        &sealed,
        &[2; 32],
        registry,
    )
    .await
    .unwrap();
    bob.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    bob.synced(&space).await.unwrap();
    bob.propose_checkpoint(space).await.unwrap();
    for _ in 0..3 {
        carry_new(&bob, &alice, space, &gone).await;
        let _ = alice.acknowledge_checkpoint(space).await;
        carry(&alice, &bob, space).await;
        let _ = bob.acknowledge_checkpoint(space).await;
    }
    carry_new(&bob, &alice, space, &gone).await;
    assert_ne!(chain(&alice, space).await, first);
    carry(&alice, &carol, space).await;
    carry(&bob, &carol, space).await;
    for _ in 0..2 {
        carry_new(&carol, &alice, space, &gone).await;
    }
    let whole = read(&carol, space, &doc).await;
    assert!(whole.starts_with("0 b a"), "{whole:?}");
    assert_eq!(read(&alice, space, &doc).await, whole);
    assert_eq!(alice.read(&space, |r| r.wanted()).await.unwrap(), []);
    drop(alice);
    let alice = at.open().await;
    carry_new(&carol, &alice, space, &gone).await;
    assert_eq!(read(&alice, space, &doc).await, whole);
    assert_eq!(alice.read(&space, |r| r.wanted()).await.unwrap(), []);
}

/// Where Bob, removed, never writes again, the wait ends once a checkpoint
/// with the snapshot in its past takes effect: Alice proposes one alone and
/// forgets. Bob's proposal then arrives, made without the snapshot, and
/// takes no effect: Alice voted for her own. The document stays whole.
#[tokio::test]
async fn forgetting_resumes_once_a_checkpoint_with_the_snapshot_takes_effect() {
    let Away {
        clock,
        alice,
        at,
        bob,
        carol,
        space,
        doc,
        gone,
        first,
    } = away(Since::Removed).await;
    assert_eq!(alice.forget_before_checkpoint(space).await.unwrap(), 0);
    // She collected Carol's units after the first checkpoint too, and asks
    // for them before she proposes (roster.md, 3.15.7, "Proposing").
    assert!(alice.propose_checkpoint(space).await.is_err());
    carry_new(&carol, &alice, space, &gone).await;
    alice.propose_checkpoint(space).await.unwrap();
    let _ = alice.acknowledge_checkpoint(space).await;
    let second = chain(&alice, space).await;
    assert_ne!(second, first);
    durable(&alice, space).await;
    assert!(alice.forget_before_checkpoint(space).await.unwrap() > 0);
    bob.propose_checkpoint(space).await.unwrap();
    for _ in 0..3 {
        carry_new(&bob, &alice, space, &gone).await;
        let _ = alice.acknowledge_checkpoint(space).await;
        carry(&alice, &bob, space).await;
    }
    assert_eq!(chain(&alice, space).await, second);
    carry(&alice, &carol, space).await;
    carry_new(&carol, &alice, space, &gone).await;
    clock.advance(DAY);
    assert_eq!(read(&carol, space, &doc).await, "0 b a d");
    assert_eq!(read(&alice, space, &doc).await, "0 b a d");
    assert_eq!(alice.read(&space, |r| r.wanted()).await.unwrap(), []);
    drop(alice);
    let alice = at.open().await;
    carry_new(&carol, &alice, space, &gone).await;
    assert_eq!(read(&alice, space, &doc).await, "0 b a d");
    assert_eq!(alice.read(&space, |r| r.wanted()).await.unwrap(), []);
}

/// Alice stops after the commit that keeps her checkpoint, before the
/// settle that writes the verdict she reached. She opens again and syncs
/// with Bob: that first settle writes it. Bob compacts the document, and
/// Alice collects units of the checkpoint's past under his snapshot and
/// opens again: she reads her checkpoint back as she judged it, as Bob
/// does, with no sync since.
#[tokio::test]
async fn an_own_checkpoint_kept_before_its_settle_is_written_at_the_next_settle() {
    for allow in [1, 2] {
        let clock = clock();
        let store = Arc::new(Stopping {
            inner: MemoryStore::new(),
            left: Mutex::new(None),
        });
        let slot: Arc<dyn DeviceBoundSlot> = Arc::new(MemorySlot::new());
        let platform = Platform::new(store.clone() as Arc<dyn Store>, slot)
            .with_clock(clock.clone() as Arc<dyn Clock>);
        let (alice, sealed) =
            Engine::create(platform.clone(), &[1; 32], AdapterRegistry::with_builtins())
                .await
                .unwrap();
        let open = async || {
            let engine = Engine::open(
                platform.clone(),
                &sealed,
                &[1; 32],
                AdapterRegistry::with_builtins(),
            )
            .await
            .unwrap();
            engine.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
            engine
        };
        alice.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
        let (bob, _) = Stored::create(2, &clock).await;
        let space = alice.create_space().await.unwrap();
        grant(&alice, space, &bob).await;
        let doc = alice.new_document().unwrap();
        append(&alice, space, &doc, "0").await;
        both(&alice, &bob, space).await;
        append(&bob, space, &doc, " b").await;
        both(&alice, &bob, space).await;
        append(&alice, space, &doc, " a").await;
        both(&alice, &bob, space).await;
        *store.left.lock().unwrap() = Some(allow);
        let _ = alice.propose_checkpoint(space).await;
        *store.left.lock().unwrap() = None;
        drop(alice);

        let alice = open().await;
        both(&alice, &bob, space).await;
        bob.compact(space, doc.stream()).await.unwrap();
        append(&bob, space, &doc, " z").await;
        both(&alice, &bob, space).await;
        durable(&alice, space).await;
        clock.advance(8 * DAY);
        assert!(!alice.collect(space).await.unwrap().is_empty());
        let judged = chain(&alice, space).await;
        assert_eq!(
            judged,
            chain(&bob, space).await,
            "stopped after {allow} commits"
        );
        drop(alice);

        let alice = open().await;
        assert_eq!(
            chain(&alice, space).await,
            judged,
            "stopped after {allow} commits"
        );
    }
}

/// Alice compacts the document and collects its cover, then collects
/// under Bob's later snapshot, which his vote for her checkpoint makes
/// late, and nobody serves what that snapshot stood for. Once the vote
/// arrives she reads the document from her own earlier snapshot, as she
/// does after opening again, and not blank.
#[tokio::test]
async fn a_stream_falls_back_live_to_an_earlier_snapshot_still_valid() {
    let clock = clock();
    let (alice, at) = Stored::create(1, &clock).await;
    let (bob, _) = Stored::create(2, &clock).await;
    let space = alice.create_space().await.unwrap();
    alice
        .grant_device_at(
            space,
            bob.public_keys().clone(),
            Level::Administer,
            Some(200),
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    let doc = alice.new_document().unwrap();
    append(&alice, space, &doc, "0").await;
    both(&alice, &bob, space).await;
    bob.enrol(&space).await.unwrap();
    both(&alice, &bob, space).await;
    append(&alice, space, &doc, " r").await;
    append(&alice, space, &doc, " s").await;
    alice.compact(space, doc.stream()).await.unwrap();
    append(&alice, space, &doc, " t").await;
    both(&alice, &bob, space).await;
    durable(&alice, space).await;
    clock.advance(8 * DAY);
    let mut gone = alice.collect(space).await.unwrap();
    assert!(!gone.is_empty());
    append(&bob, space, &doc, " b").await;
    both(&alice, &bob, space).await;
    append(&alice, space, &doc, " a").await;
    both(&alice, &bob, space).await;
    alice.propose_checkpoint(space).await.unwrap();
    bob.compact(space, doc.stream()).await.unwrap();
    append(&bob, space, &doc, " d").await;
    carry(&bob, &alice, space).await;
    durable(&alice, space).await;
    clock.advance(8 * DAY);
    gone.extend(alice.collect(space).await.unwrap());
    drop(alice);

    let alice = at.open().await;
    carry(&alice, &bob, space).await;
    bob.acknowledge_checkpoint(space).await.unwrap();
    let fresh: Vec<Vec<u8>> = bob
        .events(&space)
        .await
        .into_iter()
        .filter(|signed| !gone.contains(&frasil_events::decode(signed).unwrap().id()))
        .collect();
    alice.ingest(space, fresh).await.unwrap();
    assert_eq!(chain(&alice, space).await, chain(&bob, space).await);
    let live = read(&alice, space, &doc).await;
    drop(alice);
    let alice = at.open().await;
    let opened = read(&alice, space, &doc).await;
    assert!(opened.starts_with("0 r s"), "{opened:?}");
    assert_eq!(live, opened);
}

/// Nothing new is left to exchange, so no event reaches Alice in the
/// session: she still asks Bob, who holds the units, for what she
/// collected, and reads the document as he does.
#[tokio::test]
async fn units_fetched_again_are_asked_for_in_a_session_that_brings_no_event() {
    let Scene {
        alice,
        bob,
        space,
        doc,
        gone,
        ..
    } = late_live().await;
    // Each side holds all the other has, but what Alice collected.
    for _ in 0..2 {
        for (from, to, kept) in [(&alice, &bob, &[][..]), (&bob, &alice, &gone[..])] {
            let fresh: Vec<Vec<u8>> = from
                .events(&space)
                .await
                .into_iter()
                .filter(|signed| !kept.contains(&frasil_events::decode(signed).unwrap().id()))
                .collect();
            to.ingest(space, fresh).await.unwrap();
            objects(from, to, space).await;
        }
    }
    assert_ne!(
        read(&alice, space, &doc).await,
        read(&bob, space, &doc).await
    );
    let asked = session_asks(&alice, &bob, space).await;
    assert!(gone.iter().all(|id| asked.contains(id)), "{asked:?}");
    assert_eq!(
        read(&alice, space, &doc).await,
        read(&bob, space, &doc).await
    );
    assert!(alice.read(&space, |r| r.wanted()).await.unwrap().is_empty());
}

/// A snapshot unit made while the checkpoint it follows waits for a vote
/// holds an edit that checkpoint makes late once it takes effect, and the
/// unit itself stays valid. A device that holds the late edit does not use
/// that snapshot's state, and collects nothing by it (units.md, 3.6
/// "Using"): after the vote, and after it opens again, it reads the
/// document as the others do, and what it writes next reaches them.
#[tokio::test]
async fn a_snapshot_whose_state_holds_an_edit_made_late_is_not_collected_by() {
    let clock = clock();
    let (alice, at) = Stored::create(1, &clock).await;
    let (bob, _) = Stored::create(2, &clock).await;
    let (keeper, _) = Stored::create(4, &clock).await;
    let space = alice.create_space().await.unwrap();
    alice
        .grant_device_at(
            space,
            bob.public_keys().clone(),
            Level::Administer,
            Some(200),
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    grant(&alice, space, &keeper).await;
    let doc = alice.new_document().unwrap();
    append(&alice, space, &doc, "0").await;
    for other in [&bob, &keeper] {
        both(&alice, other, space).await;
    }
    bob.enrol(&space).await.unwrap();
    both(&bob, &alice, space).await;
    // Bob writes alongside Alice's proposal, and compacts while her
    // checkpoint waits for his vote: his snapshot holds his edit.
    append(&bob, space, &doc, " late").await;
    alice.propose_checkpoint(space).await.unwrap();
    carry(&alice, &bob, space).await;
    bob.compact(space, doc.stream()).await.unwrap();
    carry(&bob, &alice, space).await;
    carry(&bob, &keeper, space).await;
    carry(&alice, &keeper, space).await;
    durable(&alice, space).await;
    clock.advance(8 * DAY);
    let gone = alice.collect(space).await.unwrap();
    drop(alice);
    let alice = at.open().await;
    // Bob votes: the checkpoint takes effect, and his edit is late.
    bob.acknowledge_checkpoint(space).await.unwrap();
    carry_new(&bob, &alice, space, &gone).await;
    carry(&bob, &keeper, space).await;
    for device in [&alice, &bob, &keeper] {
        assert!(
            device
                .checkpoint_status(&space)
                .await
                .unwrap()
                .in_effect
                .is_some()
        );
        assert_eq!(read(device, space, &doc).await, "0");
    }
    drop(alice);
    let alice = at.open().await;
    assert_eq!(read(&alice, space, &doc).await, "0");
    append(&alice, space, &doc, " after").await;
    carry(&alice, &keeper, space).await;
    carry(&alice, &bob, space).await;
    for device in [&alice, &bob, &keeper] {
        assert_eq!(read(device, space, &doc).await, "0 after");
    }
}

/// A unit a snapshot's state includes, refused once the cover is collected:
/// Bob removes Carol without her last edit, which Alice's snapshot holds.
/// Alice collected the cover and opened again. Her snapshot's state no
/// longer stands for the cover (units.md, 3.6 "Using"; 3.7 Collecting, "A
/// snapshot that turns void"): she fetches the units again and reads the
/// document as Bob does, without the refused edit, and still so after she
/// opens again.
#[tokio::test]
async fn a_unit_refused_inside_a_collected_cover_is_read_from_the_units_again() {
    let clock = clock();
    let (alice, at) = Stored::create(1, &clock).await;
    let (bob, _) = Stored::create(2, &clock).await;
    let (carol, _) = Stored::create(3, &clock).await;
    let (dave, _) = Stored::create(4, &clock).await;
    let space = alice.create_space().await.unwrap();
    alice
        .grant_device_at(
            space,
            bob.public_keys().clone(),
            Level::Administer,
            Some(200),
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    grant(&alice, space, &carol).await;
    let doc = alice.new_document().unwrap();
    append(&alice, space, &doc, "0").await;
    for other in [&bob, &carol] {
        carry(&alice, other, space).await;
        carry(other, &alice, space).await;
    }
    bob.enrol(&space).await.unwrap();
    carry(&bob, &alice, space).await;
    append(&bob, space, &doc, " b").await;
    carry(&bob, &alice, space).await;
    carry(&alice, &bob, space).await;
    carry(&alice, &carol, space).await;
    // Carol's edit reaches Alice alone, who names it in a grant, so she
    // keeps it when she collects, and writes after it.
    append(&carol, space, &doc, " c").await;
    carry(&carol, &alice, space).await;
    grant(&alice, space, &dave).await;
    append(&alice, space, &doc, " a").await;
    alice.compact(space, doc.stream()).await.unwrap();
    // Bob removes Carol before he holds her edit, then receives the rest:
    // what Alice wrote over that edit waits on it.
    bob.remove(space, MemberRef::device(carol.device_id()))
        .await
        .unwrap();
    carry(&alice, &bob, space).await;
    assert_eq!(read(&bob, space, &doc).await, "0 b");
    durable(&alice, space).await;
    clock.advance(8 * DAY);
    let gone = alice.collect(space).await.unwrap();
    assert!(!gone.is_empty());
    drop(alice);
    let alice = at.open().await;
    assert_eq!(read(&alice, space, &doc).await, "0 b c a");
    // The removal arrives: Carol's edit is refused inside the snapshot.
    carry_new(&bob, &alice, space, &gone).await;
    assert_eq!(read(&alice, space, &doc).await, "0 b");
    assert!(alice.read(&space, |r| r.wanted()).await.unwrap().is_empty());
    drop(alice);
    let alice = at.open().await;
    assert_eq!(read(&alice, space, &doc).await, "0 b");
    assert!(alice.read(&space, |r| r.wanted()).await.unwrap().is_empty());
}

/// Carol is restored from a backup and signs a sequence number again,
/// below her tip in the checkpoint's record, over a unit Alice collected.
/// Alice fetches that unit back, and with it what she collected above it,
/// once. The second branch is late for good: it is no unit of the
/// checkpoint's past that she lacks the way to (units.md, 3.7 Collecting,
/// "A checkpoint's past"). She keeps both units of that sequence number
/// when she collects again, and after she opens again she asks Bob for
/// nothing.
#[tokio::test]
async fn a_second_branch_of_a_writers_chain_is_not_fetched_for_at_each_opening() {
    let clock = clock();
    let (alice, at) = Stored::create(1, &clock).await;
    let (bob, _) = Stored::create(2, &clock).await;
    let store = Arc::new(MemoryStore::new());
    let slot: Arc<dyn DeviceBoundSlot> = Arc::new(MemorySlot::new());
    let registry = AdapterRegistry::with_builtins();
    let (carol, sealed) = Engine::create(
        Platform::new(store.clone(), slot.clone()).with_clock(clock.clone() as Arc<dyn Clock>),
        &[3; 32],
        registry.clone(),
    )
    .await
    .unwrap();
    carol.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    let space = alice.create_space().await.unwrap();
    alice
        .grant_device_at(
            space,
            bob.public_keys().clone(),
            Level::Administer,
            Some(200),
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    grant(&alice, space, &carol).await;
    let doc = alice.new_document().unwrap();
    append(&alice, space, &doc, "0").await;
    both(&alice, &bob, space).await;
    both(&alice, &carol, space).await;
    bob.enrol(&space).await.unwrap();
    both(&alice, &bob, space).await;
    append(&carol, space, &doc, " c1").await;
    both(&alice, &carol, space).await;
    both(&alice, &bob, space).await;
    // The backup: Carol's store as it is now.
    let saved = store.scan(&[]).await.unwrap();
    append(&carol, space, &doc, " c2").await;
    append(&carol, space, &doc, " c3").await;
    both(&alice, &carol, space).await;
    both(&alice, &bob, space).await;
    for word in [" a", " b", " c", " d"] {
        append(&alice, space, &doc, word).await;
    }
    alice.compact(space, doc.stream()).await.unwrap();
    alice.propose_checkpoint(space).await.unwrap();
    both(&alice, &bob, space).await;
    bob.acknowledge_checkpoint(space).await.unwrap();
    both(&alice, &bob, space).await;
    durable(&alice, space).await;
    clock.advance(8 * DAY);
    assert!(!alice.collect(space).await.unwrap().is_empty());
    drop(alice);
    let alice = at.open().await;
    let whole = read(&alice, space, &doc).await;

    // Carol comes back from the backup and signs a sequence number again.
    let before: Vec<EventId> = carol
        .events(&space)
        .await
        .iter()
        .map(|signed| frasil_events::decode(signed).unwrap().id())
        .collect();
    drop(carol);
    let restored = Arc::new(MemoryStore::new());
    assert!(
        restored
            .commit(&Commit::new(saved, Vec::new()))
            .await
            .unwrap()
    );
    let carol = Engine::open(
        Platform::new(restored, slot).with_clock(clock.clone() as Arc<dyn Clock>),
        &sealed,
        &[3; 32],
        registry,
    )
    .await
    .unwrap();
    carol.synced(&space).await.unwrap();
    append(&carol, space, &doc, " x").await;
    let fresh: Vec<Vec<u8>> = carol
        .events(&space)
        .await
        .into_iter()
        .filter(|signed| !before.contains(&frasil_events::decode(signed).unwrap().id()))
        .collect();
    assert_eq!(fresh.len(), 1);
    alice.ingest(space, fresh.clone()).await.unwrap();
    bob.ingest(space, fresh).await.unwrap();

    // The unit it forks from comes back, and what was collected above it.
    assert!(!session_asks(&alice, &bob, space).await.is_empty());
    assert!(session_asks(&alice, &bob, space).await.is_empty());
    durable(&alice, space).await;
    clock.advance(8 * DAY);
    assert!(!alice.collect(space).await.unwrap().is_empty());
    drop(alice);
    let alice = at.open().await;
    assert_eq!(read(&alice, space, &doc).await, whole);
    assert_eq!(session_asks(&alice, &bob, space).await, Vec::new());
    assert!(alice.read(&space, |r| r.wanted()).await.unwrap().is_empty());
}

/// As above, with the second branch after the checkpoint: Carol writes in
/// a third document, then a unit `e` in the document Alice compacts, then
/// a unit in a second document Alice also compacts; Dave reads `e` and
/// writes above it offline. Alice's checkpoint holds all of Carol's units,
/// and she collects under both snapshots. Carol comes back from a backup
/// taken before `e`, takes in the checkpoint and signs `e`'s sequence
/// number again after it. Dave's edit reaches Alice, who fetches `e` alone
/// from him: the path from the checkpoint's record down to it runs through
/// the unit she collected under the second snapshot, so she judges it
/// late. Carol's other event at that number follows the checkpoint and so
/// is not the branch the checkpoint's past holds (events.md, "Chains and
/// evidence of a fork"): Alice fetches what she collected above `e` and
/// reads the document as Bob does, after she opens again too.
#[tokio::test]
async fn a_unit_of_the_past_is_fetched_with_what_was_collected_above_it_whatever_its_writer_signed_after_the_checkpoint()
 {
    let clock = clock();
    let (alice, at) = Stored::create(1, &clock).await;
    let (bob, _) = Stored::create(2, &clock).await;
    let (dave, _) = Stored::create(4, &clock).await;
    let store = Arc::new(MemoryStore::new());
    let slot: Arc<dyn DeviceBoundSlot> = Arc::new(MemorySlot::new());
    let registry = AdapterRegistry::with_builtins();
    let (carol, sealed) = Engine::create(
        Platform::new(store.clone(), slot.clone()).with_clock(clock.clone() as Arc<dyn Clock>),
        &[3; 32],
        registry.clone(),
    )
    .await
    .unwrap();
    carol.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    let decoded = |signed: Vec<Vec<u8>>| -> Vec<frasil_events::Event> {
        signed
            .iter()
            .map(|s| frasil_events::decode(s).unwrap())
            .collect()
    };
    let space = alice.create_space().await.unwrap();
    alice
        .grant_device_at(
            space,
            bob.public_keys().clone(),
            Level::Administer,
            Some(200),
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    grant(&alice, space, &carol).await;
    grant(&alice, space, &dave).await;
    let (doc, second, third) = (
        alice.new_document().unwrap(),
        alice.new_document().unwrap(),
        alice.new_document().unwrap(),
    );
    append(&alice, space, &doc, "0").await;
    both(&alice, &bob, space).await;
    both(&alice, &carol, space).await;
    both(&alice, &dave, space).await;
    bob.enrol(&space).await.unwrap();
    both(&alice, &bob, space).await;
    append(&carol, space, &third, "y").await;
    both(&alice, &carol, space).await;
    both(&alice, &bob, space).await;
    // The backup: Carol's store as it is now.
    let saved = store.scan(&[]).await.unwrap();
    let before_e: Vec<EventId> = decoded(carol.events(&space).await)
        .iter()
        .map(frasil_events::Event::id)
        .collect();
    append(&carol, space, &doc, " c2").await;
    let e = decoded(carol.events(&space).await)
        .into_iter()
        .find(|event| !before_e.contains(&event.id()))
        .unwrap();
    carry(&carol, &dave, space).await;
    append(&dave, space, &doc, " d").await;
    append(&carol, space, &second, "z").await;
    both(&alice, &carol, space).await;
    both(&alice, &bob, space).await;
    for word in [" a", " b", " c", " d"] {
        append(&alice, space, &doc, word).await;
    }
    alice.compact(space, doc.stream()).await.unwrap();
    append(&alice, space, &second, " w").await;
    alice.compact(space, second.stream()).await.unwrap();
    alice.propose_checkpoint(space).await.unwrap();
    both(&alice, &bob, space).await;
    bob.acknowledge_checkpoint(space).await.unwrap();
    both(&alice, &bob, space).await;
    durable(&alice, space).await;
    clock.advance(8 * DAY);
    assert!(!alice.collect(space).await.unwrap().is_empty());
    drop(alice);
    let alice = at.open().await;
    let whole = read(&alice, space, &doc).await;
    assert_eq!(whole, "0 c2 a b c d");
    let held = async |device: &Engine, id: EventId| {
        decoded(device.events(&space).await)
            .iter()
            .any(|event| event.id() == id)
    };
    let status = async |device: &Engine, id: EventId| {
        device
            .read(&space, |r| r.status(&id).copied())
            .await
            .unwrap()
    };
    assert!(!held(&alice, e.id()).await);

    // Carol comes back from the backup, takes in the checkpoint and signs
    // `e`'s sequence number again.
    let before: Vec<EventId> = decoded(carol.events(&space).await)
        .iter()
        .map(frasil_events::Event::id)
        .collect();
    drop(carol);
    let restored = Arc::new(MemoryStore::new());
    assert!(
        restored
            .commit(&Commit::new(saved, Vec::new()))
            .await
            .unwrap()
    );
    let carol = Engine::open(
        Platform::new(restored, slot).with_clock(clock.clone() as Arc<dyn Clock>),
        &sealed,
        &[3; 32],
        registry,
    )
    .await
    .unwrap();
    carol.synced(&space).await.unwrap();
    carry(&bob, &carol, space).await;
    append(&carol, space, &third, " x").await;
    let fresh: Vec<Vec<u8>> = carol
        .events(&space)
        .await
        .into_iter()
        .filter(|signed| !before.contains(&frasil_events::decode(signed).unwrap().id()))
        .collect();
    let again = decoded(fresh.clone())
        .into_iter()
        .find(|event| event.author() == e.author())
        .unwrap();
    assert_eq!(again.seq(), e.seq());
    alice.ingest(space, fresh.clone()).await.unwrap();
    bob.ingest(space, fresh).await.unwrap();
    assert!(session_asks(&alice, &bob, space).await.is_empty());
    assert!(held(&alice, again.id()).await);
    assert!(!held(&alice, e.id()).await);

    // Dave's edit reaches Alice, and `e` with it alone.
    session_asks(&alice, &dave, space).await;
    assert!(
        matches!(status(&alice, e.id()).await, Some(Status::Void { .. })),
        "{:?}",
        status(&alice, e.id()).await
    );
    assert!(!alice.read(&space, |r| r.wanted()).await.unwrap().is_empty());
    assert!(!session_asks(&alice, &bob, space).await.is_empty());
    assert!(
        matches!(status(&alice, e.id()).await, Some(Status::Valid(_))),
        "{:?}",
        status(&alice, e.id()).await
    );
    assert_eq!(read(&alice, space, &doc).await, whole);
    assert_eq!(read(&bob, space, &doc).await, whole);
    drop(alice);
    let alice = at.open().await;
    assert_eq!(session_asks(&alice, &bob, space).await, Vec::new());
    assert_eq!(read(&alice, space, &doc).await, whole);
    assert!(alice.read(&space, |r| r.wanted()).await.unwrap().is_empty());
}

/// As above, then a forget: once Bob's vote makes his edit late, Alice
/// forgets the checkpoint's past. The edit is no unit of that past: the
/// checkpoint's record does not place it, so it is late, not forgotten,
/// and Bob's snapshot still stands for nothing at Alice (units.md, 3.6
/// "Using"). She reads the document as Bob does, after she opens again
/// too, and what she writes next reaches the others.
#[tokio::test]
async fn a_snapshot_whose_state_holds_an_edit_made_late_is_not_collected_by_after_a_forget() {
    let clock = clock();
    let (alice, at) = Stored::create(1, &clock).await;
    let (bob, _) = Stored::create(2, &clock).await;
    let (keeper, _) = Stored::create(4, &clock).await;
    let space = alice.create_space().await.unwrap();
    alice
        .grant_device_at(
            space,
            bob.public_keys().clone(),
            Level::Administer,
            Some(200),
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap();
    grant(&alice, space, &keeper).await;
    let doc = alice.new_document().unwrap();
    append(&alice, space, &doc, "0").await;
    for other in [&bob, &keeper] {
        both(&alice, other, space).await;
    }
    bob.enrol(&space).await.unwrap();
    both(&bob, &alice, space).await;
    // Bob writes alongside Alice's proposal, and compacts while her
    // checkpoint waits for his vote: his snapshot holds his edit.
    append(&bob, space, &doc, " late").await;
    alice.propose_checkpoint(space).await.unwrap();
    carry(&alice, &bob, space).await;
    bob.compact(space, doc.stream()).await.unwrap();
    carry(&bob, &alice, space).await;
    carry(&bob, &keeper, space).await;
    carry(&alice, &keeper, space).await;
    durable(&alice, space).await;
    clock.advance(8 * DAY);
    let gone = alice.collect(space).await.unwrap();
    drop(alice);
    let alice = at.open().await;
    // Bob votes: the checkpoint takes effect, and his edit is late.
    bob.acknowledge_checkpoint(space).await.unwrap();
    carry_new(&bob, &alice, space, &gone).await;
    carry(&bob, &keeper, space).await;
    for device in [&alice, &bob, &keeper] {
        assert!(
            device
                .checkpoint_status(&space)
                .await
                .unwrap()
                .in_effect
                .is_some()
        );
        assert_eq!(read(device, space, &doc).await, "0");
    }
    durable(&alice, space).await;
    assert!(alice.forget_before_checkpoint(space).await.unwrap() > 0);
    assert_eq!(read(&alice, space, &doc).await, "0");
    drop(alice);
    let alice = at.open().await;
    assert_eq!(read(&alice, space, &doc).await, "0");
    append(&alice, space, &doc, " after").await;
    carry(&alice, &keeper, space).await;
    carry(&alice, &bob, space).await;
    for device in [&alice, &bob, &keeper] {
        assert_eq!(read(device, space, &doc).await, "0 after");
    }
}
