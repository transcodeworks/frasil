//! Forgetting finds what the log orders before the checkpoint in effect in
//! one walk of the log (roster.md, 3.15.6 Forgetting). Over generated
//! histories, two readers that take the same events at the same times
//! forget the same: Kim from the one walk, Lee asking the log of each event
//! on its own ([`super::ordered_before_one_by_one`]). Compared after every
//! forgetting: what each dropped, the events it holds, as stubs and as
//! witnesses, the heights it keeps of what it dropped, the envelopes it
//! keeps, every verdict and what each document reads.
//!
//! Names: Alice and Bob administer the space, so that a checkpoint takes
//! effect once both vote and one can stay pending; Erin writes; Kim and Lee
//! read.

use super::{ASKED_ONE_BY_ONE, FORGETS_ASKING_EACH_EVENT};
use crate::advanced::{Acknowledger, AdapterRegistry, Engine, ManualClock, Platform};
use crate::checkpoints::CheckpointPolicy;
use frasil_events::EventId;
use frasil_space::{HistoryMode, Level, Via};
use frasil_units::stream::Opening;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::sync::Arc;

const DAY: u64 = 86_400;

/// SplitMix64, so that a generated history is the same on every run.
struct Seeded(u64);

impl Seeded {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A number below `n`.
    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n).unwrap()).unwrap()
    }

    /// True `percent` times in a hundred.
    fn percent(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }
}

async fn device(platform: Platform, seed: u8) -> Engine {
    stored(platform, seed).await.0
}

/// A device, and what opens it again from its store.
async fn stored(platform: Platform, seed: u8) -> (Engine, Stored) {
    let (device, sealed) = Engine::create(
        platform.clone(),
        &[seed; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .expect("a device");
    device.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    let stored = Stored {
        platform,
        sealed: sealed.to_vec(),
        seed,
    };
    (device, stored)
}

/// A device's store and sealed keys.
struct Stored {
    platform: Platform,
    sealed: Vec<u8>,
    seed: u8,
}

impl Stored {
    async fn open(&self) -> Engine {
        let device = Engine::open(
            self.platform.clone(),
            &self.sealed,
            &[self.seed; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .expect("opened again");
        device.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
        device
    }
}

/// The events `device` dropped, those it keeps the envelope of included:
/// what it never asks for again (roster.md, 3.15.6, "What a replica
/// forgot").
async fn forgot(device: &Engine, space: EventId) -> BTreeSet<EventId> {
    device
        .read(&space, |r| {
            r.log()
                .map(|log| {
                    log.dropped_ids()
                        .chain(log.kept_envelopes().map(frasil_events::Event::id))
                        .collect()
                })
                .unwrap_or_default()
        })
        .await
        .unwrap_or_default()
}

/// A peer holds everything `device` signed.
async fn durable(device: &Engine, space: EventId) {
    let pending = device.outbox(&space).await;
    device
        .acknowledge(space, Acknowledger::Peer([1; 32]), &pending)
        .await
        .expect("acknowledged");
}

/// `to` takes the events of `space` that `from` holds, but those it forgot
/// and those in `withheld`, and the objects it lacks.
async fn carry(from: &Engine, to: &Engine, space: EventId, withheld: &BTreeSet<EventId>) {
    to.follow(space).await;
    let left_out: BTreeSet<EventId> = forgot(to, space).await.union(withheld).copied().collect();
    let events = from
        .events(&space)
        .await
        .into_iter()
        .filter(|signed| {
            frasil_events::decode(signed).is_ok_and(|event| !left_out.contains(&event.id()))
        })
        .collect();
    let _ = to.ingest(space, events).await;
    for locator in to.missing_objects(&space).await {
        if let Some(object) = from.stored_object(&space, &locator).await {
            let _ = to.receive_object(space, &locator, &object).await;
        }
    }
}

async fn write(device: &Engine, space: EventId, doc: &Opening, words: &str) {
    let _ = device
        .edit_document(space, doc, |d| {
            let body = d.get_text("body");
            body.insert(body.len_unicode(), words).unwrap();
        })
        .await;
}

/// What a reader holds of the space: the events of its log, in canonical
/// order with their verdicts, those pending, its stubs with their heights,
/// its witnesses, what it dropped with the heights it keeps, the envelopes
/// it keeps, the `dropped` records it would write, the checkpoint in
/// effect, and each document's text.
async fn held(device: &Engine, space: EventId, docs: &[Opening]) -> String {
    let mut out = device
        .read(&space, |r| {
            let mut out = String::new();
            let Some(log) = r.log() else {
                return out;
            };
            for id in log.canonical() {
                writeln!(out, "event {id:?} {:?} {:?}", log.height(id), r.status(&id)).unwrap();
            }
            let mut pending: Vec<EventId> = log.pending().map(frasil_events::Event::id).collect();
            pending.sort_unstable();
            writeln!(out, "pending {pending:?}").unwrap();
            let mut stubs: Vec<_> = log
                .stubs()
                .map(|stub| (stub.id, stub.height, stub.kind))
                .collect();
            stubs.sort_unstable();
            writeln!(out, "stubs {stubs:?}").unwrap();
            let mut witnesses: Vec<EventId> =
                log.witnesses().map(frasil_events::Event::id).collect();
            witnesses.sort_unstable();
            writeln!(out, "witnesses {witnesses:?}").unwrap();
            let mut dropped: Vec<_> = log
                .dropped_ids()
                .map(|id| (id, log.dropped_height(id)))
                .collect();
            dropped.sort_unstable();
            writeln!(out, "dropped {dropped:?}").unwrap();
            let mut envelopes: Vec<EventId> =
                log.kept_envelopes().map(frasil_events::Event::id).collect();
            envelopes.sort_unstable();
            writeln!(out, "envelopes {envelopes:?}").unwrap();
            writeln!(out, "origins {:?}", r.checkpoints.dropped_origins).unwrap();
            writeln!(out, "in effect {:?}", r.checkpoint_facts().last()).unwrap();
            out
        })
        .await
        .unwrap_or_default();
    for doc in docs {
        let text = device
            .document(&space, &doc.stream())
            .await
            .map(|d| d.get_text("body").to_string())
            .unwrap_or_default();
        writeln!(out, "text {text:?}").unwrap();
    }
    out
}

/// Whether the log holds two events neither of which is before the other.
fn concurrent(log: &frasil_events::log::Log) -> bool {
    let units: Vec<EventId> = log
        .canonical()
        .into_iter()
        .filter(|id| {
            log.event(*id)
                .is_some_and(|e| e.kind() == frasil_events::kind::UNIT)
        })
        .collect();
    units.iter().enumerate().any(|(i, &x)| {
        units[i + 1..]
            .iter()
            .any(|&y| !log.precedes(x, y) && !log.precedes(y, x))
    })
}

/// How often the generated histories reached each case, so that they are
/// seen to cover them.
#[derive(Debug, Default)]
struct Seen {
    forgettings: usize,
    dropped: usize,
    asked_one_by_one: u64,
    forked: usize,
    pending_checkpoint: usize,
    withheld: usize,
    earlier_dropped: usize,
    stubs: usize,
    witnesses: usize,
}

struct Scene {
    clock: Arc<ManualClock>,
    writers: [Engine; 3],
    readers: [Engine; 2],
    /// Whether the readers are partial replicas.
    #[cfg(feature = "partial-replicas")]
    partial: bool,
    /// What opens each reader again.
    stores: [Stored; 2],
    space: EventId,
    /// The documents: the readers read the first two, and once partial
    /// never open a third, which only writers write in.
    docs: Vec<Opening>,
    /// The checkpoints proposed, in order.
    proposed: Vec<EventId>,
}

impl Scene {
    async fn new(round: u8) -> Self {
        let clock = Arc::new(ManualClock::new(1_000, Some(1_800_000_000)));
        let platform = || Platform::memory().with_clock(clock.clone());
        let seed = round.wrapping_mul(8);
        let [alice, bob, erin] = [
            device(platform(), seed).await,
            device(platform(), seed + 1).await,
            device(platform(), seed + 2).await,
        ];
        let ((kim, kims), (lee, lees)) = (
            stored(platform(), seed + 3).await,
            stored(platform(), seed + 4).await,
        );
        let space = alice.create_space().await.unwrap();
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
        alice
            .grant_device(
                space,
                erin.public_keys().clone(),
                Level::Write,
                HistoryMode::WithHistory,
                Via::Code,
            )
            .await
            .unwrap();
        for reader in [&kim, &lee] {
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
        }
        let docs = vec![alice.new_document().unwrap(), alice.new_document().unwrap()];
        let scene = Self {
            clock,
            writers: [alice, bob, erin],
            readers: [kim, lee],
            #[cfg(feature = "partial-replicas")]
            partial: false,
            stores: [kims, lees],
            space,
            docs,
            proposed: Vec::new(),
        };
        scene.exchange().await;
        scene.writers[1].enrol(&space).await.unwrap();
        scene.exchange().await;
        scene.deliver(0, &BTreeSet::new()).await;
        scene
    }

    /// Both readers become partial replicas, which hold the first two
    /// documents: the units of any other reach them as witnesses.
    #[cfg(feature = "partial-replicas")]
    async fn hold_streams_only(&self) {
        for reader in &self.readers {
            reader.hold_streams_only();
            reader
                .hold_stream(self.space, self.docs[0].stream())
                .await
                .unwrap();
            reader
                .hold_stream(self.space, self.docs[1].stream())
                .await
                .unwrap();
        }
    }

    /// Both readers open again from their stores: what they collected they
    /// then hold as stubs.
    async fn reopen_readers(&mut self) {
        let [kim, lee] = &self.stores;
        self.readers = [kim.open().await, lee.open().await];
        #[cfg(feature = "partial-replicas")]
        if self.partial {
            self.hold_streams_only().await;
        }
    }

    /// The writers take each other's events.
    async fn exchange(&self) {
        for _ in 0..2 {
            for from in &self.writers {
                for to in &self.writers {
                    if !std::ptr::eq(from, to) {
                        carry(from, to, self.space, &BTreeSet::new()).await;
                    }
                }
            }
        }
    }

    /// Both readers take the events `from` holds, but `withheld`.
    async fn deliver(&self, from: usize, withheld: &BTreeSet<EventId>) {
        for reader in &self.readers {
            carry(&self.writers[from], reader, self.space, withheld).await;
        }
    }

    /// Alice or Bob proposes a checkpoint; it takes effect once both vote,
    /// when `votes`.
    async fn checkpoint(&mut self, by: usize, votes: bool) {
        self.exchange().await;
        for writer in &self.writers {
            durable(writer, self.space).await;
        }
        if let Ok(id) = self.writers[by].propose_checkpoint(self.space).await {
            self.proposed.push(id);
        }
        if votes {
            for _ in 0..3 {
                self.exchange().await;
                for admin in &self.writers[..2] {
                    let _ = admin.acknowledge_checkpoint(self.space).await;
                }
            }
            self.exchange().await;
        }
    }

    /// Both readers forget; Lee asks the log of each event.
    async fn forget(&self, seen: &mut Seen) {
        let space = self.space;
        let [kim, lee] = &self.readers;
        for reader in &self.readers {
            durable(reader, space).await;
        }
        let before = held(kim, space, &self.docs[..2]).await;
        assert_eq!(
            before,
            held(lee, space, &self.docs[..2]).await,
            "before forgetting"
        );
        let (earlier, stubs, witnesses, forked, pending) = kim
            .read(&space, |r| {
                let log = r.log().unwrap();
                (
                    log.dropped_ids().count(),
                    log.stubs().count(),
                    log.witnesses().count(),
                    concurrent(log),
                    self.proposed.iter().any(|c| {
                        log.event(*c).is_some() && r.checkpoint_facts().last() != Some(*c)
                    }),
                )
            })
            .await
            .unwrap();
        let asked = ASKED_ONE_BY_ONE.get();
        let by_walk = kim.forget_before_checkpoint(space).await.unwrap();
        assert_eq!(ASKED_ONE_BY_ONE.get(), asked, "Kim forgets from one walk");
        FORGETS_ASKING_EACH_EVENT.set(true);
        let one_by_one = lee.forget_before_checkpoint(space).await;
        FORGETS_ASKING_EACH_EVENT.set(false);
        let one_by_one = one_by_one.unwrap();
        assert_eq!(by_walk, one_by_one, "how many events each dropped");
        assert_eq!(
            held(kim, space, &self.docs[..2]).await,
            held(lee, space, &self.docs[..2]).await,
            "after forgetting"
        );
        seen.forgettings += 1;
        seen.asked_one_by_one += ASKED_ONE_BY_ONE.get() - asked;
        if by_walk > 0 {
            seen.dropped += 1;
            seen.earlier_dropped += usize::from(earlier > 0);
            seen.stubs += usize::from(stubs > 0);
            seen.witnesses += usize::from(witnesses > 0);
            seen.forked += usize::from(forked);
            seen.pending_checkpoint += usize::from(pending);
        }
    }
}

/// Over generated histories, a reader that forgets from one walk of the log
/// drops, keeps and places what a reader that asks the log of each event
/// does: with writers that fork, several checkpoints, one of them pending
/// while an earlier one is in effect, a checkpoint the readers are handed
/// only after units that cut it, snapshot units and the stubs of what they
/// collect, a past forgotten before, and readers that are partial
/// replicas.
#[tokio::test]
async fn forgetting_from_one_walk_drops_what_asking_each_event_drops() {
    let mut rng = Seeded(0xf0e7_0e57_5eed_0002);
    let mut seen = Seen::default();
    for round in 0..8u8 {
        let mut scene = Scene::new(round).await;
        let mut words = 0;
        for phase in 0..3 {
            for _ in 0..8 + rng.below(8) {
                match rng.below(100) {
                    // A writer writes without taking the others' events
                    // first: the writers' chains fork from each other.
                    0..55 => {
                        let (by, doc) = (rng.below(3), rng.below(scene.docs.len()));
                        words += 1;
                        let words = format!("{words} ");
                        write(&scene.writers[by], scene.space, &scene.docs[doc], &words).await;
                    }
                    55..80 => {
                        let (from, to) = (rng.below(3), rng.below(3));
                        if from != to {
                            let (from, to) = (&scene.writers[from], &scene.writers[to]);
                            carry(from, to, scene.space, &BTreeSet::new()).await;
                        }
                    }
                    80..90 => scene.deliver(rng.below(3), &BTreeSet::new()).await,
                    _ => scene.forget(&mut seen).await,
                }
            }
            if phase == 0 || rng.percent(50) {
                // A snapshot unit, whose cover the readers collect: opened
                // again, they hold those units as stubs.
                let (by, doc) = (rng.below(3), rng.below(2));
                scene.exchange().await;
                let _ = scene.writers[by]
                    .compact(scene.space, scene.docs[doc].stream())
                    .await;
                words += 1;
                let words = format!("{words} ");
                write(&scene.writers[by], scene.space, &scene.docs[doc], &words).await;
                scene.exchange().await;
                scene.deliver(by, &BTreeSet::new()).await;
                for reader in &scene.readers {
                    durable(reader, scene.space).await;
                }
                scene.clock.advance(8 * DAY);
                for _ in 0..2 {
                    for reader in &scene.readers {
                        let _ = reader.collect(scene.space).await;
                    }
                }
                scene.reopen_readers().await;
            }
            let votes = phase == 0 || rng.percent(75);
            scene.checkpoint(rng.below(2), votes).await;
            if votes && rng.percent(40) {
                // One more, left pending while the one before is in effect.
                scene.checkpoint(rng.below(2), false).await;
            }
            // The newest checkpoint is withheld, now and then, while the
            // units that cut it are handed over.
            let withheld = match scene.proposed.last() {
                Some(c) if rng.percent(35) => {
                    seen.withheld += 1;
                    BTreeSet::from([*c])
                }
                _ => BTreeSet::new(),
            };
            words += 1;
            let words = format!("{words} ");
            let doc = rng.below(2);
            write(&scene.writers[2], scene.space, &scene.docs[doc], &words).await;
            scene.exchange().await;
            scene.deliver(rng.below(3), &withheld).await;
            scene.forget(&mut seen).await;
            // Every other round, the readers, which judged the first
            // checkpoint on its whole past, become partial replicas: they
            // hold the two documents they read and witness a third.
            #[cfg(feature = "partial-replicas")]
            if phase == 0 && round % 2 == 1 {
                scene.partial = true;
                scene.hold_streams_only().await;
                scene.docs.push(scene.writers[0].new_document().unwrap());
            }
        }
        scene.exchange().await;
        scene.checkpoint(0, true).await;
        scene.deliver(0, &BTreeSet::new()).await;
        scene.forget(&mut seen).await;
    }
    assert!(seen.dropped >= 8, "{seen:?}");
    assert!(seen.asked_one_by_one > 0, "{seen:?}");
    for (case, count) in [
        ("forks", seen.forked),
        ("a checkpoint pending", seen.pending_checkpoint),
        ("a checkpoint withheld", seen.withheld),
        ("a past forgotten before", seen.earlier_dropped),
        ("stubs", seen.stubs),
    ] {
        assert!(count > 0, "no forgetting with {case}: {seen:?}");
    }
    if cfg!(feature = "partial-replicas") {
        assert!(seen.witnesses > 0, "{seen:?}");
    }
}
