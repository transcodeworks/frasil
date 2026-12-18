//! A partial replica keeps what it placed (units.md, 3.15 Partial
//! replicas, "Keeping what it placed"): opening a stream, forgetting the
//! past before a checkpoint, and being read back from the store never let
//! the device sign as though a removal it placed on a witness had not
//! happened. The store keeps the witnesses such events rest on. Where a
//! store does not, as one written before it kept them, the device still
//! writes in its documents, and hands out no keys and changes no roster,
//! but to remove itself, until the removal is placed again.
#![cfg(all(feature = "adapter-loro", feature = "partial-replicas"))]

use frasil::CheckpointPolicy;
use frasil::Error;
use frasil::advanced::outbox::Acknowledger;
use frasil::advanced::{AdapterRegistry, Engine, Platform};
use frasil_events::{EventId, kind};
use frasil_space::{HistoryMode, Level, MemberRef, Via};
use frasil_units::stream::Opening;

async fn device_on(platform: Platform, key: u8) -> (Engine, Vec<u8>) {
    let (engine, sealed) = Engine::create(platform, &[key; 32], AdapterRegistry::with_builtins())
        .await
        .expect("a device");
    // Nothing is forgotten but where a test asks.
    engine.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    (engine, sealed.to_vec())
}

async fn device(key: u8) -> Engine {
    device_on(Platform::memory(), key).await.0
}

/// Opens `key`'s device again from its store, holding streams only.
async fn reopen(platform: &Platform, sealed: &[u8], key: u8) -> Engine {
    let engine = Engine::open(
        platform.clone().holding_streams_only(),
        sealed,
        &[key; 32],
        AdapterRegistry::with_builtins(),
    )
    .await
    .expect("the device opens again");
    engine.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
    engine
}

async fn write(device: &Engine, space: EventId, doc: &Opening, line: &str) -> EventId {
    write_result(device, space, doc, line).await.unwrap()
}

async fn write_result(
    device: &Engine,
    space: EventId,
    doc: &Opening,
    line: &str,
) -> frasil::Result<EventId> {
    device
        .edit_document(space, doc, |d| {
            d.get_text("body").insert(0, line).unwrap();
        })
        .await
}

async fn text(device: &Engine, space: &EventId, doc: &Opening) -> Option<String> {
    device
        .document(space, &doc.stream())
        .await
        .ok()
        .map(|d| d.get_text("body").to_string())
}

async fn grant(by: &Engine, to: &Engine, space: EventId, level: Level) -> EventId {
    if level == Level::Administer {
        by.grant_device_at(
            space,
            to.public_keys().clone(),
            level,
            Some(10),
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap()
    } else {
        by.grant_device(
            space,
            to.public_keys().clone(),
            level,
            HistoryMode::WithHistory,
            Via::Code,
        )
        .await
        .unwrap()
    }
}

/// Hands `to` every event `from` holds, and the objects it lacks.
async fn carry(from: &Engine, to: &Engine, space: EventId) {
    to.follow(space).await;
    to.ingest(space, from.events(&space).await).await.unwrap();
    for locator in to.missing_objects(&space).await {
        if let Some(stored) = from.stored_object(&space, &locator).await {
            to.receive_object(space, &locator, &stored).await.unwrap();
        }
    }
}

/// Hands `to` what `from` holds but the events `to` dropped, as a peer that
/// serves by heads does.
async fn carry_new(from: &Engine, to: &Engine, space: EventId) {
    let dropped: Vec<EventId> = to
        .read(&space, |r| r.log().unwrap().dropped_ids().collect())
        .await
        .unwrap();
    let new: Vec<Vec<u8>> = from
        .events(&space)
        .await
        .into_iter()
        .filter(|signed| !dropped.contains(&frasil_events::decode(signed).unwrap().id()))
        .collect();
    to.ingest(space, new).await.unwrap();
}

/// What the device signed is durable at a peer, so that forgetting may
/// drop the past.
async fn durable(device: &Engine, space: EventId) {
    let pending = device.outbox(&space).await;
    device
        .acknowledge(space, Acknowledger::Peer([1; 32]), &pending)
        .await
        .unwrap();
}

pub(crate) struct Removal {
    pub alice: Engine,
    pub bob: Engine,
    pub carol: Engine,
    pub space: EventId,
    pub other: Opening,
    pub removal: EventId,
    /// The unit of `other` the removal cites, which Carol witnesses.
    pub witness: EventId,
    /// The units of `other` Carol was not handed, oldest first.
    pub withheld: Vec<EventId>,
}

/// A partial administrator, Carol, after Alice wrote three units of a
/// document Carol never opened and then removed Bob: Carol holds the
/// removal, and the last unit only as the witness it cites, without the
/// two before it.
pub(crate) async fn partial_after_a_removal() -> Removal {
    let carol = device(3).await;
    carol.hold_streams_only();
    removal_seen_by(carol, 3, true).await
}

/// As [`partial_after_a_removal`], at a partial `carol`, who holds every
/// unit of the document as a witness when `withhold` is false. Alice
/// writes nothing before Carol's grant, so that Carol's own level rests on
/// no unit.
async fn removal_seen_by(carol: Engine, units: usize, withhold: bool) -> Removal {
    let alice = device(1).await;
    let bob = device(2).await;
    let space = alice.create_space().await.unwrap();
    grant(&alice, &bob, space, Level::Write).await;
    grant(&alice, &carol, space, Level::Administer).await;
    for other in [&bob, &carol] {
        carry(&alice, other, space).await;
    }
    let other = alice.new_document().unwrap();
    let mut written = Vec::new();
    for line in ["1", "2", "3"].into_iter().take(units) {
        written.push(write(&alice, space, &other, line).await);
    }
    let removal = alice
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    let withheld = if withhold {
        written[..units - 1].to_vec()
    } else {
        Vec::new()
    };
    let carried: Vec<Vec<u8>> = alice
        .events(&space)
        .await
        .into_iter()
        .filter(|signed| !withheld.contains(&frasil_events::decode(signed).unwrap().id()))
        .collect();
    carol.ingest(space, carried).await.unwrap();
    Removal {
        alice,
        bob,
        carol,
        space,
        other,
        removal,
        witness: *written.last().unwrap(),
        withheld,
    }
}

impl Removal {
    /// Whether Carol holds the removal placed, and Bob's level in her view.
    pub async fn carol_sees(&self) -> (bool, Option<Level>) {
        self.carol
            .read(&self.space, |r| {
                (
                    r.log().unwrap().contains(self.removal),
                    r.level_of(&self.bob.device_id()),
                )
            })
            .await
            .unwrap()
    }

    /// What Bob, removed, makes of `event` once Carol's events reach him:
    /// whether he holds its secrets; and whether, at Alice, it follows the
    /// removal.
    pub async fn reaches_bob(&self, event: EventId) -> (bool, bool) {
        let carols = self.carol.events(&self.space).await;
        self.bob.ingest(self.space, carols.clone()).await.unwrap();
        self.alice.ingest(self.space, carols).await.unwrap();
        let held = self
            .bob
            .read(&self.space, |r| r.secrets_held(&event))
            .await
            .unwrap();
        let follows = self
            .alice
            .read(&self.space, |r| {
                r.log().unwrap().precedes(self.removal, event)
            })
            .await
            .unwrap();
        (held, follows)
    }

    /// Carol admits a device "from now on", makes an invite link "from now
    /// on" and heals: each follows the removal, and Bob holds the keys of
    /// none.
    pub async fn signs_after_the_removal(&self, key: u8) {
        let dave = device(key).await;
        let mut signed = vec![(
            "admission",
            self.carol
                .grant_device(
                    self.space,
                    dave.public_keys().clone(),
                    Level::Write,
                    HistoryMode::FromNowOn,
                    Via::Code,
                )
                .await
                .unwrap(),
        )];
        #[cfg(feature = "ext-invite-links")]
        signed.push((
            "link",
            self.carol
                .make_invite(
                    self.space,
                    Level::Write,
                    HistoryMode::FromNowOn,
                    frasil::Claimant::Device,
                    3600,
                    Vec::new(),
                )
                .await
                .unwrap()
                .entry,
        ));
        signed.push(("rotation", self.carol.heal(self.space).await.unwrap()));
        for (what, id) in signed {
            assert_eq!(
                self.reaches_bob(id).await,
                (false, true),
                "the {what} gives Bob its keys, or does not follow the removal"
            );
        }
    }

    /// Once Carol holds every event Alice does and the other way round,
    /// Carol's roster, with each member's seniority, and her space events,
    /// with their heights and so the frame's heads, are Alice's.
    pub async fn agrees_with_alice(&self) {
        self.agrees(true).await;
    }

    /// As [`Self::agrees_with_alice`], with the members and their levels
    /// in place of the roster when `roster` is false.
    pub async fn agrees(&self, roster: bool) {
        carry(&self.alice, &self.carol, self.space).await;
        carry(&self.carol, &self.alice, self.space).await;
        let frame = |r: &frasil::advanced::Replica| {
            let log = r.log().unwrap();
            let events: Vec<(Option<u64>, EventId)> = log
                .canonical()
                .into_iter()
                .filter(|id| log.event(*id).is_some_and(|e| e.kind() == kind::SPACE))
                .map(|id| (log.height(id), id))
                .collect();
            (r.roster().clone(), r.devices(), events)
        };
        let carols = self.carol.read(&self.space, frame).await.unwrap();
        let alices = self.alice.read(&self.space, frame).await.unwrap();
        if roster {
            assert_eq!(carols.0, alices.0, "the rosters differ");
        }
        assert_eq!(carols.1, alices.1, "the members differ");
        assert_eq!(
            carols.2, alices.2,
            "the space events or their heights differ"
        );
    }
}

/// Carol, reopened from a store that does not keep her witnesses, while
/// the removal waits for the witness it cites: she writes in her documents
/// and reads, and signs nothing that changes the roster or hands out keys.
async fn hands_out_no_keys_while_the_removal_waits(seen: &Removal, mine: &Opening) {
    waits_for_the_removal(seen, Some(mine)).await;
}

/// As [`hands_out_no_keys_while_the_removal_waits`]; with `mine` `None`,
/// no edit is tried.
async fn waits_for_the_removal(seen: &Removal, mine: Option<&Opening>) {
    let space = seen.space;
    assert!(
        seen.carol
            .read(&space, |r| r.secrets_held(&seen.removal))
            .await
            .unwrap(),
        "Carol does not hold the key of the removal she placed"
    );
    assert!(!seen.carol.may_sign(&space).await);
    let before = space_events(&seen.carol, space).await;
    assert_eq!(
        seen.carol
            .remove(space, MemberRef::device(seen.bob.device_id()))
            .await
            .map(|_| ()),
        Err(Error::SyncBeforeWriting),
        "a removal, whose rotation would reach Bob"
    );
    let dave = device(30).await;
    assert_eq!(
        seen.carol
            .grant_device(
                space,
                dave.public_keys().clone(),
                Level::Write,
                HistoryMode::FromNowOn,
                Via::Code,
            )
            .await
            .map(|_| ()),
        Err(Error::SyncBeforeWriting),
        "an admission"
    );
    #[cfg(feature = "ext-invite-links")]
    assert_eq!(
        seen.carol
            .make_invite(
                space,
                Level::Write,
                HistoryMode::FromNowOn,
                frasil::Claimant::Device,
                3600,
                Vec::new(),
            )
            .await
            .map(|_| ()),
        Err(Error::SyncBeforeWriting),
        "an invite link"
    );
    assert_eq!(
        seen.carol.heal(space).await.map(|_| ()),
        Err(Error::SyncBeforeWriting),
        "a rotation"
    );
    // Her own document takes an edit. Her last edit came after the
    // removal, so it waits with it, and so does this one, until the
    // removal is placed again.
    if let Some(mine) = mine {
        seen.carol
            .edit_document(space, mine, |d| {
                d.get_text("body").insert(0, "w").unwrap();
            })
            .await
            .expect("an edit while the removal waits");
    }
    // The device's own upkeep signs no space event, and does not fail.
    seen.carol.maintain(space).await.unwrap();
    assert!(!seen.carol.may_sign(&space).await);
    assert_eq!(space_events(&seen.carol, space).await, before);
    // It reads, and asks for the witness.
    assert!(
        seen.carol
            .read(&space, |r| r.level_of(&seen.carol.device_id()))
            .await
            .unwrap()
            .is_some()
    );
    let wanted = seen
        .carol
        .read(&space, frasil::advanced::Replica::wanted)
        .await
        .unwrap();
    assert!(wanted.contains(&seen.witness), "the witness is not fetched");
}

/// The space events `device` holds, placed or waiting.
async fn space_events(device: &Engine, space: EventId) -> usize {
    device
        .events(&space)
        .await
        .iter()
        .filter(|signed| frasil_events::decode(signed).unwrap().kind() == kind::SPACE)
        .count()
}

#[tokio::test]
async fn opening_a_document_keeps_a_removal_placed_on_its_witness() {
    let seen = partial_after_a_removal().await;
    assert_eq!(seen.carol_sees().await, (true, None));

    // The application opens the document: its last unit cannot be placed
    // before the two that came before it.
    seen.carol
        .hold_stream(seen.space, seen.other.stream())
        .await
        .unwrap();
    assert_eq!(
        seen.carol_sees().await,
        (true, None),
        "opening the document took the removal back"
    );
    assert!(seen.carol.may_sign(&seen.space).await);
    let wanted = seen
        .carol
        .read(&seen.space, frasil::advanced::Replica::wanted)
        .await
        .unwrap();
    assert!(
        wanted.contains(&seen.withheld[1]),
        "the unit before is not fetched"
    );

    // What Carol signs now follows the removal, and Bob holds none of the
    // keys it draws.
    seen.signs_after_the_removal(4).await;

    // The two units arrive: the document loads whole.
    seen.carol
        .ingest(seen.space, seen.alice.events(&seen.space).await)
        .await
        .unwrap();
    assert_eq!(
        text(&seen.carol, &seen.space, &seen.other).await.as_deref(),
        Some("321")
    );
    assert_eq!(seen.carol_sees().await, (true, None));
    seen.agrees_with_alice().await;
}

#[tokio::test]
async fn opening_several_documents_at_once_keeps_a_removal() {
    let seen = partial_after_a_removal().await;
    let space = seen.space;
    let mut documents = Vec::new();
    for _ in 0..3 {
        let document = seen.alice.new_document().unwrap();
        write(&seen.alice, space, &document, "a").await;
        write(&seen.alice, space, &document, "b").await;
        seen.alice.heal(space).await.unwrap();
        documents.push(document);
    }
    // Carol is handed the frame and the units it cites, and none before.
    let all = seen.alice.events(&space).await;
    let decoded: Vec<_> = all
        .iter()
        .map(|signed| frasil_events::decode(signed).unwrap())
        .collect();
    let cited: std::collections::BTreeSet<EventId> = decoded
        .iter()
        .filter(|e| e.kind() != kind::UNIT)
        .flat_map(|e| e.parents().to_vec())
        .collect();
    let frame: Vec<Vec<u8>> = all
        .iter()
        .zip(&decoded)
        .filter(|(_, e)| e.kind() != kind::UNIT || cited.contains(&e.id()))
        .map(|(signed, _)| signed.clone())
        .collect();
    seen.carol.ingest(space, frame).await.unwrap();
    assert_eq!(seen.carol_sees().await, (true, None));

    let (a, b, c) = tokio::join!(
        seen.carol.hold_stream(space, documents[2].stream()),
        seen.carol.hold_stream(space, documents[0].stream()),
        seen.carol.hold_stream(space, seen.other.stream()),
    );
    a.unwrap();
    b.unwrap();
    c.unwrap();
    assert_eq!(
        seen.carol_sees().await,
        (true, None),
        "opening the documents took the removal back"
    );
    seen.signs_after_the_removal(5).await;

    // The rest arrives one event at a time, newest first.
    for signed in all.iter().rev() {
        seen.carol
            .ingest(space, vec![signed.clone()])
            .await
            .unwrap();
        assert_eq!(seen.carol_sees().await, (true, None));
    }
    assert_eq!(
        text(&seen.carol, &space, &documents[2]).await.as_deref(),
        Some("ba")
    );
    seen.agrees_with_alice().await;
}

impl Removal {
    /// Carol's device opened again from its store, holding streams only.
    async fn reopened(self, platform: &Platform, sealed: &[u8]) -> Removal {
        let Removal {
            alice,
            bob,
            carol,
            space,
            other,
            removal,
            witness,
            withheld,
        } = self;
        drop(carol);
        Removal {
            alice,
            bob,
            carol: reopen(platform, sealed, 3).await,
            space,
            other,
            removal,
            witness,
            withheld,
        }
    }

    /// Carol's device opened again from its store as a full device; with
    /// `later`, made to hold streams only once it is open, as a device
    /// whose engine was opened before its options applied.
    async fn reopened_full(self, platform: &Platform, sealed: &[u8], later: bool) -> Removal {
        let Removal {
            alice,
            bob,
            carol,
            space,
            other,
            removal,
            witness,
            withheld,
        } = self;
        drop(carol);
        let carol = Engine::open(
            platform.clone(),
            sealed,
            &[3; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .expect("the device opens again");
        carol.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
        if later {
            carol.hold_streams_only();
        }
        Removal {
            alice,
            bob,
            carol,
            space,
            other,
            removal,
            witness,
            withheld,
        }
    }

    /// A document of Carol's own, with one line in it, which Alice holds.
    async fn carols_document(&self) -> Opening {
        let mine = self.carol.new_document().unwrap();
        write(&self.carol, self.space, &mine, "c").await;
        carry(&self.carol, &self.alice, self.space).await;
        mine
    }

    /// Carol's edits in her own document reach Alice: the lines Alice
    /// reads there, sorted. An edit made while an earlier one of Carol's
    /// waited is concurrent with it in the document.
    async fn alice_reads(&self, mine: &Opening) -> Option<String> {
        carry(&self.carol, &self.alice, self.space).await;
        text(&self.alice, &self.space, mine).await.map(|text| {
            let mut lines: Vec<char> = text.chars().collect();
            lines.sort_unstable();
            lines.into_iter().collect()
        })
    }
}

/// A partial `carol` whose store does not keep her witnesses, as a store
/// written before it kept them.
async fn without_witnesses_at_rest(platform: &Platform) -> (Engine, Vec<u8>) {
    let (carol, sealed) = device_on(platform.clone(), 3).await;
    carol.keep_witnesses_in_memory(true);
    (carol, sealed)
}

#[tokio::test]
async fn a_reopened_partial_device_keeps_the_removal_placed() {
    let platform = Platform::memory().holding_streams_only();
    let (carol, sealed) = device_on(platform.clone(), 3).await;
    let seen = removal_seen_by(carol, 1, false).await;
    let mine = seen.carols_document().await;
    assert_eq!(seen.carol_sees().await, (true, None));

    // Read back with no peer: the witness is kept at rest, so the removal
    // stays placed and the device signs as it did.
    let seen = seen.reopened(&platform, &sealed).await;
    assert_eq!(seen.carol_sees().await, (true, None));
    assert!(seen.carol.may_sign(&seen.space).await);
    write(&seen.carol, seen.space, &mine, "e").await;
    seen.signs_after_the_removal(6).await;
    assert_eq!(seen.alice_reads(&mine).await.as_deref(), Some("ce"));

    // Read back once more: the witness is still kept.
    let seen = seen.reopened(&platform, &sealed).await;
    assert_eq!(seen.carol_sees().await, (true, None));
    assert!(seen.carol.may_sign(&seen.space).await);
    seen.agrees_with_alice().await;
}

#[tokio::test]
async fn an_old_store_edits_and_hands_out_no_keys_until_the_removal_is_placed_again() {
    let platform = Platform::memory().holding_streams_only();
    let (carol, sealed) = without_witnesses_at_rest(&platform).await;
    let seen = removal_seen_by(carol, 1, false).await;
    let mine = seen.carols_document().await;
    assert_eq!(seen.carol_sees().await, (true, None));

    // The witness is held in memory only: read back, the removal waits
    // for it.
    let seen = seen.reopened(&platform, &sealed).await;
    seen.carol.keep_witnesses_in_memory(true);
    assert!(!seen.carol_sees().await.0);
    hands_out_no_keys_while_the_removal_waits(&seen, &mine).await;

    // A member hands the space over: the removal is placed again, the
    // device may sign, and the edit made meanwhile merges. Its edits never
    // waited, so nothing announces that it may write.
    let mut ready = seen.carol.write_ready();
    carry(&seen.alice, &seen.carol, seen.space).await;
    assert_eq!(seen.carol_sees().await, (true, None));
    assert!(seen.carol.may_sign(&seen.space).await);
    assert!(ready.try_recv().is_err());
    seen.signs_after_the_removal(6).await;
    assert_eq!(seen.alice_reads(&mine).await.as_deref(), Some("cw"));
    seen.agrees_with_alice().await;
}

#[tokio::test]
async fn an_old_store_waits_for_a_parent_that_never_comes() {
    let platform = Platform::memory().holding_streams_only();
    let (carol, sealed) = without_witnesses_at_rest(&platform).await;
    let seen = removal_seen_by(carol, 1, false).await;
    let mine = seen.carols_document().await;
    let seen = seen.reopened(&platform, &sealed).await;
    seen.carol.keep_witnesses_in_memory(true);
    // Nobody answers. Every attempt is refused the same way, the device
    // keeps asking for the witness, and edits still go through.
    for _ in 0..3 {
        hands_out_no_keys_while_the_removal_waits(&seen, &mine).await;
    }
    // The witness alone is enough.
    let witness = seen
        .alice
        .events(&seen.space)
        .await
        .into_iter()
        .filter(|signed| frasil_events::decode(signed).unwrap().id() == seen.witness)
        .collect();
    seen.carol.ingest(seen.space, witness).await.unwrap();
    assert_eq!(seen.carol_sees().await, (true, None));
    seen.signs_after_the_removal(7).await;
    assert_eq!(seen.alice_reads(&mine).await.as_deref(), Some("cwww"));
}

/// While the removal waits, Carol may still remove herself: that removal
/// draws no keys, so it can give none to Bob.
#[tokio::test]
async fn an_old_store_still_lets_an_administrator_remove_itself() {
    let platform = Platform::memory().holding_streams_only();
    let (carol, sealed) = without_witnesses_at_rest(&platform).await;
    let seen = removal_seen_by(carol, 1, false).await;
    let seen = seen.reopened(&platform, &sealed).await;
    seen.carol.keep_witnesses_in_memory(true);
    assert!(!seen.carol.may_sign(&seen.space).await);
    let gone = seen
        .carol
        .remove(seen.space, MemberRef::device(seen.carol.device_id()))
        .await
        .expect("a removal of itself while the removal waits");
    let (held, follows) = seen.reaches_bob(gone).await;
    assert!(!held, "Bob holds the keys of the self-removal");
    assert!(
        !follows,
        "the self-removal follows a removal Carol did not hold"
    );
    let at_alice = seen
        .alice
        .read(&seen.space, |r| {
            (
                r.log().unwrap().contains(gone),
                r.level_of(&seen.carol.device_id()),
            )
        })
        .await
        .unwrap();
    assert_eq!(
        at_alice,
        (true, None),
        "Alice does not take Carol's removal"
    );
}

/// Carol's partial device keeps at rest the witness Alice's removal of Bob
/// rests on, and its store is then opened by a full device, or by one made
/// partial only once it is open. Neither places the witness, so the removal
/// waits: Carol changes no member or key until a sync places it again, and
/// what she signs after it gives Bob nothing.
#[tokio::test]
async fn a_partial_store_opened_as_a_full_device_waits_until_the_next_sync() {
    for later in [false, true] {
        let platform = Platform::memory();
        let (carol, sealed) = device_on(platform.clone().holding_streams_only(), 3).await;
        let seen = removal_seen_by(carol, 1, false).await;
        let mine = seen.carols_document().await;
        assert_eq!(seen.carol_sees().await, (true, None));

        let seen = seen.reopened_full(&platform, &sealed, later).await;
        assert!(!seen.carol_sees().await.0, "later {later}");
        waits_for_the_removal(&seen, None).await;
        write(&seen.carol, seen.space, &mine, "e").await;

        carry(&seen.alice, &seen.carol, seen.space).await;
        assert_eq!(seen.carol_sees().await, (true, None));
        assert!(seen.carol.may_sign(&seen.space).await);
        seen.signs_after_the_removal(6).await;
        seen.agrees_with_alice().await;
    }
}

/// A full device that placed Alice's removal of Bob, and holds nothing
/// pending, is opened again with no peer: it administers at once, and
/// what it signs gives Bob nothing.
#[tokio::test]
async fn a_full_device_with_nothing_pending_administers_at_once_after_a_restart() {
    let platform = Platform::memory();
    let (carol, sealed) = device_on(platform.clone(), 3).await;
    let seen = removal_seen_by(carol, 3, false).await;
    assert_eq!(seen.carol_sees().await, (true, None));
    let space = seen.space;
    let pending = |carol: &Engine| {
        let carol = carol.clone();
        async move {
            carol
                .read(&space, |r| r.log().unwrap().pending_count())
                .await
                .unwrap()
        }
    };
    assert_eq!(pending(&seen.carol).await, 0);

    let seen = seen.reopened_full(&platform, &sealed, false).await;
    assert_eq!(pending(&seen.carol).await, 0);
    assert_eq!(seen.carol_sees().await, (true, None));
    assert!(seen.carol.may_sign(&seen.space).await);
    seen.signs_after_the_removal(6).await;
}

/// Alice administers alone, so her checkpoint is in effect at once, then
/// grants Carol `administer`; Carol, full until then, votes for it.
async fn checkpointed(carol: Engine) -> (Engine, Engine, Engine, EventId) {
    let alice = device(1).await;
    let bob = device(2).await;
    let space = alice.create_space().await.unwrap();
    grant(&alice, &bob, space, Level::Write).await;
    grant(&alice, &carol, space, Level::Administer).await;
    let note = alice.new_document().unwrap();
    write(&alice, space, &note, "before").await;
    alice.heal(space).await.unwrap();
    write(&alice, space, &note, "b").await;
    carry(&alice, &bob, space).await;
    carry(&alice, &carol, space).await;
    let checkpoint = alice.propose_checkpoint(space).await.unwrap();
    carry(&alice, &carol, space).await;
    carol.acknowledge_checkpoint(space).await.unwrap();
    carry(&carol, &alice, space).await;
    carry(&alice, &carol, space).await;
    let status = carol.checkpoint_status(&space).await.unwrap();
    assert_eq!(
        status.in_effect.map(|id| *id.as_bytes()),
        Some(checkpoint.0),
        "the checkpoint is in effect at Carol"
    );
    (alice, bob, carol, space)
}

/// After the checkpoint, Carol holds streams only; Alice writes in a
/// document Carol does not hold and removes Bob, citing that unit.
async fn removal_after_a_checkpoint(carol: Engine) -> Removal {
    let (alice, bob, carol, space) = checkpointed(carol).await;
    carol.hold_streams_only();
    let other = alice.new_document().unwrap();
    let witness = write(&alice, space, &other, "3").await;
    let removal = alice
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    carry(&alice, &carol, space).await;
    durable(&carol, space).await;
    Removal {
        alice,
        bob,
        carol,
        space,
        other,
        removal,
        witness,
        withheld: Vec::new(),
    }
}

#[tokio::test]
async fn forgetting_keeps_a_removal_placed_on_a_witness() {
    let seen = removal_after_a_checkpoint(device(3).await).await;
    assert_eq!(seen.carol_sees().await, (true, None));
    // The device's own upkeep forgets, as it does by default.
    seen.carol.set_checkpoint_policy(CheckpointPolicy::MANUAL);
    let work = seen.carol.maintain_checkpoints(seen.space).await.unwrap();
    assert!(work.forgotten > 0, "nothing was forgotten");
    assert_eq!(
        seen.carol_sees().await,
        (true, None),
        "forgetting took the removal back"
    );
    assert!(seen.carol.may_sign(&seen.space).await);
    seen.signs_after_the_removal(8).await;
    // Seniorities in the world after the checkpoint are left out: a
    // partial replica counts heights there without the units it only
    // witnesses.
    seen.agrees(false).await;
}

/// Carol forgets the past before the checkpoint and is read back from
/// her store: the removal stays placed where the witness is kept at rest,
/// and waits for it otherwise.
async fn forgetting_then_reopening(at_rest: bool) {
    let platform = Platform::memory();
    let (carol, sealed) = if at_rest {
        device_on(platform.clone(), 3).await
    } else {
        without_witnesses_at_rest(&platform).await
    };
    let seen = removal_after_a_checkpoint(carol).await;
    let mine = seen.carols_document().await;
    durable(&seen.carol, seen.space).await;
    assert!(
        seen.carol
            .forget_before_checkpoint(seen.space)
            .await
            .unwrap()
            > 0
    );
    assert_eq!(seen.carol_sees().await, (true, None));
    let seen = seen.reopened(&platform, &sealed).await;
    if at_rest {
        assert_eq!(seen.carol_sees().await, (true, None));
        assert!(seen.carol.may_sign(&seen.space).await);
    } else {
        seen.carol.keep_witnesses_in_memory(true);
        assert!(!seen.carol_sees().await.0);
        // Her last edit came after the removal and waits with it. With the
        // past before the checkpoint forgotten, an edit after it cannot
        // yet name the checkpoints it follows (events.md, 3.11 Cuts), so
        // it is refused until the removal is placed again.
        assert!(matches!(
            write_result(&seen.carol, seen.space, &mine, "x").await,
            Err(Error::NotAllowed(_))
        ));
        waits_for_the_removal(&seen, None).await;
        carry_new(&seen.alice, &seen.carol, seen.space).await;
        assert_eq!(seen.carol_sees().await, (true, None));
        assert!(seen.carol.may_sign(&seen.space).await);
    }
    write(&seen.carol, seen.space, &mine, "w").await;
    seen.signs_after_the_removal(9).await;
    assert_eq!(seen.alice_reads(&mine).await.as_deref(), Some("cw"));
    // Seniorities in the world after the checkpoint are left out: a
    // partial replica counts heights there without the units it only
    // witnesses.
    seen.agrees(false).await;
}

#[tokio::test]
async fn forgetting_then_reopening_keeps_the_removal_placed() {
    forgetting_then_reopening(true).await;
}

#[tokio::test]
async fn forgetting_then_reopening_an_old_store_signs_once_the_removal_is_placed_again() {
    forgetting_then_reopening(false).await;
}

/// The device forgets, becomes partial, and opens a document it witnessed
/// a unit of: it signs at once, a removal first, and still signs once a
/// peer answers `Missing` for what it no longer holds.
#[tokio::test]
async fn forgetting_then_opening_a_document_leaves_the_device_signing() {
    let (alice, bob, carol, space) = checkpointed(device(3).await).await;
    durable(&carol, space).await;
    assert!(carol.forget_before_checkpoint(space).await.unwrap() > 0);
    carol.hold_streams_only();
    let other = alice.new_document().unwrap();
    write(&alice, space, &other, "1").await;
    alice.heal(space).await.unwrap();
    carry_new(&alice, &carol, space).await;
    let placed: Vec<EventId> = carol
        .read(&space, |r| r.log().unwrap().canonical())
        .await
        .unwrap();

    carol.hold_stream(space, other.stream()).await.unwrap();
    let kept = carol
        .read(&space, |r| {
            placed.iter().all(|id| r.log().unwrap().contains(*id))
        })
        .await
        .unwrap();
    assert!(kept, "opening the document took events back");
    let removal = carol
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .expect("the removal is signed at once");

    // A peer that truncated answers `Missing` for whatever the device
    // asks of the past.
    let wanted = carol
        .read(&space, frasil::advanced::Replica::wanted)
        .await
        .unwrap();
    carol.take_truncated(space, &wanted).await.unwrap();
    assert!(carol.may_sign(&space).await);
    let seen = Removal {
        alice,
        bob,
        carol,
        space,
        other,
        removal,
        witness: removal,
        withheld: Vec::new(),
    };
    seen.signs_after_the_removal(10).await;
    seen.agrees_with_alice().await;
}

/// Carol, partial, edits her document; Alice then writes in a document
/// Carol does not hold and signs a space event that cites it, so that the
/// event rests on a unit Carol only witnesses. Read back with no peer,
/// Carol still edits, and the edit merges.
#[tokio::test]
async fn an_offline_restart_leaves_ordinary_editing() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Case {
        AGrant,
        ARotation,
        AGrantThenAnEdit,
        HerOwnGrant,
    }
    for case in [
        Case::AGrant,
        Case::ARotation,
        Case::AGrantThenAnEdit,
        Case::HerOwnGrant,
    ] {
        for level in [Level::Write, Level::Administer] {
            for at_rest in [true, false] {
                // A store without its witnesses cannot place her own
                // grant, so she has no level to write with until a sync.
                if case == Case::HerOwnGrant && !at_rest {
                    continue;
                }
                let what = format!("{case:?}, {level:?}, witnesses at rest {at_rest}");
                let alice = device(1).await;
                let dave = device(4).await;
                let platform = Platform::memory().holding_streams_only();
                let (carol, sealed) = if at_rest {
                    device_on(platform.clone(), 3).await
                } else {
                    without_witnesses_at_rest(&platform).await
                };
                let space = alice.create_space().await.unwrap();
                let other = alice.new_document().unwrap();
                if case == Case::HerOwnGrant {
                    write(&alice, space, &other, "1").await;
                }
                grant(&alice, &carol, space, level).await;
                carry(&alice, &carol, space).await;
                let mine = carol.new_document().unwrap();
                write(&carol, space, &mine, "A").await;
                if case != Case::HerOwnGrant {
                    write(&alice, space, &other, "1").await;
                    if case == Case::ARotation {
                        alice.heal(space).await.unwrap();
                    } else {
                        grant(&alice, &dave, space, Level::Write).await;
                    }
                    carry(&alice, &carol, space).await;
                }
                let mut expected = String::from("A");
                if case == Case::AGrantThenAnEdit {
                    write(&carol, space, &mine, "B").await;
                    expected.insert(0, 'B');
                }
                drop(carol);
                let carol = reopen(&platform, &sealed, 3).await;
                carol.keep_witnesses_in_memory(!at_rest);
                if at_rest {
                    assert_eq!(
                        text(&carol, &space, &mine).await.as_deref(),
                        Some(expected.as_str()),
                        "{what}: the document reads otherwise"
                    );
                    assert!(carol.may_sign(&space).await, "{what}: may not sign");
                }
                let edit = carol
                    .edit_document(space, &mine, |d| {
                        d.get_text("body").insert(0, "C").unwrap();
                    })
                    .await
                    .unwrap_or_else(|e| panic!("{what}: the edit is refused: {e:?}"));
                // From a store without its witnesses, an edit after one
                // that came after Alice's event waits with that event
                // until a sync.
                let placed = carol
                    .read(&space, |r| r.log().unwrap().contains(edit))
                    .await
                    .unwrap();
                assert!(
                    placed || (!at_rest && case == Case::AGrantThenAnEdit),
                    "{what}: the edit waits"
                );
                expected.insert(0, 'C');
                // What waited at Carol is placed once Alice's events reach
                // her, and reaches Alice after that.
                carry(&carol, &alice, space).await;
                carry(&alice, &carol, space).await;
                carry(&carol, &alice, space).await;
                // An edit made while an earlier one waited is concurrent
                // with it in the document: compare the lines.
                let sorted = |text: Option<String>| {
                    text.map(|text| {
                        let mut lines: Vec<char> = text.chars().collect();
                        lines.sort_unstable();
                        lines.into_iter().collect::<String>()
                    })
                };
                let mut lines: Vec<char> = expected.chars().collect();
                lines.sort_unstable();
                let expected: String = lines.into_iter().collect();
                assert_eq!(
                    sorted(text(&alice, &space, &mine).await),
                    Some(expected.clone()),
                    "{what}: Alice reads otherwise"
                );
                assert_eq!(
                    sorted(text(&carol, &space, &mine).await),
                    Some(expected),
                    "{what}: Carol reads otherwise after a sync"
                );
                assert!(carol.may_sign(&space).await, "{what}: may not sign");
            }
        }
    }
}

/// Alice removes Bob, citing a unit that Carol and Erin, both partial,
/// only witness, and is gone. Both are read back with no peer and keep
/// editing, alone and once they meet; neither gives Bob new keys.
#[tokio::test]
async fn two_partial_members_alone_keep_editing() {
    for at_rest in [true, false] {
        let alice = device(1).await;
        let bob = device(2).await;
        let platforms = [
            Platform::memory().holding_streams_only(),
            Platform::memory().holding_streams_only(),
        ];
        let mut partial = Vec::new();
        for (platform, key) in platforms.iter().zip([3, 6]) {
            let (engine, sealed) = device_on(platform.clone(), key).await;
            engine.keep_witnesses_in_memory(!at_rest);
            partial.push((engine, sealed, key));
        }
        let space = alice.create_space().await.unwrap();
        grant(&alice, &bob, space, Level::Write).await;
        for (engine, _, _) in &partial {
            grant(&alice, engine, space, Level::Administer).await;
        }
        for (engine, _, _) in &partial {
            carry(&alice, engine, space).await;
        }
        carry(&alice, &bob, space).await;
        let mut documents = Vec::new();
        for (engine, _, _) in &partial {
            let mine = engine.new_document().unwrap();
            write(engine, space, &mine, "a").await;
            documents.push(mine);
        }
        let other = alice.new_document().unwrap();
        let witness = write(&alice, space, &other, "1").await;
        let removal = alice
            .remove(space, MemberRef::device(bob.device_id()))
            .await
            .unwrap();
        let mut reopened = Vec::new();
        for ((engine, sealed, key), platform) in partial.into_iter().zip(&platforms) {
            carry(&alice, &engine, space).await;
            assert!(
                engine
                    .read(&space, |r| r.log().unwrap().witnessed(witness).is_some())
                    .await
                    .unwrap()
            );
            drop(engine);
            let engine = reopen(platform, &sealed, key).await;
            engine.keep_witnesses_in_memory(!at_rest);
            reopened.push(engine);
        }
        drop(alice);
        let placed = |engine: Engine| async move {
            engine
                .read(&space, |r| r.log().unwrap().contains(removal))
                .await
                .unwrap()
        };
        for (engine, mine) in reopened.iter().zip(&documents) {
            assert_eq!(placed(engine.clone()).await, at_rest);
            assert_eq!(engine.may_sign(&space).await, at_rest);
            write(engine, space, mine, "b").await;
        }
        // They meet.
        carry(&reopened[0], &reopened[1], space).await;
        carry(&reopened[1], &reopened[0], space).await;
        for (engine, mine) in reopened.iter().zip(&documents) {
            write(engine, space, mine, "c").await;
            assert_eq!(text(engine, &space, mine).await.as_deref(), Some("cba"));
            assert_eq!(engine.may_sign(&space).await, at_rest);
        }
        let dave = device(9).await;
        let admission = reopened[0]
            .grant_device(
                space,
                dave.public_keys().clone(),
                Level::Write,
                HistoryMode::FromNowOn,
                Via::Code,
            )
            .await;
        match admission {
            Ok(admission) => {
                assert!(at_rest);
                bob.ingest(space, reopened[0].events(&space).await)
                    .await
                    .unwrap();
                assert!(
                    !bob.read(&space, |r| r.secrets_held(&admission))
                        .await
                        .unwrap(),
                    "Bob holds the admission's keys"
                );
            }
            Err(e) => {
                assert!(!at_rest, "the admission is refused: {e:?}");
                assert_eq!(e, Error::SyncBeforeWriting);
            }
        }
    }
}

/// What Carol signs once read back gives Bob no keys: an admission is
/// refused while the removal is not placed, and Bob holds none of the keys
/// of one that is signed.
async fn admits_without_bob(carol: &Engine, bob: &Engine, space: EventId, key: u8) {
    let dave = device(key).await;
    let admission = carol
        .grant_device(
            space,
            dave.public_keys().clone(),
            Level::Write,
            HistoryMode::FromNowOn,
            Via::Code,
        )
        .await;
    if let Ok(admission) = admission {
        bob.ingest(space, carol.events(&space).await).await.unwrap();
        assert!(
            !bob.read(&space, |r| r.secrets_held(&admission))
                .await
                .unwrap(),
            "Bob holds the admission's keys"
        );
    }
}

/// Carol places Alice's removal of Bob on a witness whose own parents she
/// lacks, and Erin's concurrent removal of Zed then holds her view for
/// heights. Read back, the removal is still counted as placed.
#[tokio::test]
async fn a_restart_while_the_view_waits_for_heights_keeps_the_removal() {
    for at_rest in [true, false] {
        let alice = device(1).await;
        let bob = device(2).await;
        let erin = device(6).await;
        let zed = device(7).await;
        let platform = Platform::memory().holding_streams_only();
        let (carol, sealed) = device_on(platform.clone(), 3).await;
        carol.keep_witnesses_in_memory(!at_rest);
        let space = alice.create_space().await.unwrap();
        grant(&alice, &bob, space, Level::Write).await;
        grant(&alice, &zed, space, Level::Write).await;
        grant(&alice, &carol, space, Level::Administer).await;
        grant(&alice, &erin, space, Level::Administer).await;
        for other in [&bob, &erin, &carol] {
            carry(&alice, other, space).await;
        }
        let other = alice.new_document().unwrap();
        let mut units = Vec::new();
        for line in ["1", "2", "3"] {
            units.push(write(&alice, space, &other, line).await);
        }
        let removal = alice
            .remove(space, MemberRef::device(bob.device_id()))
            .await
            .unwrap();
        let carried: Vec<Vec<u8>> = alice
            .events(&space)
            .await
            .into_iter()
            .filter(|signed| !units[..2].contains(&frasil_events::decode(signed).unwrap().id()))
            .collect();
        carol.ingest(space, carried).await.unwrap();
        erin.remove(space, MemberRef::device(zed.device_id()))
            .await
            .unwrap();
        carry(&erin, &carol, space).await;
        drop(carol);
        let carol = reopen(&platform, &sealed, 3).await;
        carol.keep_witnesses_in_memory(!at_rest);
        admits_without_bob(&carol, &bob, space, 8).await;
        // Once it holds what Alice and Erin do, the removal is placed and
        // what it signs gives Bob nothing.
        carry(&alice, &carol, space).await;
        carry(&erin, &carol, space).await;
        assert!(
            carol
                .read(&space, |r| r.log().unwrap().contains(removal))
                .await
                .unwrap()
        );
        assert_eq!(
            carol
                .read(&space, |r| r.level_of(&bob.device_id()))
                .await
                .unwrap(),
            None
        );
        admits_without_bob(&carol, &bob, space, 9).await;
    }
}

/// More events of one author wait at load than a replica keeps waiting:
/// the removal is not among those dropped, and the device signs nothing
/// that hands out keys until it is placed, after the events it rests on
/// that were dropped are fetched again.
#[tokio::test]
async fn more_waiting_events_than_kept_at_load_keep_the_removal() {
    let alice = device(1).await;
    let bob = device(2).await;
    let zed = device(5).await;
    let platform = Platform::memory().holding_streams_only();
    let (carol, sealed) = without_witnesses_at_rest(&platform).await;
    let space = alice.create_space().await.unwrap();
    grant(&alice, &bob, space, Level::Write).await;
    grant(&alice, &carol, space, Level::Administer).await;
    carry(&alice, &bob, space).await;
    carry(&alice, &carol, space).await;
    let mine = carol.new_document().unwrap();
    write(&carol, space, &mine, "A").await;
    carry(&carol, &alice, space).await;
    let other = alice.new_document().unwrap();
    let witness = write(&alice, space, &other, "1").await;
    // Each of Alice's changes rests on this grant, and so on the witness.
    grant(&alice, &zed, space, Level::Read).await;
    let limit = frasil::advanced::replica::MAX_PENDING_PER_AUTHOR;
    // A long history: its refreshes are not each checked from scratch.
    frasil::advanced::Replica::pause_refresh_checks(true);
    for _ in 0..limit + 8 {
        write(&alice, space, &mine, "x").await;
    }
    let removal = alice
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    carry(&alice, &carol, space).await;
    frasil::advanced::Replica::pause_refresh_checks(false);
    assert!(
        carol
            .read(&space, |r| r.log().unwrap().contains(removal))
            .await
            .unwrap()
    );
    drop(carol);
    let carol = reopen(&platform, &sealed, 3).await;
    carol.keep_witnesses_in_memory(true);
    assert!(!carol.may_sign(&space).await);
    assert!(
        carol
            .read(&space, |r| r.event(removal).is_some())
            .await
            .unwrap(),
        "the removal was dropped"
    );
    admits_without_bob(&carol, &bob, space, 8).await;
    let witness = alice
        .events(&space)
        .await
        .into_iter()
        .filter(|signed| frasil_events::decode(signed).unwrap().id() == witness)
        .collect();
    // The witness alone places every waiting event but those after the
    // ones the limit dropped, the removal among them.
    carol.ingest(space, witness).await.unwrap();
    assert!(!carol.may_sign(&space).await);
    admits_without_bob(&carol, &bob, space, 9).await;
    carry(&alice, &carol, space).await;
    assert!(
        carol
            .read(&space, |r| r.log().unwrap().contains(removal))
            .await
            .unwrap()
    );
    assert!(carol.may_sign(&space).await);
    admits_without_bob(&carol, &bob, space, 10).await;
}

/// Alice, Bob and Zed, two administrators Alice and Erin, and Carol, a
/// partial administrator on `platform`, all holding the space; Carol has a
/// document of her own, which Alice and Bob hold.
struct Five {
    alice: Engine,
    bob: Engine,
    erin: Engine,
    zed: Engine,
    carol: Engine,
    sealed: Vec<u8>,
    platform: Platform,
    space: EventId,
    mine: Opening,
}

impl Five {
    async fn new(at_rest: bool) -> Five {
        let alice = device(1).await;
        let bob = device(2).await;
        let erin = device(6).await;
        let zed = device(7).await;
        let platform = Platform::memory().holding_streams_only();
        let (carol, sealed) = device_on(platform.clone(), 3).await;
        carol.keep_witnesses_in_memory(!at_rest);
        let space = alice.create_space().await.unwrap();
        grant(&alice, &bob, space, Level::Write).await;
        grant(&alice, &zed, space, Level::Write).await;
        grant(&alice, &carol, space, Level::Administer).await;
        grant(&alice, &erin, space, Level::Administer).await;
        for other in [&bob, &erin, &carol, &zed] {
            carry(&alice, other, space).await;
        }
        let mine = carol.new_document().unwrap();
        write(&carol, space, &mine, "a").await;
        for other in [&alice, &bob] {
            carry(&carol, other, space).await;
        }
        Five {
            alice,
            bob,
            erin,
            zed,
            carol,
            sealed,
            platform,
            space,
            mine,
        }
    }

    /// Carol's device opened again from its store.
    async fn reopen(&mut self, at_rest: bool) {
        let carol = reopen(&self.platform, &self.sealed, 3).await;
        carol.keep_witnesses_in_memory(!at_rest);
        self.carol = carol;
    }

    /// Alice writes `units` units of a document Carol does not hold and
    /// removes Bob, and Erin does the same and removes Zed, neither knowing
    /// of the other: the two removals and the last unit each cites.
    async fn two_removals(&self, units: usize) -> ([EventId; 2], [EventId; 2]) {
        let mut cited = Vec::new();
        let mut removals = Vec::new();
        for (by, removed) in [(&self.alice, &self.bob), (&self.erin, &self.zed)] {
            let other = by.new_document().unwrap();
            let mut last = None;
            for _ in 0..units {
                last = Some(write(by, self.space, &other, "1").await);
            }
            cited.push(last.unwrap());
            removals.push(
                by.remove(self.space, MemberRef::device(removed.device_id()))
                    .await
                    .unwrap(),
            );
        }
        ([removals[0], removals[1]], [cited[0], cited[1]])
    }

    /// Hands Carol exactly these events of Alice's and Erin's, in one batch.
    async fn hand(&self, ids: &[EventId]) {
        let mut all = self.alice.events(&self.space).await;
        all.extend(self.erin.events(&self.space).await);
        let mut batch: Vec<Vec<u8>> = all
            .into_iter()
            .filter(|signed| ids.contains(&frasil_events::decode(signed).unwrap().id()))
            .collect();
        batch.sort();
        batch.dedup();
        self.carol.ingest(self.space, batch).await.unwrap();
    }

    async fn placed(&self, id: EventId) -> bool {
        self.carol
            .read(&self.space, |r| r.log().unwrap().contains(id))
            .await
            .unwrap()
    }

    /// Carol's admission "from now on" is refused, as the device must sync
    /// first, and so is a rotation; or Bob, removed, holds none of its keys.
    async fn admits_without_bob(&self, key: u8) {
        admits_without_bob(&self.carol, &self.bob, self.space, key).await;
    }

    /// Carol may not change members or keys: an admission and a rotation
    /// are refused until she syncs, and her document still takes an edit.
    async fn must_sync(&self, key: u8) {
        assert!(!self.carol.may_sign(&self.space).await);
        let dave = device(key).await;
        assert_eq!(
            self.carol
                .grant_device(
                    self.space,
                    dave.public_keys().clone(),
                    Level::Write,
                    HistoryMode::FromNowOn,
                    Via::Code,
                )
                .await
                .map(|_| ()),
            Err(Error::SyncBeforeWriting),
            "an admission"
        );
        assert_eq!(
            self.carol.heal(self.space).await.map(|_| ()),
            Err(Error::SyncBeforeWriting),
            "a rotation"
        );
        write_result(&self.carol, self.space, &self.mine, "w")
            .await
            .expect("an edit while the removal waits");
    }

    /// Carol holds what Alice and Erin hold: both removals are placed, and
    /// what she signs gives Bob nothing.
    async fn synced(&self, removals: [EventId; 2], key: u8) {
        carry(&self.alice, &self.carol, self.space).await;
        carry(&self.erin, &self.carol, self.space).await;
        for removal in removals {
            assert!(self.placed(removal).await);
        }
        assert_eq!(
            self.carol
                .read(&self.space, |r| r.level_of(&self.bob.device_id()))
                .await
                .unwrap(),
            None
        );
        assert!(self.carol.may_sign(&self.space).await);
        self.admits_without_bob(key).await;
    }
}

/// Two concurrent removals arrive in one batch with the witnesses they
/// cite, so the view waits for heights before either is ever resolved, and
/// no record says it was valid. Read back from a store without those
/// witnesses, the removals wait, and the device changes no member or key
/// until they are placed again.
#[tokio::test]
async fn removals_placed_only_while_the_view_waited_for_heights_wait_again() {
    let mut five = Five::new(false).await;
    let (removals, cited) = five.two_removals(3).await;
    five.hand(&[cited[0], cited[1], removals[0], removals[1]])
        .await;
    for removal in removals {
        assert!(five.placed(removal).await);
    }
    five.reopen(false).await;
    assert!(!five.placed(removals[0]).await);
    five.must_sync(20).await;
    // Erin's removal alone placed again: Alice's still waits.
    five.hand(&[cited[1]]).await;
    assert!(five.placed(removals[1]).await);
    assert!(!five.placed(removals[0]).await);
    five.must_sync(21).await;
    five.synced(removals, 22).await;
}

/// Erin's removal arrives first, alone, and is resolved valid; Alice's then
/// makes the view wait for heights. Read back without the witnesses, both
/// wait; once Erin's is placed again, Alice's still keeps the device from
/// changing members or keys.
#[tokio::test]
async fn a_removal_waits_on_once_a_concurrent_one_is_placed_again() {
    let mut five = Five::new(false).await;
    let (removals, cited) = five.two_removals(3).await;
    five.hand(&[cited[1], removals[1]]).await;
    assert_eq!(
        five.carol
            .read(&five.space, |r| r.level_of(&five.zed.device_id()))
            .await
            .unwrap(),
        None
    );
    five.hand(&[cited[0], removals[0]]).await;
    five.reopen(false).await;
    five.must_sync(20).await;
    five.hand(&[cited[1]]).await;
    assert!(five.placed(removals[1]).await);
    assert!(!five.placed(removals[0]).await);
    five.must_sync(21).await;
    five.synced(removals, 22).await;
}

/// As above, in this version's own store: the witnesses come in the first
/// batch after a load, before the removals that cite them. The store keeps
/// them once the removals arrive, so the removals are placed again at the
/// next load with no peer.
#[tokio::test]
async fn witnesses_that_arrive_before_the_removals_citing_them_are_kept() {
    let mut five = Five::new(true).await;
    five.reopen(true).await;
    let (removals, cited) = five.two_removals(3).await;
    five.hand(&cited).await;
    five.hand(&removals).await;
    for removal in removals {
        assert!(five.placed(removal).await);
    }
    five.reopen(true).await;
    for removal in removals {
        assert!(five.placed(removal).await, "the witness was not kept");
    }
    five.admits_without_bob(20).await;
    five.synced(removals, 21).await;
}

/// The removals come first and wait, then a sync's answer to their `Want`
/// brings both witnesses at once; read back without those witnesses, the
/// removals wait again.
#[tokio::test]
async fn removals_whose_witnesses_came_by_id_wait_again() {
    let mut five = Five::new(false).await;
    let (removals, cited) = five.two_removals(3).await;
    five.hand(&removals).await;
    let wanted = five
        .carol
        .read(&five.space, frasil::advanced::Replica::wanted)
        .await
        .unwrap();
    assert!(cited.iter().all(|id| wanted.contains(id)));
    five.hand(&cited).await;
    five.reopen(false).await;
    five.must_sync(20).await;
    five.synced(removals, 21).await;
}

/// Bob's units fill the store's bound on witnesses before the removals
/// arrive: the witnesses the removals cite take their place, so the
/// removals are placed again at every load with no peer.
#[tokio::test]
async fn units_of_a_writer_do_not_push_out_the_witness_a_removal_cites() {
    let mut five = Five::new(true).await;
    five.carol.bound_witnesses_at_rest(4);
    let junk = five.bob.new_document().unwrap();
    for _ in 0..6 {
        write(&five.bob, five.space, &junk, "j").await;
        write(&five.bob, five.space, &five.mine, "b").await;
    }
    carry(&five.bob, &five.carol, five.space).await;
    let at_rest = |carol: Engine, space: EventId| async move {
        carol
            .read(&space, |r| r.log().unwrap().witnesses().count())
            .await
            .unwrap()
    };
    assert!(at_rest(five.carol.clone(), five.space).await > 4);
    let (removals, cited) = five.two_removals(3).await;
    five.hand(&removals).await;
    five.hand(&cited).await;
    for restart in 0..3 {
        five.reopen(true).await;
        five.carol.bound_witnesses_at_rest(4);
        for removal in removals {
            assert!(
                five.placed(removal).await,
                "restart {restart}: a removal waits"
            );
        }
        five.admits_without_bob(20 + restart).await;
    }
}

/// Bob's units fill the bound, then Alice alone removes him: at each load
/// with no peer the removal is placed, and the device administers.
#[tokio::test]
async fn a_full_bound_keeps_the_witness_of_a_later_removal() {
    let mut five = Five::new(true).await;
    five.carol.bound_witnesses_at_rest(4);
    let junk = five.bob.new_document().unwrap();
    for _ in 0..6 {
        write(&five.bob, five.space, &junk, "j").await;
        write(&five.bob, five.space, &five.mine, "b").await;
    }
    carry(&five.bob, &five.carol, five.space).await;
    let other = five.alice.new_document().unwrap();
    write(&five.alice, five.space, &other, "1").await;
    let removal = five
        .alice
        .remove(five.space, MemberRef::device(five.bob.device_id()))
        .await
        .unwrap();
    carry(&five.alice, &five.carol, five.space).await;
    for restart in 0..3 {
        five.reopen(true).await;
        five.carol.bound_witnesses_at_rest(4);
        assert!(
            five.placed(removal).await,
            "restart {restart}: the removal waits"
        );
        assert!(five.carol.may_sign(&five.space).await);
        five.carol
            .remove(five.space, MemberRef::device(five.zed.device_id()))
            .await
            .map(|_| ())
            .or_else(|e| match e {
                Error::NotAllowed(_) => Ok(()),
                other => Err(other),
            })
            .unwrap();
        five.admits_without_bob(20 + restart).await;
    }
}

/// Erin is made an administrator by a grant that waits at load, and her
/// removal of Bob waits too: once the grant is placed again, Erin counts as
/// one who administered, and her removal keeps the device waiting.
#[tokio::test]
async fn a_removal_by_an_administrator_whose_grant_waited_waits_on() {
    let alice = device(1).await;
    let bob = device(2).await;
    let erin = device(6).await;
    let platform = Platform::memory().holding_streams_only();
    let (carol, sealed) = without_witnesses_at_rest(&platform).await;
    let space = alice.create_space().await.unwrap();
    grant(&alice, &bob, space, Level::Write).await;
    grant(&alice, &carol, space, Level::Administer).await;
    for other in [&bob, &carol, &erin] {
        carry(&alice, other, space).await;
    }
    let other = alice.new_document().unwrap();
    let alices = write(&alice, space, &other, "1").await;
    grant(&alice, &erin, space, Level::Administer).await;
    carry(&alice, &erin, space).await;
    let hers = erin.new_document().unwrap();
    write(&erin, space, &hers, "1").await;
    let removal = erin
        .remove(space, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    carry(&alice, &carol, space).await;
    carry(&erin, &carol, space).await;
    assert!(
        carol
            .read(&space, |r| r.log().unwrap().contains(removal))
            .await
            .unwrap()
    );
    drop(carol);
    let carol = reopen(&platform, &sealed, 3).await;
    carol.keep_witnesses_in_memory(true);
    assert!(!carol.may_sign(&space).await);
    // Alice's unit alone: her grant of Erin is placed, Erin's removal is not.
    let unit = alice
        .events(&space)
        .await
        .into_iter()
        .filter(|signed| frasil_events::decode(signed).unwrap().id() == alices)
        .collect();
    carol.ingest(space, unit).await.unwrap();
    assert_eq!(
        carol
            .read(&space, |r| (
                r.level_of(&erin.device_id()),
                r.log().unwrap().contains(removal)
            ))
            .await
            .unwrap(),
        (Some(Level::Administer), false)
    );
    assert!(!carol.may_sign(&space).await);
    admits_without_bob(&carol, &bob, space, 20).await;
    carry(&erin, &carol, space).await;
    assert!(carol.may_sign(&space).await);
    admits_without_bob(&carol, &bob, space, 21).await;
}

/// What Alice signs that Carol holds pending when she stops: the removal
/// of Bob, whose wrap hands Carol the key of its own rotation, or the
/// admission of Erin with history, which hands Carol no key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unfetched {
    Removal,
    Admission,
}

/// Carol, an administrator, reopened from her store with no peer after she
/// stopped while she fetched the unit Alice's event cites, with what the
/// test reads.
struct Stopped {
    alice: Engine,
    bob: Engine,
    carol: Engine,
    space: EventId,
    mine: Opening,
    unit: EventId,
    /// Carol's clock since she opened again.
    clock: std::sync::Arc<frasil::advanced::platform::ManualClock>,
}

async fn stopped_while_fetching(partial: bool, unfetched: Unfetched) -> Stopped {
    let alice = device(1).await;
    let bob = device(2).await;
    let erin = device(6).await;
    let platform = if partial {
        Platform::memory().holding_streams_only()
    } else {
        Platform::memory()
    };
    let (carol, sealed) = device_on(platform.clone(), 3).await;
    let space = alice.create_space().await.unwrap();
    grant(&alice, &bob, space, Level::Write).await;
    grant(&alice, &carol, space, Level::Administer).await;
    carry(&alice, &bob, space).await;
    carry(&alice, &carol, space).await;
    let mine = carol.new_document().unwrap();
    write(&carol, space, &mine, "a").await;
    let other = alice.new_document().unwrap();
    let unit = write(&alice, space, &other, "1").await;
    let event = match unfetched {
        Unfetched::Removal => alice
            .remove(space, MemberRef::device(bob.device_id()))
            .await
            .unwrap(),
        Unfetched::Admission => grant(&alice, &erin, space, Level::Write).await,
    };
    let event_only = alice
        .events(&space)
        .await
        .into_iter()
        .filter(|signed| frasil_events::decode(signed).unwrap().id() == event)
        .collect();
    carol.ingest(space, event_only).await.unwrap();
    let wanted = carol
        .read(&space, frasil::advanced::Replica::wanted)
        .await
        .unwrap();
    assert!(wanted.contains(&unit));
    drop(carol);
    let wall = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let clock = std::sync::Arc::new(frasil::advanced::platform::ManualClock::new(
        1_000,
        Some(wall),
    ));
    let platform = platform.with_clock(clock.clone());
    let carol = if partial {
        reopen(&platform, &sealed, 3).await
    } else {
        let engine = Engine::open(
            platform.clone(),
            &sealed,
            &[3; 32],
            AdapterRegistry::with_builtins(),
        )
        .await
        .unwrap();
        engine.set_checkpoint_policy(CheckpointPolicy::MANUAL.forgetting(false));
        engine
    };
    Stopped {
        alice,
        bob,
        carol,
        space,
        mine,
        unit,
        clock,
    }
}

/// A device stops while it fetches the unit an administrator's admission
/// cites, and opens again with no peer: the admission hands it no key, so
/// it cannot tell that it never placed it, and changes no member or key
/// until a sync places it, and edits meanwhile. This holds for a partial
/// device and a full one alike, and the sync ends the wait by itself.
#[tokio::test]
async fn an_event_still_fetched_at_a_stop_waits_until_the_next_sync() {
    for partial in [true, false] {
        let Stopped {
            alice,
            carol,
            space,
            mine,
            unit,
            ..
        } = stopped_while_fetching(partial, Unfetched::Admission).await;
        assert!(!carol.may_sign(&space).await, "partial {partial}");
        write(&carol, space, &mine, "b").await;
        let dave = device(20).await;
        let admission = carol
            .grant_device(
                space,
                dave.public_keys().clone(),
                Level::Write,
                HistoryMode::FromNowOn,
                Via::Code,
            )
            .await
            .map(|_| ());
        assert_eq!(
            admission,
            Err(Error::SyncBeforeWriting),
            "partial {partial}"
        );
        let wanted = carol
            .read(&space, frasil::advanced::Replica::wanted)
            .await
            .unwrap();
        assert!(wanted.contains(&unit), "partial {partial}");
        carry(&alice, &carol, space).await;
        assert!(carol.may_sign(&space).await, "partial {partial}");
        carol
            .grant_device(
                space,
                dave.public_keys().clone(),
                Level::Write,
                HistoryMode::FromNowOn,
                Via::Code,
            )
            .await
            .unwrap();
    }
}

/// A device stops while it fetches the unit an administrator's removal
/// cites, and opens again with no peer. The removal hands it the key of its
/// own rotation, which it does not hold, so it can tell that it never
/// placed the removal: partial or full, it does not wait for it as for one
/// it had placed. It cannot judge the removal yet, though, so it hands out
/// no keys for a minute (roster.md, 3.18 Handing out keys while an event
/// waits), then administers, as it would had the removal not reached it.
/// Once a sync places the removal, what it signs gives Bob no key.
#[tokio::test]
async fn an_event_never_placed_here_does_not_hold_the_device_back() {
    for partial in [true, false] {
        let Stopped {
            alice,
            bob,
            carol,
            space,
            mine,
            clock,
            ..
        } = stopped_while_fetching(partial, Unfetched::Removal).await;
        assert!(!carol.may_sign(&space).await, "partial {partial}");
        write(&carol, space, &mine, "b").await;
        clock.advance(60);
        assert!(carol.may_sign(&space).await, "partial {partial}");
        let dave = device(20).await;
        carol
            .grant_device(
                space,
                dave.public_keys().clone(),
                Level::Write,
                HistoryMode::FromNowOn,
                Via::Code,
            )
            .await
            .unwrap();
        carry(&alice, &carol, space).await;
        assert!(carol.may_sign(&space).await, "partial {partial}");
        admits_without_bob(&carol, &bob, space, 21).await;
    }
}

/// The founder, a partial device, keeps signing while its view waits for
/// heights, on the roster the genesis alone gives: what it signs then gives
/// Bob, whose removal it placed, no keys.
#[tokio::test]
async fn a_founder_whose_view_waits_for_heights_gives_a_removed_member_no_keys() {
    let alice = device(1).await;
    let bob = device(2).await;
    let erin = device(6).await;
    let zed = device(7).await;
    let carol = device(3).await;
    carol.hold_streams_only();
    let space = carol.create_space().await.unwrap();
    grant(&carol, &bob, space, Level::Write).await;
    grant(&carol, &zed, space, Level::Write).await;
    grant(&carol, &alice, space, Level::Administer).await;
    grant(&carol, &erin, space, Level::Administer).await;
    for other in [&alice, &bob, &erin, &zed] {
        carry(&carol, other, space).await;
    }
    let mut cited = Vec::new();
    let mut removals = Vec::new();
    for (by, removed) in [(&alice, &bob), (&erin, &zed)] {
        let other = by.new_document().unwrap();
        let mut units = Vec::new();
        for _ in 0..3 {
            units.push(write(by, space, &other, "1").await);
        }
        removals.push(
            by.remove(space, MemberRef::device(removed.device_id()))
                .await
                .unwrap(),
        );
        cited.extend(units[..2].iter().copied());
    }
    for by in [&alice, &erin] {
        let events: Vec<Vec<u8>> = by
            .events(&space)
            .await
            .into_iter()
            .filter(|signed| !cited.contains(&frasil_events::decode(signed).unwrap().id()))
            .collect();
        carol.ingest(space, events).await.unwrap();
    }
    let (placed, levels) = carol
        .read(&space, |r| {
            (
                removals.iter().all(|id| r.log().unwrap().contains(*id)),
                [&alice, &bob, &carol].map(|d| r.level_of(&d.device_id())),
            )
        })
        .await
        .unwrap();
    assert!(placed);
    assert_eq!(
        levels,
        [None, None, Some(Level::Administer)],
        "the view does not wait for heights"
    );
    let dave = device(20).await;
    let admission = carol
        .grant_device(
            space,
            dave.public_keys().clone(),
            Level::Write,
            HistoryMode::FromNowOn,
            Via::Code,
        )
        .await
        .unwrap();
    let rotation = carol.heal(space).await.unwrap();
    bob.ingest(space, carol.events(&space).await).await.unwrap();
    for (what, id) in [("admission", admission), ("rotation", rotation)] {
        assert!(
            !bob.read(&space, |r| r.secrets_held(&id)).await.unwrap(),
            "Bob holds the keys of the {what}"
        );
    }
}

/// The removal of Bob waits again in the parent of a restricted space
/// Carol administers: she rotates nothing in the restricted space, whose
/// rotations reach the parent's members, until it is placed again.
#[cfg(feature = "ext-restricted-spaces")]
#[tokio::test]
async fn a_restricted_space_changes_no_keys_while_its_parent_waits() {
    let mut five = Five::new(false).await;
    let parent = five.space;
    let restricted = five.alice.create_restricted(parent).await.unwrap();
    grant(&five.alice, &five.bob, restricted, Level::Write).await;
    grant(&five.alice, &five.carol, restricted, Level::Administer).await;
    for space in [parent, restricted] {
        for other in [&five.bob, &five.carol] {
            carry(&five.alice, other, space).await;
        }
    }
    let other = five.alice.new_document().unwrap();
    write(&five.alice, parent, &other, "1").await;
    let removal = five
        .alice
        .remove(parent, MemberRef::device(five.bob.device_id()))
        .await
        .unwrap();
    carry(&five.alice, &five.carol, parent).await;
    assert!(five.placed(removal).await);
    five.reopen(false).await;
    assert!(!five.placed(removal).await);
    assert!(!five.carol.may_sign(&restricted).await);
    assert_eq!(
        five.carol.heal(restricted).await.map(|_| ()),
        Err(Error::SyncBeforeWriting),
        "a rotation of the restricted space"
    );
    let dave = device(20).await;
    assert_eq!(
        five.carol
            .grant_device(
                restricted,
                dave.public_keys().clone(),
                Level::Write,
                HistoryMode::FromNowOn,
                Via::Code,
            )
            .await
            .map(|_| ()),
        Err(Error::SyncBeforeWriting),
        "an admission to the restricted space"
    );
    carry(&five.alice, &five.carol, parent).await;
    assert!(five.placed(removal).await);
    assert!(five.carol.may_sign(&restricted).await);
    let rotation = five.carol.heal(restricted).await.unwrap();
    five.bob
        .ingest(restricted, five.carol.events(&restricted).await)
        .await
        .unwrap();
    assert!(
        !five
            .bob
            .read(&restricted, |r| r.secrets_held(&rotation))
            .await
            .unwrap(),
        "Bob holds the keys of the restricted space's rotation"
    );
}

/// A team is granted to a project, and a restricted space is made under the
/// project. Bob is in the restricted space directly, and reaches the
/// project only through the team. Alice removes Bob from the team, citing a
/// unit Carol only witnesses. Read back without it, the removal waits in
/// the team, and Carol, who administers the restricted space, changes no
/// member or key there until it is placed again: its rotations reach the
/// project's members, and so the team's.
#[cfg(feature = "ext-restricted-spaces")]
#[tokio::test]
async fn a_restricted_space_changes_no_keys_while_a_team_of_its_parent_waits() {
    let alice = device(1).await;
    let bob = device(2).await;
    let platform = Platform::memory().holding_streams_only();
    let (carol, sealed) = without_witnesses_at_rest(&platform).await;
    let team = alice.create_space().await.unwrap();
    grant(&alice, &carol, team, Level::Write).await;
    grant(&alice, &bob, team, Level::Write).await;
    let project = alice.create_space().await.unwrap();
    grant(&alice, &carol, project, Level::Administer).await;
    alice
        .grant_space(project, team, Level::Write)
        .await
        .unwrap();
    let restricted = alice.create_restricted(project).await.unwrap();
    grant(&alice, &carol, restricted, Level::Administer).await;
    grant(&alice, &bob, restricted, Level::Write).await;
    for space in [team, project, restricted] {
        for other in [&carol, &bob] {
            carry(&alice, other, space).await;
        }
    }
    let other = alice.new_document().unwrap();
    write(&alice, team, &other, "1").await;
    let removal = alice
        .remove(team, MemberRef::device(bob.device_id()))
        .await
        .unwrap();
    carry(&alice, &carol, team).await;
    let placed = |carol: Engine| async move {
        carol
            .read(&team, |r| r.log().unwrap().contains(removal))
            .await
            .unwrap()
    };
    assert!(placed(carol.clone()).await);
    drop(carol);
    let carol = reopen(&platform, &sealed, 3).await;
    carol.keep_witnesses_in_memory(true);
    assert!(!placed(carol.clone()).await);
    for space in [team, project, restricted] {
        assert!(!carol.may_sign(&space).await);
    }
    assert_eq!(
        carol.heal(restricted).await.map(|_| ()),
        Err(Error::SyncBeforeWriting),
        "a rotation of the restricted space"
    );
    let dave = device(20).await;
    assert_eq!(
        carol
            .grant_device(
                restricted,
                dave.public_keys().clone(),
                Level::Write,
                HistoryMode::FromNowOn,
                Via::Code,
            )
            .await
            .map(|_| ()),
        Err(Error::SyncBeforeWriting),
        "an admission to the restricted space"
    );
    carry(&alice, &carol, team).await;
    assert!(placed(carol.clone()).await);
    assert!(carol.may_sign(&restricted).await);
    let rotation = carol.heal(restricted).await.unwrap();
    bob.ingest(restricted, carol.events(&restricted).await)
        .await
        .unwrap();
    assert!(
        !bob.read(&restricted, |r| r.secrets_held(&rotation))
            .await
            .unwrap(),
        "Bob holds the keys of the restricted space's rotation"
    );
}

/// A team granted to a project: Alice removes Dave from the team, citing a
/// unit Carol only witnesses. Read back without it, the removal waits, and
/// Carol, who administers the project, signs nothing there that wraps for
/// the team's grant key Dave still holds, nor a notice of the team, until
/// it is placed again.
#[tokio::test]
async fn a_project_changes_no_keys_while_a_granted_team_waits() {
    let alice = device(1).await;
    let dave = device(4).await;
    let platform = Platform::memory().holding_streams_only();
    let (carol, sealed) = without_witnesses_at_rest(&platform).await;
    let team = alice.create_space().await.unwrap();
    grant(&alice, &carol, team, Level::Write).await;
    grant(&alice, &dave, team, Level::Write).await;
    let project = alice.create_space().await.unwrap();
    grant(&alice, &carol, project, Level::Administer).await;
    alice
        .grant_space(project, team, Level::Write)
        .await
        .unwrap();
    for space in [team, project] {
        for other in [&carol, &dave] {
            carry(&alice, other, space).await;
        }
    }
    let other = alice.new_document().unwrap();
    write(&alice, team, &other, "1").await;
    let removal = alice
        .remove(team, MemberRef::device(dave.device_id()))
        .await
        .unwrap();
    carry(&alice, &carol, team).await;
    let placed = |carol: Engine| async move {
        carol
            .read(&team, |r| r.log().unwrap().contains(removal))
            .await
            .unwrap()
    };
    assert!(placed(carol.clone()).await);
    drop(carol);
    let carol = reopen(&platform, &sealed, 3).await;
    carol.keep_witnesses_in_memory(true);
    assert!(!placed(carol.clone()).await);
    assert!(!carol.may_sign(&project).await);
    assert_eq!(
        carol.heal(project).await.map(|_| ()),
        Err(Error::SyncBeforeWriting),
        "a rotation of the project"
    );
    let another = carol.create_space().await.unwrap();
    assert_eq!(
        carol
            .grant_space(another, team, Level::Write)
            .await
            .map(|_| ()),
        Err(Error::SyncBeforeWriting),
        "a grant that notices the team's grant key"
    );
    carry(&alice, &carol, team).await;
    assert!(placed(carol.clone()).await);
    assert!(carol.may_sign(&project).await);
    let rotation = carol.heal(project).await.unwrap();
    carry(&alice, &dave, team).await;
    carry(&carol, &dave, project).await;
    assert!(
        !dave
            .read(&project, |r| r.secrets_held(&rotation))
            .await
            .unwrap(),
        "Dave holds the keys of the project's rotation"
    );
}
