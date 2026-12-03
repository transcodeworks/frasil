//! The sweeps of a node of a cluster that took shards up: none acts on a
//! shard before the node has read what no one shard keeps, since its memory
//! of the shard may be older than what another node wrote for it.

use super::*;
use crate::clock::ManualClock;
use crate::records::MailboxItem;
use crate::shards::Shards;
use crate::shards::bucket::{Bucket, BucketIo, MemoryBucket};
use crate::shards::fence::{Ownership, SingleNode};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;

/// Which shards a test's node keeps: every one. It answers for the mailbox
/// and exchange shards only while `answers` holds, as a node that took them
/// up and whose readings of what no one shard keeps fail.
struct Gained {
    answers: AtomicBool,
}

impl Gained {
    fn gained(shard: &str) -> bool {
        shard.starts_with("mailboxes/") || shard.starts_with("exchange/")
    }
}

impl Ownership for Gained {
    fn owns(&self, _: &str) -> bool {
        true
    }

    fn answers(&self, shard: &str) -> bool {
        self.answers.load(Ordering::SeqCst) || !Self::gained(shard)
    }

    fn may_open(&self, _: &str) -> Result<(), StoreError> {
        Ok(())
    }

    fn get(&self, _: &str, _: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        Err(StoreError::new("no other node"))
    }

    fn scan(&self, _: &str, _: &[u8]) -> Result<frasil_store::store::Records, StoreError> {
        Err(StoreError::new("no other node"))
    }

    fn commit(&self, _: &str, _: Vec<(Vec<u8>, Option<Vec<u8>>)>) -> Result<(), StoreError> {
        Err(StoreError::new("no other node"))
    }

    fn commit_if(
        &self,
        _: &str,
        _: Vec<(Vec<u8>, Option<Vec<u8>>)>,
        _: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    ) -> Result<bool, StoreError> {
        Err(StoreError::new("no other node"))
    }
}

/// A directory of its own under the system's temporary directory, removed
/// when dropped.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        let random = crate::util::hex(&*frasil_crypto::random_bytes::<8>().unwrap());
        let path = std::env::temp_dir().join(format!("frasil-sweeps-{random}"));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A peer over the shards of a node that keeps every shard, as `gained`
/// answers for them.
fn clustered(clock: &Arc<ManualClock>, gained: &Arc<Gained>, dir: &Dir) -> Arc<Core> {
    let bucket: Arc<dyn Bucket> = Arc::new(MemoryBucket::new());
    let io = Arc::new(BucketIo::new(bucket).unwrap());
    let fence = SingleNode::start(&io, "test").unwrap();
    let ownership: Arc<dyn Ownership> = gained.clone();
    let shards = Shards::clustered(io, &dir.0, Arc::new(fence), ownership).unwrap();
    let clock: Arc<dyn Clock> = clock.clone();
    shards.set_clock(clock.clone());
    let records = Records::new(shards.clone());
    Arc::new(Core::open_with(Settings::open_core(), records, clock, Some(shards)).unwrap())
}

fn run<T>(work: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(work)
}

/// A node holds an item a device has not collected, in a mailbox it did
/// not claim. Another node, which kept the mailbox's shard meanwhile,
/// recorded the device's collection, and the shard came back while this
/// node's readings fail: its sweep judges nothing of the mailbox, so the
/// item, which the claim keeps for `mailbox_retention`, is not deleted as
/// one never collected. Once a reading succeeds, the sweep judges the
/// mailbox by the claim and keeps the item.
#[test]
fn a_sweep_judges_no_mailbox_of_a_shard_the_node_has_not_read() {
    let clock = Arc::new(ManualClock::new(crate::testing::START));
    let gained = Arc::new(Gained {
        answers: AtomicBool::new(true),
    });
    let dir = Dir::new();
    let core = clustered(&clock, &gained, &dir);
    let address = [5; 32];
    let id = 9u128.to_be_bytes();
    let item = MailboxItem {
        sight: crate::testing::START,
        paid: false,
        unclaimed: true,
    };
    let at = Records::mailbox_address(&address, &id);
    core.records
        .commit(
            vec![(at.clone(), Records::mailbox_record(item, b"sealed"))],
            Vec::new(),
        )
        .unwrap();
    core.reload_shared().unwrap();
    assert_eq!(core.mail_items_for_test(&address).len(), 1);
    // Meanwhile at another node: the device collected the item.
    let collected = crate::testing::START + 10;
    core.records
        .commit(
            vec![(
                Records::claim_address(&address),
                Records::claim_record(collected, collected),
            )],
            Vec::new(),
        )
        .unwrap();
    // Back here, before a reading succeeds, past `uncollected_retention`.
    gained.answers.store(false, Ordering::SeqCst);
    clock.advance(core.settings.uncollected_retention + 60);
    run(core.sweep_mailboxes(clock.now()));
    assert!(
        core.records.get(&at).unwrap().is_some(),
        "the item is kept at rest"
    );
    assert_eq!(core.mail_items_for_test(&address).len(), 1);
    // A reading succeeds: the claim keeps the item.
    gained.answers.store(true, Ordering::SeqCst);
    core.reload_shared().unwrap();
    run(core.sweep_mailboxes(clock.now()));
    assert!(core.records.get(&at).unwrap().is_some());
    assert_eq!(core.mail_items_for_test(&address).len(), 1);
}

/// A claim this node holds lapsed, while another node renewed it at rest
/// as it kept the mailbox's shard: the renewed claim is not deleted before
/// a reading succeeds.
#[test]
fn a_stale_claim_does_not_lapse_before_a_reading() {
    let clock = Arc::new(ManualClock::new(crate::testing::START));
    let gained = Arc::new(Gained {
        answers: AtomicBool::new(true),
    });
    let dir = Dir::new();
    let core = clustered(&clock, &gained, &dir);
    let address = [6; 32];
    core.claim_for_test(&address, clock.now());
    run(core.writer.barrier()).unwrap();
    gained.answers.store(false, Ordering::SeqCst);
    let retention = core.settings.mailbox_retention;
    clock.advance(retention / 2);
    let renewed = clock.now().timeline;
    core.records
        .commit(
            vec![(
                Records::claim_address(&address),
                Records::claim_record(renewed, crate::testing::START),
            )],
            Vec::new(),
        )
        .unwrap();
    clock.advance(retention / 2 + 60);
    run(core.sweep_mailboxes(clock.now()));
    assert!(
        core.records
            .get(&Records::claim_address(&address))
            .unwrap()
            .is_some(),
        "the claim another node renewed stays"
    );
    gained.answers.store(true, Ordering::SeqCst);
    core.reload_shared().unwrap();
    run(core.sweep_mailboxes(clock.now()));
    assert_eq!(
        lock(&core.mail).devices.claim(&address).map(|c| c.last),
        Some(renewed)
    );
}

/// An exchange mailbox past its lifetime is forgotten in memory, whichever
/// node keeps it; its messages at rest go only where this node sweeps it.
#[test]
fn an_exchange_mailbox_past_its_lifetime_is_forgotten_everywhere() {
    let clock = Arc::new(ManualClock::new(crate::testing::START));
    let gained = Arc::new(Gained {
        answers: AtomicBool::new(false),
    });
    let dir = Dir::new();
    let core = clustered(&clock, &gained, &dir);
    let address = [7; 32];
    let at = Records::exchange_address(&address, 1);
    core.records
        .commit(vec![(at.clone(), vec![0])], Vec::new())
        .unwrap();
    let remember = |core: &Core| {
        let mut mail = lock(&core.mail);
        mail.exchange_requests.insert(address, [1; 16]);
        mail.exchange_kinds.entry(address).or_default().insert(1);
    };
    remember(&core);
    run(core.sweep_mailboxes(clock.now()));
    {
        let mail = lock(&core.mail);
        assert!(mail.exchange_requests.is_empty());
        assert!(mail.exchange_kinds.is_empty());
    }
    assert!(
        core.records.get(&at).unwrap().is_some(),
        "kept at rest until this node sweeps it"
    );
    gained.answers.store(true, Ordering::SeqCst);
    remember(&core);
    run(core.sweep_mailboxes(clock.now()));
    assert!(core.records.get(&at).unwrap().is_none());
    assert!(lock(&core.mail).exchange_requests.is_empty());
}
