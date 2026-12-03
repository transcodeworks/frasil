//! Reading again the state no one shard holds ([`Core::reload_parts`])
//! while the peer changes it: each change made during the reading stays,
//! what the reading found that memory lacked is taken, and the reading
//! succeeds, however often memory changes.

use super::*;
use crate::clock::ManualClock;
use crate::libraries::Record;
use crate::records::{CLAIM, LIBRARY, MailboxItem};
use frasil_store::{BoxFuture, MemoryStore, Store};
use std::sync::atomic::AtomicU8;
use std::sync::{OnceLock, Weak};

/// What the peer does in memory at each scan of a part.
type During = Box<dyn Fn(&Core) + Send + std::marker::Sync>;

/// A store in memory that, at each scan of a prefix whose first byte is
/// `at`, has the peer change its memory, as a deposit or a create does
/// while the records are read, or fails while `fails` is set.
struct Changing {
    inner: MemoryStore,
    at: u8,
    core: OnceLock<Weak<Core>>,
    during: During,
    fails: std::sync::atomic::AtomicBool,
}

impl Store for Changing {
    fn get<'a>(&'a self, address: &'a [u8]) -> BoxFuture<'a, Result<Option<Vec<u8>>, StoreError>> {
        self.inner.get(address)
    }

    fn scan<'a>(
        &'a self,
        prefix: &'a [u8],
    ) -> BoxFuture<'a, Result<frasil_store::store::Records, StoreError>> {
        if prefix.first() == Some(&self.at) {
            if self.fails.load(Ordering::SeqCst) {
                return Box::pin(async { Err(StoreError::new("the bucket is unreachable")) });
            }
            if let Some(core) = self.core.get().and_then(Weak::upgrade) {
                (self.during)(&core);
            }
        }
        self.inner.scan(prefix)
    }

    fn commit<'a>(&'a self, commit: &'a Commit) -> BoxFuture<'a, Result<bool, StoreError>> {
        self.inner.commit(commit)
    }
}

/// A peer with ext-libraries over a [`Changing`] store.
fn core_over(clock: &Arc<ManualClock>, at: u8, during: During) -> Arc<Core> {
    core_and_store(clock, at, during).0
}

/// [`core_over`], and its store.
fn core_and_store(clock: &Arc<ManualClock>, at: u8, during: During) -> (Arc<Core>, Arc<Changing>) {
    let store = Arc::new(Changing {
        inner: MemoryStore::new(),
        at,
        core: OnceLock::new(),
        during,
        fails: std::sync::atomic::AtomicBool::new(false),
    });
    let clock: Arc<dyn Clock> = clock.clone();
    let settings = Settings {
        extensions: crate::Extensions {
            libraries: true,
            ..crate::Extensions::NONE
        },
        ..Settings::open_core()
    };
    let core = Arc::new(Core::open(settings, Records::new(store.clone()), clock).unwrap());
    let _ = store.core.set(Arc::downgrade(&core));
    (core, store)
}

/// A mailbox claimed again at each reading of the claims, a change memory
/// makes every time: the reading still succeeds, the latest claim stays,
/// and an item another node deposited is taken, its ID counted.
#[test]
fn a_reading_of_the_mailboxes_keeps_a_claim_made_at_each_reading() {
    let clock = Arc::new(ManualClock::new(crate::testing::START));
    let claimed = [1; 32];
    let tick = clock.clone();
    let core = core_over(
        &clock,
        CLAIM,
        Box::new(move |core| {
            tick.advance(CLAIM_KEPT_EVERY);
            core.claim_for_test(&claimed, tick.now());
        }),
    );
    let elsewhere = [2; 32];
    let id = 7_000u128.to_be_bytes();
    let item = MailboxItem {
        sight: crate::testing::START,
        paid: false,
        unclaimed: true,
    };
    core.records
        .commit(
            vec![(
                Records::mailbox_address(&elsewhere, &id),
                Records::mailbox_record(item, b"sealed"),
            )],
            Vec::new(),
        )
        .unwrap();
    core.reload_shared()
        .expect("read whatever memory does meanwhile");
    let last = lock(&core.mail).devices.claim(&claimed).expect("a claim");
    assert_eq!(last.last, clock.now().timeline, "the latest claim stays");
    let items = core.mail_items_for_test(&elsewhere);
    assert_eq!(items.iter().map(|held| held.id).collect::<Vec<_>>(), [id]);
    assert!(lock(&core.mail).next_item > 7_000, "no ID is used twice");
}

/// A ticket learned at each reading of the libraries: the reading still
/// succeeds, every ticket stays, and an attachment another node wrote is
/// taken.
#[test]
fn a_reading_of_the_libraries_keeps_what_memory_learns_at_each_reading() {
    let clock = Arc::new(ManualClock::new(crate::testing::START));
    let learned = Arc::new(AtomicU8::new(0));
    let count = learned.clone();
    let core = core_over(
        &clock,
        LIBRARY,
        Box::new(move |core| {
            let n = count.fetch_add(1, Ordering::SeqCst);
            lock(&core.libraries).learn(Record::Ticket([n; 16], u64::MAX));
        }),
    );
    let space = EventId([3; 32]);
    let library = frasil_libraries::LibraryId::new("project:elsewhere").unwrap();
    let (table, key, bytes) = Record::Attachment(
        *space.as_bytes(),
        crate::libraries::Attachment {
            library: library.clone(),
            ticket: None,
            at: clock.now(),
        },
    )
    .encode();
    core.records
        .commit(
            vec![(Records::library_address(table, &key), bytes)],
            Vec::new(),
        )
        .unwrap();
    core.reload_shared()
        .expect("read whatever memory does meanwhile");
    let libraries = lock(&core.libraries);
    assert_eq!(
        libraries.attachment(&space).map(|a| &a.library),
        Some(&library),
        "the attachment another node wrote is read"
    );
    assert_eq!(libraries.members(&library).collect::<Vec<_>>(), [&space]);
    let n = learned.load(Ordering::SeqCst);
    assert!(n >= 1);
    for ticket in 0..n {
        assert!(
            libraries.tickets_used().contains_key(&[ticket; 16]),
            "ticket {ticket} learned during the reading stays"
        );
    }
}

/// The libraries read whole again while a reading runs, as after a commit
/// that failed, were read at a time the reading does not know: they stay,
/// the part counts as unread, and the next reading takes what another
/// node wrote.
#[test]
fn libraries_replaced_during_a_reading_are_read_again() {
    let clock = Arc::new(ManualClock::new(crate::testing::START));
    let replaced = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let once = replaced.clone();
    let core = core_over(
        &clock,
        LIBRARY,
        Box::new(move |core| {
            if !once.swap(true, Ordering::SeqCst) {
                let mut held = lock(&core.libraries);
                let stale = crate::libraries::Libraries::new(held.settings().clone());
                held.replace(stale);
            }
        }),
    );
    let space = EventId([3; 32]);
    let library = frasil_libraries::LibraryId::new("project:elsewhere").unwrap();
    let (table, key, bytes) = Record::Attachment(
        *space.as_bytes(),
        crate::libraries::Attachment {
            library: library.clone(),
            ticket: None,
            at: clock.now(),
        },
    )
    .encode();
    core.records
        .commit(
            vec![(Records::library_address(table, &key), bytes)],
            Vec::new(),
        )
        .unwrap();
    let mut unread = Unread::ALL;
    assert!(core.reload_parts(&mut unread, &|| true).is_err());
    assert!(unread.libraries, "the part is read again");
    assert!(replaced.load(Ordering::SeqCst));
    assert!(lock(&core.libraries).attachment(&space).is_none());
    core.reload_parts(&mut unread, &|| true)
        .expect("nothing replaces memory this time");
    assert!(unread.none());
    assert_eq!(
        lock(&core.libraries).attachment(&space).map(|a| &a.library),
        Some(&library)
    );
}

/// Only a part that cannot be read stays unread; the others are read,
/// and a later reading reads only what is left.
#[test]
fn a_part_that_cannot_be_read_alone_stays_unread() {
    let clock = Arc::new(ManualClock::new(crate::testing::START));
    let (core, store) = core_and_store(&clock, LIBRARY, Box::new(|_| {}));
    store.fails.store(true, Ordering::SeqCst);
    let mut unread = Unread::ALL;
    assert!(core.reload_parts(&mut unread, &|| true).is_err());
    assert_eq!(
        unread,
        Unread {
            index: false,
            libraries: true,
            mailboxes: false,
            drops: false,
        },
        "the drops are off, so never read"
    );
    store.fails.store(false, Ordering::SeqCst);
    core.reload_parts(&mut unread, &|| true)
        .expect("the libraries read");
    assert!(unread.none());
}

/// The exchange messages a reading finds that memory lacks are taken, as
/// one another node kept; one memory holds already is not put again. A
/// record that does not read is passed over, and the reading succeeds: an
/// exchange message, and a mailbox item, whose ID still counts.
#[test]
fn a_reading_takes_the_exchange_messages_memory_lacks_and_passes_over_what_does_not_read() {
    use crate::records::EXCHANGE;
    use frasil_admission::message::{MessageType, message};
    let clock = Arc::new(ManualClock::new(crate::testing::START));
    let core = core_over(&clock, EXCHANGE, Box::new(|_| {}));
    let wall = 1_700_000_000;
    let source = "198.51.100.1";
    let kind = MessageType::Request.code();
    let (here, there) = (([1; 32], [1; 16]), ([2; 32], [2; 16]));
    let body = frasil_admission::bodies::RequestBody {
        ctx: frasil_admission::Ctx::Space,
        expires_at: wall + 600,
        commitment: [0; 32],
        eph: Box::new([0; frasil_crypto::sizes::XWING_PUBLIC]),
    }
    .encode();
    let request = |request: &[u8; 16]| message(MessageType::Request, request, &body);
    lock(&core.mail).take_exchange(vec![(here.0, wall, source.into(), request(&here.1))]);
    let kept = |(address, id): ([u8; 32], [u8; 16])| {
        (
            Records::exchange_address(&address, kind),
            Records::exchange_record(wall, source, &request(&id)),
        )
    };
    let unread_item = 9_000u128.to_be_bytes();
    core.records
        .commit(
            vec![
                kept(here),
                kept(there),
                (Records::exchange_address(&[3; 32], kind), vec![0xff]),
                (Records::mailbox_address(&[4; 32], &unread_item), vec![0xff]),
            ],
            Vec::new(),
        )
        .unwrap();
    core.reload_shared()
        .expect("what does not read is passed over");
    let mail = lock(&core.mail);
    let held = |request: &[u8; 16]| mail.exchange.read(request).map(|(all, _)| all.len());
    assert_eq!(held(&here.1), Some(1), "not put again");
    assert_eq!(held(&there.1), Some(1), "taken from the reading");
    assert_eq!(mail.exchange_requests.get(&there.0), Some(&there.1));
    assert_eq!(
        mail.exchange_kinds.get(&there.0),
        Some(&BTreeSet::from([kind]))
    );
    assert!(!mail.exchange_requests.contains_key(&[3; 32]));
    assert!(
        mail.devices
            .items(&core.mail_part(&[4; 32]), &[4; 32])
            .is_empty()
    );
    assert!(
        mail.next_item > 9_000,
        "the ID of an item that does not read counts"
    );
}
