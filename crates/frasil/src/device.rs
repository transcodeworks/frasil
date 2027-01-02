//! The device: the client's root.
//!
//! A [`Engine`] owns its platform (the store, the clocks, randomness), its
//! keys, the spaces it replicates and their outboxes. It is a cheap handle:
//! clones share one device, so connections and the application can use it
//! at once. Every act that signs follows at-rest.md, "Committing": the
//! event, its `outbox` record, its tip and any secret drawn for it go in
//! one commit, behind the mark, and nothing is sent before that commit has
//! returned.
//!
//! A device here is a **device member**: its sealed device keys name no
//! person (a zero person ID, at-rest.md, "Sealed device keys"), and spaces
//! grant it directly. Persons, their device lists and grants of spaces are
//! read by the protocol crates but not yet driven by this client.

use crate::adapters::AdapterRegistry;
use crate::at_rest::{Batch, Vault};
use crate::error::{Error, Result};
use crate::outbox::{Acknowledger, Loss, LossClass, Outbox};
use crate::platform::{Platform, check_random};
use crate::replica::{Me, Replica, RotationSecrets};
use crate::sync::{Action, SyncSession};
use crate::writer::{self, HeldGrant, HeldState, Recipient, Sealing, SpaceEventPlan};
use frasil_base::collect::CollectMap;
use frasil_base::time::{Reading, Timeline};
use frasil_crypto::device::{DeviceId, DeviceKeys as PublicKeys, KeyRing, KeySource};
use frasil_crypto::schemes::{Scheme, Signer};
use frasil_crypto::sizes::XWING_PUBLIC;
use frasil_events::{Event, EventId, kind};
use frasil_identity::DeviceList;
use frasil_keys::RotationSet;
use frasil_keys::derive::Secret;
use frasil_peers::body::{ChangeEffect, SlotId, SlotRef, StorageBody};
use frasil_peers::derive::{grant_map_with, open_token, twin_commitment, twin_secret};
use frasil_space::state::administer_changes;
use frasil_space::{Change, Level, MemberRef, MemberType, Op, Policy};
use frasil_store::device_keys::{KeyKind, SEALED_DEVICE_KEYS_BYTES};
use frasil_store::tables::{
    Bundle as StoredBundle, EventRecord, FLAG_PROVISIONAL, FLAG_VERIFIED, KeyKind as StoredKeyKind,
    KeyValue, LogKind, LogState, Pseudonym, Secret as StoredSecret,
};
use frasil_store::{Continuity, Table, TableValue, Tip};
use frasil_transport::roster::{Ended, Path, Standing};
use frasil_units::messages::SyncMessage;
use frasil_units::stream::{Opening, StreamId};
use frasil_units::unit::Draft;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use tokio::sync::{Mutex, MutexGuard, broadcast};
use zeroize::Zeroizing;

/// The person ID a device member's sealed keys name: 32 zero bytes.
const DEVICE_MEMBER: [u8; 32] = [0; 32];

/// How often, at least, the device keeps its timeline's reading while it
/// runs (overview.md, "The local timeline").
const KEEP_READING_EVERY: u64 = 60;

/// A change the device announces to its connections and its application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    /// The space.
    pub space: EventId,
    /// Events newly placed, in the order placed.
    pub placed: Vec<EventId>,
    /// Held objects withdrawn as not held (at-rest.md, "Held objects").
    pub withdrawn: Vec<crate::held::Withdrawn>,
    /// Objects the application asked for, which each member connection of
    /// the space asks the other side for.
    pub wanted: Vec<frasil_adapter::Locator>,
}

/// What became of a welcome whose checks passed (admission.md, 3.10
/// Welcomes, "A welcome held for the application").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WelcomeNews {
    /// The space is held for the application.
    Held(EventId),
    /// The space is the device's: a welcome kept it, or the application
    /// accepted it.
    Kept(EventId),
    /// A decline of the space was confirmed (admission.md, 3.10 Welcomes,
    /// "A declined welcome").
    DeclineConfirmed(EventId),
    /// A decline of the space ended unconfirmed.
    DeclineUnconfirmed(EventId),
    /// Another device of the person declined the held space, and this
    /// device forgot it (admission.md, 3.10 Welcomes, "The person's other
    /// devices").
    DeclinedElsewhere(EventId),
}

/// What a unit carries beside its content.
#[derive(Debug, Clone, Default)]
pub(crate) struct UnitParts {
    /// The adapter's content.
    pub content: Vec<u8>,
    /// The locators it names (visible key 5).
    pub objects: Vec<frasil_adapter::Locator>,
    /// A snapshot unit's compaction declaration.
    pub compacts: Option<frasil_units::body::Compacts>,
    /// The supersessions it carries (visible key 8).
    pub supersedes: Vec<frasil_adapter::Supersession>,
    /// A snapshot unit's `excluded`, ascending.
    pub excluded: Vec<EventId>,
    /// The late write a unit re-applies (ext-restricted-spaces.md, sealed
    /// key 4).
    #[cfg(feature = "ext-restricted-spaces")]
    pub copied_from: Option<frasil_units::inner::CopiedFrom>,
    /// Parts of objects it names, kept in the unit's commit.
    pub stored: Vec<crate::snapshots::ObjectPart>,
    /// Further records kept in the unit's commit; one given as `None` is
    /// deleted in it.
    pub records: Vec<(Table, Vec<u8>, Option<TableValue>)>,
}

/// What [`Engine::ingest`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ingested {
    /// Events newly placed, and events whose held copy gave way to the
    /// signed copy handed (events.md, 3.3 The ML-DSA-65 half).
    pub placed: Vec<EventId>,
    /// Parents the replica waits for: what to ask for next.
    pub wanted: Vec<EventId>,
    /// Events refused before placement, with their class.
    pub refused: Vec<(usize, &'static str)>,
}

/// A device's keys, as the device makes and keeps them.
impl Keys {
    /// The identity seed's bytes.
    pub(crate) fn identity_seed_bytes(&self) -> [u8; 32] {
        *self.identity_seed
    }
}

pub(crate) struct Keys {
    /// The device's three public keys, derived from its seeds once.
    pub(crate) public: PublicKeys,
    pub(crate) mldsa_seed: Secret,
    pub(crate) store_secret: Secret,
    #[cfg_attr(not(feature = "iroh"), allow(dead_code))]
    identity_seed: Secret,
    signer: Signer,
    xwing_seed: Secret,
}

/// The devices that lack a state, as they lack it now, and this device's
/// first sight of that lack.
pub(crate) type LackSight = (Vec<[u8; 32]>, Reading);

/// A space event a device signs while its view is not current, as it
/// hands no keys to a member of that view (units.md, 3.15 Partial replicas,
/// "Keeping what it placed"; roster.md, 3.18 Handing out keys while an
/// event waits).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Meanwhile {
    /// A removal that neither rotates nor delivers keys.
    Removal,
    /// The claim of an invite link, whose delivery is for the claimant
    /// alone: signed while a space event the device cannot judge waits,
    /// though not while one it had placed waits again.
    Claim,
}

/// What the device holds, behind its lock.
pub(crate) struct State {
    pub(crate) vault: Vault,
    timeline: Timeline,
    last_kept: u64,
    /// The `event` records the own events of the last own commit were
    /// committed with, as their verdicts were foreseen: the settle after
    /// it writes a record again only if the verdict differs, and drops each
    /// one it looked at.
    pub(crate) foreseen: Vec<(EventId, EventRecord)>,
    /// Set for the event committed next when it is one of the space events
    /// a device signs while its view is not current
    /// ([`Engine::check_view_current`]): a removal that hands out no keys,
    /// or the claim of an invite link. Taken by the commit.
    pub(crate) meanwhile: Option<Meanwhile>,
    /// The device's clock, whose monotonic reading bounds how long space
    /// events it cannot judge hold it back.
    pub(crate) clock: Arc<dyn crate::platform::Clock>,
    /// Set by a proposal for the checkpoint it commits next: the commit
    /// foresees its record as provisional (flag `0x02`), so that a record
    /// no settle wrote is not read back as a verdict this device reached
    /// (units.md, 3.7 Collecting, "A checkpoint's past"). Taken by the
    /// commit.
    pub(crate) commits_checkpoint: bool,
    pub(crate) replicas: BTreeMap<EventId, Replica>,
    pub(crate) outboxes: BTreeMap<EventId, Outbox>,
    /// Administrator pseudonyms this device holds, by space: their signers.
    pub(crate) pseudonyms: BTreeMap<EventId, Vec<(SlotId, Signer)>>,
    /// Unhosted spaces this device removed itself from in this run, with
    /// the removals it signed, whose member connections stay for a member
    /// to hold them (ext-unhosted-spaces.md, "Leaving").
    pub(crate) leaving: BTreeMap<EventId, BTreeSet<EventId>>,
    /// Spaces in which an always-on peer has acknowledged events: there a
    /// member's acknowledgement no longer makes an event durable.
    pub(crate) peered: BTreeSet<EventId>,
    /// Persons' device lists, by person ID: every list a space this device
    /// holds carries copies of.
    pub(crate) lists: BTreeMap<[u8; 32], crate::lists::PersonList>,
    /// Logs found at load that a claim began and never finished
    /// (ext-invite-links.md, "Records at rest"): held aside, in no
    /// replica, until [`Engine::forget_stale_claims`] lets each go through
    /// the space's object provider, once one is attached.
    pub(crate) stale_claims: Vec<EventId>,
    /// Spaces this device dropped for its own erasure, of which it keeps
    /// only the `log` record, its `pseudonym` records and its tips until
    /// each always-on peer it reaches answers `erased` (peers.md, "A
    /// device's own erasure").
    pub(crate) erasing: BTreeMap<EventId, crate::erasing::Residue>,
    #[allow(dead_code)]
    pub(crate) welcomed_requests: BTreeSet<(DeviceId, [u8; 16])>,
    /// Erasures completed or given up in this run do not accept delayed welcomes.
    pub(crate) ignored_erasure_welcomes: BTreeSet<EventId>,
    /// The spaces this device forgot by its own choice while their rosters
    /// granted it (admission.md, 3.10 Welcomes, "The forgotten list").
    pub(crate) forgotten: crate::forgotten::Forgotten,
    /// The spaces this device follows only to check a welcome it received
    /// with no exchange that named its approver, each with the check that
    /// decides it (admission.md, 3.10 Welcomes, "Taking a welcome").
    pub(crate) checking: BTreeMap<EventId, crate::received::Checking>,
    /// The number the next such check gets.
    pub(crate) next_check: u64,
    /// Granted copies the replicas read and the device has not taken yet,
    /// each with the space whose system stream carries it (units.md, 3.11
    /// "Granted copies"). In memory only.
    pub(crate) copies: Vec<(EventId, crate::replica::ReadCopy)>,
    /// The spaces whose welcome's checks passed that this device holds for
    /// its application, and those the application expects (admission.md,
    /// 3.10 Welcomes, "A welcome held for the application").
    pub(crate) holding: crate::holding::Holding,
    /// Logs found at load that the device followed only to check a
    /// welcome: forgotten as the device opens (at-rest.md, "Tables", `log`
    /// kind 3).
    pub(crate) checked_at_open: Vec<EventId>,
    /// Loro documents lent to the application, by space and stream: the
    /// incarnation each is written under, with its opening.
    #[cfg(feature = "adapter-loro")]
    pub(crate) lent: BTreeMap<(EventId, StreamId), crate::documents::LentEntry>,
    /// The incarnations, by space, stream and incarnation, whose
    /// operations a lent document's holder wrote again under a fresh one
    /// once a unit of them was withdrawn: their refused units are not
    /// re-submitted too.
    #[cfg(feature = "adapter-loro")]
    pub(crate) expressed_again: BTreeSet<(EventId, StreamId, u64)>,
    /// The incarnations of this device whose edits wait on a refused unit
    /// and hold nothing to write again, as a withdrawal does, or whose
    /// writing again failed: set aside once while the device is open, and
    /// kept nowhere.
    #[cfg(all(feature = "adapter-loro", not(target_arch = "wasm32")))]
    pub(crate) nothing_to_write_again: BTreeSet<(EventId, StreamId, u64)>,
    /// The person this device is a device of, if any.
    pub(crate) person: Option<[u8; 32]>,
    /// The keys the device holds outside any record: its own, and those it
    /// learned in admission exchanges (crypto.md, "Keys by their hash").
    /// Every other key it holds is in a record of a list or a space it
    /// holds, where every resolution finds it; [`State::keys`] looks in all
    /// of them. Nothing of it is written (at-rest.md, "What is never
    /// written"). Its revision grows only with a key it did not hold.
    pub(crate) ring: KeyRing,
    /// The person's personal space, once this device knows it.
    pub(crate) personal_space: Option<EventId>,
    /// The decline notices this device took, and those the personal space
    /// carries that it has yet to read (admission.md, 3.10 Welcomes, "The
    /// person's other devices").
    pub(crate) notices: crate::declined_elsewhere::Notices,
    /// The list member this device recovers with, while it recovers
    /// (identity.md, "Recovery").
    pub(crate) recovering: Option<crate::recovery::Recovering>,
    /// This device's first sight of each heal's trigger, by space, while
    /// it runs; after a restart it is derived again (`maintenance.rs`).
    pub(crate) heal_sights: BTreeMap<(EventId, Vec<u8>), Reading>,
    /// When this device first found each space event owed to every member
    /// because no delivery reaches its state (roster.md, 3.9, "Body keys
    /// of states no delivery reaches"), by space, while it runs.
    pub(crate) uncounted_sights: BTreeMap<(EventId, EventId), Reading>,
    /// The lacks this device delivered for (keys.md, "Deliveries", items 1
    /// and 2), each a state and the devices that lacked it, by space: each
    /// once while it runs and while the view calls for it.
    pub(crate) delivered_states: BTreeSet<(EventId, Vec<u8>)>,
    /// This device's first sight of each lack the view calls for, by
    /// space and by the trigger of the state lacked, with the devices that
    /// lack it, kept while each of them still lacks it (keys.md, "The rank
    /// and the delay").
    pub(crate) lack_sights: BTreeMap<EventId, BTreeMap<Vec<u8>, LackSight>>,
    /// The record objects of this device's own skeleton cuts that no peer
    /// has acknowledged, and of its own checkpoints that wait for votes,
    /// by space, with each always-on peer seen to hold one whole while the
    /// device runs: an administration connection stores a cut at a peer
    /// only then, and the device uploads a waiting checkpoint's record to
    /// each peer until then (roster.md, "The record object").
    pub(crate) cut_records_at: BTreeMap<EventId, BTreeSet<(Acknowledger, frasil_adapter::Locator)>>,
    /// The first sight of each list event, kept in its event record.
    pub(crate) list_sights: BTreeMap<EventId, Reading>,
    /// The ephemeral channel's state, from its first use.
    #[cfg(feature = "ephemeral")]
    pub(crate) ephemeral: Option<crate::ephemeral::EphemeralState>,
    /// Invites this device made and claims it makes (ext-invite-links.md).
    #[cfg(feature = "ext-invite-links")]
    pub(crate) invites: crate::invite_links::Invites,
    /// The recovery agent's waiting decisions and relays
    /// (ext-recovery-agent.md).
    #[cfg(feature = "ext-recovery-agent")]
    pub(crate) agents: crate::recovery_agent::AgentState,
    /// Completed syncs and heartbeats (ext-guests.md).
    #[cfg(feature = "ext-guests")]
    pub(crate) guests: crate::guests::GuestState,
    /// Leave requests sent and taken (admission.md, 3.17 Leave requests).
    pub(crate) leaves: crate::leave_requests::LeaveState,
    /// The held spaces this device declined (admission.md, 3.10 Welcomes,
    /// "A declined welcome").
    pub(crate) declines: crate::declines::Declines,
    /// This device's key-set statement, and the pins of other devices'
    /// (crypto.md, 2.7 and 3.12).
    pub(crate) key_sets: crate::key_sets::KeySets,
    /// The objects the application holds through its providers
    /// (at-rest.md, "Held objects").
    pub(crate) held: crate::held::HeldObjects,
    /// Which stored objects are kept and which cached, with the bytes each
    /// holds (at-rest.md, "Retention").
    pub(crate) retained: crate::retention::Retained,
    /// The open readers of the device's objects, which hear of the parts
    /// kept.
    pub(crate) readers: Arc<crate::reading::Readers>,
    /// The spaces that need a later version than this build, as last
    /// judged.
    pub(crate) later: crate::later_version::LaterVersions,
}

/// Every key the device holds, by its hash: its ring, then each list's
/// `add`s, then each space's opened grants, valid or void (crypto.md, "Keys
/// by their hash"). Looked up in place; nothing is copied.
pub(crate) struct HeldKeys<'a> {
    state: &'a State,
}

impl KeySource for HeldKeys<'_> {
    fn hybrid_keys(
        &self,
        kc: &frasil_crypto::device::KeysCommitment,
    ) -> Option<frasil_crypto::device::HybridKeys> {
        self.state.ring.get(kc).cloned().or_else(|| {
            let lists = self
                .state
                .lists
                .values()
                .map(crate::lists::PersonList::keys);
            let spaces = self.state.replicas.values().map(Replica::found_keys);
            lists.chain(spaces).find_map(|ring| ring.get(kc).cloned())
        })
    }

    fn device_keys(&self, id: &DeviceId) -> Option<PublicKeys> {
        self.state.ring.device_keys(id).or_else(|| {
            let lists = self
                .state
                .lists
                .values()
                .map(crate::lists::PersonList::keys);
            let spaces = self.state.replicas.values().map(Replica::found_keys);
            lists.chain(spaces).find_map(|ring| ring.device_keys(id))
        })
    }
}

impl State {
    /// Whether `space` is no space of the device's own yet: it follows it
    /// only to check a welcome, or holds it for its application
    /// (admission.md, 3.10 Welcomes, "Taking a welcome" and "A welcome held
    /// for the application"). It lists it nowhere and signs nothing in it.
    pub(crate) fn hidden(&self, space: &EventId) -> bool {
        self.checking.contains_key(space) || self.holding.contains(space)
    }

    /// The pseudonym this device enrolled in an administrator slot of a
    /// space, if it holds it.
    pub(crate) fn pseudonym(&self, space: &EventId, slot: &SlotId) -> Option<&Signer> {
        self.pseudonyms
            .get(space)?
            .iter()
            .rfind(|(held, _)| held == slot)
            .map(|(_, signer)| signer)
    }

    /// The device IDs of the pseudonyms this device holds in a space,
    /// oldest first.
    pub(crate) fn pseudonym_ids(&self, space: &EventId) -> Vec<DeviceId> {
        self.pseudonyms
            .get(space)
            .map(|held| held.iter().map(|(_, p)| *p.device_id()).collect())
            .unwrap_or_default()
    }

    /// Every key the device holds, by its hash.
    pub(crate) fn keys(&self) -> HeldKeys<'_> {
        HeldKeys { state: self }
    }
}

/// For each space, what each always-on peer reached holds, by its key.
type PeerHoldings = BTreeMap<EventId, BTreeMap<[u8; 32], BTreeSet<EventId>>>;

/// Counts of the welcomes a device receives with no exchange that named
/// their approver, for tests.
#[derive(Debug, Default)]
#[cfg_attr(
    not(any(feature = "server", feature = "iroh", feature = "server-socket")),
    allow(dead_code)
)]
pub(crate) struct WelcomeCounts {
    /// Welcomes that opened, over a member connection from their approver.
    pub(crate) received: std::sync::atomic::AtomicU64,
    /// Welcomes whose space the device followed to check them, by either
    /// route.
    pub(crate) followed: std::sync::atomic::AtomicU64,
    /// Welcomes being checked over member connections now.
    pub(crate) checking: std::sync::atomic::AtomicUsize,
    /// The most that were at once.
    pub(crate) peak: std::sync::atomic::AtomicUsize,
}

struct Shared {
    platform: Platform,
    keys: Keys,
    registry: AdapterRegistry,
    /// Whether every replica is partial: it holds its frame and the streams
    /// the application opens (units.md, "Partial replicas").
    #[cfg_attr(not(feature = "partial-replicas"), allow(dead_code))]
    partial: std::sync::atomic::AtomicBool,
    /// Set once replicas held already are to be made partial, the next
    /// time the state is taken.
    #[cfg(feature = "partial-replicas")]
    partial_unapplied: std::sync::atomic::AtomicBool,
    /// Whether the device fetches and keeps every blob its spaces name,
    /// rather than fetching a blob when it is read.
    keep_all_blobs: std::sync::atomic::AtomicBool,
    /// The budget of the blob cache, in stored bytes (at-rest.md,
    /// "Retention").
    blob_cache: std::sync::atomic::AtomicU64,
    /// The objects that reads are using, which are not dropped meanwhile.
    uses: Arc<crate::retention::Uses>,
    /// The `object` records being written without the device's lock.
    part_writes: Arc<crate::objects::PartWrites>,
    /// Whether this device signs roster events without checking ranks,
    /// as a client that does not would: for tests of what replicas and
    /// peers judge.
    unchecked_ranks: std::sync::atomic::AtomicBool,
    /// Whether this device stores its skeleton cuts without uploading
    /// their record objects, and uploads none of them later, as a client
    /// that does not would: for tests of the state such a client leaves.
    cuts_without_records: std::sync::atomic::AtomicBool,
    /// Whether this device writes its checkpoint records in the first form
    /// whatever the space needs, as a client without roster.md, 3.15.7,
    /// "The form of a proposal", does: for tests of the state such a client
    /// leaves.
    first_form_only: std::sync::atomic::AtomicBool,
    /// Whether this device keeps the witnesses of a partial replica in
    /// memory only, as a client that does not store them would: for tests
    /// of a store without them.
    witnesses_in_memory: std::sync::atomic::AtomicBool,
    /// Whether this device takes in and collects units of a past it forgot
    /// as a client without the rules of roster.md, 3.15.6, "What a replica
    /// forgot", does: for tests of the stores such a client leaves.
    takes_in_forgotten: std::sync::atomic::AtomicBool,
    /// Whether this device collects its own last event in a space as any
    /// other unit, as a client without that exception of units.md, 3.7
    /// Collecting, "At a replica", does: for tests of the stores such a
    /// client leaves.
    collects_own_last: std::sync::atomic::AtomicBool,
    /// The most witnesses of a partial replica its store keeps in one log
    /// ([`crate::replica::MAX_WITNESSES_AT_REST`] unless a test lowers it).
    witnesses_bound: std::sync::atomic::AtomicUsize,
    /// The two waits of the silence check of this device's connections to
    /// peers, when a test shortens them.
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    probe_waits: std::sync::Mutex<Option<(std::time::Duration, std::time::Duration)>>,
    /// How many welcomes this device received with no exchange that named
    /// their approver, followed to check, and checked at once over member
    /// connections: for tests (admission.md, 3.10 Welcomes, "Taking a
    /// welcome").
    pub(crate) welcome_counts: WelcomeCounts,
    /// The sealed device keys the device was opened or made with, and the
    /// person they name. They opened under the device's unlock key, and
    /// are held in memory, where nothing damages them: a key that does not
    /// open them is another key ([`Engine::is_unlock_key`]).
    sealed_keys: std::sync::OnceLock<(Vec<u8>, [u8; 32])>,
    /// The spaces a route of the device's own is taking up, each with how
    /// many are: no welcome is checked for one of them meanwhile
    /// ([`Engine::take_up`]).
    pub(crate) taking_up: std::sync::Mutex<BTreeMap<EventId, usize>>,
    /// Spaces whose check of a welcome from the mailbox a route of the
    /// device's own took over: presented to peers for that check, each is
    /// attached afresh as the route presents it ([`Engine::take_up`]).
    retaken: std::sync::Mutex<BTreeSet<EventId>>,
    /// Set once the device is closed: a welcome's check settles nothing
    /// from then on, and no further welcome is taken, so that a check of
    /// this run never acts on a store the device opened again (at-rest.md,
    /// "Tables", `log` kind 3, covers a check cut short).
    closed: std::sync::atomic::AtomicBool,
    /// For each space, the always-on peers this device reaches, by their
    /// stable key, with the events each is known to hold: those it sent,
    /// listed as heads or acknowledged. A checkpoint is voted for only once
    /// each of them holds its cut (peers.md, "The administrator's duties").
    peer_holdings: std::sync::Mutex<PeerHoldings>,
    /// Spaces a peer answered `erased` for.
    erased_at_peer: std::sync::Mutex<BTreeSet<EventId>>,
    /// The application's checkpoint policy (roster.md, 3.15.7 Clients).
    checkpoint_policy: std::sync::Mutex<crate::checkpoints::CheckpointPolicy>,
    /// Names the application marks fresh-only on the ephemeral channel.
    #[cfg(feature = "ephemeral")]
    fresh_only: std::sync::Mutex<BTreeSet<String>>,
    state: Mutex<State>,
    /// Serializes restoring and deciding an erasure while upkeep runs.
    erasure_settling: Mutex<()>,
    notices: broadcast::Sender<Notice>,
    /// Woken after each refresh of a replica: what holds the device back
    /// from handing out keys may have changed ([`Engine::view_settled`]).
    refreshed: tokio::sync::Notify,
    /// What became of welcomes whose checks passed: a space held for the
    /// application, or kept.
    welcome_news: broadcast::Sender<WelcomeNews>,
    /// The spaces and logs the device forgot, each once it is forgotten.
    forgotten: broadcast::Sender<EventId>,
    /// Whether the device holds the space of a welcome nobody asked for
    /// once its checks pass ([`crate::WelcomePolicy`]).
    holds_unrequested: std::sync::atomic::AtomicBool,
    /// The requests for chunks of objects made of this device and still
    /// wanted, which its connections serve.
    fetches: Arc<crate::fetch::Requests>,
    /// The open readers of the device's objects, and the chunks held in
    /// memory for those that store nothing.
    readers: Arc<crate::reading::Readers>,
    /// Detected loss, as it is reported (units.md, 3.13 "Detected loss").
    losses: broadcast::Sender<Loss>,
    /// Spaces a restored device may sign in again, as each becomes so
    /// (at-rest.md, 3.6 "After a restore", step 2).
    write_ready: broadcast::Sender<EventId>,
    /// Spaces whose administering devices acted on this device's leave
    /// requests, as an acknowledgement says so (admission.md, 3.17 Leave
    /// requests, "An acknowledgement at the leaver").
    leave_acted: broadcast::Sender<EventId>,
    /// A change of the list members of this device's person, or of their
    /// kinds and revocations ([`crate::persons::own_members_in`]).
    devices_changed: broadcast::Sender<()>,
    /// What the device finds of key sets (crypto.md, 2.7 and 3.12).
    key_set_news: broadcast::Sender<crate::key_sets::KeySetNews>,
    /// Each change of whether a space needs a later version than this
    /// build, sent as [`State::later`] records it.
    later_news: broadcast::Sender<crate::later_version::LaterNews>,
    /// This device's key-set statement, once derived off the engine's
    /// lock (crypto.md, 2.7 Key sets, "Checking the derivation").
    own_key_set: Arc<tokio::sync::OnceCell<crate::key_sets::Derived>>,
    /// Every loss reported while the device runs: by whom, in which space,
    /// of which class.
    lost: std::sync::Mutex<BTreeSet<(Acknowledger, EventId, LossClass)>>,
    /// Objects that became whole at this device, by space, as their last
    /// parts arrive, and objects it dropped: what a blob feed reports as
    /// arrived or evicted.
    arrivals: broadcast::Sender<(EventId, frasil_adapter::Locator)>,
    /// Objects that became whole at this device, by space, and not those
    /// it dropped: what member connections announce (units.md, "Sync",
    /// sources between members).
    #[cfg_attr(not(feature = "iroh"), allow(dead_code))]
    wholes: broadcast::Sender<(EventId, frasil_adapter::Locator)>,
    /// Held objects withdrawn since the device opened, by space and object
    /// ID, until the device holds them again (at-rest.md, "Held objects").
    withdrawn: std::sync::Mutex<BTreeSet<(EventId, [u8; 32])>>,
    /// Objects read whole since the device opened, every step of units.md,
    /// 3.3 passed, by the space that stores them: `true` when step 7 was
    /// one of them, the reader holding `k(S)`.
    verified: std::sync::Mutex<BTreeMap<(EventId, frasil_adapter::Locator), bool>>,
    /// The SHA-256 of the plaintext of objects read whole since the device
    /// opened, by the space that names them: computed here, never sent.
    content_hashes: std::sync::Mutex<BTreeMap<(EventId, frasil_adapter::Locator), [u8; 32]>>,
    /// What the device's member connections share.
    links: std::sync::Mutex<crate::links::Links>,
    /// The administration connections in a row, by space and peer, that
    /// left the device's skeleton events there as they were: which of its
    /// pseudonyms the next one presents ([`Engine::administration_at`]).
    administration_turns: std::sync::Mutex<BTreeMap<(EventId, Acknowledger), usize>>,
    /// The object providers the application gave (at-rest.md, "Held
    /// objects"), never held across an await.
    providers: std::sync::Mutex<crate::held::Providers>,
    /// The peers that grant the device each space on an open connection
    /// now, which the welcomes it signs name (admission.md, "The welcome").
    #[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
    syncing: std::sync::Mutex<Vec<(EventId, String)>>,
    /// Where each space stands with the sources the device syncs it with
    /// now ([`crate::sync_state`]).
    sync_sources: crate::sync_state::Table,
}

/// A Frasil device: the client's root.
#[derive(Clone)]
pub struct Engine {
    shared: Arc<Shared>,
}

/// An engine held without keeping it open: for background work that ends
/// once the device is dropped.
#[derive(Clone)]
pub(crate) struct WeakEngine(std::sync::Weak<Shared>);

impl WeakEngine {
    /// The engine, while it is open.
    pub(crate) fn upgrade(&self) -> Option<Engine> {
        self.0.upgrade().map(|shared| Engine { shared })
    }
}

impl core::fmt::Debug for Engine {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Engine")
            .field("device_id", self.shared.keys.signer.device_id())
            .finish_non_exhaustive()
    }
}

impl Engine {
    /// The peers that grant the device each space on an open connection
    /// now (crate `hints`).
    #[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
    pub(crate) fn syncing(&self) -> &std::sync::Mutex<Vec<(EventId, String)>> {
        &self.shared.syncing
    }

    /// Makes a new device: draws its three seeds and its store secret, seals
    /// them under the application's unlock key (kind 2, a device member),
    /// and makes its store, head and mark before it first signs (at-rest.md,
    /// "Sealed device keys", "Continuity").
    ///
    /// Returns the device and its 235-byte sealed device keys, which the
    /// application keeps in a durable place.
    ///
    /// # Errors
    ///
    /// [`Error::NoRandomness`]; the store's.
    pub async fn create(
        platform: Platform,
        unlock_key: &[u8; 32],
        registry: AdapterRegistry,
    ) -> Result<(Self, [u8; SEALED_DEVICE_KEYS_BYTES])> {
        check_random(platform.random.as_ref())?;
        let keys = frasil_store::DeviceKeys::new(
            *platform.draw::<32>()?,
            *platform.draw::<32>()?,
            *platform.draw::<32>()?,
            *platform.draw::<32>()?,
        );
        let public = keys.public_keys();
        let sealed = frasil_store::seal_device_keys_with(
            &keys,
            &DEVICE_MEMBER,
            KeyKind::UnlockKey,
            unlock_key,
            &platform.nonce::<24>()?,
        )
        .map_err(Error::class)?;
        let vault = Vault::create(platform.clone(), &keys.store_secret, public.device_id()).await?;
        let device = Self::assemble(platform, &keys, public, vault, None, registry).await?;
        let _ = device
            .shared
            .sealed_keys
            .set((sealed.to_vec(), DEVICE_MEMBER));
        device.start_key_set().await?;
        Ok((device, sealed))
    }

    /// Opens a device from its sealed device keys and the unlock key,
    /// checks continuity, and loads every space it keeps.
    ///
    /// # Errors
    ///
    /// The classes of `open_device_keys`: `Decrypt` when `unlock_key` does
    /// not open the keys, or their bytes are damaged, which the
    /// authenticated cipher does not tell apart; the store's.
    pub async fn open(
        platform: Platform,
        sealed: &[u8],
        unlock_key: &[u8; 32],
        registry: AdapterRegistry,
    ) -> Result<Self> {
        Self::open_as(platform, sealed, unlock_key, None, registry).await
    }

    /// Whether `unlock_key` is the key the device's keys are sealed under:
    /// whether it opens the sealed keys the device was opened or made with.
    /// Those bytes opened under the device's key and are held in memory, so
    /// a key that does not open them is another key, never damaged data.
    pub(crate) fn is_unlock_key(&self, unlock_key: &[u8; 32]) -> bool {
        let device = self.device_id();
        self.shared
            .sealed_keys
            .get()
            .is_none_or(|(sealed, person)| {
                frasil_store::open_device_keys(
                    sealed,
                    KeyKind::UnlockKey,
                    unlock_key,
                    person,
                    Some(&device),
                )
                .is_ok()
            })
    }

    /// Opens a device of a person: its sealed device keys name the person
    /// ID the application expects (at-rest.md, "Sealing and opening the
    /// device keys"); `None` for a device member.
    ///
    /// # Errors
    ///
    /// As [`Engine::open`]; `WrongPerson` for keys of another person.
    pub async fn open_as(
        platform: Platform,
        sealed: &[u8],
        unlock_key: &[u8; 32],
        person: Option<[u8; 32]>,
        registry: AdapterRegistry,
    ) -> Result<Self> {
        let keys = crate::intake::open_device_keys(
            sealed,
            KeyKind::UnlockKey,
            unlock_key,
            &person.unwrap_or(DEVICE_MEMBER),
            None,
        )
        .map_err(Error::Class)?;
        // Opening derived the public keys to check the device ID (at-rest.md,
        // "Sealing and opening the device keys", step 10); derive them once
        // more here, for the device to sign and seal with.
        let public = keys.public_keys();
        let vault = Vault::open(platform.clone(), &keys.store_secret, public.device_id()).await?;
        let kept = match vault.get_device(Table::Timeline).await? {
            Some(TableValue::Timeline(reading)) => Some(reading),
            _ => None,
        };
        let device = Self::assemble(platform, &keys, public, vault, kept, registry).await?;
        let _ = device
            .shared
            .sealed_keys
            .set((sealed.to_vec(), person.unwrap_or(DEVICE_MEMBER)));
        device.lock().await.person = person;
        device.load().await?;
        device.load_forgotten().await?;
        device.load_declines().await?;
        device.load_notices().await?;
        device.load_holding().await?;
        device.load_leaves().await?;
        #[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
        device.load_welcomes().await?;
        device.find_personal_space().await;
        device.take_notices().await?;
        device.start_key_set().await?;
        Ok(device)
    }

    async fn assemble(
        platform: Platform,
        keys: &frasil_store::DeviceKeys,
        public: PublicKeys,
        vault: Vault,
        kept: Option<Reading>,
        registry: AdapterRegistry,
    ) -> Result<Self> {
        let signer = Signer::from_seeds(&keys.identity_seed, &keys.mldsa_seed, public.keys.xwing());
        let mut ring = KeyRing::new();
        ring.add_device(public.clone());
        let mono = platform.clock.monotonic();
        let wall = platform.clock.wall();
        let timeline = Timeline::start(kept, wall, mono);
        let clock = Arc::clone(&platform.clock);
        let (notices, _) = broadcast::channel(1024);
        let (arrivals, _) = broadcast::channel(1024);
        let (wholes, _) = broadcast::channel(1024);
        let (later_news, _) = broadcast::channel(256);
        // A device whose replicas are partial from its first resolution on
        // (units.md, 3.15 Partial replicas): the load resolves each space
        // as one.
        let streams_only = cfg!(feature = "partial-replicas") && platform.streams_only;
        let readers: Arc<crate::reading::Readers> = Arc::default();
        let device = Self {
            shared: Arc::new(Shared {
                erasure_settling: Mutex::new(()),
                keys: Keys {
                    public,
                    mldsa_seed: keys.mldsa_seed.clone(),
                    store_secret: keys.store_secret.clone(),
                    identity_seed: keys.identity_seed.clone(),
                    signer,
                    xwing_seed: keys.xwing_seed.clone(),
                },
                platform,
                registry,
                partial: std::sync::atomic::AtomicBool::new(streams_only),
                #[cfg(feature = "partial-replicas")]
                partial_unapplied: std::sync::atomic::AtomicBool::new(false),
                keep_all_blobs: std::sync::atomic::AtomicBool::new(false),
                blob_cache: std::sync::atomic::AtomicU64::new(crate::retention::DEFAULT_BLOB_CACHE),
                uses: Arc::default(),
                part_writes: Arc::default(),
                unchecked_ranks: std::sync::atomic::AtomicBool::new(false),
                cuts_without_records: std::sync::atomic::AtomicBool::new(false),
                first_form_only: std::sync::atomic::AtomicBool::new(false),
                witnesses_in_memory: std::sync::atomic::AtomicBool::new(false),
                takes_in_forgotten: std::sync::atomic::AtomicBool::new(false),
                collects_own_last: std::sync::atomic::AtomicBool::new(false),
                witnesses_bound: std::sync::atomic::AtomicUsize::new(
                    crate::replica::MAX_WITNESSES_AT_REST,
                ),
                probe_waits: std::sync::Mutex::new(None),
                welcome_counts: WelcomeCounts::default(),
                sealed_keys: std::sync::OnceLock::new(),
                taking_up: std::sync::Mutex::new(BTreeMap::new()),
                closed: std::sync::atomic::AtomicBool::new(false),
                retaken: std::sync::Mutex::new(BTreeSet::new()),
                peer_holdings: std::sync::Mutex::default(),
                erased_at_peer: std::sync::Mutex::default(),
                checkpoint_policy: std::sync::Mutex::default(),
                arrivals,
                wholes,
                withdrawn: std::sync::Mutex::new(BTreeSet::new()),
                readers: readers.clone(),
                verified: std::sync::Mutex::new(BTreeMap::new()),
                content_hashes: std::sync::Mutex::new(BTreeMap::new()),
                providers: std::sync::Mutex::new(crate::held::Providers::default()),
                #[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
                syncing: std::sync::Mutex::new(Vec::new()),
                administration_turns: std::sync::Mutex::new(BTreeMap::new()),
                #[cfg(feature = "ephemeral")]
                fresh_only: std::sync::Mutex::new(BTreeSet::new()),
                state: Mutex::new(State {
                    vault,
                    timeline,
                    last_kept: mono,
                    foreseen: Vec::new(),
                    meanwhile: None,
                    clock,
                    commits_checkpoint: false,
                    replicas: BTreeMap::new(),
                    outboxes: BTreeMap::new(),
                    pseudonyms: BTreeMap::new(),
                    leaving: BTreeMap::new(),
                    peered: BTreeSet::new(),
                    lists: BTreeMap::new(),
                    stale_claims: Vec::new(),
                    erasing: BTreeMap::new(),
                    welcomed_requests: BTreeSet::new(),
                    ignored_erasure_welcomes: BTreeSet::new(),
                    forgotten: crate::forgotten::Forgotten::default(),
                    checking: BTreeMap::new(),
                    next_check: 0,
                    copies: Vec::new(),
                    checked_at_open: Vec::new(),
                    holding: crate::holding::Holding::default(),
                    #[cfg(feature = "adapter-loro")]
                    lent: BTreeMap::new(),
                    #[cfg(feature = "adapter-loro")]
                    expressed_again: BTreeSet::new(),
                    #[cfg(all(feature = "adapter-loro", not(target_arch = "wasm32")))]
                    nothing_to_write_again: BTreeSet::new(),
                    person: None,
                    ring,
                    personal_space: None,
                    notices: crate::declined_elsewhere::Notices::default(),
                    recovering: None,
                    heal_sights: BTreeMap::new(),
                    uncounted_sights: BTreeMap::new(),
                    delivered_states: BTreeSet::new(),
                    lack_sights: BTreeMap::new(),
                    cut_records_at: BTreeMap::new(),
                    list_sights: BTreeMap::new(),
                    #[cfg(feature = "ephemeral")]
                    ephemeral: None,
                    #[cfg(feature = "ext-invite-links")]
                    invites: crate::invite_links::Invites::default(),
                    #[cfg(feature = "ext-recovery-agent")]
                    agents: crate::recovery_agent::AgentState::default(),
                    #[cfg(feature = "ext-guests")]
                    guests: crate::guests::GuestState::default(),
                    leaves: crate::leave_requests::LeaveState::default(),
                    declines: crate::declines::Declines::default(),
                    key_sets: crate::key_sets::KeySets::default(),
                    held: crate::held::HeldObjects::default(),
                    retained: crate::retention::Retained::default(),
                    readers,
                    later: crate::later_version::LaterVersions::new(later_news.clone()),
                }),
                notices,
                refreshed: tokio::sync::Notify::new(),
                welcome_news: broadcast::channel(256).0,
                forgotten: broadcast::channel(256).0,
                holds_unrequested: std::sync::atomic::AtomicBool::new(false),
                fetches: Arc::default(),
                losses: broadcast::channel(256).0,
                write_ready: broadcast::channel(256).0,
                leave_acted: broadcast::channel(256).0,
                devices_changed: broadcast::channel(16).0,
                key_set_news: broadcast::channel(256).0,
                later_news,
                own_key_set: Arc::default(),
                lost: std::sync::Mutex::new(BTreeSet::new()),
                links: std::sync::Mutex::new(crate::links::Links::default()),
                sync_sources: crate::sync_state::Table::default(),
            }),
        };
        {
            let mut state = device.lock().await;
            let reading = state.timeline.read(mono, wall);
            state.vault.keep_reading(&reading).await?;
        }
        Ok(device)
    }

    // -- Who the device is

    /// The device ID, which names the device everywhere: the hash of its
    /// Ed25519 key and the commitment to its other keys (crypto.md, "A
    /// device's keys").
    pub fn device_id(&self) -> DeviceId {
        *self.shared.keys.signer.device_id()
    }

    /// The device's X-Wing key, to which keys are wrapped.
    pub fn xwing_public(&self) -> &[u8; XWING_PUBLIC] {
        self.shared
            .keys
            .public
            .keys
            .xwing()
            .expect("a device has an X-Wing key")
    }

    /// The device's three public keys, as a grant or a list `add` carries
    /// them; their device ID is [`device_id`](Self::device_id).
    pub fn public_keys(&self) -> &PublicKeys {
        &self.shared.keys.public
    }

    #[cfg_attr(not(feature = "iroh"), allow(dead_code))]
    /// Names the application marks fresh-only (ext-ephemeral.md).
    #[cfg(feature = "ephemeral")]
    pub(crate) fn shared_fresh_only(&self) -> &std::sync::Mutex<BTreeSet<String>> {
        &self.shared.fresh_only
    }

    /// Has a session toward a peer withhold what this device's
    /// administrator pseudonyms of its space signed, those made since the
    /// session began among them ([`SyncSession::withhold`]). Called under
    /// the lock the session then chooses events under, so that none
    /// signed in between is sent.
    fn withhold_own(state: &State, session: &mut SyncSession) {
        if session.withholds() {
            let own = state
                .pseudonyms
                .get(&session.space())
                .map(|held| held.iter().map(|(_, p)| *p.device_id()).collect())
                .unwrap_or_default();
            session.withhold(own);
        }
    }

    /// What an administration connection for a space presents and stores
    /// at the peer `by` (peers.md, "Administration connections"): one
    /// pseudonym's device ID, which credential 3 presents, its `Present`
    /// proof over `presented`, made with its Ed25519 seed, and the events
    /// that pseudonym signed that no peer has acknowledged yet. A
    /// connection stores only the skeleton events of the pseudonym it
    /// presents, so each of the device's pseudonyms with events that wait
    /// has a connection of its own, the oldest first: a pseudonym the
    /// device enrolled before a checkpoint keeps what it signed until a
    /// peer holds it, though the device has enrolled again since. After
    /// connections in a row that left the device's skeleton events there
    /// as they were, the next presents the pseudonym after the one the
    /// last of them presented, so that one whose events a peer does not
    /// take keeps none of the others from its turn. With none that waits,
    /// the newest is presented. `None` while the device holds no
    /// pseudonym there, and for a space it shows no peer, such as an
    /// unhosted one, whose pseudonym and ID no administration connection
    /// presents (ext-unhosted-spaces.md, "The client's rule").
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    pub(crate) async fn administration_at(
        &self,
        space: &EventId,
        by: &Acknowledger,
        presented: impl FnOnce(&[u8; 32]) -> Vec<u8>,
    ) -> Option<([u8; 32], [u8; 64], Vec<Vec<u8>>)> {
        let turn = self
            .shared
            .administration_turns
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&(*space, *by))
            .copied()
            .unwrap_or(0);
        self.administration_in_turn(space, turn, presented).await
    }

    /// [`Engine::administration_at`] a peer no connection has ended at:
    /// the oldest pseudonym with events that wait.
    #[cfg(test)]
    pub(crate) async fn administration(
        &self,
        space: &EventId,
        presented: impl FnOnce(&[u8; 32]) -> Vec<u8>,
    ) -> Option<([u8; 32], [u8; 64], Vec<Vec<u8>>)> {
        self.administration_in_turn(space, 0, presented).await
    }

    /// Notes how an administration connection of `space` to the peer `by`
    /// ended: one that left the device's skeleton events as they were
    /// passes the turn on, and any other starts again from the oldest
    /// pseudonym with events that wait.
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    pub(crate) fn administration_ended(&self, space: EventId, by: Acknowledger, changed: bool) {
        let mut turns = self
            .shared
            .administration_turns
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if changed {
            turns.remove(&(space, by));
        } else {
            let turn = turns.entry((space, by)).or_insert(0);
            *turn = turn.wrapping_add(1);
        }
    }

    /// [`Engine::administration_at`], after `turn` connections in a row
    /// that changed nothing.
    async fn administration_in_turn(
        &self,
        space: &EventId,
        turn: usize,
        presented: impl FnOnce(&[u8; 32]) -> Vec<u8>,
    ) -> Option<([u8; 32], [u8; 64], Vec<Vec<u8>>)> {
        let state = self.lock().await;
        if !Self::shown_in(&state, space) {
            return None;
        }
        let held = state.pseudonyms.get(space)?;
        let waiting = Self::skeleton_waiting_in(&state, space);
        // The pseudonyms with events that wait, oldest first. A space
        // dropped for its own erasure presents its erasure again, to learn
        // whether the peer erased it (peers.md, 3.16): its author alone.
        let with: Vec<&Signer> = held
            .iter()
            .map(|(_, signer)| signer)
            .filter(|signer| {
                waiting
                    .iter()
                    .any(|(author, _)| author == signer.device_id())
            })
            .collect();
        let erasing = state
            .erasing
            .get(space)
            .is_some_and(|residue| !residue.refetching);
        let pseudonym = match with.get(turn.checked_rem(with.len()).unwrap_or(0)) {
            Some(signer) => *signer,
            None if erasing => return None,
            None => &held.last()?.1,
        };
        let public = pseudonym.device_id().0;
        let message = frasil_peers::proof::proof_message(&presented(&public));
        let proof: [u8; 64] = pseudonym.sign(Scheme::Ed25519, &message).try_into().ok()?;
        let pending = waiting
            .into_iter()
            .filter(|(author, _)| author == pseudonym.device_id())
            .map(|(_, signed)| signed)
            .collect();
        Some((public, proof, pending))
    }

    /// The device's own skeleton events of a space that an administration
    /// connection stores, each with the pseudonym that signed it: those no
    /// peer has acknowledged yet, and for a space dropped for its own
    /// erasure the erasure alone.
    fn skeleton_waiting_in(state: &State, space: &EventId) -> Vec<(DeviceId, Vec<u8>)> {
        if let Some(residue) = state
            .erasing
            .get(space)
            .filter(|residue| !residue.refetching)
        {
            return residue
                .erasure
                .as_ref()
                .and_then(|(_, signed)| {
                    let erasure = frasil_events::decode(signed).ok()?;
                    Some((*erasure.author(), signed.clone()))
                })
                .into_iter()
                .collect();
        }
        let Some(replica) = state.replicas.get(space) else {
            return Vec::new();
        };
        Self::own_skeleton_pending(state, space)
            .into_iter()
            .filter_map(|id| replica.event(id))
            .map(|event| (*event.author(), event.signed()))
            .collect()
    }

    /// The device's own skeleton events of a space that wait for a peer,
    /// as its administration connections store them
    /// ([`Engine::administration_at`]): those `by` signed, or with `None`
    /// those of every pseudonym it holds there. None for a space it shows
    /// no peer.
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    pub(crate) async fn skeleton_waiting(
        &self,
        space: &EventId,
        by: Option<&[u8; 32]>,
    ) -> Vec<EventId> {
        let state = self.lock().await;
        if !Self::shown_in(&state, space) || !state.pseudonyms.contains_key(space) {
            return Vec::new();
        }
        Self::skeleton_waiting_in(&state, space)
            .into_iter()
            .filter(|(author, _)| by.is_none_or(|by| author.0 == *by))
            .filter_map(|(_, signed)| frasil_events::decode(&signed).ok())
            .map(|event| event.id())
            .collect()
    }

    /// Whether `pseudonym` is the newest the device holds in a space: the
    /// one that signs what it signs there from now on.
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    pub(crate) async fn is_newest_pseudonym(&self, space: &EventId, pseudonym: &[u8; 32]) -> bool {
        let state = self.lock().await;
        state
            .pseudonyms
            .get(space)
            .and_then(|held| held.last())
            .is_some_and(|(_, signer)| signer.device_id().0 == *pseudonym)
    }

    /// Whether the device holds skeleton events of its own pseudonyms in a
    /// space that no peer has acknowledged yet: what an administration
    /// connection would store (peers.md, "Administration connections").
    #[cfg_attr(not(any(feature = "server", feature = "iroh")), allow(dead_code))]
    pub(crate) async fn skeleton_pending(&self, space: &EventId) -> bool {
        let state = self.lock().await;
        // Skeleton events of a space shown to no peer go to members only
        // (ext-unhosted-spaces.md, "The client's rule").
        Self::shown_in(&state, space)
            && (!Self::own_skeleton_pending(&state, space).is_empty()
                || Self::cut_vote_owed(&state, space))
    }

    /// Whether this device's pseudonym owes the skeleton cut of a checkpoint
    /// its vote (peers.md, "Skeleton cuts", in effect at the peer): a
    /// checkpoint that waits for votes, or the last in effect, that the
    /// device builds on, and after which none of its pseudonyms has signed
    /// a skeleton event. An administration connection then takes the
    /// peer's awaiting report, which names the checkpoint, and the device's
    /// acknowledgement cites it.
    fn cut_vote_owed(state: &State, space: &EventId) -> bool {
        Self::cut_vote_owed_for(state, space).is_some()
    }

    /// The checkpoint whose skeleton cut this device's pseudonym owes its
    /// vote ([`Self::cut_vote_owed`]), if any.
    pub(crate) fn cut_vote_owed_for(state: &State, space: &EventId) -> Option<EventId> {
        let held = state.pseudonyms.get(space)?;
        let replica = state.replicas.get(space)?;
        let log = replica.log()?;
        let facts = replica.checkpoint_facts();
        let avoided = facts.avoided();
        let mine: BTreeSet<DeviceId> = held.iter().map(|(_, p)| *p.device_id()).collect();
        let newest = held.last().map(|(_, p)| p.device_id());
        facts
            .pending
            .iter()
            .map(|pending| pending.checkpoint)
            .chain(facts.last())
            .filter(|c| !avoided.contains(c) && !facts.unacknowledged.contains(c))
            // Only the pseudonym a cut's slots name enrolled votes for it: a
            // slot the cut leaves unenrolled waits for no vote, and an
            // acknowledgement by a pseudonym enrolled concurrently with the
            // checkpoint would cite an enrolment the skeleton after the cut
            // has no slot for (peers.md, "Skeleton cuts", "In effect").
            .filter(|&c| {
                log.event(c)
                    .and_then(frasil_peers::skeleton::named_twin)
                    .and_then(|cut| log.event(cut))
                    .and_then(frasil_peers::cut::read_cut)
                    .is_some_and(|cut| {
                        cut.slots.iter().any(|entry| {
                            entry
                                .pseudonym
                                .and_then(|id| log.event(id))
                                .is_some_and(|enrolment| Some(enrolment.author()) == newest)
                        })
                    })
            })
            .find(|&c| {
                !log.events().any(|event| {
                    mine.contains(event.author())
                        && event.kind() == kind::STORAGE
                        && (event.parents().contains(&c) || log.follows(event.id(), c) == Ok(true))
                })
            })
    }

    /// The record objects that this device's own skeleton cuts of a space
    /// name, of the cuts no peer has acknowledged yet: each is uploaded
    /// before its cut is stored (roster.md, "The record object"; peers.md,
    /// "Skeleton cuts").
    #[cfg_attr(not(any(feature = "server", feature = "iroh")), allow(dead_code))]
    pub(crate) async fn pending_cut_records(
        &self,
        space: &EventId,
    ) -> Vec<frasil_adapter::Locator> {
        let state = self.lock().await;
        Self::own_cut_records(&state, space).into_values().collect()
    }

    /// Whether this device's own skeleton events of a space that no peer
    /// has acknowledged include an erasure of the space by one of its
    /// pseudonyms (peers.md, "Erasure"): an administration connection
    /// then holds no cut back, so that the erasure reaches the peer
    /// ([`cuts_without_record`](Self::cuts_without_record)).
    #[cfg_attr(not(any(feature = "server", feature = "iroh")), allow(dead_code))]
    pub(crate) async fn own_erasure_pending(&self, space: &EventId) -> bool {
        let state = self.lock().await;
        Self::own_erasure_pending_in(&state, space)
    }

    /// As [`Self::own_erasure_pending`], under the device's lock.
    fn own_erasure_pending_in(state: &State, space: &EventId) -> bool {
        let Some(replica) = state.replicas.get(space) else {
            return false;
        };
        Self::own_skeleton_pending(state, space)
            .into_iter()
            .filter_map(|id| replica.event(id))
            .any(|event| {
                event.kind() == kind::STORAGE
                    && matches!(
                        StorageBody::read(event.unverified_body()),
                        Ok(StorageBody::Erase)
                    )
            })
    }

    /// Notes that an always-on peer holds `locator` whole, by its own
    /// answer to an upload; `by` holds each name an administration
    /// connection may reach that peer by. When it is the record object of
    /// one of this device's own skeleton cuts of the space that no peer
    /// has acknowledged, an administration connection to that peer, by any
    /// of them, stores the cut from now on
    /// ([`cuts_without_record`](Self::cuts_without_record)); when it is
    /// that of one of its own checkpoints that waits for votes, the device
    /// uploads it to that peer no more
    /// ([`records_to_upload`](Self::records_to_upload)).
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    pub(crate) async fn record_at_peer(
        &self,
        space: EventId,
        by: &[Acknowledger],
        locator: &frasil_adapter::Locator,
    ) {
        let mut state = self.lock().await;
        let mut records: BTreeSet<frasil_adapter::Locator> = Self::own_cut_records(&state, &space)
            .into_values()
            .collect();
        records.extend(self.own_waiting_records(&state, &space));
        if !records.contains(locator) {
            return;
        }
        let held = state.cut_records_at.entry(space).or_default();
        // Only the records of cuts that still wait are kept.
        held.retain(|(_, record)| records.contains(record));
        held.extend(by.iter().map(|by| (*by, *locator)));
    }

    /// This device's own skeleton cuts of a space that no peer has
    /// acknowledged and whose record object the always-on peer `by` has
    /// not been seen to hold whole: an administration connection to that
    /// peer holds them back (roster.md, "The record object"; peers.md,
    /// "Administration connections"). None while an erasure of the
    /// device's own waits among its skeleton events of the space: the
    /// cuts then go whether or not the peer holds their records, and the
    /// erasure after them, so that a record the peer refuses does not
    /// keep the erasure from it; an executed erasure removes the cuts and
    /// records with the space.
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    pub(crate) async fn cuts_without_record(
        &self,
        space: &EventId,
        by: &Acknowledger,
    ) -> BTreeSet<EventId> {
        if self.stores_cuts_without_records() {
            return BTreeSet::new();
        }
        let state = self.lock().await;
        if Self::own_erasure_pending_in(&state, space) {
            return BTreeSet::new();
        }
        let held = state.cut_records_at.get(space);
        Self::own_cut_records(&state, space)
            .into_iter()
            .filter(|(_, record)| !held.is_some_and(|held| held.contains(&(*by, *record))))
            .map(|(cut, _)| cut)
            .collect()
    }

    /// This device's own skeleton cuts of a space that no peer has
    /// acknowledged, with the record object each names.
    fn own_cut_records(
        state: &State,
        space: &EventId,
    ) -> BTreeMap<EventId, frasil_adapter::Locator> {
        let Some(replica) = state.replicas.get(space) else {
            return BTreeMap::new();
        };
        Self::own_skeleton_pending(state, space)
            .into_iter()
            .filter_map(|id| {
                let event = replica.event(id)?;
                let body = StorageBody::read(event.unverified_body()).ok()?;
                body.cut().map(|cut| (id, cut.record))
            })
            .collect()
    }

    /// The record objects of this device's own checkpoints of a space that
    /// wait for votes (roster.md, 3.15.4 Votes and effect), whether or not
    /// a peer acknowledged their cuts.
    fn own_waiting_records(
        &self,
        state: &State,
        space: &EventId,
    ) -> BTreeSet<frasil_adapter::Locator> {
        let Some(replica) = state.replicas.get(space) else {
            return BTreeSet::new();
        };
        let me = self.device_id();
        let facts = replica.checkpoint_facts();
        facts
            .pending
            .iter()
            .filter(|pending| pending.author == me)
            .filter_map(|pending| facts.parts.get(&pending.checkpoint))
            .map(|part| part.locator)
            .collect()
    }

    /// The record objects of this device's own checkpoints of a space that
    /// wait for votes that the always-on peer `by` has not been seen to
    /// hold whole while the device runs: the device uploads each to that
    /// peer, whether or not a peer acknowledged the checkpoint's cut, so
    /// that members who fetch the record from the peer can judge the
    /// checkpoint and vote for it (roster.md, "The record object").
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    pub(crate) async fn records_to_upload(
        &self,
        space: &EventId,
        by: &Acknowledger,
    ) -> Vec<frasil_adapter::Locator> {
        if self.stores_cuts_without_records() {
            return Vec::new();
        }
        let state = self.lock().await;
        let held = state.cut_records_at.get(space);
        self.own_waiting_records(&state, space)
            .into_iter()
            .filter(|record| !held.is_some_and(|held| held.contains(&(*by, *record))))
            .collect()
    }

    /// Makes this device store its skeleton cuts at its peers without
    /// uploading their record objects first, on an administration
    /// connection or when it relays a cut on a space's own connection, and
    /// upload none of them later, as a client that does not upload them
    /// would, so that a test can put a peer and the space's members in the
    /// state such a client leaves. Never for an application.
    #[doc(hidden)]
    pub fn store_cuts_without_records(&self, on: bool) {
        self.shared
            .cuts_without_records
            .store(on, std::sync::atomic::Ordering::Relaxed);
    }

    /// Makes this device write the record of each checkpoint it proposes in
    /// the first form (roster.md, 2.8, "The two forms") whatever the space
    /// needs, and sign it whatever slot entries that form gives, as a client
    /// without roster.md, 3.15.7, "The form of a proposal", does, so that a
    /// test can put a space in the state such a client leaves. Never for an
    /// application.
    #[doc(hidden)]
    pub fn propose_in_the_first_form(&self, on: bool) {
        self.shared
            .first_form_only
            .store(on, std::sync::atomic::Ordering::Relaxed);
    }

    /// Whether [`propose_in_the_first_form`](Self::propose_in_the_first_form)
    /// is on.
    pub(crate) fn proposes_first_form_only(&self) -> bool {
        self.shared
            .first_form_only
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Makes this device keep the witnesses of its partial replicas in
    /// memory only from now on, and drop those its store holds, as a client
    /// that does not store them would, so that a test can open a store
    /// without them. Never for an application.
    #[doc(hidden)]
    pub fn keep_witnesses_in_memory(&self, on: bool) {
        self.shared
            .witnesses_in_memory
            .store(on, std::sync::atomic::Ordering::Relaxed);
    }

    /// Makes this device take in a unit of a past it forgot that reaches it
    /// again, and collect units of that past by a snapshot unit after the
    /// checkpoint it keeps, as a client without the rules of roster.md,
    /// 3.15.6, "What a replica forgot", does, so that a test can open a
    /// store such a client leaves. Never for an application.
    #[doc(hidden)]
    pub fn take_in_forgotten_units(&self, on: bool) {
        self.shared
            .takes_in_forgotten
            .store(on, std::sync::atomic::Ordering::Relaxed);
    }

    /// Whether [`take_in_forgotten_units`](Self::take_in_forgotten_units)
    /// is on.
    pub(crate) fn takes_in_forgotten(&self) -> bool {
        self.shared
            .takes_in_forgotten
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Makes this device collect its own last event in a space as any
    /// other unit of a settled snapshot's cover, as a client without that
    /// exception of units.md, 3.7 Collecting, "At a replica", does, so that
    /// a test can open a store such a client leaves. Never for an
    /// application.
    #[doc(hidden)]
    pub fn collect_own_last_event(&self, on: bool) {
        self.shared
            .collects_own_last
            .store(on, std::sync::atomic::Ordering::Relaxed);
    }

    /// Whether [`collect_own_last_event`](Self::collect_own_last_event) is
    /// on.
    pub(crate) fn collects_own_last(&self) -> bool {
        self.shared
            .collects_own_last
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Lowers the most witnesses of a partial replica this device's store
    /// keeps in one log, so that a test can fill the bound with a few
    /// units. Never for an application.
    #[doc(hidden)]
    pub fn bound_witnesses_at_rest(&self, count: usize) {
        self.shared
            .witnesses_bound
            .store(count, std::sync::atomic::Ordering::Relaxed);
    }

    /// Shortens the silence before a Ping and the wait after it for each
    /// transport to a peer that this device opens from now on
    /// (transport.md, 3.15, "Keep-alive and silent loss"), so that a test
    /// of a silent transport does not wait a minute. Never for an
    /// application.
    #[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
    #[doc(hidden)]
    pub fn shorten_probe_waits(&self, silence: std::time::Duration, wait: std::time::Duration) {
        *self
            .shared
            .probe_waits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((silence, wait));
    }

    /// The silence before a Ping and the wait after it, or what a test
    /// shortened them to.
    #[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
    pub(crate) fn probe_waits(&self) -> (std::time::Duration, std::time::Duration) {
        self.shared
            .probe_waits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .unwrap_or_else(crate::peer::probe_waits)
    }

    /// Whether [`store_cuts_without_records`](Self::store_cuts_without_records)
    /// is on.
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    pub(crate) fn stores_cuts_without_records(&self) -> bool {
        self.shared
            .cuts_without_records
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Whether the pseudonym this device holds for `slot` is late under
    /// checkpoint `c` (peers.md, "Skeleton cuts", "A late enrolment"): its
    /// enrolment is neither named by `c`'s cut nor after `c`. A root, which
    /// every cut names for its slot, is never late.
    fn enrolment_late(state: &State, space: &EventId, slot: &SlotId, c: EventId) -> bool {
        let Some(pseudonym) = state.pseudonym(space, slot).map(|p| *p.device_id()) else {
            return false;
        };
        let Some(replica) = state.replicas.get(space) else {
            return false;
        };
        let Some(log) = replica.log() else {
            return false;
        };
        let Some(cut) = log
            .event(c)
            .and_then(frasil_peers::skeleton::named_twin)
            .and_then(|twin| log.event(twin))
            .and_then(frasil_peers::cut::read_cut)
        else {
            return false;
        };
        let Some(enrolment) = log.chain(&pseudonym).into_iter().find(|id| {
            log.event(*id).is_some_and(|event| {
                matches!(
                    StorageBody::read(event.unverified_body()),
                    Ok(StorageBody::Enrol { .. })
                )
            })
        }) else {
            return false;
        };
        let named = cut
            .slots
            .iter()
            .any(|entry| entry.pseudonym == Some(enrolment));
        !named && log.follows(enrolment, c) != Ok(true)
    }

    /// Whether this device's newest pseudonym cannot sign in this world:
    /// it is late under the checkpoint it follows, or another pseudonym
    /// holds its slot. Only an empty slot is enrolled again (peers.md,
    /// "Skeleton cuts", "A late enrolment").
    pub(crate) fn pseudonym_late(state: &State, space: &EventId) -> bool {
        let Some(replica) = state.replicas.get(space) else {
            return false;
        };
        if state
            .pseudonyms
            .get(space)
            .and_then(|held| held.last())
            .is_some_and(|(slot, signer)| {
                replica
                    .enrolled(slot)
                    .is_some_and(|enrolled| enrolled != *signer.device_id())
            })
        {
            return true;
        }
        let facts = replica.checkpoint_facts();
        let Some(c) = facts.following.or(facts.last()) else {
            return false;
        };
        state
            .pseudonyms
            .get(space)
            .and_then(|held| held.last())
            .is_some_and(|(slot, _)| Self::enrolment_late(state, space, slot, c))
    }

    /// The skeleton events of the device's own pseudonyms in a space, the
    /// root aside, that no peer has acknowledged yet.
    fn own_skeleton_pending(state: &State, space: &EventId) -> Vec<EventId> {
        let Some(held) = state.pseudonyms.get(space) else {
            return Vec::new();
        };
        let Some(log) = state.replicas.get(space).and_then(Replica::log) else {
            return Vec::new();
        };
        // A late pseudonym's events are sent too: a peer stores a late
        // skeleton event without effect and acknowledges it, so that what
        // cites it, a vote among them, is placed (peers.md, "Skeleton
        // cuts", "Late skeleton events").
        let mine: BTreeSet<DeviceId> = held.iter().map(|(_, p)| *p.device_id()).collect();
        state
            .outboxes
            .get(space)
            .map(|outbox| {
                outbox
                    .pending()
                    .filter(|((author, _), id)| mine.contains(author) && !is_root(log, **id))
                    .map(|(_, id)| *id)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Acknowledges awaited requests and snapshot units with a skeleton
    /// `ack` of this device's newest pseudonym in the space (peers.md,
    /// "Administration connections"; transport.md's awaiting report): its
    /// parents hold every awaited event the device holds. Returns the
    /// signed ack, or `None` when it holds none of them.
    ///
    /// # Errors
    ///
    /// The store's.
    #[cfg_attr(not(any(feature = "server", feature = "iroh")), allow(dead_code))]
    pub(crate) async fn acknowledge_awaited(
        &self,
        space: EventId,
        awaited: &[EventId],
    ) -> Result<Option<Vec<u8>>> {
        let mut state = self.lock().await;
        self.acknowledge_awaited_locked(&mut state, space, awaited)
            .await
    }

    /// As [`Self::acknowledge_awaited`], under the device's lock.
    pub(crate) async fn acknowledge_awaited_locked(
        &self,
        state: &mut State,
        space: EventId,
        awaited: &[EventId],
    ) -> Result<Option<Vec<u8>>> {
        let reading = self.read_timeline(state).await?;
        let Some((_, pseudonym)) = state.pseudonyms.get(&space).and_then(|p| p.last()) else {
            return Ok(None);
        };
        let author = *pseudonym.device_id();
        if Self::pseudonym_late(state, &space) {
            return Ok(None);
        }
        // A late pseudonym signs nothing after the checkpoint; nor does any,
        // an acknowledgement or a vote, while the skeleton and the roster
        // differ in this view, but a vote for a waiting checkpoint whose
        // record uses feature 4, and the vote owed for the cut of the
        // checkpoint in effect while they differ only by administrators its
        // record gives no slot, which acknowledges nothing else (peers.md,
        // 3.15).
        let in_effect_owed;
        let (awaited, alone) = match state.replicas.get(&space) {
            Some(replica) if replica.skeleton_differs() && !replica.votes_for_feature_slots() => {
                let last = replica.checkpoint_facts().last();
                match Self::cut_vote_owed_for(state, &space) {
                    Some(c)
                        if Some(c) == last
                            && awaited.contains(&c)
                            && replica.votes_for_cut_in_effect() =>
                    {
                        in_effect_owed = [c];
                        (&in_effect_owed[..], true)
                    }
                    _ => return Ok(None),
                }
            }
            _ => (awaited, false),
        };
        let replica = state.replicas.get(&space).ok_or(Error::UnknownSpace)?;
        // Nothing is signed in a space that needs a later version.
        if replica.needs_later_version() {
            return Ok(None);
        }
        let Some(log) = replica.log() else {
            return Ok(None);
        };
        // A checkpoint the device does not build on is never cited: the
        // acknowledgement would vote for it (roster.md, 3.15.7, section 4).
        // Nor is a request the device passes over beside a checkpoint
        // concurrent with the one followed (roster.md, 3.15.7,
        // "Following").
        let avoided = replica.checkpoint_facts().avoided();
        let last = replica.checkpoint_facts().last();
        // A request of the past of the checkpoint in effect counts as
        // judged: any skeleton event after the checkpoint acknowledges it,
        // which never cites it, and one the device forgot it never fetches
        // (peers.md, 3.15, and "Skeleton cuts", "Requests of the cut's
        // past").
        let of_past =
            |id: &EventId| last.is_some_and(|c| !log.contains(*id) || log.precedes(*id, c));
        let held: Vec<EventId> = awaited
            .iter()
            .copied()
            .filter(|id| {
                log.contains(*id)
                    && !of_past(id)
                    && crate::checkpoints::reaches_avoided(log, &avoided, &[*id]).is_none()
                    && !replica.passes_over(log, *id)
            })
            .collect();
        let past = awaited.iter().any(of_past)
            && last.is_some_and(|c| {
                !log.events().any(|event| {
                    event.author() == &author
                        && (event.parents().contains(&c) || log.follows(event.id(), c) == Ok(true))
                })
            });
        if held.is_empty() && !past {
            return Ok(None);
        }
        let (seq, prev) = Self::next(state, &space, &author);
        // The vote owed for the cut in effect while the skeleton and the
        // roster differ cites that checkpoint and the pseudonym's own last
        // event alone, so that it acknowledges nothing else (peers.md,
        // 3.15).
        let mut parents = if alone {
            prev.into_iter().collect()
        } else {
            replica.parents(prev)
        };
        parents.extend(held);
        // An awaiting report can have been sent before a cut took effect.
        // Adding its requests must not reintroduce a concurrent event that
        // the checkpoint fence removed (peers.md, "The administrator's
        // duties"). An acknowledgement after the checkpoint suffices for
        // requests of its past, and a late request needs none.
        parents = crate::checkpoints::fence(
            log,
            replica.checkpoint_facts().following.or(last),
            prev,
            parents,
        );
        parents.sort_unstable();
        parents.dedup();
        parents.truncate(frasil_events::kind::MAX_PARENTS);
        let cuts = replica.cuts_for(&parents)?;
        let pseudonym = &state.pseudonyms[&space].last().expect("held").1;
        let signed = writer::storage_event(
            pseudonym,
            space,
            seq,
            prev,
            parents,
            cuts,
            &StorageBody::Ack,
        );
        let event = frasil_events::decode(&signed).map_err(Error::class)?;
        let mut batch = Batch {
            signs: true,
            ..Batch::default()
        };
        put_own(state, &mut batch, &space, &event, &pending_record(&event))?;
        state.vault.commit(batch).await?;
        let id = event.id();
        let replica = state.replicas.get_mut(&space).ok_or(Error::UnknownSpace)?;
        replica.place(vec![event.clone()]);
        state
            .outboxes
            .entry(space)
            .or_default()
            .add(*event.author(), event.seq(), id);
        self.settle(state, space, vec![id], reading).await?;
        Ok(Some(signed))
    }

    /// Signs a skeleton event of this device's newest pseudonym in the
    /// space, such as an erasure (peers.md, "Erasure"), and commits it: the
    /// device's administration connections take it to each peer.
    ///
    /// # Errors
    ///
    /// [`Error::NotAllowed`] while the device holds no pseudonym there;
    /// [`Error::SyncBeforeWriting`]; the store's.
    pub(crate) async fn sign_skeleton(
        &self,
        space: EventId,
        body: &StorageBody,
    ) -> Result<EventId> {
        let mut state = self.lock().await;
        Self::check_may_write_units(&state, &space)?;
        if Self::pseudonym_late(&state, &space) {
            return Err(Error::NotAllowed(
                "this pseudonym cannot sign in the current skeleton",
            ));
        }
        let author = *state
            .pseudonyms
            .get(&space)
            .and_then(|p| p.last())
            .ok_or(Error::NotAllowed(
                "the device holds no pseudonym in the space",
            ))?
            .1
            .device_id();
        let replica = state.replicas.get(&space).ok_or(Error::UnknownSpace)?;
        let (seq, prev) = Self::next(&state, &space, &author);
        let parents = replica.parents(prev);
        let cuts = replica.cuts_for(&parents)?;
        let pseudonym = &state.pseudonyms[&space].last().expect("held").1;
        let signed = writer::storage_event(pseudonym, space, seq, prev, parents, cuts, body);
        self.commit_signed(&mut state, space, &signed).await
    }

    pub(crate) fn signer(&self) -> &Signer {
        &self.shared.keys.signer
    }

    /// The identity seed, which signs `Identify` (transport.md, "The
    /// member handshake: the initiator, and Identify").
    #[cfg_attr(not(feature = "iroh"), allow(dead_code))]
    pub(crate) fn keys(&self) -> &Keys {
        &self.shared.keys
    }

    /// Commits, places and judges an event this device signed.
    pub(crate) async fn commit_signed(
        &self,
        state: &mut State,
        space: EventId,
        signed: &[u8],
    ) -> Result<EventId> {
        self.commit_own(state, space, signed, None).await
    }

    /// Takes list events into the device's lists, and judges every space
    /// again when one is new.
    pub(crate) async fn keep_lists(&self, state: &mut State, events: Vec<Vec<u8>>) -> Result<()> {
        if self.keep_list_events(state, events).await? {
            let reading = self.read_timeline(state).await?;
            let spaces: Vec<EventId> = state.replicas.keys().copied().collect();
            let mut judged = Vec::new();
            for space in spaces {
                // What an earlier call left is not this pass's change:
                // every space is judged after it here.
                let earlier = state
                    .replicas
                    .get_mut(&space)
                    .map(Replica::take_changes)
                    .unwrap_or_default();
                Box::pin(self.settle_one(state, space, Vec::new(), reading)).await?;
                if let Some(replica) = state.replicas.get_mut(&space) {
                    // Left in place for the next settle, as before: only
                    // read here.
                    let (for_others, log) = replica.take_changes();
                    replica.keep_changes(earlier.0 || for_others, earlier.1 || log);
                    judged.push((space, for_others, log));
                }
            }
            Box::pin(self.settle_readers(state, judged, reading, true)).await?;
            Self::check_provisional_snapshots(state);
            Self::note_named_elsewhere(state);
        }
        Ok(())
    }

    /// The identity seed, which the member handshake's endpoint key
    /// derives from.
    #[cfg(feature = "iroh")]
    pub(crate) fn identity_seed(&self) -> Secret {
        self.shared.keys.identity_seed.clone()
    }

    #[cfg_attr(not(feature = "iroh"), allow(dead_code))]
    pub(crate) fn xwing_seed(&self) -> &Secret {
        &self.shared.keys.xwing_seed
    }

    /// The platform.
    pub fn platform(&self) -> &Platform {
        &self.shared.platform
    }

    /// The adapter registry.
    pub fn registry(&self) -> &AdapterRegistry {
        &self.shared.registry
    }

    /// What `continuity` found when the store was opened.
    pub async fn continuity(&self) -> Continuity {
        self.lock().await.vault.continuity()
    }

    /// Whether this device may sign every kind of event in a space: always,
    /// unless it was restored and has not synced the space since
    /// (at-rest.md, "After a restore"), a space event it may have placed
    /// before waits again for its parents there or in a space whose view
    /// decides who receives keys there (units.md, 3.15 Partial replicas,
    /// "Keeping what it placed"), it holds there or in such a space a space
    /// event by another author that administered that it cannot judge yet,
    /// for a bounded time, 60 seconds at most per author and 180 per space
    /// (roster.md, 3.18 Handing out keys while an event waits), or it
    /// follows the space only to check a
    /// welcome (admission.md, 3.10 Welcomes, "Taking a welcome").
    pub async fn may_sign(&self, space: &EventId) -> bool {
        Self::check_may_sign(&*self.lock().await, space).is_ok()
    }

    /// Whether no edit in a space waits for something that ends by itself:
    /// its [`write_state`](Self::write_state) is not
    /// [`WriteState::Waiting`](crate::WriteState::Waiting), and the device
    /// does not follow the space only to check a welcome, which ends by
    /// itself too. A space the device does not hold waits for nothing: as
    /// for a refusal, the answer is `true`, and an edit says why it fails.
    /// The one place that derives
    /// [`Space::is_write_ready`](crate::Space::is_write_ready) from the
    /// write state. A replica whose space event waits again still writes
    /// there ([`may_sign`](Self::may_sign)).
    pub(crate) async fn may_write(&self, space: &EventId) -> bool {
        let mut state = self.lock().await;
        match self.write_state_in(&mut state, space) {
            Ok(write) => !write.is_waiting(),
            Err(_) => !state.hidden(space),
        }
    }

    /// The counts of the welcomes this device received with no exchange
    /// that named their approver.
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    pub(crate) fn welcome_counts(&self) -> &WelcomeCounts {
        &self.shared.welcome_counts
    }

    /// The spaces routes of the device's own are taking up, each with how
    /// many are ([`Engine::take_up`]).
    pub(crate) fn taking_up(&self) -> &std::sync::Mutex<BTreeMap<EventId, usize>> {
        &self.shared.taking_up
    }

    /// Marks the device closed: from now on a welcome's check settles
    /// nothing and no welcome is taken (admission.md, 3.10 Welcomes,
    /// "Taking a welcome"). The client's close calls this first.
    pub(crate) fn close_checks(&self) {
        self.shared
            .closed
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Notes a space whose check of a welcome from the mailbox, presented
    /// to peers, a route of the device's own took over.
    pub(crate) fn note_retaken(&self, space: EventId) {
        self.shared
            .retaken
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(space);
    }

    /// Whether `space` was noted by [`Self::note_retaken`] since it was last
    /// presented, which this takes back: its peer connections then attach
    /// it afresh, as for a space the device forgot and follows again.
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    pub(crate) fn take_retaken(&self, space: &EventId) -> bool {
        self.shared
            .retaken
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(space)
    }

    /// Whether [`Self::close_checks`] was called.
    pub(crate) fn is_closed(&self) -> bool {
        self.shared.closed.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// What the device's member connections share.
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    pub(crate) fn links(&self) -> std::sync::MutexGuard<'_, crate::links::Links> {
        self.shared
            .links
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether a member connection serves a space: an attach of it is
    /// admitted.
    #[cfg_attr(
        not(all(
            any(feature = "server", feature = "iroh", feature = "server-socket"),
            feature = "adapter-blobs"
        )),
        allow(dead_code)
    )]
    pub(crate) fn member_attached(&self, space: &EventId) -> bool {
        self.links().attached(space)
    }

    /// The table of where each space stands with its sources.
    pub(crate) fn sync_table(&self) -> &crate::sync_state::Table {
        &self.shared.sync_sources
    }

    /// Changes as they happen: events placed, by space.
    pub fn subscribe(&self) -> broadcast::Receiver<Notice> {
        self.shared.notices.subscribe()
    }

    pub(crate) fn notices(&self) -> &broadcast::Sender<Notice> {
        &self.shared.notices
    }

    /// What becomes of welcomes whose checks pass, from now on.
    pub(crate) fn subscribe_welcomes(&self) -> broadcast::Receiver<WelcomeNews> {
        self.shared.welcome_news.subscribe()
    }

    /// The spaces and logs the device forgets, from now on.
    #[cfg_attr(not(feature = "index"), allow(dead_code))]
    pub(crate) fn subscribe_forgotten(&self) -> broadcast::Receiver<EventId> {
        self.shared.forgotten.subscribe()
    }

    /// Tells the application's events what became of a welcome.
    pub(crate) fn welcome_news(&self, news: WelcomeNews) {
        let _ = self.shared.welcome_news.send(news);
    }

    /// Whether the device holds unrequested welcomes, as a cell.
    pub(crate) fn holds_unrequested_cell(&self) -> &std::sync::atomic::AtomicBool {
        &self.shared.holds_unrequested
    }

    /// Asks the space's connections for the chunks `chunks` of an object,
    /// at a priority: each connection to a peer that serves the space
    /// fetches those the device lacks, most urgent first, and each member
    /// connection asks a member that announced the object. The chunks are
    /// wanted while the [`Fetch`](crate::fetch::Fetch) returned is held:
    /// cancelling or dropping it stops a transfer for it before its next
    /// slice, and a chunk that arrives for it alone is then not kept. An
    /// end past the object's last chunk means to its end. The
    /// [`Fetch`](crate::fetch::Fetch) says when the space's connections
    /// gave the object up, at once when they did before the request was
    /// made.
    ///
    /// Every chunk is checked as it arrives, as for any fetch (units.md,
    /// 3.3 Reading an object), and kept beside what the device holds of
    /// the object, which becomes whole once every chunk is here. A request
    /// does not keep a blob: the chunks it brings of one the device held
    /// nothing of are the cache's (at-rest.md, "Retention", recording),
    /// and the device fetches no other chunk of it by itself.
    pub fn fetch_chunks(
        &self,
        space: EventId,
        locator: frasil_adapter::Locator,
        chunks: core::ops::Range<u64>,
        priority: crate::fetch::FetchPriority,
    ) -> crate::fetch::Fetch {
        self.shared.fetches.add(space, locator, chunks, priority)
    }

    /// The requests for chunks made of this device.
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    pub(crate) fn fetches(&self) -> &Arc<crate::fetch::Requests> {
        &self.shared.fetches
    }

    /// Detected loss, from now on (units.md, 3.13 "Detected loss"): a peer
    /// that withholds or rolled back, and a member's junk head statement.
    pub fn losses(&self) -> broadcast::Receiver<Loss> {
        self.shared.losses.subscribe()
    }

    /// The spaces and classes of loss reported against a peer or a member
    /// since the device opened.
    pub fn lost_by(&self, by: &Acknowledger) -> BTreeSet<(EventId, LossClass)> {
        self.shared
            .lost
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|(who, _, _)| who == by)
            .map(|(_, space, class)| (*space, *class))
            .collect()
    }

    /// Each change, from now on, of whether a space needs a later version
    /// than this build, numbered as [`State::later`] numbers it.
    pub(crate) fn later_news(&self) -> broadcast::Receiver<crate::later_version::LaterNews> {
        self.shared.later_news.subscribe()
    }

    /// The spaces this device may sign in again after a restore, from now
    /// on, each once it has synced the space (at-rest.md, 3.6 "After a
    /// restore", step 2). A space it may already sign in is never sent.
    pub fn write_ready(&self) -> broadcast::Receiver<EventId> {
        self.shared.write_ready.subscribe()
    }

    /// The spaces whose administering devices acted on this device's
    /// leave requests, from now on, each as the acknowledgement that
    /// settles the last of its requests there arrives (admission.md, 3.17
    /// Leave requests, "An acknowledgement at the leaver"). A space whose
    /// requests the roster settled, as when the device holds its removal,
    /// is not sent.
    pub fn leave_acted(&self) -> broadcast::Receiver<EventId> {
        self.shared.leave_acted.subscribe()
    }

    /// Tells every holder of [`Engine::leave_acted`] of a space.
    pub(crate) fn report_leave_acted(&self, space: EventId) {
        let _ = self.shared.leave_acted.send(space);
    }

    /// Each change of the list members of this device's person, or of
    /// their revocations, as this device takes the list's events.
    pub(crate) fn devices_changed(&self) -> broadcast::Receiver<()> {
        self.shared.devices_changed.subscribe()
    }

    /// What the device finds of key sets, from now on: each statement that
    /// contradicts a pin, once, and a failed check of this device's own
    /// derivation (crypto.md, 2.7 and 3.12).
    pub fn key_set_news(&self) -> broadcast::Receiver<crate::key_sets::KeySetNews> {
        self.shared.key_set_news.subscribe()
    }

    /// Tells every holder of [`Engine::key_set_news`].
    pub(crate) fn report_key_set(&self, news: crate::key_sets::KeySetNews) {
        let _ = self.shared.key_set_news.send(news);
    }

    /// This device's key-set statement, once derived.
    pub(crate) fn own_key_set_cell(&self) -> &Arc<tokio::sync::OnceCell<crate::key_sets::Derived>> {
        &self.shared.own_key_set
    }

    /// This engine, held without keeping it open.
    pub(crate) fn downgrade(&self) -> WeakEngine {
        WeakEngine(Arc::downgrade(&self.shared))
    }

    /// Reports a loss: kept, and sent to every holder of [`Engine::losses`].
    pub(crate) fn report_loss(&self, loss: Loss) {
        self.shared
            .lost
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert((loss.by, loss.space, loss.class));
        let _ = self.shared.losses.send(loss);
    }

    /// Objects as they become whole at this device, and as it drops them,
    /// by space.
    #[cfg_attr(not(feature = "adapter-blobs"), allow(dead_code))]
    pub(crate) fn subscribe_arrivals(
        &self,
    ) -> broadcast::Receiver<(EventId, frasil_adapter::Locator)> {
        self.shared.arrivals.subscribe()
    }

    /// Objects as they become whole at this device, by space, and not as
    /// it drops them: member connections announce them (units.md, "Sync",
    /// sources between members).
    #[cfg(feature = "iroh")]
    pub(crate) fn subscribe_wholes(
        &self,
    ) -> broadcast::Receiver<(EventId, frasil_adapter::Locator)> {
        self.shared.wholes.subscribe()
    }

    /// Tells blob feeds and member connections that an object became
    /// whole, and that it is no longer withdrawn; no connection of the
    /// space counts as lacking it any more.
    pub(crate) fn arrived(&self, space: EventId, locator: frasil_adapter::Locator) {
        let mut id = [0; 32];
        id.copy_from_slice(&locator[..32]);
        self.shared
            .withdrawn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&(space, id));
        self.shared.fetches.arrived(&space, &locator);
        let _ = self.shared.arrivals.send((space, locator));
        let _ = self.shared.wholes.send((space, locator));
    }

    /// Tells blob feeds and observers that the device dropped an object it
    /// held.
    pub(crate) fn dropped(&self, space: EventId, locator: frasil_adapter::Locator) {
        let _ = self.shared.arrivals.send((space, locator));
    }

    /// Forgets what the device found out about an object's stored bytes
    /// since it opened: that every step of units.md, 3.3 passed on them,
    /// and the hash of their plaintext. What the device holds of the
    /// object from now on is checked from the start.
    pub(crate) fn forget_checks(&self, space: &EventId, object_id: &[u8; 32]) {
        self.shared
            .verified
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|(of, locator), _| of != space || locator[..32] != object_id[..]);
        self.shared
            .content_hashes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|(_, locator), _| locator[..32] != object_id[..]);
    }

    /// The hash of an object's plaintext, if a read computed it since the
    /// device opened and the device dropped nothing of the object since.
    #[cfg(feature = "adapter-blobs")]
    pub(crate) fn content_hash(
        &self,
        space: &EventId,
        locator: &frasil_adapter::Locator,
    ) -> Option<[u8; 32]> {
        self.shared
            .content_hashes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&(*space, *locator))
            .copied()
    }

    /// Keeps the hash of an object's plaintext that a read computed.
    #[cfg(feature = "adapter-blobs")]
    pub(crate) fn keep_content_hash(
        &self,
        space: EventId,
        locator: frasil_adapter::Locator,
        hash: [u8; 32],
    ) {
        self.shared
            .content_hashes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert((space, locator), hash);
    }

    /// The open readers of the device's objects.
    pub(crate) fn shared_readers(&self) -> &Arc<crate::reading::Readers> {
        &self.shared.readers
    }

    /// The objects that reads are using.
    pub(crate) fn uses(&self) -> &Arc<crate::retention::Uses> {
        &self.shared.uses
    }

    /// The `object` records being written without the device's lock.
    pub(crate) fn part_writes(&self) -> &Arc<crate::objects::PartWrites> {
        &self.shared.part_writes
    }

    /// The budget of the blob cache, as the device was told.
    pub(crate) fn blob_cache_cell(&self) -> &std::sync::atomic::AtomicU64 {
        &self.shared.blob_cache
    }

    /// Whether the device keeps every blob, as it was told.
    pub(crate) fn keep_all_blobs_cell(&self) -> &std::sync::atomic::AtomicBool {
        &self.shared.keep_all_blobs
    }

    /// `T` on the device's timeline now (overview.md, "The local
    /// timeline").
    pub(crate) fn timeline_now(&self, state: &mut State) -> u64 {
        self.reading_now(state).timeline
    }

    /// The timeline and the wall clock now, as read, nothing kept.
    pub(crate) fn reading_now(&self, state: &mut State) -> Reading {
        let mono = self.shared.platform.clock.monotonic();
        let wall = self.shared.platform.clock.wall();
        state.timeline.read(mono, wall)
    }

    /// Notes that an object was read whole, every step passing; with
    /// `step_7`, by a reader that holds `k(S)`, so that step 7 was one.
    #[cfg_attr(not(feature = "adapter-blobs"), allow(dead_code))]
    pub(crate) fn mark_verified(
        &self,
        space: EventId,
        locator: frasil_adapter::Locator,
        step_7: bool,
    ) {
        let mut verified = self
            .shared
            .verified
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let ran = verified.entry((space, locator)).or_insert(step_7);
        *ran |= step_7;
    }

    /// Whether an object was read whole since the device opened, every
    /// step a reader runs passing, step 7 too when `step_7`. A reader
    /// that relies on it runs step 0 again first while the replica has not
    /// found the stored bytes to hash to the locator since a part was
    /// kept, so that what passed is what it reads.
    #[cfg_attr(not(feature = "adapter-blobs"), allow(dead_code))]
    pub(crate) fn is_verified(
        &self,
        space: &EventId,
        locator: &frasil_adapter::Locator,
        step_7: bool,
    ) -> bool {
        self.shared
            .verified
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&(*space, *locator))
            .is_some_and(|ran| *ran || !step_7)
    }

    /// Records that a held object was withdrawn.
    pub(crate) fn mark_withdrawn(&self, space: EventId, object_id: [u8; 32]) {
        self.shared
            .withdrawn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert((space, object_id));
    }

    /// Whether a held object of the space was withdrawn since the device
    /// opened, and not held again.
    #[cfg_attr(not(feature = "adapter-blobs"), allow(dead_code))]
    pub(crate) fn is_withdrawn(&self, space: &EventId, object_id: &[u8; 32]) -> bool {
        self.shared
            .withdrawn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&(*space, *object_id))
    }

    pub(crate) fn shared_providers(&self) -> &std::sync::Mutex<crate::held::Providers> {
        &self.shared.providers
    }

    /// Whether a space is kept in memory only (at-rest.md, "A memory-only
    /// log"): its deposits are then kept in memory too.
    pub(crate) async fn is_memory_only(&self, space: &EventId) -> bool {
        self.lock().await.vault.is_memory_only(&space.0)
    }

    pub(crate) async fn lock_erasure(&self) -> MutexGuard<'_, ()> {
        self.shared.erasure_settling.lock().await
    }

    pub(crate) async fn lock(&self) -> MutexGuard<'_, State> {
        #[cfg_attr(not(feature = "partial-replicas"), allow(unused_mut))]
        let mut state = self.shared.state.lock().await;
        #[cfg(feature = "partial-replicas")]
        if self
            .shared
            .partial_unapplied
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            for replica in state.replicas.values_mut() {
                replica.make_partial();
            }
        }
        state
    }

    #[cfg_attr(not(feature = "ext-invite-links"), allow(unused_variables))]
    pub(crate) fn me(&self, state: &State) -> Me {
        Me {
            device: self.device_id(),
            xwing_seed: self.shared.keys.xwing_seed.clone(),
            #[cfg(feature = "ext-invite-links")]
            invites: state.invites.me(),
            recovering: state.recovering.as_ref().and_then(|r| r.opener()),
            person: state.person,
        }
    }

    // -- Time

    /// A reading of the device's timeline (overview.md, "The local
    /// timeline"). The device keeps one at rest at least once a minute.
    pub async fn reading(&self) -> Result<Reading> {
        let mut state = self.lock().await;
        self.read_timeline(&mut state).await
    }

    pub(crate) async fn read_timeline(&self, state: &mut State) -> Result<Reading> {
        let mono = self.shared.platform.clock.monotonic();
        let wall = self.shared.platform.clock.wall();
        let reading = state.timeline.read(mono, wall);
        if mono.saturating_sub(state.last_kept) >= KEEP_READING_EVERY {
            state.vault.keep_reading(&reading).await?;
            state.last_kept = mono;
        }
        Ok(reading)
    }

    /// [`read_timeline`](Self::read_timeline), keeping the reading at rest
    /// in `batch` when it is due, rather than in a commit of its own.
    fn read_timeline_in(
        state: &mut State,
        platform: &Platform,
        batch: &mut Batch,
    ) -> Result<Reading> {
        let mono = platform.clock.monotonic();
        let wall = platform.clock.wall();
        let reading = state.timeline.read(mono, wall);
        if mono.saturating_sub(state.last_kept) >= KEEP_READING_EVERY {
            state.vault.keep_reading_in(batch, &reading)?;
        }
        Ok(reading)
    }

    /// Keeps the timeline's reading at rest, as at shutdown.
    ///
    /// # Errors
    ///
    /// The store's.
    pub async fn keep_reading(&self) -> Result<()> {
        let mut state = self.lock().await;
        let mono = self.shared.platform.clock.monotonic();
        let wall = self.shared.platform.clock.wall();
        let reading = state.timeline.read(mono, wall);
        state.vault.keep_reading(&reading).await?;
        state.last_kept = mono;
        Ok(())
    }

    // -- Loading

    /// Refreshes one space as the device opens, with what the other spaces
    /// give it at this pass. Returns whether what it gives others changed.
    fn refresh_loaded(&self, state: &mut State, space: &EventId, now: Reading) -> bool {
        let mut replica = state.replicas.remove(space).expect("loaded");
        replica.set_settle_reading(now);
        let (earlier_for_others, earlier_log) = replica.take_changes();
        let views: Vec<(EventId, crate::granted::GrantedView<'_>)> = state
            .replicas
            .iter()
            .filter_map(|(id, r)| {
                r.facts()
                    .map(|f| (*id, crate::granted::GrantedView::new(f, &state.lists)))
            })
            .collect();
        let facts: BTreeMap<EventId, &crate::granted::GrantedView<'_>> =
            views.iter().map(|(id, view)| (*id, view)).collect_map();
        let grant_seeds: BTreeMap<EventId, BTreeMap<EventId, [u8; 32]>> = state
            .replicas
            .iter()
            .map(|(id, r)| (*id, r.grant_seeds()))
            .collect_map();
        replica.refresh(
            &self.me(state),
            &self.shared.registry,
            &crate::replica::Others {
                lists: &state.lists,
                spaces: &facts,
                grant_seeds: &grant_seeds,
                keys: &state.ring,
                #[cfg(feature = "ext-recovery-agent")]
                agents: Some(crate::recovery_agent::Agents {
                    now,
                    sights: &state.list_sights,
                    vouched: state.agents.vouched.get(space),
                }),
                #[cfg(feature = "ext-restricted-spaces")]
                replicas: &state.replicas,
            },
        );
        let (for_others, log) = replica.take_changes();
        replica.keep_changes(earlier_for_others || for_others, earlier_log || log);
        replica.read_copies_again();
        replica.note_unjudged(&self.device_id(), state.clock.monotonic());
        state.replicas.insert(*space, replica);
        for_others
    }

    /// Drops each unit of the past `space` forgot that the replica holds as
    /// late although the record of the checkpoint it keeps places it
    /// (roster.md, 3.15.6, "What a replica forgot"), in one commit with the
    /// deletion of its `event` record and the `dropped` record that keeps
    /// it (at-rest.md, 3.4 "Forgetting before a checkpoint"). Returns
    /// whether it dropped any; the caller refreshes the space again.
    async fn drop_forgotten_copies(state: &mut State, space: &EventId) -> Result<bool> {
        let Some(replica) = state.replicas.get_mut(space) else {
            return Ok(false);
        };
        let dropped = replica.drop_copies_of_the_forgotten_past();
        if dropped.is_empty() {
            return Ok(false);
        }
        if !state.vault.is_memory_only(&space.0) && state.vault.has_log(&space.0) {
            let mut batch = Batch::default();
            for id in &dropped {
                state
                    .vault
                    .delete(&mut batch, &space.0, Table::Event, &id.0);
            }
            if let Some((checkpoints, released)) = state
                .replicas
                .get(space)
                .map(|replica| (replica.checkpoint_state(), replica.released_envelopes()))
            {
                let deleted = dropped.iter().map(|id| id.0).collect();
                put_checkpoint_records(&state.vault, &mut batch, &space.0, &checkpoints, &deleted)
                    .await?;
                delete_released_envelopes(&state.vault, &mut batch, &space.0, &released).await?;
            }
            state.vault.commit(batch).await?;
        }
        Ok(true)
    }

    async fn load(&self) -> Result<()> {
        let mut state = self.lock().await;
        let logs: Vec<([u8; 32], LogKind)> =
            state.vault.logs().map(|(id, kind)| (*id, kind)).collect();
        for (log, kind) in &logs {
            if *kind != LogKind::DeviceList {
                continue;
            }
            let mut events = Vec::new();
            for (_, value) in state.vault.scan(log, Table::Event).await? {
                if let TableValue::Event(record) = value
                    && let Ok(event) = frasil_events::decode(&record.signed)
                {
                    if let Some(reading) = record.first_sight {
                        state.list_sights.insert(event.id(), reading);
                    }
                    events.push(event);
                }
            }
            // A list this device forgot the earlier events of: its kept
            // checkpoint (key 7) and the IDs it dropped (identity.md, "List
            // checkpoints", "Forgetting").
            let kept = log_state(&state.vault, log).await?;
            let dropped: Vec<EventId> = checkpoint_records(&state.vault, log)
                .await?
                .dropped_ids()
                .map(EventId)
                .collect();
            if let Some(list) =
                crate::lists::from_events(&events, kept.kept_checkpoint.map(EventId), &dropped)
                    .or_else(|| crate::lists::from_events(&events, None, &[]))
            {
                state.lists.insert(*log, list);
            }
        }
        for (log, kind) in logs {
            let space = EventId(log);
            // A log followed only to check a welcome: it is forgotten as
            // the device opens (at-rest.md, "Tables", `log` kind 3).
            if kind == LogKind::Checking {
                state.checked_at_open.push(space);
                continue;
            }
            // A space held for the application is loaded as any space, and
            // stays held (at-rest.md, "Tables", `log` kind 4).
            if kind != LogKind::Space && kind != LogKind::Held {
                continue;
            }
            let mut replica = Replica::new(space);
            let mut events = Vec::new();
            // Decoded, each signature checked again, at once where there
            // are threads.
            let decoded = state
                .vault
                .scan_reading(
                    &log,
                    Table::Event,
                    crate::parallel::EVENT_WORK,
                    |_, value| match value {
                        // An event kept alone is never judged: it is read
                        // back with what the log keeps of its checkpoints.
                        TableValue::Event(record)
                            if record.state == frasil_store::tables::EventState::KeptAlone =>
                        {
                            Some(Err(record.signed))
                        }
                        TableValue::Event(record) => {
                            frasil_events::decode(&record.signed).ok().map(|event| {
                                // What forgetting froze of a kept unit: a
                                // unit whose content no path reached is
                                // valid by the write rule.
                                let frozen = record.frozen.as_ref().and_then(|at_rest| {
                                    crate::frozen::from_record(
                                        record.state,
                                        record.class.as_deref(),
                                        at_rest,
                                    )
                                });
                                let status = match &frozen {
                                    Some((_, status)) => Some(*status),
                                    None => recorded_status(&record),
                                };
                                let judged_whole = judged_whole(&record);
                                let held_valid = held_valid(&event, &record);
                                let provisional = provisional_valid(&event, &record);
                                Ok((
                                    record.first_sight,
                                    event,
                                    status,
                                    frozen.map(|f| f.0),
                                    (judged_whole, held_valid, provisional),
                                ))
                            })
                        }
                        _ => None,
                    },
                )
                .await?;
            // The verdicts the records keep: a log whose past before its
            // kept checkpoint this device forgot holds those of what it
            // kept of that past (roster.md, 3.15.6).
            let mut recorded = BTreeMap::new();
            // The space events the store holds, by author: those not placed
            // once the store's witnesses are back may have been placed
            // before (units.md, 3.15 Partial replicas, "Keeping what it
            // placed").
            let mut stored_space_events = Vec::new();
            // A partial replica's witnesses, kept alone (state 6) beside
            // the envelopes of checkpoints: units, where an envelope is a
            // space event (units.md, 3.15 Partial replicas, "Keeping what
            // it placed").
            let mut witnesses = Vec::new();
            let mut checkpoints = checkpoint_records(&state.vault, &log).await?;
            for decoded in decoded {
                let (first_sight, event, status, frozen, (judged_whole, held_valid, provisional)) =
                    match decoded {
                        Ok(decoded) => decoded,
                        Err(signed) => {
                            match frasil_events::decode(&signed) {
                                Ok(event) if event.kind() == kind::UNIT => witnesses.push(event),
                                _ => checkpoints.kept_envelopes.push(signed),
                            }
                            continue;
                        }
                    };
                if event.kind() == kind::SPACE {
                    stored_space_events.push((event.id(), *event.author()));
                }
                if let Some(reading) = first_sight {
                    replica.set_first_sight(event.id(), reading);
                }
                if let Some(status) = status {
                    recorded.insert(event.id(), status);
                }
                if judged_whole {
                    replica.checkpoints.judged_whole.insert(event.id());
                }
                if held_valid {
                    replica.note_held_valid(event.id());
                }
                if provisional {
                    replica.note_provisional_at_rest(event.id());
                }
                if let Some(frozen) = frozen {
                    if let Some(by) = frozen.voided_by.first() {
                        replica.checkpoints.recorded_by.insert(event.id(), *by);
                    }
                    replica.frozen_content.insert(event.id(), frozen);
                }
                events.push(event);
            }
            let mut recorded = Some(recorded);
            for (item, value) in state.vault.scan(&log, Table::Key).await? {
                if let TableValue::Key(KeyValue::Bundle(bundle)) = value {
                    match item.split_first() {
                        Some((&code, rest)) if code == StoredKeyKind::Rotation.code() => {
                            if let Ok(id) = <[u8; 32]>::try_from(rest) {
                                replica.keep_secrets(EventId(id), secrets_of(&bundle));
                            }
                        }
                        Some((&code, rest)) if code == StoredKeyKind::StateReceivedWhole.code() => {
                            if let (Ok(set), Some(content)) =
                                (RotationSet::decode(rest), &bundle.content)
                            {
                                replica.keep_state(set, Zeroizing::new(*content.expose()));
                            }
                        }
                        _ => {}
                    }
                }
            }
            let mut checkpoints = (!checkpoints.is_empty()).then_some(checkpoints);
            let mut claiming: Option<[u8; 32]> = None;
            for (_, value) in state.vault.scan(&log, Table::State).await? {
                // Key 6: a claim begun in this log and not signed
                // (ext-invite-links.md, "Records at rest").
                if let TableValue::State(log_state) = &value {
                    claiming = log_state.claiming;
                }
                // Key 4: the grants a sent leave request named (admission.md,
                // 3.17 Leave requests).
                if let Some(grants) = frasil_store::leave::left(&value) {
                    state
                        .leaves
                        .left
                        .insert(EventId(log), grants.iter().copied().map(EventId).collect());
                }
                // ext-guests.md's key 3: the last completed sync.
                #[cfg(feature = "ext-guests")]
                if let TableValue::State(log_state) = &value
                    && let Some(at) = log_state.last_sync
                {
                    state.guests.last_sync.insert(EventId(log), at);
                }
                // Key 8: the incarnations a lent document's holder expressed
                // again, whose units are not re-submitted.
                #[cfg(feature = "adapter-loro")]
                if let TableValue::State(log_state) = &value
                    && let Some(expressed) = &log_state.expressed_again
                {
                    state.expressed_again.extend(
                        expressed
                            .0
                            .iter()
                            .map(|(stream, incarnation)| (EventId(log), *stream, *incarnation)),
                    );
                }
                // Key 5: the person's personal space.
                if let TableValue::State(log_state) = &value
                    && log_state.personal
                {
                    state.personal_space = Some(EventId(log));
                }
                // Key 10: followed by a route that fetches the space from
                // peers, which the device presents to them again until it
                // reads the mark (ext-unhosted-spaces.md, "Before the
                // genesis").
                if let TableValue::State(log_state) = &value
                    && log_state.fetches_from_peers
                {
                    replica.note_fetch_recorded();
                }
                // The record keys, dropped IDs and kept envelopes of a log
                // that forgot its past or started from a checkpoint, in
                // records of their own.
                if let TableValue::State(log_state) = &value
                    && let Some(checkpoints) = checkpoints.take()
                {
                    replica
                        .restore_checkpoint_state(log_state.kept_checkpoint.is_some(), checkpoints);
                }
                // Key 7: the kept checkpoint of a log that forgot what came
                // before it, placed on the heights its `dropped` records
                // keep, or that started from it, from a snapshot's base below.
                if let TableValue::State(log_state) = &value
                    && let Some(checkpoint) = log_state.kept_checkpoint
                {
                    if replica.forgot_some() {
                        replica.set_forgotten(
                            EventId(checkpoint),
                            recorded.take().unwrap_or_default(),
                        );
                    } else {
                        replica.start_from_kept(EventId(checkpoint));
                    }
                }
                if let TableValue::State(log_state) = value
                    && let Some(heads) = log_state.base_heads
                {
                    let stubs = log_state
                        .base_stubs
                        .unwrap_or_default()
                        .iter()
                        .filter_map(|bytes| {
                            frasil_base::cbor::decode(bytes)
                                .ok()
                                .and_then(|value| frasil_units::Stub::read(&value).ok())
                        })
                        .collect();
                    replica.set_base(heads.into_iter().map(EventId).collect(), stubs);
                    replica.note_stored_base();
                }
            }
            // A log with no `state` record that keeps checkpoint records.
            if let Some(checkpoints) = checkpoints {
                replica.restore_checkpoint_state(false, checkpoints);
            }
            for (item, value) in state.vault.scan(&log, Table::Key).await? {
                if let TableValue::Key(KeyValue::BodyKey(body)) = value
                    && item.first() == Some(&StoredKeyKind::BodyKey.code())
                    && let Ok(id) = <[u8; 32]>::try_from(&item[1..])
                {
                    replica.keep_bodies(&[(EventId(id), *body.key.expose())]);
                }
            }
            // Objects: each header is read, and of its chunks only which
            // the store holds; the chunks are read back when an object is
            // served or opened, and its locator found then (at-rest.md,
            // "Tables").
            let sizes = state.vault.scan_sizes(&log, Table::Object).await?;
            let addresses: BTreeSet<&[u8]> = sizes.iter().map(|(a, _)| a.as_slice()).collect();
            let mut headers: BTreeMap<[u8; 32], Vec<u8>> = BTreeMap::new();
            for (address, size) in &sizes {
                // A header is small; a chunk is read only when needed.
                if *size > OBJECT_HEADER_RECORD_BYTES {
                    continue;
                }
                if let Some((item, TableValue::Object(bytes))) =
                    state.vault.get_at(&log, address).await?
                    && item.len() == 36
                    && item[32..] == [0; 4]
                {
                    let mut id = [0; 32];
                    id.copy_from_slice(&item[..32]);
                    headers.insert(id, bytes);
                }
            }
            // Held objects: the record and the header, and no chunks. A
            // held record beside a chunk record is Malformed, and the
            // chunk records win (at-rest.md, "Tables").
            let mut held_records: BTreeMap<[u8; 32], frasil_store::tables::HeldRecord> =
                BTreeMap::new();
            for (item, value) in state.vault.scan(&log, Table::Held).await? {
                if let (TableValue::Held(record), Ok(id)) = (value, <[u8; 32]>::try_from(&item[..]))
                {
                    held_records.insert(id, record);
                }
            }
            for (id, header) in headers {
                let count = frasil_units::objects::Header::read(&header)
                    .map(|h| {
                        frasil_units::objects::chunk_count(
                            h.size,
                            frasil_units::limits::CHUNK_BYTES as u64,
                        )
                    })
                    .unwrap_or(0);
                let stored: BTreeSet<u64> = (0..count)
                    .filter(|index| {
                        let Ok(part) = crate::objects::chunk_part(*index) else {
                            return false;
                        };
                        let mut item = id.to_vec();
                        item.extend_from_slice(&part.to_be_bytes());
                        state
                            .vault
                            .address(&log, Table::Object, &item)
                            .is_some_and(|address| addresses.contains(address.as_slice()))
                    })
                    .collect();
                if stored.is_empty()
                    && let Some(record) = held_records.remove(&id)
                {
                    Self::load_held(&mut state, space, id, record, header);
                    continue;
                }
                replica.keep_stored_object(id, header, stored);
            }
            // Which of them are kept and which cached (at-rest.md,
            // "Retention"): an object with parts and no record is kept.
            let mut stale = Batch::default();
            for (item, value) in state.vault.scan(&log, Table::Retention).await? {
                let (TableValue::Retention(retention), Ok(id)) =
                    (value, <[u8; 32]>::try_from(&item[..]))
                else {
                    continue;
                };
                let bytes = replica.object_bytes_stored(&id);
                // A cached object with no part left says nothing; a held
                // object has no retention.
                let cached = matches!(retention, frasil_store::tables::Retention::Cached { .. });
                if (cached && bytes == 0) || state.held.entry(&space, &id).is_some() {
                    state.vault.delete(&mut stale, &log, Table::Retention, &id);
                    continue;
                }
                state.retained.load(space, id, retention, bytes);
            }
            state.vault.commit(stale).await?;
            let mut outbox = Outbox::default();
            for (item, value) in state.vault.scan(&log, Table::Outbox).await? {
                if let TableValue::Outbox(id) = value
                    && item.len() == 40
                {
                    let mut author = [0; 32];
                    author.copy_from_slice(&item[..32]);
                    let seq = u64::from_be_bytes(item[32..].try_into().expect("8 bytes"));
                    outbox.add(DeviceId(author), seq, EventId(id));
                }
            }
            for (item, value) in state.vault.scan(&log, Table::Ack).await? {
                if let TableValue::Ack(heads) = value
                    && let Ok(id) = <[u8; 32]>::try_from(&item[..])
                {
                    outbox.keep_ack(
                        Acknowledger::Member(id),
                        heads.into_iter().map(EventId).collect(),
                    );
                }
            }
            let mut pseudonyms = Vec::new();
            for (item, value) in state.vault.scan(&log, Table::Pseudonym).await? {
                if let TableValue::Pseudonym(Pseudonym {
                    seeds: Some((ed, mldsa)),
                    ..
                }) = value
                    && let Some(slot) = read_slot(&item)
                {
                    // A pseudonym has no X-Wing key (peers.md).
                    pseudonyms.push((slot, Signer::from_seeds(ed.expose(), mldsa.expose(), None)));
                }
            }
            #[cfg(feature = "ext-recovery-agent")]
            for (item, value) in state.vault.scan(&log, Table::Vouched).await? {
                if let (TableValue::Vouched(person), Ok(device)) =
                    (value, <[u8; 32]>::try_from(&item[..]))
                {
                    state
                        .agents
                        .vouched
                        .entry(space)
                        .or_default()
                        .insert(DeviceId(device), person);
                }
            }
            #[cfg(feature = "ext-invite-links")]
            for table in frasil_store::ext_invite_links::TABLES {
                for (_, value) in state.vault.scan(&log, table).await? {
                    state.invites.keep(&value);
                }
            }
            // A claim that never finished: the device stopped before the
            // person decided, and no `claim` record backs the log. It is
            // forgotten, as a declined claim is.
            if let Some(entry) = claiming {
                let signed = {
                    #[cfg(feature = "ext-invite-links")]
                    {
                        state.invites.claimed.contains_key(&EventId(entry))
                    }
                    #[cfg(not(feature = "ext-invite-links"))]
                    {
                        let _ = entry;
                        false
                    }
                };
                if !signed {
                    // Set aside, with its held objects known: it is
                    // forgotten through the space's object provider, which
                    // a client attaches after the load, by
                    // `forget_stale_claims`.
                    state.stale_claims.push(space);
                    continue;
                }
            }
            // A space dropped for the device's own erasure: its `log` and
            // `pseudonym` records, and the erasure's own `event` record. It
            // takes part in nothing but presenting the erasure and learning
            // the peers' answers (at-rest.md, 3.4).
            if let Some(residue) = crate::erasing::Residue::found(&events, &pseudonyms, &replica) {
                state.pseudonyms.insert(space, pseudonyms);
                state.erasing.insert(space, residue);
                continue;
            }
            // The space events the store holds, at every replica: a full
            // one too may be opened over a store whose witnesses it does
            // not place, or have stopped while it fetched an event's
            // parents. Those still not placed below wait, and the pending
            // limit never drops them (units.md, 3.15 Partial replicas,
            // "Keeping what it placed").
            replica.note_stored_space_events(stored_space_events);
            replica.place_stored(events);
            replica.take_restored_dropped();
            // A partial replica keeps the streams it holds units of, and
            // its first resolution, below, is a partial replica's.
            #[cfg(feature = "partial-replicas")]
            if self.is_partial() {
                replica.make_partial();
            }
            // Its witnesses, which place again what rests on them. A space
            // event the store held that is still not placed, as one whose
            // witness the store did not keep, waits: the device signs no
            // roster or key event there until it is placed, if its author
            // administered.
            replica.restore_witnesses(witnesses);
            replica.keep_waiting();
            // Everything the store keeps is back: what still waits is what
            // the replica cannot place, and only that counts within the
            // pending limits (events.md, 3.2 "Placement and order"), in
            // whatever order the store read the events.
            replica.limit_pending();
            replica.note_pending_at_rest();
            // The device's own last event there, which its next event names
            // as `prev`: fetched again if the store no longer holds it
            // (units.md, 3.7 Collecting, "A device's own last event").
            let me = self.device_id();
            if let Some(tip) = state.vault.head().tip(&space.0, &me) {
                replica.note_own_last(me, tip.seq, EventId(tip.event));
            }
            state.replicas.insert(space, replica);
            state.outboxes.insert(space, outbox);
            state.pseudonyms.insert(space, pseudonyms);
        }
        // Each space reads the others it grants: twice, so a granted
        // space's facts are in place for the space that grants it.
        let spaces: Vec<EventId> = state.replicas.keys().copied().collect();
        // Snapshots settle by it, as well as recovery agents' waits.
        let now = self.read_timeline(&mut state).await?;
        // A replica that started from a space snapshot takes its stream
        // entries again once the keys that open the snapshot are derived:
        // its own, and for a restricted space, or one reached through a
        // grant, those of the spaces it reads, which may be refreshed after
        // it. It looks after the first pass, and again after each pass
        // while one is not found and the keys held grew since it last
        // looked; a pass follows each look, so that what it found loads.
        // Then a pass refreshes the spaces whose refresh needed objects the
        // store holds, once those are read back, and the spaces that read
        // what another space gives others when that changed in the pass
        // before, since a pass may refresh a space before one it reads.
        // What other spaces read of a space may change in that pass too, as
        // when the record of the checkpoint a space keeps reads only from
        // its objects: each later pass refreshes the spaces that read one
        // that changed in the pass before, until none did, for at most as
        // many passes as there are spaces. Objects are read back at most
        // OPENING_FILLS times: a checkpoint's record first, then the state
        // of a snapshot unit judged with it.
        let mut fills = 0;
        let mut unfound: Vec<EventId> = spaces
            .iter()
            .filter(|space| state.replicas.get(space).is_some_and(Replica::has_base))
            .copied()
            .collect();
        let mut looked_at = None;
        // The passes since the objects were read back, that one included.
        let mut filled = 0;
        // The spaces whose facts for others changed in the last pass.
        let mut changed: BTreeSet<EventId> = BTreeSet::new();
        for pass in 0.. {
            let readers: BTreeSet<EventId> = spaces
                .iter()
                .filter(|space| {
                    state.replicas.get(space).is_some_and(|replica| {
                        changed
                            .iter()
                            .any(|source| source != *space && replica.reads_facts_of(source))
                    })
                })
                .copied()
                .collect();
            let todo: Vec<EventId> = if pass == 0 {
                spaces.clone()
            } else if filled > 0 {
                // Objects read back again while one finds it needs more.
                let fill = fills < OPENING_FILLS;
                if fill {
                    fills += 1;
                }
                let mut todo = Vec::new();
                for space in &spaces {
                    if (fill && Self::fill_wanted(&mut state, space).await?)
                        || readers.contains(space)
                    {
                        todo.push(*space);
                    }
                }
                todo
            } else {
                let held: usize = state.replicas.values().map(Replica::keys_held).sum();
                if !unfound.is_empty() && looked_at != Some(held) {
                    looked_at = Some(held);
                    let mut still = Vec::new();
                    for space in unfound {
                        if !Self::recover_snapshot(&mut state, space).await? {
                            still.push(space);
                        }
                    }
                    unfound = still;
                    spaces.clone()
                } else if pass == 1 {
                    spaces.clone()
                } else {
                    filled = 1;
                    fills += 1;
                    let mut todo = Vec::new();
                    for space in &spaces {
                        if Self::fill_wanted(&mut state, space).await? || readers.contains(space) {
                            todo.push(*space);
                        }
                    }
                    todo
                }
            };
            if filled > 0 && todo.is_empty() {
                break;
            }
            changed.clear();
            for space in &todo {
                if self.refresh_loaded(&mut state, space, now) {
                    changed.insert(*space);
                }
            }
            self.shared.refreshed.notify_waiters();
            if filled > 0 {
                if filled > spaces.len() + OPENING_FILLS {
                    break;
                }
                filled += 1;
            }
        }
        // A unit of the past a log forgot that the store holds as late,
        // which a client without the rule of roster.md, 3.15.6, "What a
        // replica forgot", took in again: dropped as one that reached the
        // device now would be, and the space refreshed again.
        for space in &spaces {
            if !Self::drop_forgotten_copies(&mut state, space).await? {
                continue;
            }
            // The state of a snapshot unit it now loads in place of the
            // units it no longer holds is read back as at any pass.
            self.refresh_loaded(&mut state, space, now);
            if Self::fill_wanted(&mut state, space).await? {
                self.refresh_loaded(&mut state, space, now);
            }
        }
        // A document behind its base once the adopted snapshot's state is
        // loaded takes again the fresh state the device stored for it
        // (units.md, 3.8 Rebuilds, "A document behind its
        // base").
        let me = self.device_id();
        for space in &spaces {
            if Self::recover_fresh_states(&mut state, *space, &me).await? {
                // The first refresh asks for the states' objects, which
                // are read back for the second.
                self.refresh_loaded(&mut state, space, now);
                if Self::fill_wanted(&mut state, space).await? {
                    self.refresh_loaded(&mut state, space, now);
                }
            }
        }
        for space in unfound {
            if let Some(replica) = state.replicas.get_mut(&space) {
                replica.miss_snapshot();
            }
        }
        for replica in state.replicas.values_mut() {
            replica.release_chunks();
        }
        // What the load judged: the spaces that need a later version.
        for space in &spaces {
            state.note_later_version(space);
        }
        // The secrets the refreshes took from what the store held, kept at
        // rest before anything else is: one an event placed here first
        // brought counts as placed after the next restart too (units.md,
        // 3.15 Partial replicas, "Keeping what it placed").
        for space in &spaces {
            let Some(replica) = state.replicas.get(space) else {
                continue;
            };
            let kept = replica.keys_unstored();
            if kept.is_empty() {
                continue;
            }
            let mut batch = Batch::default();
            for id in &kept {
                if let Some(secrets) = replica.secrets_of(id) {
                    put_rotation(&state.vault, &mut batch, space, id, secrets)?;
                }
            }
            state.vault.commit(batch).await?;
            if let Some(replica) = state.replicas.get_mut(space) {
                replica.keys_stored(&kept);
            }
        }
        // A provisional snapshot, checked with every key held now.
        Self::check_provisional_snapshots(&mut state);
        Self::note_named_elsewhere(&mut state);
        // A newcomer that restarts before it used its snapshot asks a
        // member for one (admission.md, "The newcomer's snapshot").
        let me = self.device_id();
        for replica in state.replicas.values_mut() {
            replica.notice_unused_snapshot(&me);
        }
        // Held records count as held once a provider is given.
        self.providers_changed();
        Ok(())
    }

    // -- Spaces

    /// The spaces this device keeps.
    pub async fn spaces(&self) -> Vec<EventId> {
        let state = self.lock().await;
        state
            .replicas
            .keys()
            .filter(|space| !state.hidden(space))
            .copied()
            .collect()
    }

    /// Forgets the logs a claim began and never finished, found at load
    /// (ext-invite-links.md, "Records at rest"), as [`Engine::forget_space`]
    /// does: the space's object provider hears of each held object first,
    /// so a claim from a file that pushed the file's objects to it leaves
    /// no orphan. A client calls this once its providers are attached;
    /// [`Engine::maintain_all`] calls it too.
    ///
    /// # Errors
    ///
    /// The provider's; the store's.
    pub async fn forget_stale_claims(&self) -> Result<()> {
        let stale = std::mem::take(&mut self.lock().await.stale_claims);
        for space in stale {
            // A space held again since the load, as when the person opened
            // the same file again, is that claim's now: its log and objects
            // are no longer the stale claim's to forget.
            let held = {
                let mut state = self.lock().await;
                if state.replicas.contains_key(&space) {
                    continue;
                }
                self.take_held(&mut state, &space)
            };
            if let Some((provider, tokens)) = held {
                for token in tokens {
                    provider.forget(&token).await?;
                }
            }
            let mut state = self.lock().await;
            if !state.replicas.contains_key(&space) {
                state.vault.forget(&space.0).await?;
            }
        }
        Ok(())
    }

    /// Refuses a welcome whose key 10 disagrees with the space's genesis,
    /// once the device holds and reads it (admission.md, "The welcome").
    ///
    /// # Errors
    ///
    /// `MarkMismatch`; [`Error::UnknownSpace`].
    #[cfg_attr(
        not(any(feature = "server", feature = "iroh", feature = "server-socket")),
        allow(dead_code)
    )]
    pub(crate) async fn check_mark(&self, space: &EventId, welcome_unhosted: bool) -> Result<()> {
        if self
            .read(space, |replica| replica.mark_disagrees(welcome_unhosted))
            .await?
        {
            return Err(Error::Class("MarkMismatch"));
        }
        Ok(())
    }

    /// Notes that this device removed itself from an unhosted space by
    /// `removals`, or waits for a member to hold that removal: its member
    /// connections keep the space's attaches meanwhile
    /// (ext-unhosted-spaces.md, "Leaving").
    pub(crate) async fn note_leaving(&self, space: EventId, removals: &[EventId]) {
        self.lock()
            .await
            .leaving
            .entry(space)
            .or_default()
            .extend(removals.iter().copied());
    }

    /// Forgets that this device is leaving the space: its removal was not
    /// signed after all, or the space is forgotten.
    pub(crate) async fn end_leaving(&self, space: &EventId) {
        self.lock().await.leaving.remove(space);
    }

    /// Whether this device is leaving the space: it noted so in this run
    /// ([`Engine::note_leaving`]), or the space is unhosted and its log
    /// holds a removal of this device that this device signed, so that a
    /// restart changes nothing (ext-unhosted-spaces.md, "Leaving").
    #[cfg_attr(not(feature = "iroh"), allow(dead_code))]
    pub(crate) async fn is_leaving(&self, space: &EventId) -> bool {
        let me = self.device_id();
        let state = self.lock().await;
        if state.leaving.contains_key(space) {
            return true;
        }
        let Some(replica) = state.replicas.get(space) else {
            return false;
        };
        let Some(log) = replica.log() else {
            return false;
        };
        replica.is_unhosted()
            && matches!(
                replica.roster().standing(&MemberRef::device(me)),
                Some(frasil_space::Standing::Out { removed_by })
                    if removed_by
                        .iter()
                        .any(|id| log.event(*id).is_some_and(|event| *event.author() == me))
            )
    }

    /// Whether `device`'s membership of `space` ended by a removal it
    /// signed itself, as an administrator's leave: the roster holds it out,
    /// removed by an event of its own (ext-unhosted-spaces.md, 3.6
    /// Leaving).
    #[cfg_attr(not(feature = "iroh"), allow(dead_code))]
    pub(crate) async fn left_by_itself(&self, space: &EventId, device: &DeviceId) -> bool {
        let state = self.lock().await;
        let Some(replica) = state.replicas.get(space) else {
            return false;
        };
        let Some(log) = replica.log() else {
            return false;
        };
        matches!(
            replica.roster().standing(&MemberRef::device(*device)),
            Some(frasil_space::Standing::Out { removed_by })
                if removed_by
                    .iter()
                    .any(|id| log.event(*id).is_some_and(|event| event.author() == device))
        )
    }

    /// Whether a device that the space still grants, other than this one,
    /// has acknowledged this device's removal of itself: in an unhosted
    /// space only such a member holds it (ext-unhosted-spaces.md,
    /// "Leaving"). The removal is the one [`Engine::note_leaving`] noted,
    /// or else this device's own events that its standing names as having
    /// removed it. A device whose membership the removal ended too, such
    /// as another device of a person the leave removed, does not count.
    pub(crate) async fn removal_held(&self, space: &EventId) -> bool {
        let me = self.device_id();
        let state = self.lock().await;
        let Some(replica) = state.replicas.get(space) else {
            return false;
        };
        let Some(log) = replica.log() else {
            return false;
        };
        let mut removals: Vec<EventId> = state
            .leaving
            .get(space)
            .map(|ids| ids.iter().copied().collect())
            .unwrap_or_default();
        if removals.is_empty()
            && let Some(frasil_space::Standing::Out { removed_by }) =
                replica.roster().standing(&MemberRef::device(me))
        {
            removals = removed_by
                .iter()
                .copied()
                .filter(|id| log.event(*id).is_some_and(|event| *event.author() == me))
                .collect();
        }
        if removals.is_empty() {
            return false;
        }
        let Some(outbox) = state.outboxes.get(space) else {
            return false;
        };
        outbox.member_acks().any(|(device, heads)| {
            device != me.0
                && replica.level_of(&DeviceId(device)).is_some()
                && removals.iter().all(|removal| {
                    heads
                        .iter()
                        .any(|head| head == removal || log.precedes(*removal, *head))
                })
        })
    }

    /// The spaces the device presents to peers: those of
    /// [`Engine::presentable_spaces`] that it may show to one
    /// ([`Engine::shown_to_peers`]).
    pub async fn spaces_for_peers(&self) -> Vec<EventId> {
        let spaces = self.presentable_spaces().await;
        let state = self.lock().await;
        spaces
            .into_iter()
            .filter(|space| Self::shown_in(&state, space))
            .collect()
    }

    /// Whether this device may show a space to an always-on peer: present
    /// a credential of it, store, attach or register anything of it there,
    /// or deposit anything of it in a peer's mailbox. Never an unhosted
    /// one, one whose genesis it holds but cannot read, or one it follows
    /// by a member connection until it has read the genesis
    /// (ext-unhosted-spaces.md, "The client's rule"), in every build; nor
    /// one it holds for its application. A space it no longer holds is
    /// shown only for its erasure residue.
    pub async fn shown_to_peers(&self, space: &EventId) -> bool {
        let state = self.lock().await;
        Self::shown_in(&state, space)
    }

    pub(crate) fn shown_in(state: &State, space: &EventId) -> bool {
        match state.replicas.get(space) {
            // A space held for the application is shown to no peer
            // (admission.md, 3.10 Welcomes, "A welcome held for the
            // application").
            Some(_) if state.holding.contains(space) => false,
            Some(replica) => replica.shown_to_peers(),
            None => state.erasing.contains_key(space),
        }
    }

    /// The space events among `ids` the device holds of `space`, in the
    /// order given.
    #[cfg_attr(not(feature = "iroh"), allow(dead_code))]
    pub(crate) async fn space_events_of(&self, space: &EventId, ids: &[EventId]) -> Vec<EventId> {
        let state = self.lock().await;
        let Some(replica) = state.replicas.get(space) else {
            return Vec::new();
        };
        ids.iter()
            .copied()
            .filter(|id| {
                replica
                    .event(*id)
                    .is_some_and(|event| event.kind() == kind::SPACE)
            })
            .collect()
    }

    /// Whether this device knows the space to be unhosted: it holds the
    /// space's genesis, whose descriptor marks it so (ext-unhosted-spaces.md,
    /// "The client's rule"). False for a space it does not hold.
    pub async fn is_unhosted(&self, space: &EventId) -> bool {
        self.lock()
            .await
            .replicas
            .get(space)
            .is_some_and(crate::replica::Replica::is_unhosted)
    }

    /// The spaces the device presents to peers and maintains: every space
    /// it holds but one whose claim from a space file waits for the
    /// person's consent (ext-invite-links.md, "Records at rest"). A claim
    /// by link stays presented: its connections fetch the space with the
    /// fetch key the drop gives ("Claiming", step 4). Nor one it follows
    /// only to check a welcome handed over a member connection, which goes
    /// over that connection alone (admission.md, 3.10 Welcomes, "Taking a
    /// welcome"); one collected from a mailbox is fetched from peers.
    pub async fn presentable_spaces(&self) -> Vec<EventId> {
        let state = self.lock().await;
        state
            .replicas
            .keys()
            .copied()
            // A space followed only to check a welcome over a member
            // connection goes over that connection alone.
            .filter(|space| {
                state
                    .checking
                    .get(space)
                    .is_none_or(crate::received::Checking::presented)
            })
            // A space held for the application is presented to no peer.
            .filter(|space| !state.holding.contains(space))
            .filter(|space| {
                #[cfg(feature = "ext-invite-links")]
                {
                    state
                        .invites
                        .claiming
                        .get(space)
                        .is_none_or(|claim| claim.fetches)
                }
                #[cfg(not(feature = "ext-invite-links"))]
                {
                    let _ = space;
                    true
                }
            })
            .collect()
    }

    /// Reads a space's replica.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSpace`].
    pub async fn read<R>(&self, space: &EventId, f: impl FnOnce(&Replica) -> R) -> Result<R> {
        let state = self.lock().await;
        state.replicas.get(space).map(f).ok_or(Error::UnknownSpace)
    }

    /// Starts following a space this device was told of, such as one it
    /// was admitted to: its events are placed as they arrive, the genesis
    /// first.
    pub async fn follow(&self, space: EventId) {
        #[cfg(feature = "partial-replicas")]
        let partial = self.is_partial();
        let mut state = self.lock().await;
        #[cfg_attr(not(feature = "partial-replicas"), allow(unused_variables))]
        let replica = state
            .replicas
            .entry(space)
            .or_insert_with(|| Replica::new(space));
        #[cfg(feature = "partial-replicas")]
        if partial {
            replica.make_partial();
        }
        state.outboxes.entry(space).or_default();
    }

    /// [`Engine::follow`], for a route that fetches the space from peers
    /// before it holds the genesis, such as recovery: the device presents
    /// it to them meanwhile (ext-unhosted-spaces.md, "Before the
    /// genesis").
    pub(crate) async fn follow_from_peers(&self, space: EventId) {
        self.follow(space).await;
        if let Some(replica) = self.lock().await.replicas.get_mut(&space) {
            replica.fetch_from_peers();
        }
    }

    // -- Partial replicas (units.md, "Partial replicas")

    /// Makes every replica partial, now and from now on: each holds its
    /// space's frame (its space events, anchors, storage events and system
    /// stream) and the streams this device opens or writes in, and
    /// witnesses any other event it fetches. A replica already loaded
    /// resolves as a partial one from its next resolution; a device opened
    /// with [`Platform::holding_streams_only`] does from its first.
    #[cfg(feature = "partial-replicas")]
    pub fn hold_streams_only(&self) {
        self.shared
            .partial
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.shared
            .partial_unapplied
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Sets the device's checkpoint policy: whether its administrators'
    /// client proposes checkpoints by itself, and whether it forgets what
    /// came before one in effect (roster.md, 3.15.7 Clients).
    pub fn set_checkpoint_policy(&self, policy: crate::checkpoints::CheckpointPolicy) {
        *self
            .shared
            .checkpoint_policy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = policy;
    }

    /// The device's checkpoint policy.
    pub fn checkpoint_policy(&self) -> crate::checkpoints::CheckpointPolicy {
        *self
            .shared
            .checkpoint_policy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether this device's replicas are partial: never without the
    /// `partial-replicas` feature.
    pub fn is_partial(&self) -> bool {
        #[cfg(feature = "partial-replicas")]
        return self
            .shared
            .partial
            .load(std::sync::atomic::Ordering::SeqCst);
        #[cfg(not(feature = "partial-replicas"))]
        false
    }

    /// Opens a stream at a partial replica: it places the stream's units
    /// from now on, and its connections fetch the rest. Those it witnessed
    /// are placed at once when their parents are here, and once they
    /// arrive otherwise: nothing placed on them is taken back meanwhile
    /// (units.md, 3.15 Partial replicas, "Keeping what it placed").
    /// Nothing changes at a full replica.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSpace`]; the store's.
    #[cfg_attr(not(feature = "partial-replicas"), allow(unused_variables))]
    pub async fn hold_stream(&self, space: EventId, stream: StreamId) -> Result<()> {
        if !self.is_partial() {
            return Ok(());
        }
        #[cfg(feature = "partial-replicas")]
        self.hold_stream_now(space, stream).await?;
        Ok(())
    }

    #[cfg(feature = "partial-replicas")]
    async fn hold_stream_now(&self, space: EventId, stream: StreamId) -> Result<()> {
        let mut state = self.lock().await;
        let reading = self.read_timeline(&mut state).await?;
        let replica = state.replicas.get_mut(&space).ok_or(Error::UnknownSpace)?;
        replica.make_partial();
        if replica
            .held_streams()
            .is_some_and(|held| held.contains(&stream))
        {
            return Ok(());
        }
        let placed = replica.hold_stream(stream);
        self.settle(&mut state, space, placed.clone(), reading)
            .await?;
        drop(state);
        // Connections fetch the stream, and subscribe to it.
        let _ = self.shared.notices.send(Notice {
            space,
            placed,
            withdrawn: Vec::new(),
            wanted: Vec::new(),
        });
        Ok(())
    }

    /// Takes a `Path` another party sent (units.md, "Sync messages"): one
    /// that checks witnesses its events, and the space is judged again.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSpace`]; the store's.
    #[cfg(feature = "partial-replicas")]
    pub async fn add_path(
        &self,
        space: EventId,
        from: EventId,
        to: EventId,
        signed: Vec<Vec<u8>>,
    ) -> Result<Vec<EventId>> {
        let path: Vec<Event> = signed
            .iter()
            .filter_map(|bytes| crate::intake::read_event(bytes).ok())
            .collect();
        let mut state = self.lock().await;
        let reading = self.read_timeline(&mut state).await?;
        let replica = state.replicas.get_mut(&space).ok_or(Error::UnknownSpace)?;
        let placed = replica.add_path(from, to, path);
        self.settle(&mut state, space, placed.clone(), reading)
            .await?;
        drop(state);
        if !placed.is_empty() {
            let _ = self.shared.notices.send(Notice {
                space,
                placed: placed.clone(),
                withdrawn: Vec::new(),
                wanted: Vec::new(),
            });
        }
        Ok(placed)
    }

    /// A key for the application's own data (at-rest.md, "Application
    /// keys"): `app_key(s, purpose)` under the store secret for `None`,
    /// `app_key(L, purpose)` under a space's log key otherwise. Frasil
    /// neither stores nor uses it.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSpace`] for a space whose log the device does not
    /// keep.
    pub async fn app_key(
        &self,
        space: Option<&EventId>,
        purpose: &[u8],
    ) -> Result<zeroize::Zeroizing<[u8; 32]>> {
        let state = self.lock().await;
        state
            .vault
            .app_key(space.map(|s| &s.0), purpose)
            .ok_or(Error::UnknownSpace)
    }

    /// Forgets a space (at-rest.md, "Forgetting a log, and re-keying"):
    /// its `log` record goes in one commit, then its other records, after
    /// which nothing of it the medium still holds opens.
    ///
    /// # Errors
    ///
    /// The store's.
    pub async fn forget_space(&self, space: &EventId) -> Result<()> {
        // The provider hears of each held object before the records go
        // (at-rest.md, "Held objects", forgetting and collecting), with the
        // state unlocked.
        let held = {
            let mut state = self.lock().await;
            self.take_held(&mut state, space)
        };
        if let Some((provider, tokens)) = held {
            for token in tokens {
                provider.forget(&token).await?;
            }
        }
        let mut state = self.lock().await;
        self.forget_in(&mut state, space).await
    }

    /// [`Self::forget_space`] once the provider heard of each held object,
    /// with the state locked. A welcome being checked for the space no
    /// longer decides it, and the logs its snapshot carried under that
    /// check go with it.
    pub(crate) async fn forget_in(&self, state: &mut State, space: &EventId) -> Result<()> {
        // A person's device list is never forgotten as a space, whatever
        // names its ID as one.
        if state.vault.log_kind(&space.0) == Some(LogKind::DeviceList) {
            return Err(Error::UnknownSpace);
        }
        let mut carried = state
            .checking
            .get(space)
            .map(|checking| crate::received::carried_by(&state.checking, checking))
            .unwrap_or_default();
        // The logs held with a space held for the application go with it.
        if state.holding.space(space).is_some() {
            carried.extend(state.holding.carried(space));
        }
        for log in &carried {
            Box::pin(self.forget_in(state, log)).await?;
        }
        state.vault.forget(&space.0).await?;
        // The records the last own commit foresaw may have gone with the
        // log: an event of it that comes back is written again.
        state.foreseen.clear();
        state.checking.remove(space);
        state.holding.remove(space);
        state.replicas.remove(space);
        state.note_later_version(space);
        state.outboxes.remove(space);
        state.pseudonyms.remove(space);
        state.erasing.remove(space);
        state.leaving.remove(space);
        // Its leave requests' records went with its log (at-rest.md,
        // "Tables", `leave`).
        state.leaves.sent.remove(space);
        // Its waiting welcomes went with its log (at-rest.md, "Tables",
        // `welcome`).
        self.links().forget_welcomes(space);
        // A space no longer followed: its ephemeral replay state goes
        // (ext-ephemeral.md, "Epoch, counter and replay").
        #[cfg(feature = "ephemeral")]
        if let Some(ephemeral) = state.ephemeral.as_mut() {
            ephemeral.forget_space(space);
        }
        #[cfg(feature = "ext-invite-links")]
        state.invites.claimed.retain(|_, kept| kept.space != *space);
        // The pins of devices no log it holds names go, in a commit of
        // their own (at-rest.md, "Tables", `key_set`).
        state.key_sets.forget_space(space);
        let pruned = self.prune_key_sets(state).await;
        let _ = self.shared.forgotten.send(*space);
        pruned
    }

    /// Whether this device may drop a space for its own erasure now: it
    /// holds an erasure of its own pseudonyms that no checkpoint made late
    /// and that every peer it reaches has acknowledged, or that it signed in
    /// an unhosted space, and no checkpoint
    /// that can still take effect is concurrent with it, which could make
    /// it late (peers.md, "Erasure", "At replicas"). Until then it keeps the
    /// space, and signs a late erasure again after the checkpoint.
    pub async fn own_erasure_droppable(&self, space: &EventId) -> bool {
        let state = self.lock().await;
        let Some(replica) = state.replicas.get(space) else {
            return false;
        };
        let Some(log) = replica.log() else {
            return false;
        };
        let mine: BTreeSet<DeviceId> = state.pseudonym_ids(space).into_iter().collect();
        let outbox: BTreeSet<EventId> = state
            .outboxes
            .get(space)
            .map(|outbox| outbox.pending().map(|(_, id)| *id).collect())
            .unwrap_or_default();
        let facts = replica.checkpoint_facts();
        // Execution can win the race with the store acknowledgement. A
        // tombstone still proves durability of this device's erasure. An
        // unhosted space waits for no one: no peer ever held it
        // (ext-unhosted-spaces.md, "Erasure").
        let executed = self.erased_at_peer(space) || replica.is_unhosted();
        let erasures: Vec<EventId> = log
            .frame_events()
            .filter(|event| event.kind() == kind::STORAGE && mine.contains(event.author()))
            .filter(|event| {
                matches!(
                    frasil_peers::body::StorageBody::read(event.unverified_body()),
                    Ok(frasil_peers::body::StorageBody::Erase)
                )
            })
            .map(Event::id)
            .filter(|id| {
                replica.status(id).is_some_and(|status| status.is_valid())
                    && !facts.late.contains(id)
                    && (executed || !outbox.contains(id))
            })
            .collect();
        erasures.iter().any(|&erasure| {
            facts.pending.iter().all(|pending| {
                let k = pending.checkpoint;
                log.precedes(erasure, k) || log.follows(erasure, k) == Ok(true)
            })
        })
    }

    /// Makes a space: its genesis, which grants this device `administer`
    /// as founder, and the skeleton's root under a fresh administrator
    /// pseudonym (roster.md, "The roster part"; peers.md, "The skeleton").
    ///
    /// # Errors
    ///
    /// [`Error::NoRandomness`]; the store's.
    pub async fn create_space(&self) -> Result<EventId> {
        self.create_space_with(Policy::default()).await
    }

    /// Makes a space with a policy (roster.md, "The space policy").
    ///
    /// # Errors
    ///
    /// As [`create_space`](Self::create_space).
    pub async fn create_space_with(&self, policy: Policy) -> Result<EventId> {
        self.create_space_as(policy, frasil_space::Descriptor::ORDINARY)
            .await
    }

    /// Makes a space with a policy and a descriptor (roster.md, "The space
    /// descriptor"): a restricted space's names its parent, and it draws no
    /// grant seed (ext-restricted-spaces.md).
    pub(crate) async fn create_space_as(
        &self,
        policy: Policy,
        descriptor: frasil_space::Descriptor,
    ) -> Result<EventId> {
        // A build without the extension makes no unhosted space: it would
        // hold it as a later document's (ext-unhosted-spaces.md, "A core
        // implementation that lacks this extension").
        #[cfg(not(feature = "ext-unhosted-spaces"))]
        if descriptor.kind.is_unhosted() {
            return Err(Error::Unhosted(
                "this build lacks ext-unhosted-spaces and makes no unhosted space",
            ));
        }
        // A restricted space or carve-out under an unhosted space is not
        // made, by any route of this crate, `frasil::advanced` included
        // (ext-unhosted-spaces.md, "Creating").
        if let Some(parent) = descriptor.parent
            && self.is_unhosted(&EventId(parent)).await
        {
            return Err(Error::Unhosted(
                "a restricted space or carve-out of an unhosted space is not made",
            ));
        }
        // Keep creation temporaries out of the caller's future.
        Box::pin(self.create_space_as_inner(policy, descriptor)).await
    }

    /// [`Self::create_space_as`] with none of its refusals, as a device
    /// that breaks them makes a space. For tests.
    #[cfg(test)]
    pub(crate) async fn create_space_unchecked(
        &self,
        policy: Policy,
        descriptor: frasil_space::Descriptor,
    ) -> Result<EventId> {
        Box::pin(self.create_space_as_inner(policy, descriptor)).await
    }

    async fn create_space_as_inner(
        &self,
        policy: Policy,
        descriptor: frasil_space::Descriptor,
    ) -> Result<EventId> {
        let platform = &self.shared.platform;
        let made = writer::new_space(
            platform,
            &self.shared.keys.signer,
            &self.shared.keys.public,
            policy,
            descriptor,
        )?;
        let space = made.genesis.id;
        let pseudonym = Signer::from_seeds(&made.pseudonym.0, &made.pseudonym.1, None);
        let mut state = self.lock().await;
        let reading = self.read_timeline(&mut state).await?;
        let mut batch = Batch {
            signs: true,
            ..Batch::default()
        };
        state.vault.add_log(&mut batch, &space.0, LogKind::Space)?;
        let genesis = frasil_events::decode(&made.genesis.signed).map_err(Error::class)?;
        let root = frasil_events::decode(&made.root).map_err(Error::class)?;
        let fresh = made.genesis.fresh.as_ref().expect("a genesis rotates");
        let secrets = RotationSecrets {
            content: Some(fresh.content.clone()),
            upload: Some(fresh.upload.clone()),
            grant: made.genesis.grant_rotation.then(|| fresh.grant.clone()),
        };
        put_rotation(&state.vault, &mut batch, &space, &space, &secrets)?;
        let slot = slot_item(SlotId::new(made.slot, 0, root.id()));
        state.vault.put(
            &mut batch,
            &space.0,
            Table::Pseudonym,
            &slot,
            &TableValue::Pseudonym(Pseudonym {
                token: None,
                seeds: Some((
                    StoredSecret::new(*made.pseudonym.0),
                    StoredSecret::new(*made.pseudonym.1),
                )),
            }),
        )?;
        for event in [&genesis, &root] {
            put_own(&state, &mut batch, &space, event, &pending_record(event))?;
        }
        // The device originates this space: `new_space` drew the genesis and
        // its fresh rotation here, so the device holds the only replica of
        // the log. It marks the new log write-ready in the same commit as the
        // genesis and may sign there at once, with nothing to sync first
        // (at-rest.md, "After a restore"). Only a genesis the device itself
        // generates reaches this path; one learned from another party keeps
        // the sync-before-writing rule. With no restore in effect `add_synced`
        // does nothing, so the mark is harmless.
        debug_assert!(
            made.genesis.fresh.is_some(),
            "an originated genesis carries its fresh rotation"
        );
        batch.synced.push(space.0);
        state.vault.commit(batch).await?;

        let mut replica = Replica::new(space);
        replica.keep_secrets(space, secrets);
        replica.place(vec![genesis.clone(), root.clone()]);
        let mut outbox = Outbox::default();
        outbox.add(*genesis.author(), 1, genesis.id());
        outbox.add(*root.author(), 1, root.id());
        state.replicas.insert(space, replica);
        state.outboxes.insert(space, outbox);
        state.pseudonyms.insert(
            space,
            vec![(SlotId::new(made.slot, 0, root.id()), pseudonym)],
        );
        let placed = vec![genesis.id(), root.id()];
        self.settle(&mut state, space, placed.clone(), reading)
            .await?;
        drop(state);
        let _ = self.shared.notices.send(Notice {
            space,
            placed,
            withdrawn: Vec::new(),
            wanted: Vec::new(),
        });
        Ok(space)
    }

    /// Refreshes a replica and stores what changed: verdicts in `event`
    /// records, and keys taken.
    pub(crate) async fn settle(
        &self,
        state: &mut State,
        space: EventId,
        new: Vec<EventId>,
        reading: Reading,
    ) -> Result<()> {
        let lists = list_events(&state.lists);
        Box::pin(self.settle_one(state, space, new, reading)).await?;
        // Every other space reads this one's roster, if it grants it, and
        // the lists this one carried. Each is judged again only when what
        // it reads changed: the lists, what the spaces settled here offer
        // others (granted facts, keys, space events), or, for a space whose
        // view names their logs, waits on an event or is their parent or
        // child, their logs.
        let lists_changed = list_events(&state.lists) != lists;
        // Changes left by spaces settled alone count too.
        let mut sources: Vec<(EventId, bool, bool)> = state
            .replicas
            .iter_mut()
            .map(|(id, replica)| {
                let (for_others, log) = replica.take_changes();
                (*id, for_others, log)
            })
            .filter(|(_, for_others, log)| *for_others || *log)
            .collect();
        let others: Vec<EventId> = state
            .replicas
            .iter()
            .filter(|(id, replica)| {
                **id != space && (!state.lists.is_empty() || !replica.independent_of_other_logs())
            })
            .map(|(id, _)| *id)
            .collect();
        let mut judged = Vec::new();
        for other in others {
            let Some(replica) = state.replicas.get(&other) else {
                continue;
            };
            let due = lists_changed
                || sources.iter().any(|(source, for_others, log)| {
                    *source != other
                        && (*for_others
                            || (*log
                                && state
                                    .replicas
                                    .get(source)
                                    .is_some_and(|source| replica.may_read_log_of(source))))
                });
            if !due {
                continue;
            }
            Box::pin(self.settle_one(state, other, Vec::new(), reading)).await?;
            if let Some(replica) = state.replicas.get_mut(&other) {
                let (for_others, log) = replica.take_changes();
                sources.push((other, for_others, log));
                judged.push((other, for_others, log));
            }
        }
        Box::pin(self.settle_readers(state, judged, reading, false)).await?;
        Self::check_provisional_snapshots(state);
        Self::note_named_elsewhere(state);
        Box::pin(self.take_copies(state, reading)).await?;
        // What the sources listed and this settle brought, by any route.
        self.recheck_sources(state);
        Ok(())
    }

    /// Judges again each space that reads a space changed since the space
    /// itself was last judged, after a pass that judged `judged`, in that
    /// order, each with what it changed for others and in its log.
    ///
    /// A space judged in a pass before one it reads read that space as it
    /// was, while its effective membership holds the devices that reach a
    /// space it grants as this replica holds that space's log (roster.md,
    /// 3.3 Grants of spaces and effective membership). So the pass is
    /// repeated over such spaces, its facts read through
    /// [`Replica::reads_facts_of`] and its log through
    /// [`Replica::may_read_log_of`], until a pass changes nothing that a
    /// space judged before the change reads. Each pass brings at least one
    /// more level of a chain of counted grants up to date, so there are at
    /// most as many passes as such a chain holds spaces. A space judged
    /// after every space it reads changed, or that reads no other space, is
    /// not judged again. A space that could not be resolved has not read
    /// its roster, so which spaces it names is not known, and the keys of
    /// any space may open it: it reads what every space gives others. With
    /// `keep`, what changed is left for the next settle, as a pass that
    /// judged every space leaves it.
    async fn settle_readers(
        &self,
        state: &mut State,
        judged: Vec<(EventId, bool, bool)>,
        reading: Reading,
        keep: bool,
    ) -> Result<()> {
        // When each space was last judged, by step, and what changed in the
        // last pass, with the step at which it changed.
        let mut at: BTreeMap<EventId, usize> = BTreeMap::new();
        let mut changed: Vec<(EventId, usize, bool, bool)> = Vec::new();
        let mut step = 0;
        for (space, for_others, log) in judged {
            step += 1;
            at.insert(space, step);
            if for_others || log {
                changed.push((space, step, for_others, log));
            }
        }
        for _ in 1..frasil_space::graph::MAX_GRANT_DEPTH {
            if changed.is_empty() {
                break;
            }
            let spaces: Vec<EventId> = state.replicas.keys().copied().collect();
            let mut next: Vec<(EventId, usize, bool, bool)> = Vec::new();
            for space in spaces {
                let Some(replica) = state.replicas.get(&space) else {
                    continue;
                };
                let since = at.get(&space).copied().unwrap_or(0);
                let due = changed
                    .iter()
                    .chain(&next)
                    .any(|(source, when, for_others, log)| {
                        *source != space
                            && *when > since
                            && ((*for_others
                                && (replica.reads_facts_of(source)
                                    || replica.unresolved().is_some()))
                                || (*log
                                    && state
                                        .replicas
                                        .get(source)
                                        .is_some_and(|source| replica.may_read_log_of(source))))
                    });
                if !due {
                    continue;
                }
                let earlier = state
                    .replicas
                    .get_mut(&space)
                    .map(Replica::take_changes)
                    .unwrap_or_default();
                Box::pin(self.settle_one(state, space, Vec::new(), reading)).await?;
                step += 1;
                at.insert(space, step);
                if let Some(replica) = state.replicas.get_mut(&space) {
                    let (for_others, log) = replica.take_changes();
                    if keep {
                        replica.keep_changes(earlier.0 || for_others, earlier.1 || log);
                    }
                    if for_others || log {
                        next.push((space, step, for_others, log));
                    }
                }
            }
            changed = next;
        }
        Ok(())
    }

    /// Tells each replica with a base which events of its log the other
    /// spaces the device holds name in their sealed refs: the stubs of the
    /// base among them, it asks for (units.md, 3.9 "A base", "Named
    /// elsewhere").
    fn note_named_elsewhere(state: &mut State) {
        let based: Vec<EventId> = state
            .replicas
            .iter()
            .filter(|(_, replica)| replica.has_base())
            .map(|(id, _)| *id)
            .collect();
        for log in based {
            let named: BTreeSet<EventId> = state
                .replicas
                .iter()
                .filter(|(id, _)| **id != log)
                .flat_map(|(_, replica)| replica.named_in(&log))
                .collect();
            if let Some(replica) = state.replicas.get_mut(&log) {
                replica.set_named_elsewhere(&named);
            }
        }
    }

    /// Checks again each provisional space snapshot's ML-DSA-65 half, with
    /// the keys the device holds now (units.md, "The space snapshot",
    /// "Using it", step 3): no resolution reads a snapshot. Keys from
    /// records reach every space's resolution through the lists and spaces
    /// the device holds, and the settle that brings them judges again the
    /// spaces that read them.
    fn check_provisional_snapshots(state: &mut State) {
        let outcomes: Vec<(EventId, Option<crate::replica::SnapshotCheck>)> = state
            .replicas
            .iter()
            .filter(|(_, replica)| replica.snapshot_provisional())
            .map(|(id, replica)| (*id, replica.read_provisional_snapshot(&state.keys())))
            .collect();
        for (id, outcome) in outcomes {
            if let Some(replica) = state.replicas.get_mut(&id) {
                replica.apply_provisional_snapshot(outcome);
            }
        }
    }

    /// Takes a holder's three keys learned outside any record the device
    /// holds, such as in an admission exchange, into its key ring, and
    /// judges again whatever waited for them (crypto.md, "Keys by their
    /// hash"): each list's events, and each space whose view holds an event
    /// whose ML-DSA-65 half waited for keys. Keys the ring holds already
    /// change nothing. Keys name no one: they are used only where they hash
    /// to the commitment or device ID a check asks for.
    ///
    /// # Errors
    ///
    /// The store's.
    pub async fn learn_keys(&self, keys: PublicKeys) -> Result<()> {
        let mut state = self.lock().await;
        if !state.ring.add_device(keys) {
            return Ok(());
        }
        let reading = self.read_timeline(&mut state).await?;
        let State {
            lists,
            replicas,
            ring,
            ..
        } = &mut *state;
        let mut lists_changed = false;
        for list in lists.values_mut() {
            lists_changed |= !list.verify_with(&*ring).is_empty();
        }
        let mut due = Vec::new();
        for (id, replica) in replicas.iter_mut() {
            if lists_changed || replica.awaits_keys() {
                replica.verify_pending_hybrid(ring);
                due.push(*id);
            }
        }
        for space in due {
            self.settle(&mut state, space, Vec::new(), reading).await?;
        }
        Self::check_provisional_snapshots(&mut state);
        Self::note_named_elsewhere(&mut state);
        Ok(())
    }

    /// Refreshes one replica against the other logs the device holds, takes
    /// the list copies it carries, and stores what changed.
    pub(crate) async fn settle_one(
        &self,
        state: &mut State,
        space: EventId,
        new: Vec<EventId>,
        reading: Reading,
    ) -> Result<()> {
        let me = self.me(state);
        let holdings = self.peer_holdings_of(state, &space);
        #[cfg_attr(not(feature = "partial-replicas"), allow(unused_mut))]
        let mut replica = state.replicas.remove(&space).ok_or(Error::UnknownSpace)?;
        replica.checkpoints.peer_holdings = holdings;
        replica.set_settle_reading(reading);
        #[cfg(test)]
        replica.note_judged();
        #[cfg(feature = "partial-replicas")]
        if self.is_partial() {
            replica.make_partial();
        }
        let mut refreshed;
        let mut rounds = 0;
        let mut fills = 0;
        let mut earlier = crate::replica::Refreshed::default();
        loop {
            refreshed = {
                let views: Vec<(EventId, crate::granted::GrantedView<'_>)> = state
                    .replicas
                    .iter()
                    .filter_map(|(id, r)| {
                        r.facts()
                            .map(|f| (*id, crate::granted::GrantedView::new(f, &state.lists)))
                    })
                    .collect();
                let facts: BTreeMap<EventId, &crate::granted::GrantedView<'_>> =
                    views.iter().map(|(id, view)| (*id, view)).collect_map();
                let grant_seeds: BTreeMap<EventId, BTreeMap<EventId, [u8; 32]>> = state
                    .replicas
                    .iter()
                    .map(|(id, r)| (*id, r.grant_seeds()))
                    .collect_map();
                replica.refresh(
                    &me,
                    &self.shared.registry,
                    &crate::replica::Others {
                        lists: &state.lists,
                        spaces: &facts,
                        grant_seeds: &grant_seeds,
                        keys: &state.ring,
                        #[cfg(feature = "ext-recovery-agent")]
                        agents: Some(crate::recovery_agent::Agents {
                            now: reading,
                            sights: &state.list_sights,
                            vouched: state.agents.vouched.get(&space),
                        }),
                        #[cfg(feature = "ext-restricted-spaces")]
                        replicas: &state.replicas,
                    },
                )
            };
            // Objects the refresh needed whose chunks are in the store: read
            // back, and the replica refreshed again with them.
            let wanted = replica.take_wanted_at_rest();
            if !wanted.is_empty() && fills < 2 {
                fills += 1;
                for locator in wanted {
                    // Boxed: its reader and stream stay off this future.
                    if Box::pin(crate::objects::read_stored_records(
                        &state.vault,
                        &mut replica,
                        &space,
                        &locator,
                    ))
                    .await?
                    {
                        continue;
                    }
                    let Some((_, indices)) = replica.stored_parts(&locator) else {
                        continue;
                    };
                    if let Some(chunks) =
                        crate::objects::read_chunks(&state.vault, &space, &locator, &indices)
                            .await?
                    {
                        replica.fill_chunks(&locator, chunks);
                    }
                }
                earlier.absorb(std::mem::take(&mut refreshed));
                continue;
            }
            let copies = std::mem::take(&mut refreshed.list_events);
            rounds += 1;
            if copies.is_empty() || rounds > 4 {
                break;
            }
            if !self.keep_list_events(state, copies).await? {
                break;
            }
        }
        replica.release_chunks();
        replica.note_unjudged(&me.device, state.clock.monotonic());
        replica.note_valid_snapshots();
        earlier.absorb(refreshed);
        let mut refreshed = earlier;
        // The copies read are taken by `settle`, once this replica and
        // every space it reads are settled.
        state.copies.extend(
            std::mem::take(&mut refreshed.copies)
                .into_iter()
                .map(|copy| (space, copy)),
        );
        state.replicas.insert(space, replica);
        state.note_later_version(&space);
        // The ephemeral slots of senders this refresh put out of the space
        // go now (ext-ephemeral.md, 3.6 "Membership against the current
        // view").
        #[cfg(feature = "ephemeral")]
        self.drop_ended_senders(state);
        self.shared.refreshed.notify_waiters();
        // A guest asked to keep nothing at rest keeps the space in memory
        // only (ext-guests.md, "Nothing at rest").
        #[cfg(feature = "ext-guests")]
        Self::keep_guest_in_memory(state, &space).await?;
        // Key-set statements, checked and pinned in the commit that keeps
        // the events that carry them (crypto.md, 3.11 and 3.12), once the
        // space is known to be kept at rest or not.
        let pins = {
            let mut ids: BTreeSet<EventId> = refreshed.changed.iter().copied().collect();
            ids.extend(new.iter().copied());
            self.take_key_sets(state, &space, &ids).await?
        };
        let State {
            vault,
            replicas,
            foreseen,
            #[cfg(feature = "ext-recovery-agent")]
                agents: state_agents,
            ..
        } = state;
        let replica = replicas.get_mut(&space).ok_or(Error::UnknownSpace)?;
        let mut batch = Batch::default();
        if !vault.has_log(&space.0) {
            vault.add_log(&mut batch, &space.0, LogKind::Space)?;
        }
        // The adopted snapshot's sender, once the view grants this device:
        // one that does not reach the space loses its base (units.md, "The
        // space snapshot", "Using it"). A base discarded is not kept.
        replica.check_snapshot_sender(&self.device_id());
        // Key 10: a space fetched from peers whose mark is not read yet is
        // presented to them again after a restart (ext-unhosted-spaces.md,
        // "Before the genesis").
        let record_fetch = replica.fetch_to_record();
        let discarded = replica.take_base_discarded();
        // A base stub an event showed false leaves the record too, and so
        // does one whose unit took its place, in the commit that stores
        // the unit (units.md, 3.9 "A base").
        let mut voided = replica.take_base_voided();
        voided.extend(replica.take_base_released());
        if discarded || record_fetch || !voided.is_empty() {
            let kept = log_state(vault, &space.0).await?;
            let without = if discarded {
                LogState {
                    base_heads: None,
                    base_stubs: None,
                    ..kept
                }
            } else if !voided.is_empty() && kept.base_heads.is_some() {
                let base_stubs = kept.base_stubs.map(|stubs| {
                    stubs
                        .into_iter()
                        .filter(|bytes| {
                            frasil_base::cbor::decode(bytes)
                                .ok()
                                .and_then(|value| frasil_units::Stub::read(&value).ok())
                                .is_none_or(|stub| !voided.contains(&stub.id))
                        })
                        .collect()
                });
                LogState { base_stubs, ..kept }
            } else {
                kept
            };
            let without = LogState {
                fetches_from_peers: without.fetches_from_peers || record_fetch,
                ..without
            };
            if without == LogState::default() {
                vault.delete(&mut batch, &space.0, Table::State, &[]);
            } else {
                vault.put(
                    &mut batch,
                    &space.0,
                    Table::State,
                    &[],
                    &TableValue::State(without),
                )?;
            }
        }
        // The secrets taken, in the commit that keeps what was placed with
        // them, and those an earlier commit that failed did not keep
        // (units.md, 3.15 Partial replicas, "Keeping what it placed").
        let keys_kept = replica.keys_unstored();
        for id in &keys_kept {
            if let Some(secrets) = replica.secrets_of(id).cloned() {
                put_rotation(vault, &mut batch, &space, id, &secrets)?;
            }
        }
        // The waiting list members the space vouches for now: each new
        // decision kept before any wrap made on it, and each record of a
        // member no longer vouched for (no longer active) deleted.
        #[cfg(feature = "ext-recovery-agent")]
        {
            let decided = replica.vouched().clone();
            let kept = state_agents.vouched.entry(space).or_default();
            for (person, devices) in &decided {
                for device in devices {
                    if kept.insert(*device, *person).is_none() {
                        vault.put(
                            &mut batch,
                            &space.0,
                            Table::Vouched,
                            &device.0,
                            &TableValue::Vouched(*person),
                        )?;
                        state_agents
                            .deliveries
                            .entry(space)
                            .or_default()
                            .insert(*device);
                    }
                }
            }
            let gone: Vec<DeviceId> = kept
                .keys()
                .filter(|device| !decided.values().any(|ids| ids.contains(*device)))
                .copied()
                .collect();
            for device in gone {
                kept.remove(&device);
                vault.delete(&mut batch, &space.0, Table::Vouched, &device.0);
            }
        }
        let mut touched: BTreeSet<EventId> = refreshed.changed.into_iter().collect();
        touched.extend(new);
        // A space event opened valid with flag `0x02` whose verdict this
        // settle reached under keys it derived, as an own checkpoint kept
        // before the settle that judged it: written again, without the
        // flag (at-rest.md, the `event` table).
        touched.extend(replica.take_judged_at_rest(|replica, id| !is_provisional(replica, id)));
        replica.count_pending_at_rest();
        let mut accepted = Vec::new();
        for id in touched {
            // The record the last own commit foresaw for the event stands
            // for this settle alone: once it is looked at, a later verdict
            // is written whenever it differs from what is at rest, even
            // when it equals the foreseen one.
            let foreseen_record = foreseen
                .iter()
                .position(|(seen, _)| *seen == id)
                .map(|at| foreseen.swap_remove(at).1);
            if replica.accepted(&id) {
                replica.set_first_sight(id, reading);
                accepted.push(id);
            }
            // A stranger's event is not kept (roster.md, "Strangers'
            // events").
            if replica
                .status(&id)
                .and_then(|status| status.class())
                .is_some_and(|class| frasil_base::errors::Class::name(class) == "Dropped")
            {
                vault.delete(&mut batch, &space.0, Table::Event, &id.0);
                continue;
            }
            let Some(event) = replica.event(id) else {
                continue;
            };
            // An event the replica cannot place yet, from an author no
            // record names, is kept in memory only: strangers cannot make
            // replicas store their events (roster.md, "Strangers'
            // events"). A space event is stored, since the record that
            // names its author may be its own, while the store's share for
            // pending events has room (units.md, 3.15 Partial replicas,
            // "Keeping what it placed").
            if replica.is_pending(&id) {
                if event.kind() != kind::SPACE && !replica.names_author(event.author()) {
                    continue;
                }
                if !replica.keeps_pending_at_rest(id) {
                    continue;
                }
            }
            let Some(event) = replica.event(id) else {
                continue;
            };
            let record = event_record(replica, event, id);
            if foreseen_record.as_ref() == Some(&record) {
                continue;
            }
            vault.put(
                &mut batch,
                &space.0,
                Table::Event,
                &id.0,
                &TableValue::Event(record),
            )?;
        }
        for id in replica.take_dropped_pending() {
            vault.delete(&mut batch, &space.0, Table::Event, &id.0);
        }
        // A partial replica's witnesses that its events rest on, kept alone
        // (state 6) so that a restart places again what it had placed on
        // them; the record of one placed since takes its verdict, and the
        // others go (units.md, 3.15 Partial replicas, "Keeping what it
        // placed"; at-rest.md, the `event` table).
        let witnesses = replica.witness_changes(
            !self
                .shared
                .witnesses_in_memory
                .load(std::sync::atomic::Ordering::Relaxed),
            self.shared
                .witnesses_bound
                .load(std::sync::atomic::Ordering::Relaxed),
        );
        for event in &witnesses.put {
            vault.put(
                &mut batch,
                &space.0,
                Table::Event,
                &event.id().0,
                &TableValue::Event(witness_record(event)),
            )?;
        }
        for id in &witnesses.placed {
            match replica.event(*id) {
                Some(event) => vault.put(
                    &mut batch,
                    &space.0,
                    Table::Event,
                    &id.0,
                    &TableValue::Event(event_record(replica, event, *id)),
                )?,
                None => vault.delete(&mut batch, &space.0, Table::Event, &id.0),
            }
        }
        for id in &witnesses.delete {
            vault.delete(&mut batch, &space.0, Table::Event, &id.0);
        }
        for (device, pin) in pins {
            vault.put_device(
                &mut batch,
                Table::KeySet,
                &device.0,
                &TableValue::KeySet(pin),
            )?;
        }
        let forgotten = replica.take_forgotten_objects();
        for (locator, stored) in &forgotten {
            crate::objects::delete_object_records(vault, &mut batch, &space, locator, stored);
        }
        vault.commit(batch).await?;
        if let Some(replica) = state.replicas.get_mut(&space) {
            replica.keys_stored(&keys_kept);
            if record_fetch {
                replica.note_fetch_recorded();
            }
        }
        // Decline notices the personal space accepted, to take once the
        // device is free to (admission.md, 3.10 Welcomes, "The person's
        // other devices").
        if state.personal_space == Some(space) && !accepted.is_empty() {
            crate::declined_elsewhere::queue(state, space, accepted);
        }
        // What was found out about bytes that were not the object's goes
        // with them; how the device retains the object stays.
        for (locator, _) in &forgotten {
            let id = crate::replica::object_id(locator);
            state.retained.resize(&(space, id), 0);
            self.forget_checks(&space, &id);
        }
        self.keep_fresh_snapshots(state, space).await?;
        self.keep_adopted_snapshot(state, space).await
    }

    /// Takes list events into the persons' lists the device keeps, and
    /// stores them (identity.md, "Sealed list copies"; "Pins"). Returns
    /// whether any was new.
    async fn keep_list_events(&self, state: &mut State, signed: Vec<Vec<u8>>) -> Result<bool> {
        let mut new: Vec<([u8; 32], Event)> = Vec::new();
        let mut pending = signed;
        // The person's own list as it was, when an event of it came.
        let own_before = state
            .person
            .filter(|person| {
                pending.iter().any(|bytes| {
                    frasil_events::decode(bytes).is_ok_and(|event| event.log_id().0 == *person)
                })
            })
            .map(|_| crate::persons::own_members_in(state));
        // Each touched list as it was, for the adds an agent roots.
        #[cfg(feature = "ext-recovery-agent")]
        let mut before: BTreeMap<[u8; 32], Option<frasil_identity::MergedList>> = BTreeMap::new();
        #[cfg(feature = "ext-recovery-agent")]
        for bytes in &pending {
            if let Ok(event) = frasil_events::decode(bytes) {
                let person = event.log_id().0;
                before.entry(person).or_insert_with(|| {
                    state
                        .lists
                        .get(&person)
                        .map(crate::lists::PersonList::merge)
                });
            }
        }
        // Firsts start their lists; the rest wait for their list.
        for _ in 0..2 {
            let mut rest = Vec::new();
            for bytes in std::mem::take(&mut pending) {
                let Ok(event) = frasil_events::decode(&bytes) else {
                    continue;
                };
                if event.kind() != kind::DEVICE_LIST {
                    continue;
                }
                let person = event.log_id().0;
                match state.lists.get_mut(&person) {
                    Some(list) => {
                        if list.has_seen(event.id()) {
                            continue;
                        }
                        if list.insert_event(event.clone()).is_ok() {
                            new.push((person, event));
                        }
                    }
                    None if event.is_genesis() => {
                        if let Ok(list) = DeviceList::from_first(event.clone()) {
                            state.lists.insert(person, list.into());
                            new.push((person, event));
                        }
                    }
                    None => rest.push(bytes),
                }
            }
            pending = rest;
        }
        if new.is_empty() {
            return Ok(false);
        }
        // A sealed copy of a holder that forgot: the list is held from its
        // checkpoint on (identity.md, "List checkpoints", "Forgetting").
        let touched: BTreeSet<[u8; 32]> = new.iter().map(|(person, _)| *person).collect();
        let mut became_kept = Vec::new();
        for person in &touched {
            if let Some(list) = state.lists.remove(person) {
                let was_whole = list.whole().is_some();
                let list = list.settled();
                if was_whole && let Some(kept) = list.kept() {
                    became_kept.push((*person, kept.checkpoint()));
                }
                state.lists.insert(*person, list);
            }
        }
        #[cfg(feature = "ext-recovery-agent")]
        {
            before.retain(|person, _| new.iter().any(|(p, _)| p == person));
            let raised = Self::note_agent_adds(state, &before);
            if let (false, Some(person)) = (raised.is_empty(), state.person) {
                // Raised to the person at once, offering the veto.
                let _ = self.shared.notices.send(Notice {
                    space: EventId(person),
                    placed: raised,
                    withdrawn: Vec::new(),
                    wanted: Vec::new(),
                });
            }
        }
        // An ID followed only to check a welcome that named it as a space:
        // that check ends, and its log goes, before the list's log is added
        // (at-rest.md, "Tables", `log`).
        for person in &touched {
            if state.hidden(&EventId(*person)) {
                self.end_check_in(state, &EventId(*person)).await?;
            }
        }
        let reading = self.read_timeline(state).await?;
        let mut batch = Batch::default();
        for (person, event) in &new {
            state.list_sights.entry(event.id()).or_insert(reading);
            if !state.vault.has_log(person) {
                state
                    .vault
                    .add_log(&mut batch, person, LogKind::DeviceList)?;
            }
            if let Some(index) = became_kept.iter().position(|(p, _)| p == person) {
                let (_, checkpoint) = became_kept.remove(index);
                let kept = log_state(&state.vault, person).await?;
                state.vault.put(
                    &mut batch,
                    person,
                    Table::State,
                    &[],
                    &TableValue::State(LogState {
                        kept_checkpoint: Some(checkpoint.0),
                        ..kept
                    }),
                )?;
            }
            state.vault.put(
                &mut batch,
                person,
                Table::Event,
                &event.id().0,
                &TableValue::Event(EventRecord {
                    signed: event.signed(),
                    state: frasil_store::tables::EventState::Valid,
                    flags: FLAG_VERIFIED,
                    class: None,
                    first_sight: Some(reading),
                    frozen: None,
                }),
            )?;
        }
        state.vault.commit(batch).await?;
        if let Some(before) = own_before
            && crate::persons::own_members_in(state) != before
        {
            let _ = self.shared.devices_changed.send(());
        }
        Ok(true)
    }

    /// Places events taken in for `space`, as [`Engine::ingest`] does for
    /// a peer's: returns the IDs placed and the parents the replica now
    /// waits for. The space is judged again by [`Engine::settle_taken`].
    ///
    /// # Errors
    ///
    /// The store's.
    async fn place_taken(
        &self,
        state: &mut State,
        space: EventId,
        events: Vec<Event>,
    ) -> Result<(Vec<EventId>, Vec<EventId>)> {
        let replica = state.replicas.get_mut(&space).ok_or(Error::UnknownSpace)?;
        #[cfg(feature = "partial-replicas")]
        if self.is_partial() {
            replica.make_partial();
        }
        replica.set_takes_in_forgotten(self.takes_in_forgotten());
        let placed = replica.place(events);
        // A unit of the past this device forgot that reached it again is
        // kept as a dropped event (roster.md, 3.15.6, "What a replica
        // forgot"; at-rest.md, the `dropped` table).
        if replica.take_dropped_unstored() {
            self.keep_checkpoint_state(state, space).await?;
        }
        Ok(placed)
    }

    /// Judges `space` again after [`Engine::place_taken`] placed `new`,
    /// and every space that reads it. Returns whether units of the
    /// forgotten past were dropped meanwhile, which may leave events placed
    /// then out of the log.
    ///
    /// # Errors
    ///
    /// The store's.
    async fn settle_taken(
        &self,
        state: &mut State,
        space: EventId,
        new: Vec<EventId>,
        reading: Reading,
    ) -> Result<bool> {
        self.settle(state, space, new, reading).await?;
        // A unit of the past this device forgot taken in while the record
        // of the checkpoint it keeps could not place it, as while that
        // checkpoint waits for an event: dropped once the record places it.
        if Self::drop_forgotten_copies(state, &space).await? {
            self.settle(state, space, Vec::new(), reading).await?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Takes what the granted copies read since the last call carry
    /// (units.md, 3.11 "Granted copies"): a member of a copy's space takes
    /// the signed events it lacks, and a device outside it builds or
    /// extends its replica of that space from the events and their body
    /// keys. Each event is taken alone, through the checks of any event a
    /// peer hands over. Each space taken into is then settled once, with
    /// every space that reads it. A copy read while the space that carries
    /// it, or the copy's own space, is followed only to check a welcome
    /// waits until that check ends.
    ///
    /// # Errors
    ///
    /// The store's.
    async fn take_copies(&self, state: &mut State, reading: Reading) -> Result<()> {
        if state.copies.is_empty() {
            return Ok(());
        }
        let me = self.device_id();
        let mut taken: Vec<(EventId, Vec<EventId>)> = Vec::new();
        // Events the replica holds in another signed copy whose ML-DSA-65
        // half it could not check yet, for want of the author's keys.
        let mut unchecked: Vec<(EventId, Vec<Event>)> = Vec::new();
        for (space, read) in std::mem::take(&mut state.copies) {
            let granted = read.copy.space;
            // A copy of a space the device stopped following goes with it.
            if !state.replicas.contains_key(&space) {
                continue;
            }
            if state.checking.contains_key(&space) || state.checking.contains_key(&granted) {
                state.copies.push((space, read));
                continue;
            }
            if !Self::copies_of(state, space, granted) {
                continue;
            }
            let Some(entry) = read.copy.entry else {
                continue;
            };
            // The signed events, each checked as an event of the granted
            // space's log; a unit is dropped.
            let events: Vec<Event> = entry
                .events
                .iter()
                .filter_map(|signed| crate::intake::read_event(signed).ok())
                .filter(|event| event.log_id() == granted && event.kind() != kind::UNIT)
                .collect();
            let events = Self::check_copied(state, granted, events);
            let held_unchecked = held_unchecked(state.replicas.get(&granted), &events);
            if !held_unchecked.is_empty() {
                match unchecked.iter_mut().find(|(id, _)| *id == granted) {
                    Some((_, events)) => events.extend(held_unchecked),
                    None => unchecked.push((granted, held_unchecked)),
                }
            }
            let member = state
                .replicas
                .get(&granted)
                .is_some_and(|replica| replica.level_of(&me).is_some());
            let new = if member {
                // A member takes the events it lacks, and nothing else.
                let replica = &state.replicas[&granted];
                let events: Vec<Event> = events
                    .into_iter()
                    .filter(|event| takes_copied(replica, event, granted))
                    .collect();
                if events.is_empty() {
                    continue;
                }
                let new = events.iter().map(Event::id).collect();
                self.place_taken(state, granted, events).await?;
                new
            } else if state.replicas.contains_key(&granted) {
                self.extend_carried(state, granted, events, &entry.body_keys, read.author)
                    .await?
            } else {
                // A log the device keeps as another kind, or that a route
                // of its own is taking up, is left to it; with no genesis
                // of the space, nothing is kept.
                if !events.iter().any(|event| event.id() == granted)
                    || state
                        .vault
                        .log_kind(&granted.0)
                        .is_some_and(|kind| kind != LogKind::Space)
                    || self
                        .taking_up()
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .contains_key(&granted)
                {
                    continue;
                }
                let body_keys = carried_body_keys(&events, &entry.body_keys);
                let entry = frasil_units::snapshot::LogEntry {
                    space: granted,
                    events: events.iter().map(Event::signed).collect(),
                    stubs: Vec::new(),
                    body_keys,
                    proofs: Vec::new(),
                };
                self.carry_log(state, space, read.author.0, entry, None)
                    .await?
            };
            match taken.iter_mut().find(|(id, _)| *id == granted) {
                Some((_, ids)) => ids.extend(new),
                None => taken.push((granted, new)),
            }
        }
        for (granted, new) in taken {
            if !state.replicas.contains_key(&granted) {
                continue;
            }
            Box::pin(self.settle_taken(state, granted, new, reading)).await?;
            // What this pass took may hold the keys of an author whose
            // event the replica held unchecked: a held copy whose half
            // fails under them gives way to the one these copies carry.
            let Some(at) = unchecked.iter().position(|(id, _)| *id == granted) else {
                continue;
            };
            let events = Self::check_copied(state, granted, unchecked.swap_remove(at).1);
            let Some(replica) = state.replicas.get(&granted) else {
                continue;
            };
            let events: Vec<Event> = events
                .into_iter()
                .filter(|event| takes_copied(replica, event, granted))
                .collect();
            if events.is_empty() {
                continue;
            }
            let new = events.iter().map(Event::id).collect();
            self.place_taken(state, granted, events).await?;
            Box::pin(self.settle_taken(state, granted, new, reading)).await?;
        }
        Ok(())
    }

    /// The events of a copy, with the ML-DSA-65 half checked where the
    /// device holds the author's keys (events.md, 3.3 The ML-DSA-65 half):
    /// an event whose half fails is dropped, and one the replica of
    /// `granted` holds in another signed copy, not yet verified, has that
    /// copy checked, so that a copy whose half fails gives way to this one.
    /// One writer's copy with a forged half then leaves no event refused
    /// in place of the one its author signed.
    fn check_copied(state: &mut State, granted: EventId, events: Vec<Event>) -> Vec<Event> {
        let mut out = Vec::new();
        let mut check = Vec::new();
        {
            let keys = state.keys();
            let log = state.replicas.get(&granted).and_then(Replica::log);
            for event in events {
                let found = keys.hybrid_keys(event.kc());
                if found
                    .as_ref()
                    .is_some_and(|found| event.verify_hybrid(Some(found)).is_err())
                {
                    continue;
                }
                if let (Some(log), Some(found)) = (log, found)
                    && log
                        .signature_state(event.id())
                        .is_some_and(|held| held != frasil_events::SignatureState::Verified)
                    && log
                        .event(event.id())
                        .is_some_and(|held| held.signature() != event.signature())
                {
                    check.push((event.id(), found));
                }
                out.push(event);
            }
        }
        if let Some(replica) = state.replicas.get_mut(&granted) {
            for (id, keys) in &check {
                replica.verify_held_hybrid(*id, keys);
            }
        }
        out
    }

    /// Places the events a copy carries that a device outside `granted`
    /// lacks in its replica of that space, and keeps the body keys of the
    /// events the replica holds that it lacks, each checked against its
    /// event's commitment and stored with `author` as the hand that gave
    /// it (keys.md, 2.6; units.md, 3.11 "Granted copies"). Returns the
    /// events placed or kept with a new key, to settle the replica with.
    ///
    /// # Errors
    ///
    /// The store's.
    async fn extend_carried(
        &self,
        state: &mut State,
        granted: EventId,
        events: Vec<Event>,
        body_keys: &[(EventId, [u8; 32])],
        author: DeviceId,
    ) -> Result<Vec<EventId>> {
        let replica = state.replicas.get(&granted).ok_or(Error::UnknownSpace)?;
        let events: Vec<Event> = events
            .into_iter()
            .filter(|event| takes_copied(replica, event, granted))
            .collect();
        let mut new: Vec<EventId> = events.iter().map(Event::id).collect();
        if !events.is_empty() {
            self.place_taken(state, granted, events).await?;
        }
        let replica = state
            .replicas
            .get_mut(&granted)
            .ok_or(Error::UnknownSpace)?;
        // A key is kept only for an event the replica holds, whose
        // commitment it is checked against.
        let held: Vec<(EventId, [u8; 32])> = body_keys
            .iter()
            .filter(|(id, _)| replica.event(*id).is_some())
            .copied()
            .collect();
        let kept = replica.keep_bodies(&held);
        if !kept.is_empty() {
            let mut batch = Batch::default();
            for (id, key) in held.iter().filter(|(id, _)| kept.contains(id)) {
                crate::snapshots::put_body_key(
                    &state.vault,
                    &mut batch,
                    &granted,
                    id,
                    key,
                    author.0,
                )?;
            }
            state.vault.commit(batch).await?;
            new.extend(kept);
        }
        Ok(new)
    }

    /// Whether the device takes copies of `granted` from the system stream
    /// of `space`: the roster of `space`, or of a space on its grant path
    /// whose replica the device holds, names `granted`, in or out, at most
    /// [`frasil_space::graph::MAX_GRANT_DEPTH`] grants deep (units.md, 3.11
    /// "Granted copies").
    fn copies_of(state: &State, space: EventId, granted: EventId) -> bool {
        if granted == space {
            return false;
        }
        let mut seen = BTreeSet::from([space]);
        let mut level = vec![space];
        for _ in 0..frasil_space::graph::MAX_GRANT_DEPTH {
            let names = |id: &EventId, of: &EventId| {
                state
                    .replicas
                    .get(id)
                    .is_some_and(|replica| replica.names_space(of))
            };
            if level.iter().any(|id| names(id, &granted)) {
                return true;
            }
            level = state
                .replicas
                .keys()
                .filter(|of| !seen.contains(*of) && level.iter().any(|id| names(id, of)))
                .copied()
                .collect();
            if level.is_empty() {
                return false;
            }
            seen.extend(level.iter().copied());
        }
        false
    }

    /// Places and stores events another party sent (events.md, "Handing an
    /// event to its kind"), then judges the space again.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSpace`] for a space the device does not follow; the
    /// store's.
    pub async fn ingest(&self, space: EventId, signed: Vec<Vec<u8>>) -> Result<Ingested> {
        // Each event is decoded, its signature checked, before the device is
        // held, and at once where there are threads.
        let decoded = crate::parallel::map(
            signed.iter().collect(),
            signed.len() * crate::parallel::EVENT_WORK,
            |bytes| crate::intake::read_event(bytes),
        );
        let mut state = self.lock().await;
        if !state.replicas.contains_key(&space) {
            return Err(Error::UnknownSpace);
        }
        let reading = self.read_timeline(&mut state).await?;
        let mut ingested = Ingested::default();
        let mut events: Vec<Event> = Vec::new();
        // Units a stub of the base stands for, which the replica does not
        // take while the device is not entitled to the space's past: kept
        // for this call, in case the events with them entitle it (units.md,
        // 3.9 "A base", "Entitled to the past").
        let mut based: Vec<Event> = Vec::new();
        // Other signed copies of events the replica holds whose ML-DSA-65
        // half it has not verified.
        let mut copies: Vec<Event> = Vec::new();
        // Units a stub of the base stands for that the replica does not
        // take, asked for or not: each is checked against its stub as it
        // arrives (units.md, 3.9 "A base", "Provisional").
        let mut checked: Vec<Event> = Vec::new();
        {
            let replica = state.replicas.get(&space).expect("checked");
            for (index, decoded) in decoded.into_iter().enumerate() {
                match decoded {
                    Ok(event) if takes_event(replica, &event, space) => events.push(event),
                    Ok(event) if checks_against_base(replica, &event, space) => {
                        if !replica.entitled_to_past() {
                            based.push(event.clone());
                        }
                        checked.push(event);
                    }
                    Ok(event)
                        if event.kind() == kind::UNIT
                            && event.log_id() == space
                            && !replica.entitled_to_past()
                            && replica.base_stubs(&event.id()) =>
                    {
                        based.push(event)
                    }
                    Ok(event) if held_unverified(replica, &event, space) => copies.push(event),
                    Ok(_) => {}
                    Err(class) => ingested.refused.push((index, class)),
                }
            }
            // So is one taken for a stub named elsewhere, which is checked
            // against the stub and not placed.
            if !replica.entitled_to_past() {
                based.extend(
                    events
                        .iter()
                        .filter(|event| {
                            event.kind() == kind::UNIT && replica.base_stubs(&event.id())
                        })
                        .cloned(),
                );
            }
        }
        let mut shown_or_belied = false;
        if !checked.is_empty() {
            let replica = state.replicas.get_mut(&space).expect("checked");
            for event in &checked {
                shown_or_belied |= replica.check_base_stub(event);
            }
        }
        // A held copy whose half fails gives way to one whose half verifies
        // under the author's keys (events.md, 2.5 and 3.3), as it does for
        // a granted copy; a copy whose half fails takes no one's place.
        let mut given_way: Vec<EventId> = Vec::new();
        let mut unchecked: Vec<Event> = Vec::new();
        if !copies.is_empty() {
            let copies = Self::check_copied(&mut state, space, copies);
            unchecked = held_unchecked(state.replicas.get(&space), &copies);
            let replica = &state.replicas[&space];
            for event in copies {
                if takes_copied(replica, &event, space) {
                    given_way.push(event.id());
                    events.push(event);
                }
            }
        }
        if events.is_empty() {
            // A stub shown true or belied changes the principals a notice
            // counts (keys.md, 3.4): the space is judged again.
            if shown_or_belied {
                self.settle_taken(&mut state, space, Vec::new(), reading)
                    .await?;
            }
            ingested.wanted = state.replicas[&space].wanted();
            return Ok(ingested);
        }
        let new: Vec<EventId> = events.iter().map(Event::id).collect();
        let (mut placed, wanted) = self.place_taken(&mut state, space, events).await?;
        placed.extend(given_way);
        ingested.placed = placed.clone();
        ingested.wanted = wanted;
        let mut dropped = self.settle_taken(&mut state, space, new, reading).await?;
        // The events that came with them entitled the device to the
        // space's past: those units are placed now (units.md, 3.9 "A
        // base", "Entitled to the past").
        if !based.is_empty()
            && let Some(replica) = state.replicas.get(&space)
            && replica.entitled_to_past()
        {
            let again: Vec<Event> = based
                .into_iter()
                .filter(|event| replica.asks_for(&event.id()))
                .collect();
            if !again.is_empty() {
                let new: Vec<EventId> = again.iter().map(Event::id).collect();
                let (more, wanted) = self.place_taken(&mut state, space, again).await?;
                placed.extend(more.iter().copied());
                ingested.placed.extend(more);
                ingested.wanted = wanted;
                let reading = self.read_timeline(&mut state).await?;
                dropped |= self.settle_taken(&mut state, space, new, reading).await?;
            }
        }
        // What this call took may hold the keys of an author whose event
        // the replica held unchecked: its held copy whose half fails under
        // them gives way to the one handed.
        if !unchecked.is_empty() {
            let unchecked = Self::check_copied(&mut state, space, unchecked);
            let replica = &state.replicas[&space];
            let events: Vec<Event> = unchecked
                .into_iter()
                .filter(|event| takes_copied(replica, event, space))
                .collect();
            if !events.is_empty() {
                let new: Vec<EventId> = events.iter().map(Event::id).collect();
                self.place_taken(&mut state, space, events).await?;
                placed.extend(new.iter().copied());
                ingested.placed.extend(new.iter().copied());
                dropped |= self.settle_taken(&mut state, space, new, reading).await?;
            }
        }
        if dropped && let Some(log) = state.replicas.get(&space).and_then(Replica::log) {
            placed.retain(|id| log.contains(*id));
            ingested.placed.retain(|id| log.contains(*id));
        }
        // Acknowledgements that named heads not placed until now.
        let now_held = {
            let State {
                replicas, outboxes, ..
            } = &mut *state;
            match (
                replicas.get(&space).and_then(Replica::log),
                outboxes.get_mut(&space),
            ) {
                (Some(log), Some(outbox)) => outbox.now_held(log),
                _ => Vec::new(),
            }
        };
        drop(state);
        for (by, heads) in now_held {
            self.acknowledge(space, by, &heads).await?;
        }
        // Statements' heads a peer answered `Missing` for, supplied since:
        // that peer withheld them if it had acknowledged them, or still
        // lacked them after `withholding_grace` (units.md, 3.13 "Head
        // statements"). Judged after the acknowledgements above, which
        // may name them.
        let supplied = {
            let mut state = self.lock().await;
            let State {
                replicas, outboxes, ..
            } = &mut *state;
            match (
                replicas.get(&space).and_then(Replica::log),
                outboxes.get_mut(&space),
            ) {
                (Some(log), Some(outbox)) => {
                    outbox.stated_supplied(log, crate::statements::withholding_grace())
                }
                _ => Vec::new(),
            }
        };
        for (by, events) in supplied {
            self.report_loss(Loss {
                space,
                by,
                class: LossClass::Withheld,
                events,
            });
        }
        if !placed.is_empty() {
            let _ = self.shared.notices.send(Notice {
                space,
                placed,
                withdrawn: Vec::new(),
                wanted: Vec::new(),
            });
        }
        // A device granted `administer` enrols at its first sync after the
        // grant (peers.md, "Enrolment"). A failure here is no failure of
        // the ingest: the device tries again at the next.
        let _ = self.enrol(&space).await;
        // Decline notices the personal space accepted (admission.md, 3.10
        // Welcomes, "The person's other devices"). A failure here is no
        // failure of the ingest: those not taken stay queued.
        let _ = self.take_notices().await;
        Ok(ingested)
    }

    /// Takes an acknowledgement (units.md, "Heads, acknowledgements and
    /// durability"): the outbox entries it covers are deleted once durable.
    /// One that repeats the heads kept for `by` and makes nothing durable
    /// writes nothing.
    ///
    /// # Errors
    ///
    /// The store's.
    pub async fn acknowledge(
        &self,
        space: EventId,
        by: Acknowledger,
        heads: &[EventId],
    ) -> Result<()> {
        let mut state = self.lock().await;
        if matches!(by, Acknowledger::Peer(_)) {
            state.peered.insert(space);
        }
        let members_count = Self::members_acknowledge(&state, &space);
        let State {
            vault,
            replicas,
            outboxes,
            ..
        } = &mut *state;
        let Some(log) = replicas.get(&space).and_then(Replica::log) else {
            return Ok(());
        };
        let outbox = outboxes.entry(space).or_default();
        let kept = outbox.acknowledged(&by).map(<[EventId]>::to_vec);
        let durable = outbox.acknowledge(log, by, heads, members_count);
        if durable.is_empty() && outbox.acknowledged(&by) == kept.as_deref() {
            return Ok(());
        }
        let mut batch = Batch::default();
        for ((author, seq), _) in &durable {
            let mut item = author.0.to_vec();
            item.extend_from_slice(&seq.to_be_bytes());
            vault.delete(&mut batch, &space.0, Table::Outbox, &item);
        }
        if let Some(acknowledged) = outbox.acknowledged(&by)
            && !acknowledged.is_empty()
            && acknowledged.len() <= 256
            && vault.has_log(&space.0)
        {
            let mut heads: Vec<[u8; 32]> = acknowledged.iter().map(|id| id.0).collect();
            heads.sort_unstable();
            heads.dedup();
            vault.put(
                &mut batch,
                &space.0,
                Table::Ack,
                &by.id(),
                &TableValue::Ack(heads),
            )?;
        }
        vault.commit(batch).await?;
        if !durable.is_empty() {
            let _ = self.shared.notices.send(Notice {
                space,
                placed: Vec::new(),
                withdrawn: Vec::new(),
                wanted: Vec::new(),
            });
        }
        Ok(())
    }

    /// Whether an acknowledgement from `by` counts in a space: always a
    /// peer's; a member's only in a space with no always-on peer (units.md,
    /// 3.13 "Durable").
    fn acknowledgement_counts(state: &State, space: &EventId, by: &Acknowledger) -> bool {
        match by {
            Acknowledger::Peer(_) => true,
            Acknowledger::Member(_) => Self::members_acknowledge(state, space),
        }
    }

    /// Whether a member's acknowledgement makes an event durable in a
    /// space: in an unhosted space always, as its descriptor decides
    /// (ext-unhosted-spaces.md, "Durability"); in another, while no peer
    /// has acknowledged anything of it since the device opened.
    fn members_acknowledge(state: &State, space: &EventId) -> bool {
        state.replicas.get(space).is_some_and(Replica::is_unhosted) || !state.peered.contains(space)
    }

    /// Takes back what `by` lost of what it acknowledged (units.md, 3.13 "A
    /// restored peer"): this device's own events among them return to the
    /// outbox, not durable, and the acknowledgement keeps the rest, at
    /// rest too. Returns the events that returned.
    async fn take_back(
        &self,
        state: &mut State,
        space: EventId,
        by: Acknowledger,
        lost: &BTreeSet<EventId>,
    ) -> Result<Vec<EventId>> {
        let mut own: BTreeSet<DeviceId> = BTreeSet::from([self.device_id()]);
        if let Some(held) = state.pseudonyms.get(&space) {
            own.extend(held.iter().map(|(_, signer)| *signer.device_id()));
        }
        let State {
            vault,
            replicas,
            outboxes,
            ..
        } = state;
        let Some(log) = replicas.get(&space).and_then(Replica::log) else {
            return Ok(Vec::new());
        };
        let outbox = outboxes.entry(space).or_default();
        let (returned, heads) =
            outbox.roll_back(log, by, lost, |event| own.contains(event.author()));
        let mut batch = Batch::default();
        if vault.has_log(&space.0) {
            for ((author, seq), id) in &returned {
                let mut item = author.0.to_vec();
                item.extend_from_slice(&seq.to_be_bytes());
                vault.put(
                    &mut batch,
                    &space.0,
                    Table::Outbox,
                    &item,
                    &TableValue::Outbox(id.0),
                )?;
            }
            if heads.is_empty() || heads.len() > 256 {
                vault.delete(&mut batch, &space.0, Table::Ack, &by.id());
            } else {
                let mut heads: Vec<[u8; 32]> = heads.iter().map(|id| id.0).collect();
                heads.sort_unstable();
                vault.put(
                    &mut batch,
                    &space.0,
                    Table::Ack,
                    &by.id(),
                    &TableValue::Ack(heads),
                )?;
            }
        }
        vault.commit(batch).await?;
        Ok(returned.into_iter().map(|(_, id)| id).collect())
    }

    /// Reports what `by` lost, and offers again this device's own events
    /// that returned to the outbox.
    async fn rolled_back(
        &self,
        session: &mut SyncSession,
        by: Acknowledger,
        lost: BTreeSet<EventId>,
        returned: Vec<EventId>,
        out: &mut Vec<SyncMessage>,
    ) {
        let space = session.space();
        if !returned.is_empty() {
            session.forget(&returned);
            let state = self.lock().await;
            if let Some(replica) = state.replicas.get(&space) {
                Self::withhold_own(&state, session);
                out.extend(sends(session.offer(replica, &returned)));
            }
            drop(state);
            // The outbox grew: what waits on durability sees it.
            let _ = self.shared.notices.send(Notice {
                space,
                placed: Vec::new(),
                withdrawn: Vec::new(),
                wanted: Vec::new(),
            });
        }
        if !lost.is_empty() {
            self.report_loss(Loss {
                space,
                by,
                class: LossClass::RolledBack,
                events: lost.into_iter().collect(),
            });
        }
    }

    /// Judges the state the other side's `Heads` show (units.md, 3.13
    /// "Detected loss"): events it had acknowledged when they arrived, and
    /// still counts as acknowledged, and lacks are `RolledBack`, and a peer
    /// that lacks events of a state it served before withholds
    /// (`Withheld`). Judged once the device holds every head the other sent;
    /// until then, by its vector. What the other side acknowledges after
    /// its `Heads` is of a later state than they show.
    async fn judge_served(
        &self,
        session: &mut SyncSession,
        by: Acknowledger,
        out: &mut Vec<SyncMessage>,
    ) -> Result<()> {
        use crate::outbox::{judged, past_of};
        let space = session.space();
        let Some(served) = session.unjudged() else {
            return Ok(());
        };
        let mut state = self.lock().await;
        let counts = Self::acknowledgement_counts(&state, &space, &by);
        let (whole, lost, withheld) = {
            let Some(log) = state.replicas.get(&space).and_then(Replica::log) else {
                return Ok(());
            };
            let outbox = state.outboxes.get(&space);
            let whole = served.whole(log);
            let lost = match outbox {
                Some(outbox) if counts => {
                    let before = past_of(log, session.acknowledged_at_heads());
                    let acknowledged = outbox
                        .acknowledged_past(log, &by)
                        .into_iter()
                        .filter(|id| before.contains(id));
                    served.lacking(log, &judged(log, acknowledged))
                }
                _ => BTreeSet::new(),
            };
            let withheld = match outbox.and_then(|o| o.served(&by)) {
                Some(before)
                    if whole
                        && matches!(by, Acknowledger::Peer(_))
                        && before.iter().all(|h| log.contains(*h)) =>
                {
                    served.lacking(log, &judged(log, past_of(log, before)))
                }
                _ => BTreeSet::new(),
            };
            (whole, lost, withheld)
        };
        let returned = if lost.is_empty() {
            Vec::new()
        } else {
            self.take_back(&mut state, space, by, &lost).await?
        };
        if whole {
            session.mark_judged();
            state
                .outboxes
                .entry(space)
                .or_default()
                .set_served(by, served.heads.clone());
        }
        drop(state);
        let withheld: Vec<EventId> = withheld.difference(&lost).copied().collect();
        self.rolled_back(session, by, lost, returned, out).await;
        if !withheld.is_empty() {
            self.report_loss(Loss {
                space,
                by,
                class: LossClass::Withheld,
                events: withheld,
            });
        }
        Ok(())
    }

    /// A `Missing` from `by` (units.md, 3.13): events it acknowledged are
    /// `RolledBack`; heads of its own head statement make the statement
    /// junk (`BadStatement`); a peer's answer for a statement's heads asked
    /// of their author is kept with its time, and once they arrive shows
    /// withholding if the peer had acknowledged them or its answers span
    /// `withholding_grace`.
    async fn on_missing(
        &self,
        session: &mut SyncSession,
        by: Acknowledger,
        ids: &[EventId],
        out: &mut Vec<SyncMessage>,
    ) -> Result<()> {
        use crate::outbox::judged;
        let space = session.space();
        let mut state = self.lock().await;
        let counts = Self::acknowledgement_counts(&state, &space, &by);
        let lost = match (
            state.replicas.get(&space).and_then(Replica::log),
            state.outboxes.get(&space),
        ) {
            (Some(log), Some(outbox)) if counts => {
                let acked = outbox.acknowledged_past(log, &by);
                judged(log, ids.iter().copied().filter(|id| acked.contains(id)))
            }
            _ => BTreeSet::new(),
        };
        let returned = if lost.is_empty() {
            Vec::new()
        } else {
            self.take_back(&mut state, space, by, &lost).await?
        };
        // What it fetches again because it collected it, that side does
        // not hold: it is not asked for it again until the device opens
        // again (units.md, 3.7 Collecting, "A snapshot that turns void").
        if let Some(replica) = state.replicas.get_mut(&space) {
            replica.note_unserved(by.id(), ids);
            session.skip_unserved(replica.unserved_by(&by.id()));
        }
        let mut bad = Vec::new();
        match by {
            Acknowledger::Member(remote) => {
                if let Some(replica) = state.replicas.get_mut(&space) {
                    bad = replica.drop_statements_naming(&DeviceId(remote), ids);
                }
            }
            Acknowledger::Peer(_) => {
                // A replica that starts from a checkpoint takes what the
                // peer truncated as dropped (roster.md, 3.15.6).
                let truncated = state
                    .replicas
                    .get_mut(&space)
                    .map(|replica| replica.drop_truncated(ids))
                    .unwrap_or_default();
                if !truncated.is_empty() {
                    self.keep_checkpoint_state(&mut state, space).await?;
                    let reading = self.read_timeline(&mut state).await?;
                    self.settle(&mut state, space, truncated, reading).await?;
                }
                let asked: Vec<EventId> = state
                    .replicas
                    .get(&space)
                    .map(|replica| {
                        ids.iter()
                            .copied()
                            .filter(|id| replica.stated_asked(id) && !replica.holds(*id))
                            .collect()
                    })
                    .unwrap_or_default();
                if !asked.is_empty() {
                    let now = self.read_timeline(&mut state).await?.timeline;
                    let outbox = state.outboxes.entry(space).or_default();
                    let mut first = false;
                    for id in asked {
                        first |= outbox.note_stated_missing(id, by, now);
                    }
                    if first {
                        session.note_stated_missing();
                    }
                }
            }
        }
        drop(state);
        self.rolled_back(session, by, lost, returned, out).await;
        if !bad.is_empty() {
            self.report_loss(Loss {
                space,
                by,
                class: LossClass::BadStatement,
                events: bad,
            });
        }
        Ok(())
    }

    /// The events of a space still in this device's outbox.
    pub async fn outbox(&self, space: &EventId) -> Vec<EventId> {
        let state = self.lock().await;
        state
            .outboxes
            .get(space)
            .map(|o| o.pending().map(|(_, id)| *id).collect())
            .unwrap_or_default()
    }

    /// The events of the space's outbox that name one of `parents` as a
    /// parent, in the outbox's order.
    #[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
    pub(crate) async fn outbox_children(
        &self,
        space: &EventId,
        parents: &[EventId],
    ) -> Vec<EventId> {
        let state = self.lock().await;
        let (Some(outbox), Some(log)) = (
            state.outboxes.get(space),
            state.replicas.get(space).and_then(Replica::log),
        ) else {
            return Vec::new();
        };
        outbox
            .pending()
            .map(|(_, id)| *id)
            .filter(|id| {
                log.event(*id)
                    .is_some_and(|event| event.parents().iter().any(|p| parents.contains(p)))
            })
            .collect()
    }

    /// After a restore: the device holds a space's log as another party
    /// served it, so it sets each of its signers' tips to the newer
    /// of the tip and its newest event there, and may sign there again
    /// (at-rest.md, "After a restore", step 2).
    ///
    /// # Errors
    ///
    /// The store's.
    pub async fn synced(&self, space: &EventId) -> Result<()> {
        let mut state = self.lock().await;
        let mut authors = vec![self.device_id()];
        if let Some(pseudonyms) = state.pseudonyms.get(space) {
            authors.extend(pseudonyms.iter().map(|(_, p)| *p.device_id()));
        }
        let mut batch = Batch::default();
        if let Some(log) = state.replicas.get(space).and_then(Replica::log) {
            for author in authors {
                let Some(latest) = log.latest(&author) else {
                    continue;
                };
                let seq = log.event(latest).map_or(0, Event::seq);
                let tip = state.vault.head().tip(&space.0, &author).copied();
                if tip.is_none_or(|tip| tip.seq < seq) {
                    batch.tips.push(Tip {
                        log: space.0,
                        author,
                        seq,
                        event: latest.0,
                    });
                }
            }
        }
        let ready = !state.vault.head().may_sign(&space.0);
        if ready {
            batch.synced.push(space.0);
        }
        state.vault.commit(batch).await?;
        drop(state);
        if ready {
            // Observers of the space read again, and holders of
            // `write_ready` learn that the device may sign there.
            let _ = self.shared.notices.send(Notice {
                space: *space,
                placed: Vec::new(),
                withdrawn: Vec::new(),
                wanted: Vec::new(),
            });
            let _ = self.shared.write_ready.send(*space);
        }
        Ok(())
    }

    // -- Connections

    /// Where a device stands in this device's own current view of a space
    /// (transport.md, "The roster check").
    pub async fn standing(&self, space: &EventId, device: &DeviceId) -> Standing {
        let state = self.lock().await;
        let Some(replica) = state.replicas.get(space) else {
            return Standing::NamedNowhere;
        };
        Self::standing_in(&state, replica, device)
    }

    /// [`Engine::standing`], in a replica the caller holds.
    fn standing_in(state: &State, replica: &Replica, device: &DeviceId) -> Standing {
        if replica.forked(device) {
            return Standing::Forked;
        }
        if replica.level_of(device).is_some() {
            return Standing::Reaches(match replica.roster().state(&MemberRef::device(*device)) {
                Some(member) if member.session.is_some() => Path::Guest,
                Some(_) => Path::DeviceGrant,
                None if replica.reaches_through_person(device) => Path::PersonGrant,
                None => Path::GrantedSpace,
            });
        }
        if replica.ended_through_list(device, &state.lists) {
            return Standing::Ended(Ended::Revoked);
        }
        match replica.roster().standing(&MemberRef::device(*device)) {
            Some(frasil_space::Standing::In(member)) => {
                Standing::Reaches(if member.session.is_some() {
                    Path::Guest
                } else {
                    Path::DeviceGrant
                })
            }
            Some(frasil_space::Standing::Out { .. }) => Standing::Ended(Ended::Removed),
            None => Standing::NamedNowhere,
        }
    }

    /// The spaces this device shares with another, in its own current
    /// view: each space it holds that the other device reaches, and that
    /// this device has not left or forked in. A member connection attaches
    /// these once the other device has identified itself (transport.md,
    /// "Further attaches"); a space the other device does not reach in
    /// this view is not among them.
    pub async fn spaces_shared_with(&self, device: &DeviceId) -> Vec<EventId> {
        let me = self.device_id();
        let state = self.lock().await;
        state
            .replicas
            .iter()
            .filter(|(space, _)| !state.hidden(space))
            .filter(|(_, replica)| {
                matches!(
                    Self::standing_in(&state, replica, device),
                    Standing::Reaches(_)
                ) && !matches!(
                    Self::standing_in(&state, replica, &me),
                    Standing::Ended(_) | Standing::Forked
                )
            })
            .map(|(space, _)| *space)
            .collect()
    }

    /// How many admitted attaches of a space this device holds with a
    /// member, over all its member connections.
    pub fn attaches_with(&self, space: &EventId, member: &DeviceId) -> usize {
        self.links().attaches_with(space, member)
    }

    /// The states this device offers for a space, each with its content
    /// key (transport.md, "The member handshake: the offer"): its current
    /// state, then each of its rotations alone, then the other rotations it
    /// holds, newest first; at most 16.
    #[cfg_attr(not(feature = "iroh"), allow(dead_code))]
    pub(crate) async fn offered_states(
        &self,
        space: &EventId,
    ) -> Vec<((EventId, RotationSet), Secret)> {
        let state = self.lock().await;
        // A space held for the application is offered on no connection.
        if state.holding.contains(space) {
            return Vec::new();
        }
        state
            .replicas
            .get(space)
            .map(|replica| member_states(replica, 16))
            .unwrap_or_default()
    }

    /// The candidate states a responder tests (transport.md, "The member
    /// handshake: the responder's match"): for each space, at most 256.
    #[cfg_attr(not(feature = "iroh"), allow(dead_code))]
    pub(crate) async fn candidate_states(&self) -> Vec<((EventId, RotationSet), Secret)> {
        let state = self.lock().await;
        // A space followed only to check a welcome is offered on the
        // connection the welcome came over, by this device, and answered on
        // none (admission.md, 3.10 Welcomes, "Taking a welcome").
        state
            .replicas
            .iter()
            .filter(|(space, _)| !state.hidden(space))
            .flat_map(|(_, replica)| member_states(replica, 256))
            .collect()
    }

    /// The spaces this device announces in one interval on a local network,
    /// each with its current state's content key (transport.md, "Member
    /// announcements"): the next four after `last`, the last space it
    /// announced, of the spaces it may announce, in turn. It announces no
    /// restricted space, and none it has left or forked in.
    #[cfg_attr(not(feature = "iroh"), allow(dead_code))]
    pub(crate) async fn announced_states(
        &self,
        last: Option<&EventId>,
    ) -> Vec<(EventId, [u8; 32])> {
        let me = self.device_id();
        let state = self.lock().await;
        let keys: BTreeMap<EventId, [u8; 32]> = state
            .replicas
            .values()
            // Nor one followed only to check a welcome.
            .filter(|replica| !state.hidden(&replica.space()))
            .filter(|replica| Self::announces(replica))
            .filter(|replica| {
                !matches!(
                    Self::standing_in(&state, replica, &me),
                    Standing::Ended(_) | Standing::Forked
                )
            })
            .filter_map(|replica| {
                let current = replica.current()?;
                let (key, _) = replica.state_key(current)?;
                Some((replica.space(), *key))
            })
            .collect();
        let spaces: Vec<EventId> = keys.keys().copied().collect();
        frasil_transport::lan::next_spaces(&spaces, last)
            .into_iter()
            .filter_map(|space| Some((space, *keys.get(&space)?)))
            .collect()
    }

    /// For each space, the keys of its current state and of up to 3 states
    /// before it, with which a listener opens announcements.
    #[cfg_attr(not(feature = "iroh"), allow(dead_code))]
    pub(crate) async fn listened_states(&self) -> Vec<(EventId, Vec<[u8; 32]>)> {
        let state = self.lock().await;
        state
            .replicas
            .values()
            // Not for a space followed only to check a welcome.
            .filter(|replica| !state.hidden(&replica.space()))
            .map(|replica| {
                let keys = member_states(replica, 4)
                    .into_iter()
                    .map(|(_, key)| *key)
                    .collect();
                (replica.space(), keys)
            })
            .collect()
    }

    // -- Sync

    /// The messages a sync session opens with (units.md, "Sync", step 1).
    /// A session that asks for a space snapshot notes it: only then does
    /// it take a `SnapshotOffer`.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSpace`].
    pub async fn sync_start(&self, session: &mut SyncSession) -> Result<Vec<SyncMessage>> {
        let state = self.lock().await;
        let replica = state
            .replicas
            .get(&session.space())
            .ok_or(Error::UnknownSpace)?;
        // A newcomer that never used its snapshot asks for one first
        // (admission.md, "The newcomer's snapshot"). It names the system
        // stream, or, while it cannot open the genesis, 16 bytes of the
        // space ID: a member answers with a whole snapshot, every stream.
        // A session that took an offer asks no more: a snapshot discarded
        // since is asked for again at the next session.
        if replica.wants_snapshot() {
            if session.snapshot_ask() == crate::sync::SnapshotAsk::Adopted {
                return Ok(Vec::new());
            }
            session.set_snapshot_ask(crate::sync::SnapshotAsk::Asked);
            return Ok(vec![snapshot_want(replica, session.space())]);
        }
        // A device the space reaches through a granted space that admitted
        // it "from now on" asks a member too, and syncs on meanwhile.
        let mut out = Vec::new();
        if session.acknowledges()
            && session.snapshot_ask() != crate::sync::SnapshotAsk::Adopted
            && replica.asks_snapshot(&self.device_id())
        {
            session.set_snapshot_ask(crate::sync::SnapshotAsk::Asked);
            out.push(snapshot_want(replica, session.space()));
        }
        out.extend(sends(session.start(replica)));
        Ok(out)
    }

    /// Takes one sync message of a session: places and stores what
    /// arrives, takes acknowledgements from `by`, and returns what to send.
    /// Once the session is caught up with the other side, a device restored
    /// from a backup may sign in the space again (at-rest.md, "After a
    /// restore", step 2).
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSpace`]; the store's.
    pub async fn sync_receive(
        &self,
        session: &mut SyncSession,
        by: Acknowledger,
        message: SyncMessage,
    ) -> Result<Vec<SyncMessage>> {
        let space = session.space();
        let actions = {
            let state = self.lock().await;
            let replica = state.replicas.get(&space).ok_or(Error::UnknownSpace)?;
            // Waiting for a snapshot, the device places no event and offers
            // none (admission.md, "The newcomer's snapshot").
            if replica.wants_snapshot()
                && matches!(
                    message.message,
                    frasil_units::messages::Message::Heads { .. }
                        | frasil_units::messages::Message::Events { .. }
                )
            {
                return Ok(Vec::new());
            }
            let heads = matches!(
                message.message,
                frasil_units::messages::Message::Heads { .. }
            );
            Self::withhold_own(&state, session);
            session.skip_unserved(replica.unserved_by(&by.id()));
            let mut actions = session.receive(replica, message);
            // What the replica fetches again because it collected it, no
            // event that arrives asks for: it asks as the session starts
            // (units.md, 3.7 Collecting, "A snapshot that turns void").
            // Nor does any ask for the events behind stubs of its base that
            // other logs name (units.md, 3.9 "A base", "Named elsewhere"),
            // nor for the parents of a unit a partial replica witnessed
            // before it opened its stream, which may lie behind a stub of
            // its base (units.md, 3.9 "A base", "Entitled to the past";
            // 3.15 Partial replicas).
            if heads
                && (replica.fetches_again()
                    || !replica.stubs_asked().is_empty()
                    || replica.fetches_by_id())
            {
                actions.extend(session.ask_wanted(replica));
            }
            // The state these `Heads` show is judged against what the
            // other side had acknowledged as they arrived (units.md, 3.13
            // "Detected loss").
            if heads {
                let acknowledged = state
                    .outboxes
                    .get(&space)
                    .and_then(|outbox| outbox.acknowledged(&by))
                    .map(<[EventId]>::to_vec)
                    .unwrap_or_default();
                session.keep_acknowledged_at_heads(acknowledged);
            }
            actions
        };
        let mut out = Vec::new();
        // Whether what arrived may name objects the other side announced.
        let mut names_more = false;
        // Objects asked for that this side does not hold whole.
        let mut lacked = BTreeSet::new();
        for action in actions {
            match action {
                Action::Send(message) => out.push(message),
                Action::ServeObject {
                    locator,
                    first,
                    count,
                } => {
                    let parts = match self.serve_parts(&space, &locator, first, count).await? {
                        Some(parts) => Some(parts),
                        // A held object, its chunks sealed again from the
                        // plaintext (at-rest.md, "Held objects").
                        None => self.serve_held(space, &locator, first, count).await?,
                    };
                    // Not held whole: a member hears so, and asks another
                    // party (units.md, "Sync", sources between members).
                    let Some(mut parts) = parts else {
                        if session.acknowledges() {
                            lacked.insert(locator);
                        }
                        continue;
                    };
                    // The first chunk of an answer carries the header,
                    // whichever index it starts at (units.md, "Sync",
                    // objects).
                    if let Some(part) = parts.first_mut()
                        && part.header.is_none()
                    {
                        part.header = self
                            .read(&space, |replica| {
                                replica.object_header(&locator).map(<[u8]>::to_vec)
                            })
                            .await?;
                    }
                    out.extend(parts.into_iter().map(|part| chunk_message(space, part)));
                }
                Action::ObjectChunk(part) => {
                    let locator = part.locator;
                    // A chunk of an object this side asked the other for
                    // on this session, or of one the snapshot it adopted
                    // from the other names, and still wanted.
                    let asked = session.is_fetching(&locator)
                        || (session.snapshot_ask() == crate::sync::SnapshotAsk::Adopted
                            && self
                                .read(&space, |replica| {
                                    replica.awaited_snapshot() == Some(&locator)
                                        || replica.pending_stream_objects().any(|l| *l == locator)
                                })
                                .await?);
                    if !asked {
                        continue;
                    }
                    let (taken, wants) = self.take_chunk(session, part).await?;
                    names_more |= taken == crate::objects::Taken::Whole;
                    out.extend(wants);
                }
                Action::ObjectsHeld(locators) => {
                    // The other side holds them: it lacks them no more.
                    if let Some(taker) = session.taker_if_any() {
                        for locator in &locators {
                            taker.holds(locator);
                        }
                    }
                    let missing = self.missing_objects(&space).await;
                    for locator in locators {
                        if missing.contains(&locator) {
                            out.extend(self.want_in(session, locator).await);
                        }
                    }
                    // Chunks a reader asked for, of an object announced now.
                    out.extend(self.want_requests(session, true).await);
                }
                Action::ObjectsMissing(locators) => {
                    // The requests for them this session took hear of it,
                    // unless another connection will still try.
                    if let Some(taker) = session.taker_if_any() {
                        for locator in &locators {
                            taker.unserved(locator);
                        }
                    }
                }
                Action::SnapshotWanted => {
                    // One snapshot per session: a repeated ask on it is
                    // answered with nothing (admission.md, 3.11 The
                    // newcomer's snapshot, "Answering a `SnapshotWant`").
                    if let Acknowledger::Member(remote) = by
                        && session.answer_snapshot_want()
                    {
                        out.extend(Box::pin(self.snapshot_for(space, &DeviceId(remote))).await?);
                    }
                }
                Action::SnapshotOffered(signed) => {
                    // Taken only on a session that asked for it, from the
                    // member the connection identified, which signed it
                    // (units.md, "The space snapshot", "Using it"), while
                    // the replica waits for one, asks for one, or holds a
                    // base that may still give way to another. The caller
                    // takes it from an attach it admitted, or from a
                    // device in probation that it asked (transport.md, 3.5
                    // The roster check).
                    let from_asked = session.snapshot_ask() == crate::sync::SnapshotAsk::Asked;
                    let me = self.device_id();
                    let (wants, behind) = self
                        .read(&space, |replica| {
                            (
                                replica.wants_snapshot()
                                    || replica.asks_snapshot(&me)
                                    || replica.base_replaceable(&me),
                                !replica.wants_fresh_states(&me).is_empty(),
                            )
                        })
                        .await?;
                    if from_asked
                        && wants
                        && offered_by(&signed, &space, by)
                        && Box::pin(self.adopt_snapshot(space, &signed, Vec::new()))
                            .await
                            .is_ok()
                    {
                        session.set_snapshot_ask(crate::sync::SnapshotAsk::Adopted);
                        names_more = true;
                        out.extend(self.sync_start(session).await?);
                    } else if from_asked
                        && !wants
                        && behind
                        && let Acknowledger::Member(member) = by
                        && offered_by(&signed, &space, by)
                    {
                        // A replica whose base is in use takes, of the
                        // offer, only fresh states of the documents behind
                        // it (units.md, 3.8 Rebuilds); the chunks of their
                        // objects follow unasked. A member whose answer is
                        // refused is not asked again while the device runs.
                        let taken =
                            Box::pin(self.take_fresh_states_in(space, &signed, Vec::new(), true))
                                .await;
                        let refused = match taken {
                            Ok(taken) if taken > 0 => {
                                session.set_snapshot_ask(crate::sync::SnapshotAsk::Adopted);
                                names_more = true;
                                false
                            }
                            // A snapshot the device cannot attribute yet,
                            // or a failure of the store, refuses nothing.
                            Err(Error::NotAllowed(why))
                                if why == crate::snapshots::NOT_YET_ATTRIBUTED =>
                            {
                                false
                            }
                            Ok(_) | Err(Error::Class(_) | Error::NotAllowed(_)) => true,
                            Err(_) => false,
                        };
                        if refused && let Some(replica) = self.lock().await.replicas.get_mut(&space)
                        {
                            replica.refuse_fresh_answer(member);
                        }
                    }
                }
                Action::Ingest(events) => {
                    names_more = true;
                    Box::pin(self.ingest(space, events)).await?;
                    let state = self.lock().await;
                    let replica = state.replicas.get(&space).ok_or(Error::UnknownSpace)?;
                    out.extend(sends(session.stored(replica)));
                }
                Action::Acknowledged(heads) => self.acknowledge(space, by, &heads).await?,
                Action::Missing(ids) => self.on_missing(session, by, &ids, &mut out).await?,
                Action::Carried(pairs) => {
                    let mut state = self.lock().await;
                    let reading = self.read_timeline(&mut state).await?;
                    state
                        .replicas
                        .get_mut(&space)
                        .ok_or(Error::UnknownSpace)?
                        .take_carried(&pairs);
                    Box::pin(self.settle(&mut state, space, Vec::new(), reading)).await?;
                    let replica = state.replicas.get(&space).ok_or(Error::UnknownSpace)?;
                    out.extend(sends(session.stored(replica)));
                }
                #[cfg(not(feature = "partial-replicas"))]
                Action::Path { .. } => {}
                #[cfg(feature = "partial-replicas")]
                Action::Path { from, to, events } => {
                    Box::pin(self.add_path(space, from, to, events)).await?;
                    let state = self.lock().await;
                    let replica = state.replicas.get(&space).ok_or(Error::UnknownSpace)?;
                    out.extend(sends(session.stored(replica)));
                }
            }
        }
        if !lacked.is_empty() {
            let lacked: Vec<_> = lacked.into_iter().collect();
            out.extend(
                lacked
                    .chunks(frasil_units::limits::MAX_MESSAGE_ITEMS)
                    .map(|chunk| SyncMessage {
                        space,
                        message: frasil_units::messages::Message::ObjectMissing {
                            locators: chunk.to_vec(),
                        },
                    }),
            );
        }
        if names_more && session.has_sources() {
            out.extend(self.want_announced(session).await);
        }
        // What arrived may show that the space reaches this device through
        // a granted space that admitted it "from now on": it asks this
        // member for a snapshot once per session. So does a replica whose
        // base may still give way to another, once it holds what this
        // member's heads name and its view still does not grant this
        // device (admission.md, 3.11 The newcomer's snapshot).
        // So does a replica whose base is in use, with a document behind
        // it, for a fresh history-free state of each such document, once
        // the member's `Heads` or acknowledgement show it holding every
        // event this replica holds: its answer then loses none of them
        // (units.md, 3.8 Rebuilds, "A document behind its
        // base").
        if session.acknowledges()
            && session.snapshot_ask() == crate::sync::SnapshotAsk::NotAsked
            && matches!(by, Acknowledger::Member(_))
        {
            let me = self.device_id();
            let state = self.lock().await;
            if let Some(replica) = state.replicas.get(&space) {
                if replica.asks_snapshot(&me)
                    || (session.caught_up(replica) && replica.base_replaceable(&me))
                {
                    session.set_snapshot_ask(crate::sync::SnapshotAsk::Asked);
                    out.push(snapshot_want(replica, space));
                } else if let Acknowledger::Member(member) = by
                    && replica.may_ask_fresh_states(&member)
                    && replica
                        .level_of(&DeviceId(member))
                        .is_some_and(|level| level >= frasil_space::Level::Write)
                {
                    // A member whose answer was refused is not asked again
                    // while the device runs, and one below `write` is not
                    // asked: its state would not be taken.
                    let behind = replica.wants_fresh_states(&me);
                    let acknowledged = state
                        .outboxes
                        .get(&space)
                        .and_then(|outbox| outbox.acknowledged(&by));
                    if !behind.is_empty() && holds_all_we_hold(replica, session, acknowledged) {
                        session.set_snapshot_ask(crate::sync::SnapshotAsk::Asked);
                        out.push(fresh_states_want(space, behind));
                    }
                }
            }
        }
        self.judge_served(session, by, &mut out).await?;
        let caught_up = {
            let state = self.lock().await;
            let replica = state.replicas.get(&space).ok_or(Error::UnknownSpace)?;
            session.caught_up(replica) && !state.vault.head().may_sign(&space.0)
        };
        if caught_up {
            self.synced(&space).await?;
        }
        // A completed sync with an always-on peer: this device holds every
        // event its heads name, and the peer holds this device's events
        // (ext-guests.md, "The writer's decision").
        #[cfg(feature = "ext-guests")]
        if matches!(by, Acknowledger::Peer(_)) {
            let completed = {
                let state = self.lock().await;
                let replica = state.replicas.get(&space).ok_or(Error::UnknownSpace)?;
                session.caught_up(replica)
                    && state
                        .outboxes
                        .get(&space)
                        .is_none_or(|o| o.pending().next().is_none())
            };
            if completed {
                self.record_sync(&space).await?;
            }
        }
        // Objects the events sent name, announced to a member, which may
        // ask for them (units.md, "Sync", objects).
        if session.acknowledges() {
            let state = self.lock().await;
            if let Some(replica) = state.replicas.get(&space) {
                let announced = announced_objects(replica, &out);
                if let Some(have) = &announced {
                    session.announced_with_units(have_locators(have));
                }
                out.extend(announced);
            }
        }
        Ok(out)
    }

    /// Live delivery: the messages that carry newly placed events of a
    /// session's space the other side has not been sent.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSpace`].
    pub async fn sync_offer(
        &self,
        session: &mut SyncSession,
        placed: &[EventId],
    ) -> Result<Vec<SyncMessage>> {
        let state = self.lock().await;
        let replica = state
            .replicas
            .get(&session.space())
            .ok_or(Error::UnknownSpace)?;
        Self::withhold_own(&state, session);
        let mut out = sends(session.offer(replica, placed));
        // A partial replica asks by ID for the parents of the units it
        // witnessed before it opened their stream, and of the space events
        // it had placed that wait again (units.md, 3.15 Partial replicas,
        // "Keeping what it placed").
        if replica.fetches_by_id() {
            out.extend(sends(session.ask_wanted(replica)));
        }
        if session.acknowledges() {
            let announced = announced_objects(replica, &out);
            if let Some(have) = &announced {
                session.announced_with_units(have_locators(have));
            }
            out.extend(announced);
        }
        Ok(out)
    }

    /// The messages that carry the space events of a session's space the
    /// other side lacks ([`SyncSession::offer_space_events`]).
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSpace`].
    #[cfg_attr(not(feature = "iroh"), allow(dead_code))]
    pub(crate) async fn sync_offer_space_events(
        &self,
        session: &mut SyncSession,
    ) -> Result<Vec<SyncMessage>> {
        let state = self.lock().await;
        let replica = state
            .replicas
            .get(&session.space())
            .ok_or(Error::UnknownSpace)?;
        Self::withhold_own(&state, session);
        Ok(sends(session.offer_space_events(replica)))
    }

    /// The `Ack`s due on a session ([`SyncSession::acknowledge_due`]):
    /// held back until this side may send them, or of heads the other side
    /// sent that the device has come to hold (units.md, 3.14 "Sync", step
    /// 5).
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSpace`].
    pub async fn sync_acknowledge(&self, session: &mut SyncSession) -> Result<Vec<SyncMessage>> {
        let state = self.lock().await;
        let replica = state
            .replicas
            .get(&session.space())
            .ok_or(Error::UnknownSpace)?;
        Ok(sends(session.acknowledge_due(replica)))
    }

    /// `ObjectWant` for objects the application asked for that this device
    /// does not hold, on a session with a side that may hold them: for
    /// the chunks it lacks of each.
    pub async fn sync_want(
        &self,
        session: &mut SyncSession,
        wanted: &[frasil_adapter::Locator],
    ) -> Result<Vec<SyncMessage>> {
        let space = session.space();
        let lacked: Vec<frasil_adapter::Locator> = {
            let state = self.lock().await;
            let replica = state.replicas.get(&space).ok_or(Error::UnknownSpace)?;
            wanted
                .iter()
                .filter(|locator| !replica.holds_object(locator))
                .copied()
                .collect()
        };
        let mut out = Vec::new();
        for locator in lacked {
            out.extend(self.want_in(session, locator).await);
        }
        Ok(out)
    }

    /// One chunk the other side of a session sent of an object this side
    /// asked it for: checked and kept ([`Engine::receive_part`]) if it is
    /// still wanted, by a unit of the space that names its object or by
    /// a request for it ([`Engine::fetch_chunks`]), and dropped as it
    /// arrives if nobody wants it any more. A chunk that is wanted and
    /// could not be kept is asked for again, a few times in a row. Returns
    /// what became of it and the `ObjectWant`s that follow: the next
    /// chunks, once every chunk awaited is in.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSpace`]; the store's.
    pub(crate) async fn take_chunk(
        &self,
        session: &mut SyncSession,
        part: crate::snapshots::ObjectPart,
    ) -> Result<(crate::objects::Taken, Vec<SyncMessage>)> {
        use crate::objects::{Received, Taken};
        let space = session.space();
        let (locator, index) = (part.locator, part.index);
        let named = self.missing_objects(&space).await.contains(&locator);
        if !named && !self.chunk_requested(&space, &locator, index).await {
            let wants = self
                .asking(&space, &locator, Some(named), |count, skip, _| {
                    session.chunk_arrived(locator, index, count, false, false, skip)
                })
                .await;
            return Ok((Taken::Dropped, wants));
        }
        // What wanted the chunk is looked at again where the device
        // admits it to the store, since nothing on the wire cancels an
        // answer: a unit names its object, or a request still names the
        // chunk, for the store or for a reader's memory.
        let fetches = self.shared.fetches.clone();
        let in_order = {
            let state = self.lock().await;
            self.receives_in_order(&state, &space, &locator)
        };
        let wanted = || {
            named
                || fetches.wants(&space, &locator, index)
                || (in_order && fetches.reaches(&space, &locator, index))
        };
        let taker = session.taker_if_any();
        let taken = || {
            if let Some(taker) = &taker {
                taker.progressed(&locator);
            }
        };
        let asked = crate::objects::Asked {
            wanted: &wanted,
            stores: named || in_order || fetches.stores_chunk(&space, &locator, index),
            taken: &taken,
        };
        match self.receive_part(space, part, asked).await? {
            // A chunk that does not check under the header this side
            // sent with it, or under the header held, under which a
            // chunk has opened: the fault is the chunk's, and what the
            // device holds stays. One that opens under another header
            // than the one held, under which a chunk had opened too,
            // took what was held with it.
            Received::Refused | Received::BadChunk => {
                // Not asked of this side again; every other connection
                // of the space asks for it, and who asked for its chunks
                // hears of it once none of them will try.
                session.refuse_object(locator);
                session
                    .taker(&self.shared.fetches)
                    .give_up(&locator, crate::fetch::FetchEnd::Refused);
                let _ = self.shared.notices.send(Notice {
                    space,
                    placed: Vec::new(),
                    withdrawn: Vec::new(),
                    wanted: vec![locator],
                });
                Ok((Taken::Refused, Vec::new()))
            }
            // Not kept, and so not counted as arrived: asked for again,
            // and this side is not given up.
            Received::Headerless | Received::Left | Received::Undecided => {
                let (wants, ended) = self
                    .asking(&space, &locator, Some(named), |_, skip, _| {
                        session.chunk_again(locator, index, skip)
                    })
                    .await;
                if ended {
                    session.taker(&self.shared.fetches).unserved(&locator);
                }
                Ok((Taken::Dropped, wants))
            }
            // Nobody waits for it any more: arrived, and not kept.
            Received::Unwanted => {
                let wants = self
                    .asking(&space, &locator, Some(named), |count, skip, _| {
                        session.chunk_arrived(locator, index, count, false, false, skip)
                    })
                    .await;
                Ok((Taken::Dropped, wants))
            }
            received => {
                let whole = received == Received::Whole;
                let wants = self
                    .asking(&space, &locator, Some(named), |count, skip, _| {
                        session.chunk_arrived(locator, index, count, whole, true, skip)
                    })
                    .await;
                Ok((if whole { Taken::Whole } else { Taken::Kept }, wants))
            }
        }
    }

    /// Whether a request still wanted needs this chunk: one that names
    /// it, or, of an object the device takes in order through a provider
    /// (at-rest.md, "Held objects", receiving), one that names a later
    /// chunk.
    async fn chunk_requested(
        &self,
        space: &EventId,
        locator: &frasil_adapter::Locator,
        index: u64,
    ) -> bool {
        let fetches = &self.shared.fetches;
        if fetches.wants(space, locator, index) {
            return true;
        }
        if !fetches.reaches(space, locator, index) {
            return false;
        }
        let state = self.lock().await;
        self.receives_in_order(&state, space, locator)
    }

    /// Runs `ask` with what a session needs to ask for chunks of an
    /// object: its chunk count, once the device holds its header, which
    /// chunks are not to be asked for, those the device holds and those
    /// nobody wants, and whether the device takes the object in order
    /// through a provider (at-rest.md, "Held objects", receiving). Of
    /// such an object, the header is the one its receive holds, the
    /// chunks held are those the receive wrote, and every chunk before
    /// one a request names is wanted.
    async fn asking<R>(
        &self,
        space: &EventId,
        locator: &frasil_adapter::Locator,
        named: Option<bool>,
        ask: impl FnOnce(Option<u64>, &dyn Fn(u64) -> bool, bool) -> R,
    ) -> R {
        // Whether a unit of the space names the object, which it lacks.
        let named = match named {
            Some(named) => named,
            None => self.missing_objects(space).await.contains(locator),
        };
        let state = self.lock().await;
        let replica = state.replicas.get(space);
        let in_order = self.receives_in_order(&state, space, locator);
        let receive = Self::receive_progress(&state, space, locator).map(|(chunks, _)| chunks);
        // Of an object fetched for readers that store nothing, the
        // header is the one their windows hold, and a chunk none of them
        // waits for is not asked for.
        let passes = self.passes(&state, space, locator);
        let key = (*space, crate::replica::object_id(locator));
        let count = replica
            .and_then(|replica| replica.object_chunk_count(locator))
            .or(receive.map(|(_, count)| count))
            .or_else(|| {
                let header = self.readers().header(&key).filter(|_| passes)?;
                let size = frasil_units::objects::Header::read(&header).ok()?.size;
                Some(frasil_units::objects::chunk_count(
                    size,
                    frasil_units::limits::CHUNK_BYTES as u64,
                ))
            });
        let written = receive.map_or(0, |(written, _)| written);
        let fetches = &self.shared.fetches;
        let skip = |index: u64| {
            let wanted = if in_order {
                fetches.reaches(space, locator, index)
            } else {
                fetches.wants(space, locator, index)
            };
            // A chunk held that a reader could not open is asked for
            // again.
            (replica.is_some_and(|replica| replica.holds_chunk(locator, index))
                && !self.readers().distrusts(&key, index))
                || index < written
                || !(named || wanted)
                || (passes && !self.readers().needs(&key, index))
        };
        ask(count, &skip, in_order)
    }

    /// `ObjectWant`s on a session for the chunks `chunks` of an object,
    /// those the device lacks: at once for a reader's chunks, a batch at
    /// a time for a background fetch. A state object with a limit
    /// ([`state_limit`](Self::state_limit)) whose header the device does
    /// not hold is asked for its first chunk alone first, which carries
    /// the header. An object the device takes in order through a provider
    /// is asked for from chunk 0, or from where its receive stands,
    /// whichever chunks are wanted.
    pub(crate) async fn want_chunks_in(
        &self,
        session: &mut SyncSession,
        locator: frasil_adapter::Locator,
        chunks: core::ops::Range<u64>,
        priority: crate::fetch::FetchPriority,
    ) -> Vec<SyncMessage> {
        use crate::fetch::{CHUNKS_PER_WANT, FetchPriority};
        let space = session.space();
        let limited = self.state_limit(&space, &locator).await.is_some();
        self.asking(&space, &locator, None, |count, skip, in_order| {
            if limited && count.is_none() {
                session.want_chunks(locator, 0..chunks.end, false, 1, None, skip)
            } else {
                let at_once = priority != FetchPriority::Background;
                let chunks = if in_order && !chunks.is_empty() {
                    0..chunks.end
                } else {
                    chunks
                };
                session.want_chunks(locator, chunks, at_once, CHUNKS_PER_WANT, count, skip)
            }
        })
        .await
    }

    /// `ObjectWant`s on a session with a member for the chunks asked of
    /// this device ([`Engine::fetch_chunks`]) that the session has not
    /// asked for yet, of objects the other side announced in `ObjectHave`
    /// (units.md, "Sync", objects): from any first chunk, those the
    /// device lacks, at most 64 for each request at once.
    pub async fn sync_fetches(&self, session: &mut SyncSession) -> Vec<SyncMessage> {
        self.want_requests(session, true).await
    }

    /// Tells a session that `elapsed` passed: the `ObjectWant`s that
    /// follow. A chunk asked for past the end of an object gets no
    /// answer (units.md, "Sync", objects), so chunks awaited past the end
    /// of an object whose header the device holds by now are awaited no
    /// longer, and chunks awaited for two minutes with nothing the
    /// session asked for arriving are given up and asked for again, with
    /// what the session has yet to ask for of the object. An object whose
    /// chunks were given up eight times in a row with none of it kept is
    /// asked for no further on the session, and the requests for it hear
    /// [`FetchEnd::Unserved`](crate::fetch::FetchEnd::Unserved) unless
    /// another connection of the space will still try. A connection
    /// calls it every few seconds.
    pub async fn sync_waited(
        &self,
        session: &mut SyncSession,
        elapsed: std::time::Duration,
    ) -> Vec<SyncMessage> {
        let fetching = session.fetching();
        if fetching.is_empty() {
            return Vec::new();
        }
        let space = session.space();
        let missing = self.missing_objects(&space).await;
        let mut out = Vec::new();
        for locator in fetching {
            let named = missing.contains(&locator);
            let (wants, ended) = self
                .asking(&space, &locator, Some(named), |count, skip, _| {
                    session.chunks_waited(locator, elapsed, count, skip)
                })
                .await;
            if ended {
                session.taker(&self.shared.fetches).unserved(&locator);
            }
            out.extend(wants);
        }
        out
    }

    /// `ObjectWant`s on a session for the requests for chunks made of
    /// this device ([`Engine::fetch_chunks`]) that the session has not
    /// taken yet: with `announced`, only for objects the session counts
    /// the other side a source of ([`SyncSession::is_source`]), as a
    /// member does. A member's session declines the others once it knows
    /// what the member announced when it admitted this device, so that
    /// they end once every other connection is done with them (units.md,
    /// "Sync", sources between members).
    pub(crate) async fn want_requests(
        &self,
        session: &mut SyncSession,
        announced: bool,
    ) -> Vec<SyncMessage> {
        // The session takes the space's requests from now on.
        session.taker(&self.shared.fetches);
        let Some(taker) = session.taker_if_any() else {
            return Vec::new();
        };
        let requests = self.shared.fetches.of(&session.space());
        session.keep_requests(&requests.iter().map(|request| request.id).collect());
        let mut out = Vec::new();
        let mut declined = Vec::new();
        for request in requests {
            if announced && !session.is_source(&request.locator) {
                if session.sources_known() {
                    declined.push(request.id);
                }
                continue;
            }
            if session.take_request(request.id, request.locator) {
                taker.took(request.id);
                out.extend(
                    self.want_chunks_in(session, request.locator, request.chunks, request.priority)
                        .await,
                );
            }
        }
        if !declined.is_empty() {
            taker.decline(&declined);
        }
        out
    }

    /// A member's snapshot for a newcomer that asked for one (units.md,
    /// `SnapshotWant`; admission.md, "The newcomer's snapshot"): the space
    /// snapshot at this device's heads for the member's grant in force, or,
    /// for a device the space reaches through a granted space, for the
    /// event whose notice admitted that space's principal in force; then
    /// the chunks of the stream snapshot objects it names, which this
    /// device keeps so that it can serve them again. A device the space
    /// does not reach in this device's view, directly or through a granted
    /// space, is answered with nothing.
    async fn snapshot_for(&self, space: EventId, member: &DeviceId) -> Result<Vec<SyncMessage>> {
        let admitting = {
            let state = self.lock().await;
            let replica = state.replicas.get(&space).ok_or(Error::UnknownSpace)?;
            // A snapshot this replica cannot yet attribute is not passed on
            // (units.md, "The space snapshot", "Using it"), nor one it
            // cannot make whole, as while a document is behind its base:
            // the member is answered with nothing and asks another.
            if replica.snapshot_unconfirmed()
                || replica.snapshot_missing()
                || !replica.behind_their_base().is_empty()
            {
                None
            } else {
                replica
                    .roster()
                    .state(&MemberRef::device(*member))
                    .and_then(|s| s.grants.iter().next().copied())
                    .or_else(|| reached_through_space(&state, replica, member))
            }
        };
        let Some(admitting) = admitting else {
            return Ok(Vec::new());
        };
        let made = self.newcomer_snapshot(&space, admitting).await?;
        let parts = made.parts();
        {
            let mut state = self.lock().await;
            Self::keep_parts_in(&mut state, space, &parts.iter().collect::<Vec<_>>()).await?;
        }
        let mut out = vec![SyncMessage {
            space,
            message: frasil_units::messages::Message::SnapshotOffer {
                snapshot: made.signed,
            },
        }];
        out.extend(parts.into_iter().map(|part| chunk_message(space, part)));
        Ok(out)
    }

    // -- Signing

    /// The next `seq` and `prev` of a signing key in a space, from the
    /// head's tips and nowhere else (at-rest.md, "The head, events and
    /// keys").
    pub(crate) fn next(
        state: &State,
        space: &EventId,
        author: &DeviceId,
    ) -> (u64, Option<EventId>) {
        match state.vault.head().tip(&space.0, author) {
            Some(tip) => (tip.seq.saturating_add(1), Some(EventId(tip.event))),
            // A memory-only log's chain is the replica's alone.
            None if state.vault.is_memory_only(&space.0) => state
                .replicas
                .get(space)
                .and_then(Replica::log)
                .and_then(|log| log.latest(author))
                .and_then(|id| {
                    let seq = state.replicas.get(space)?.log()?.event(id)?.seq();
                    Some((seq.saturating_add(1), Some(id)))
                })
                .unwrap_or((1, None)),
            None => (1, None),
        }
    }

    /// Whether this device may sign units, storage events and anchors in
    /// a space now: not before it synced a space after a restore (at-rest.md,
    /// "After a restore"), and not in a space it follows only to check a
    /// welcome, which is no space of its yet (admission.md, 3.10 Welcomes,
    /// "Taking a welcome").
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSpace`] for a space being checked;
    /// [`Error::SyncBeforeWriting`] after a restore, or while the device
    /// lacks events it signed there
    /// ([`check_own_chain`](Self::check_own_chain)).
    pub(crate) fn check_may_write_units(state: &State, space: &EventId) -> Result<()> {
        if state.hidden(space) {
            return Err(Error::UnknownSpace);
        }
        if !state.vault.head().may_sign(&space.0) {
            return Err(Error::SyncBeforeWriting);
        }
        Self::check_own_chain(state, space)
    }

    /// Whether the next event this device signs in a space would be kept: a
    /// device that lost events it signed there signs none until it fetched
    /// them (events.md, 3.8 "Restored devices sync before writing"). It
    /// lost its last one where the replica holds it in no form and nobody
    /// acknowledged it, since that event may be nowhere, and no event that
    /// names it would ever be placed. One that was acknowledged, as every
    /// one the device collected, another holds: an event may wait for it
    /// (units.md, 3.7 Collecting, "A device's own last event"). And it lost
    /// one before where so many of its events wait that the pending limits
    /// (events.md, 3.2 "Placement and order") would drop one more, counted
    /// as the largest there is, whatever the size of the next.
    ///
    /// # Errors
    ///
    /// [`Error::SyncBeforeWriting`].
    fn check_own_chain(state: &State, space: &EventId) -> Result<()> {
        let Some(replica) = state.replicas.get(space) else {
            return Ok(());
        };
        let Some(me) = replica.own_author() else {
            return Ok(());
        };
        let (seq, prev) = Self::next(state, space, &me);
        let nowhere = prev.is_some_and(|prev| {
            replica.lacks(prev)
                && state
                    .outboxes
                    .get(space)
                    .is_some_and(|outbox| outbox.holds(&prev))
        });
        let largest = (seq, EventId([0; 32]), kind::MAX_SIGNED_EVENT_BYTES);
        if nowhere || replica.would_drop(me, prev, &[largest]) {
            return Err(Error::SyncBeforeWriting);
        }
        Ok(())
    }

    /// Whether this device may sign a roster event or a key event in a
    /// space now, as far as its copy goes: one place that decides whether
    /// the device may hand out keys there. Not while a space event it may
    /// have placed before, by an author that administered, waits again for
    /// its parents, as after a store is read back without the witness it
    /// rests on or while its parents were still being fetched (units.md,
    /// 3.15 Partial replicas, "Keeping what it placed"); nor, for a bounded
    /// time, while it holds a space event of another author that
    /// administered that it cannot judge yet, as one after a checkpoint
    /// whose record object has not arrived (roster.md, 3.18 Handing out
    /// keys while an event waits); nor while either holds in another space
    /// whose view decides who receives keys here, followed through each
    /// such space in turn: a restricted space's parent and a carve-out's
    /// space, whose members its keys reach (ext-restricted-spaces.md), and
    /// each space granted to any of these, whose grant key their rotations
    /// wrap for and whose members reach them (roster.md, 3.3 Grants of
    /// spaces and effective membership). Each could hand keys to a member
    /// that an event the device holds removed.
    /// [`commit_own_events`](Self::commit_own_events) checks it for every
    /// space event the device signs, and the key deliveries and notices of a
    /// granted space check it where they start.
    ///
    /// # Errors
    ///
    /// [`Error::SyncBeforeWriting`].
    pub(crate) fn check_view_current(state: &State, space: &EventId) -> Result<()> {
        Self::check_view(state, space, true)
    }

    /// [`check_view_current`](Self::check_view_current), with the bounded
    /// wait for space events the device cannot judge yet only when
    /// `judges`: what hands no keys to a member of the view, as a vote or
    /// the claim of an invite link, whose delivery is for the claimant
    /// alone, waits only for an event the device had placed.
    pub(crate) fn check_view(state: &State, space: &EventId, judges: bool) -> Result<()> {
        let now = state.clock.monotonic();
        // Every space whose view decides who receives keys here, followed
        // until there are no more: a restricted space's parent and a
        // carve-out's space, whose members its keys reach, and each space
        // granted to one of them, whose grant key their rotations wrap for
        // and whose members reach them. Who receives keys in this space
        // depends on no other space's view.
        let mut seen = BTreeSet::new();
        let mut next = vec![*space];
        while let Some(id) = next.pop() {
            if !seen.insert(id) {
                continue;
            }
            let Some(replica) = state.replicas.get(&id) else {
                continue;
            };
            if replica.waits_again() || (judges && replica.awaits_judgement(now)) {
                return Err(Error::SyncBeforeWriting);
            }
            #[cfg(feature = "ext-restricted-spaces")]
            next.extend(
                replica
                    .restricted_parent()
                    .into_iter()
                    .chain(replica.carve_out_of()),
            );
            next.extend(replica.principals().iter().map(|(granted, ..)| *granted));
        }
        Ok(())
    }

    /// Whether this device holds back from handing out keys in a space only
    /// because its view there, or in a space whose view decides who
    /// receives keys there, is not current
    /// ([`check_view_current`](Self::check_view_current)).
    pub(crate) async fn view_waits(&self, space: &EventId) -> bool {
        Self::check_view_current(&*self.lock().await, space).is_err()
    }

    /// Waits, for at most `within`, while this device holds back from
    /// handing out keys in a space because its view is not current
    /// ([`view_waits`](Self::view_waits)): woken by each refresh, as one
    /// that judges what waited ends it, with no poll. Returns whether its
    /// view is current by then.
    pub(crate) async fn view_settled(
        &self,
        space: &EventId,
        within: frasil_store::BoxFuture<'static, ()>,
    ) -> bool {
        let mut within = within;
        loop {
            let refreshed = self.shared.refreshed.notified();
            tokio::pin!(refreshed);
            refreshed.as_mut().enable();
            if !self.view_waits(space).await {
                return true;
            }
            tokio::select! {
                () = refreshed => {}
                () = &mut within => return !self.view_waits(space).await,
            }
        }
    }

    /// The spaces this device holds whose roster the write rule of `space`
    /// reads, at any depth: each space it grants, its parent and the space
    /// it is carved out of, then theirs in turn.
    fn rosters_read(state: &State, space: &EventId) -> BTreeSet<EventId> {
        let mut read = BTreeSet::new();
        let mut todo = vec![*space];
        while let Some(at) = todo.pop() {
            let Some(replica) = state.replicas.get(&at) else {
                continue;
            };
            for id in state.replicas.keys() {
                if id != space && replica.reads_facts_of(id) && read.insert(*id) {
                    todo.push(*id);
                }
            }
        }
        read
    }

    /// Whether forgetting the past of `space` before its checkpoint waits
    /// for a re-entry (roster.md, 3.11, "Re-entries"; 3.15.6): a unit of
    /// that past this replica refuses is by a device whose path ended in
    /// a space whose roster the write rule reads, where this replica
    /// counts no re-entry for now, since it holds an event there that it
    /// cannot judge yet. The re-entry itself may be among the events it
    /// cannot judge, so the end is what it looks for. Once a writer hands it that event's key the unit
    /// may stand, and a forgotten past would keep it refused. A device `me`
    /// whose own path there ended, with no re-entry after it, is owed no
    /// key there, and forgets as before.
    pub(crate) fn forgetting_waits_for_reentry(
        state: &State,
        space: &EventId,
        me: &DeviceId,
    ) -> bool {
        let Some(replica) = state.replicas.get(space) else {
            return false;
        };
        let held: Vec<&crate::granted::GrantedFacts> = Self::rosters_read(state, space)
            .iter()
            .filter_map(|id| state.replicas.get(id)?.facts())
            .filter(|facts| facts.holds_unopened() && !facts.left(&me.0))
            .collect();
        if held.is_empty() {
            return false;
        }
        replica
            .refused_authors_before_checkpoint()
            .iter()
            .any(|author| held.iter().any(|facts| facts.ended_here(author)))
    }

    /// The refs of a unit this device writes in `space` (units.md, 2.5,
    /// "Refs"): the heads of the valid roster events of each space whose
    /// roster the space's write rule reads, at any depth (each space it
    /// grants, its parent and the space it is carved out of, then theirs),
    /// where this device's path ended once or whose past this device does
    /// not hold, so that the unit stands after a re-entry there
    /// (roster.md, 3.11, "Re-entries"). At most 64: the heads that have
    /// one of this device's re-entries in their past first, then the rest,
    /// each part by log and event.
    pub(crate) fn unit_refs(
        state: &State,
        space: &EventId,
        me: &DeviceId,
    ) -> Vec<frasil_events::Ref> {
        let (mut first, mut rest) = (Vec::new(), Vec::new());
        for id in Self::rosters_read(state, space) {
            let Some(other) = state.replicas.get(&id) else {
                continue;
            };
            let Some(facts) = other.facts().filter(|f| f.cited_by(&me.0)) else {
                continue;
            };
            for head in other.roster_heads() {
                let reference = frasil_events::Ref { log: id, id: head };
                if facts.follows_reentry(&me.0, head) {
                    first.push(reference);
                } else {
                    rest.push(reference);
                }
            }
        }
        first.sort_unstable_by_key(|r| (r.log.0, r.id.0));
        rest.sort_unstable_by_key(|r| (r.log.0, r.id.0));
        first.extend(rest);
        first.truncate(64);
        first.sort_unstable_by_key(|r| (r.log.0, r.id.0));
        first
    }

    /// Whether this device may sign every kind of event in a space now, as
    /// [`check_may_write_units`](Self::check_may_write_units) and
    /// [`check_view_current`](Self::check_view_current) both allow.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSpace`] for a space being checked;
    /// [`Error::SyncBeforeWriting`].
    pub(crate) fn check_may_sign(state: &State, space: &EventId) -> Result<()> {
        Self::check_may_write_units(state, space)?;
        Self::check_view_current(state, space)
    }

    /// Whether this device signs as a build with a later version would, in
    /// a test that stands one in (`member::hooks::SIGNS_LATER`).
    pub(crate) fn signs_later(&self) -> bool {
        #[cfg(all(test, feature = "iroh"))]
        {
            crate::member::hooks::has(&crate::member::hooks::SIGNS_LATER, &self.device_id())
        }
        #[cfg(not(all(test, feature = "iroh")))]
        {
            false
        }
    }

    /// Commits an event this device signed, places it, and judges the space
    /// again. Nothing is sent before the commit returns.
    pub(crate) async fn commit_own(
        &self,
        state: &mut State,
        space: EventId,
        signed: &[u8],
        rotation: Option<RotationSecrets>,
    ) -> Result<EventId> {
        self.commit_own_keeping(state, space, signed, rotation, Vec::new())
            .await
    }

    /// [`commit_own`](Self::commit_own), with further records in the same
    /// commit, such as an invite's `invite` record; a record given as
    /// `None` is deleted in it.
    pub(crate) async fn commit_own_keeping(
        &self,
        state: &mut State,
        space: EventId,
        signed: &[u8],
        rotation: Option<RotationSecrets>,
        records: Vec<(Table, Vec<u8>, Option<TableValue>)>,
    ) -> Result<EventId> {
        self.commit_own_with(state, space, signed, rotation, records, Vec::new())
            .await
    }

    /// One commit for an own event: the event, its foreseen verdict, the
    /// rotation's secrets, further records, parts of objects it names and
    /// the timeline's reading when due; then the event is placed and the
    /// space judged again.
    pub(crate) async fn commit_own_with(
        &self,
        state: &mut State,
        space: EventId,
        signed: &[u8],
        rotation: Option<RotationSecrets>,
        records: Vec<(Table, Vec<u8>, Option<TableValue>)>,
        stored: Vec<crate::snapshots::ObjectPart>,
    ) -> Result<EventId> {
        self.commit_own_events(state, space, &[signed], rotation, records, stored)
            .await
    }

    /// [`commit_own_with`](Self::commit_own_with) for own events that go in
    /// one commit, each the next of this device's chain after the one
    /// before, such as a key-set statement unit and the unit it goes with
    /// (crypto.md, "Key sets", "When it is written"). The rotation's
    /// secrets are the last event's, and its ID is returned.
    pub(crate) async fn commit_own_events(
        &self,
        state: &mut State,
        space: EventId,
        signed: &[&[u8]],
        rotation: Option<RotationSecrets>,
        records: Vec<(Table, Vec<u8>, Option<TableValue>)>,
        stored: Vec<crate::snapshots::ObjectPart>,
    ) -> Result<EventId> {
        let meanwhile = state.meanwhile.take();
        let checkpoint = std::mem::take(&mut state.commits_checkpoint);
        let events = signed
            .iter()
            .map(|signed| frasil_events::decode(signed))
            .collect::<std::result::Result<Vec<Event>, _>>()
            .map_err(Error::class)?;
        let Some(event) = events.last() else {
            return Err(Error::NotAllowed("no event to commit"));
        };
        // While its view is not current, a device signs no space event but
        // a removal that hands out no keys, with no rotation and no
        // delivery, which its visible part shows; and, while it only
        // cannot judge a space event yet, the claim of an invite link,
        // whose delivery is for the claimant alone (units.md, 3.15 Partial
        // replicas, "Keeping what it placed"; roster.md, 3.18 Handing out
        // keys while an event waits). Every space event this device signs,
        // but the genesis of a space it makes, is committed here.
        let meanwhile = meanwhile.filter(|meanwhile| {
            events.len() == 1
                && crate::replica::visible(event).is_some_and(|visible| {
                    !visible.rotates()
                        && (*meanwhile == Meanwhile::Claim || visible.deliveries.is_empty())
                })
        });
        if events.iter().any(|event| event.kind() == kind::SPACE)
            && meanwhile != Some(Meanwhile::Removal)
            && Self::check_view(state, &space, meanwhile != Some(Meanwhile::Claim)).is_err()
        {
            return Err(Error::SyncBeforeWriting);
        }
        // A space that needs a later version, this device signs nothing in
        // (roster.md, "The space descriptor", 2.8 and 3.16).
        if state
            .replicas
            .get(&space)
            .is_some_and(Replica::needs_later_version)
            && !self.signs_later()
        {
            return Err(Error::NeedsLaterVersion);
        }
        // A device builds on no checkpoint that drops it as an
        // administrator while its own view says it is one, nor on one whose
        // record it has not agreed with, nor, as an administrator, on one
        // whose cut a peer it reaches does not hold yet (roster.md, section
        // 4; 3.15.7). A parent held as a stub counts by the cuts its stub
        // carries.
        if let Some(replica) = state.replicas.get(&space) {
            let ours: BTreeSet<EventId> = events.iter().map(Event::id).collect();
            for event in &events {
                // An earlier event of this commit is not in the log yet.
                let parents: Vec<EventId> = event
                    .parents()
                    .iter()
                    .filter(|parent| !ours.contains(*parent))
                    .copied()
                    .collect();
                if crate::write_state::builds_on_avoided(replica, &parents) {
                    return Err(Error::NotAllowed(
                        "the event would build on a checkpoint this device does not accept",
                    ));
                }
            }
        }
        // An event the pending limits would drop as it is signed, the device
        // does not sign ([`check_own_chain`](Self::check_own_chain)).
        if let Some(first) = events.first()
            && let Some(replica) = state.replicas.get(&space)
        {
            let next: Vec<_> = events
                .iter()
                .map(|event| (event.seq(), event.id(), event.signed_len()))
                .collect();
            if replica.would_drop(*first.author(), first.prev(), &next) {
                return Err(Error::SyncBeforeWriting);
            }
        }
        Self::check_own_chain(state, &space)?;
        let id = event.id();
        let mut batch = Batch {
            signs: true,
            ..Batch::default()
        };
        let reading = Self::read_timeline_in(state, &self.shared.platform, &mut batch)?;
        let due = !batch.puts.is_empty();
        if let Some(secrets) = &rotation {
            put_rotation(&state.vault, &mut batch, &space, &id, secrets)?;
        }
        // The secrets a commit that failed did not keep, of every space: what
        // the device signs here may rest on what it placed in another, whose
        // own next commit may never come (units.md, 3.15 Partial replicas,
        // "Keeping what it placed").
        let mut keys_kept = Vec::new();
        for (other, replica) in &state.replicas {
            let kept = replica.keys_unstored();
            if kept.is_empty() || !state.vault.has_log(&other.0) {
                continue;
            }
            for id in &kept {
                if let Some(secrets) = replica.secrets_of(id) {
                    put_rotation(&state.vault, &mut batch, other, id, secrets)?;
                }
            }
            keys_kept.push((*other, kept));
        }
        // An own event signed by this device's key verifies, and a member's
        // event is valid in the common case: its record is written so, and
        // written again by the settle only if the verdict differs. A
        // checkpoint's is written provisional: a valid record without flag
        // `0x02` keeps a verdict the device reached, which it reads back
        // where it collected units of that checkpoint's past (units.md, 3.7
        // Collecting, "A checkpoint's past"), and a device stopped before
        // the settle has reached none. The settle writes it again.
        let mut foreseen = Vec::with_capacity(events.len());
        for event in &events {
            let record = EventRecord {
                signed: event.signed(),
                state: frasil_store::tables::EventState::Valid,
                flags: if checkpoint {
                    FLAG_VERIFIED | FLAG_PROVISIONAL
                } else {
                    FLAG_VERIFIED
                },
                class: None,
                first_sight: Some(reading),
                frozen: None,
            };
            put_own(state, &mut batch, &space, event, &record)?;
            foreseen.push((event.id(), record));
        }
        for (table, item, value) in &records {
            let device = table.scope() == frasil_store::tables::Scope::Device;
            match value {
                Some(value) if device => state.vault.put_device(&mut batch, *table, item, value)?,
                Some(value) => state.vault.put(&mut batch, &space.0, *table, item, value)?,
                None if device => state.vault.delete_device(&mut batch, *table, item),
                None => state.vault.delete(&mut batch, &space.0, *table, item),
            }
        }
        for part in &stored {
            crate::objects::put_part(&state.vault, &mut batch, &space, part)?;
        }
        // Sealed here, and stored with the event that names them.
        Self::note_sealed(state, space, stored.iter().map(|part| &part.locator));
        state.vault.commit(batch).await?;
        for (other, kept) in &keys_kept {
            if let Some(replica) = state.replicas.get_mut(other) {
                replica.keys_stored(kept);
            }
        }
        if due {
            state.last_kept = self.shared.platform.clock.monotonic();
        }
        state.foreseen = foreseen;
        let replica = state.replicas.get_mut(&space).ok_or(Error::UnknownSpace)?;
        if let Some(secrets) = rotation {
            replica.keep_secrets(id, secrets);
        }
        if !stored.is_empty() {
            replica.set_chunks_at_rest(!state.vault.is_memory_only(&space.0));
            for part in &stored {
                replica.keep_part(part);
            }
            // Sealed here: their bytes hash to their locators.
            for part in &stored {
                replica.mark_checked(&part.locator);
            }
            replica.take_snapshots();
        }
        let ids: Vec<EventId> = events.iter().map(Event::id).collect();
        let (placed, _) = replica.place(events.clone());
        let outbox = state.outboxes.entry(space).or_default();
        for event in &events {
            outbox.add(*event.author(), event.seq(), event.id());
        }
        self.settle(state, space, ids, reading).await?;
        let _ = self.shared.notices.send(Notice {
            space,
            placed,
            withdrawn: Vec::new(),
            wanted: Vec::new(),
        });
        // An object this commit made whole that none of its units names, as
        // the record object a checkpoint's skeleton cut keeps, is told of
        // as any object that becomes whole: member connections announce it
        // (units.md, "Sync", sources between members, item 1). One a unit
        // names is announced with the unit.
        if !stored.is_empty() {
            let named: BTreeSet<frasil_adapter::Locator> = events
                .into_iter()
                .filter(|event| event.kind() == kind::UNIT)
                .filter_map(|event| frasil_units::Unit::from_event(event).ok())
                .flat_map(|unit| unit.body.objects)
                .collect();
            let replica = state.replicas.get(&space).ok_or(Error::UnknownSpace)?;
            let whole: BTreeSet<frasil_adapter::Locator> = stored
                .iter()
                .map(|part| part.locator)
                .filter(|locator| !named.contains(locator) && replica.holds_object(locator))
                .collect();
            for locator in whole {
                self.arrived(space, locator);
            }
        }
        Ok(id)
    }

    pub(crate) fn held_state(replica: &Replica) -> Result<HeldState> {
        let state = replica
            .current()
            .cloned()
            .ok_or(Error::NotAllowed("the device holds no state of the space"))?;
        let (content, _) = replica
            .state_key(&state)
            .ok_or(Error::NotAllowed("the device lacks the current key"))?;
        let upload = replica.state_upload(&state);
        Ok(HeldState {
            state,
            content,
            upload,
        })
    }

    /// The key reference a unit or object of the space names, and the
    /// content key it is sealed under: the current state and `k(S)`, or in
    /// a restricted space the restricted key reference and `k_F(S_F, S_P)`
    /// (ext-restricted-spaces.md, "The restricted key reference").
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSpace`]; [`Error::NotAllowed`] while the device
    /// holds no current state, or its key.
    pub(crate) fn sealing(&self, state: &State, space: &EventId) -> Result<(Vec<u8>, Secret)> {
        self.sealing_under(state, space, None)
    }

    /// [`sealing`](Self::sealing) under a given state of the space, such
    /// as an admission's, rather than the current one.
    pub(crate) fn sealing_under(
        &self,
        state: &State,
        space: &EventId,
        under: Option<&RotationSet>,
    ) -> Result<(Vec<u8>, Secret)> {
        let replica = state.replicas.get(space).ok_or(Error::UnknownSpace)?;
        #[cfg(feature = "ext-restricted-spaces")]
        if let Some(parent) = replica.restricted_parent() {
            return crate::restricted::sealing(self.platform(), state, space, &parent, under);
        }
        match under {
            Some(under) => {
                let (key, _) = replica
                    .state_key(under)
                    .ok_or(Error::NotAllowed("the device lacks the state's key"))?;
                Ok((under.encode(), key))
            }
            None => {
                let held = Self::held_state(replica)?;
                Ok((held.state.encode(), held.content))
            }
        }
    }

    /// Whether a device reaches the parent of a space, if it is restricted,
    /// in this device's view: a newcomer outside it would receive nothing
    /// of the space (ext-restricted-spaces.md, "Membership of a restricted
    /// space"). Always for another space.
    pub async fn reaches_parent_of(&self, space: &EventId, device: &DeviceId) -> bool {
        let state = self.lock().await;
        state
            .replicas
            .get(space)
            .is_none_or(|replica| Self::reaches_parent(replica, &state.replicas, device))
    }

    /// Whether a device announces a space on a local network: never a
    /// restricted one (ext-restricted-spaces.md, "Keys of a restricted
    /// space", connections).
    #[cfg_attr(not(feature = "ext-restricted-spaces"), allow(unused_variables))]
    pub(crate) fn announces(replica: &Replica) -> bool {
        #[cfg(feature = "ext-restricted-spaces")]
        return frasil_transport::ext_restricted_spaces::announces(replica.is_restricted());
        #[cfg(not(feature = "ext-restricted-spaces"))]
        true
    }

    /// Whether the space's rotations draw a grant seed: a restricted
    /// space's never do (ext-restricted-spaces.md, "A restricted space's
    /// secrets and keys").
    #[cfg_attr(not(feature = "ext-restricted-spaces"), allow(unused_variables))]
    pub(crate) fn draws_grant(replica: &Replica) -> bool {
        #[cfg(feature = "ext-restricted-spaces")]
        if replica.is_restricted() {
            return false;
        }
        true
    }

    /// Whether a device reaches a restricted space's parent; any device
    /// does for another space.
    #[cfg_attr(not(feature = "ext-restricted-spaces"), allow(unused_variables))]
    pub(crate) fn reaches_parent(
        replica: &Replica,
        others: &BTreeMap<EventId, Replica>,
        device: &DeviceId,
    ) -> bool {
        #[cfg(feature = "ext-restricted-spaces")]
        return crate::restricted::reaches_parent(replica, others, device);
        #[cfg(not(feature = "ext-restricted-spaces"))]
        true
    }

    pub(crate) fn held_grant(replica: &Replica) -> Option<HeldGrant> {
        let state = replica.grant_current()?.clone();
        let grant = replica.state_grant(&state)?;
        Some(HeldGrant { state, grant })
    }

    /// The devices a rotation's own delivery wraps for after `changes`:
    /// every device member of the merged roster that stays in, each
    /// device the changes grant, and the author (keys.md, "Deliveries").
    pub(crate) fn recipients_after(
        &self,
        replica: &Replica,
        changes: &[Change],
        lists: &BTreeMap<[u8; 32], crate::lists::PersonList>,
        others: &BTreeMap<EventId, Replica>,
    ) -> Vec<Recipient> {
        let mut out = Self::direct_recipients(replica, changes, lists, others);
        out.insert(
            self.device_id(),
            Recipient {
                keys: self.shared.keys.public.clone(),
                writes: true,
                propagates: true,
            },
        );
        out.into_values().collect()
    }

    /// [`recipients_after`](Self::recipients_after) but the author: the
    /// devices whose path into the space passes through no granted space.
    pub(crate) fn direct_recipients(
        replica: &Replica,
        changes: &[Change],
        lists: &BTreeMap<[u8; 32], crate::lists::PersonList>,
        others: &BTreeMap<EventId, Replica>,
    ) -> BTreeMap<DeviceId, Recipient> {
        let removed: BTreeSet<MemberRef> = changes
            .iter()
            .filter(|c| c.op == Op::Remove)
            .filter_map(|c| c.member)
            .collect();
        let mut out: BTreeMap<DeviceId, Recipient> = BTreeMap::new();
        for (member, state) in replica.roster().members_in() {
            if member.kind != MemberType::Device || removed.contains(member) {
                continue;
            }
            let Some(keys) = &state.keys else {
                continue;
            };
            out.insert(
                DeviceId(member.id),
                Recipient {
                    keys: (**keys).clone(),
                    writes: state.level >= Level::Write,
                    propagates: state.propagates(),
                },
            );
        }
        for (member, state) in replica.roster().members_in() {
            if member.kind != MemberType::Person || removed.contains(member) {
                continue;
            }
            for recipient in person_recipients(&member.id, state.level, lists, Some(replica)) {
                out.insert(recipient.keys.device_id(), recipient);
            }
        }
        // Invite keys while they count as inside (ext-invite-links.md,
        // "Keys").
        #[cfg(feature = "ext-invite-links")]
        {
            let removed: Vec<MemberRef> = removed.iter().copied().collect();
            for recipient in crate::invite_links::invite_recipients(replica, &removed) {
                out.insert(recipient.keys.device_id(), recipient);
            }
        }
        // A change's new level: a demoted member keeps no upload seed.
        for change in changes.iter().filter(|c| c.op == Op::Change) {
            let (Some(member), Some(level)) = (change.member, change.level) else {
                continue;
            };
            match member.kind {
                MemberType::Device => {
                    if let Some(recipient) = out.get_mut(&DeviceId(member.id)) {
                        recipient.writes = level >= Level::Write;
                    }
                }
                MemberType::Person => {
                    for recipient in person_recipients(&member.id, level, lists, Some(replica)) {
                        out.insert(recipient.keys.device_id(), recipient);
                    }
                }
                _ => {}
            }
        }
        for change in changes {
            for recipient in granted_recipients(change, lists, Some(replica)) {
                out.insert(recipient.keys.device_id(), recipient);
            }
        }
        // A device whose chain forked counts as removed: it receives no
        // wraps (keys.md, "The current state and the inside"). A device
        // outside a restricted space's parent receives nothing of it
        // (ext-restricted-spaces.md, "Membership of a restricted space").
        out.retain(|device, _| {
            !replica.forked(device) && Self::reaches_parent(replica, others, device)
        });
        out
    }

    /// Signs a roster event of these changes (roster.md, "Changes"). It
    /// rotates when keys.md requires it: a removal, a demotion to `read`,
    /// or a grant "from now on", which is a break. Otherwise it is sealed
    /// under the current state, and delivers it, with the grant state, to
    /// each device it grants "with history".
    ///
    /// # Errors
    ///
    /// [`Error::NotAllowed`] unless this device administers the space;
    /// [`Error::Invalid`] for a capability whose name begins `frasil.`,
    /// which is Frasil's, but one a document of Frasil's sets
    /// ([`Capability::is_set_by_frasil`](frasil_space::Capability::is_set_by_frasil))
    /// or one a change carries over from the member's own state;
    /// `GrantCycle` or `GrantTooDeep` ([`Error::Class`]) for a grant of a
    /// space that [`grant_space`](Self::grant_space) refuses;
    /// `AlreadyMember` ([`Error::Class`]) for a grant of a member the
    /// roster holds, an event that also removes it included (roster.md,
    /// 3.6 Authority at the place); [`Error::NotAllowed`] for a grant of a
    /// space whose current grant rotation is a break, in an event without
    /// `break` (keys.md, 3.4 Notices and space principals);
    /// [`Error::SyncBeforeWriting`]; the store's. Nothing is signed then.
    pub async fn sign_roster(&self, space: EventId, changes: Vec<Change>) -> Result<EventId> {
        Ok(self.sign_roster_with(space, changes).await?.0)
    }

    /// [`sign_roster`](Self::sign_roster), with each recipient's wrap.
    pub(crate) async fn sign_roster_with(
        &self,
        space: EventId,
        changes: Vec<Change>,
    ) -> Result<(EventId, BTreeMap<DeviceId, writer::WrapOf>)> {
        self.sign_roster_keeping(space, changes, |_, _| Ok(Vec::new()))
            .await
    }

    /// [`sign_roster_with`](Self::sign_roster_with), keeping the records
    /// `keep` makes of the event's ID and each recipient's wrap in its
    /// commit, such as the welcomes of the devices it grants.
    pub(crate) async fn sign_roster_keeping(
        &self,
        space: EventId,
        changes: Vec<Change>,
        keep: impl FnOnce(
            EventId,
            &BTreeMap<DeviceId, writer::WrapOf>,
        ) -> Result<Vec<(Table, Vec<u8>, TableValue)>>,
    ) -> Result<(EventId, BTreeMap<DeviceId, writer::WrapOf>)> {
        self.sign_roster_full(space, changes, Vec::new(), |_| Ok(()), keep)
            .await
    }

    /// [`sign_roster_with`](Self::sign_roster_with), once `guard` passes on
    /// the space's replica under the lock the signing holds, so that what
    /// it checks still holds when the event is signed. A guard that fails
    /// signs nothing.
    pub(crate) async fn sign_roster_guarded(
        &self,
        space: EventId,
        changes: Vec<Change>,
        guard: impl FnOnce(&Replica) -> Result<()>,
    ) -> Result<(EventId, BTreeMap<DeviceId, writer::WrapOf>)> {
        self.sign_roster_full(space, changes, Vec::new(), guard, |_, _| Ok(Vec::new()))
            .await
    }

    /// [`sign_roster`](Self::sign_roster), naming these events of other
    /// logs in its sealed refs.
    #[cfg_attr(not(feature = "ext-restricted-spaces"), allow(dead_code))]
    pub(crate) async fn sign_roster_citing(
        &self,
        space: EventId,
        changes: Vec<Change>,
        cited: Vec<frasil_events::Ref>,
    ) -> Result<EventId> {
        Ok(self
            .sign_roster_full(space, changes, cited, |_| Ok(()), |_, _| Ok(Vec::new()))
            .await?
            .0)
    }

    async fn sign_roster_full(
        &self,
        space: EventId,
        changes: Vec<Change>,
        cited: Vec<frasil_events::Ref>,
        guard: impl FnOnce(&Replica) -> Result<()>,
        keep: impl FnOnce(
            EventId,
            &BTreeMap<DeviceId, writer::WrapOf>,
        ) -> Result<Vec<(Table, Vec<u8>, TableValue)>>,
    ) -> Result<(EventId, BTreeMap<DeviceId, writer::WrapOf>)> {
        // Roster signing must fit beside the caller's other work in debug builds.
        Box::pin(self.sign_roster_full_inner(space, changes, cited, guard, keep)).await
    }

    async fn sign_roster_full_inner(
        &self,
        space: EventId,
        changes: Vec<Change>,
        cited: Vec<frasil_events::Ref>,
        guard: impl FnOnce(&Replica) -> Result<()>,
        keep: impl FnOnce(
            EventId,
            &BTreeMap<DeviceId, writer::WrapOf>,
        ) -> Result<Vec<(Table, Vec<u8>, TableValue)>>,
    ) -> Result<(EventId, BTreeMap<DeviceId, writer::WrapOf>)> {
        // A device granted `administer` signs a twin in its own slot, so it
        // enrols first if the sync that granted it has not yet (peers.md,
        // "Enrolment"). When that fails, signing the twin says why.
        let _ = self.enrol(&space).await;
        let mut state = self.lock().await;
        // This event may be the device's vote for a waiting checkpoint: its
        // own removals beside it go first (roster.md, 3.15.7, "Work
        // concurrent with a checkpoint").
        self.resign_beside_locked(&mut state, space).await?;
        let (id, wraps, owed) = self
            .sign_roster_locked(&mut state, space, changes, cited, guard, keep)
            .await?;
        drop(state);
        if let Some(newcomers) = owed {
            // The grant stands whether or not these are made: what they
            // leave out stays owed, and any writer that holds it delivers
            // it in its upkeep (keys.md, "Deliveries", items 2 and 5). They
            // are wrapped for every device entitled to each state, as
            // upkeep's are, so that no replica reads them as a delivery to
            // another device only and delivers them again.
            let _ = Box::pin(self.deliver_owed(space, &newcomers)).await;
        }
        Ok((id, wraps))
    }

    /// [`sign_roster_full`](Self::sign_roster_full) under the device's
    /// lock, with nothing signed before it but the device's missing list
    /// copies. Returns also the newcomers admitted "with history" that are
    /// owed states this event left out, for the caller to deliver once it
    /// lets the lock go.
    pub(crate) async fn sign_roster_locked(
        &self,
        state: &mut State,
        space: EventId,
        changes: Vec<Change>,
        cited: Vec<frasil_events::Ref>,
        guard: impl FnOnce(&Replica) -> Result<()>,
        keep: impl FnOnce(
            EventId,
            &BTreeMap<DeviceId, writer::WrapOf>,
        ) -> Result<Vec<(Table, Vec<u8>, TableValue)>>,
    ) -> Result<(
        EventId,
        BTreeMap<DeviceId, writer::WrapOf>,
        Option<BTreeSet<DeviceId>>,
    )> {
        Box::pin(self.sign_roster_in(state, space, changes, cited, guard, keep, true)).await
    }

    /// [`sign_roster_locked`](Self::sign_roster_locked), with the device's
    /// missing list copies before it only with `lists`. A roster event
    /// needs none: only a device member administers (roster.md, 3.4.1), so
    /// the event that signs a removal beside a waiting checkpoint again goes
    /// before them, as before any other event there (3.15.7, "Work
    /// concurrent with a checkpoint").
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn sign_roster_in(
        &self,
        state: &mut State,
        space: EventId,
        changes: Vec<Change>,
        cited: Vec<frasil_events::Ref>,
        guard: impl FnOnce(&Replica) -> Result<()>,
        keep: impl FnOnce(
            EventId,
            &BTreeMap<DeviceId, writer::WrapOf>,
        ) -> Result<Vec<(Table, Vec<u8>, TableValue)>>,
        lists: bool,
    ) -> Result<(
        EventId,
        BTreeMap<DeviceId, writer::WrapOf>,
        Option<BTreeSet<DeviceId>>,
    )> {
        guard(state.replicas.get(&space).ok_or(Error::UnknownSpace)?)?;
        #[cfg(test)]
        if crate::checkpoints::TOO_LARGE
            .lock()
            .ok()
            .and_then(|large| large.get(&self.device_id()).cloned())
            .is_some_and(|members| {
                changes.len() > 1
                    || changes
                        .iter()
                        .any(|change| change.member.is_some_and(|m| members.contains(&m)))
            })
        {
            return Err(Error::Class("TooLarge"));
        }
        if lists {
            self.publish_own_lists(state, space).await?;
        }
        Self::check_may_write_units(state, &space)?;
        self.seal_check(state, &space).await?;
        let replica = state.replicas.get(&space).ok_or(Error::UnknownSpace)?;
        if replica.level_of(&self.device_id()) != Some(Level::Administer) && !signs_unchecked() {
            return Err(Error::NotAllowed("roster events need administer"));
        }
        refuses_from_now_on(replica, &changes)?;
        reserved_capabilities(replica, &changes)?;
        lowers_as_the_waiting_world_asks(replica, &changes)?;
        // A client signs no grant of a space that would, in its own view,
        // close a cycle or pass the depth (roster.md, 3.3 Grants of spaces
        // and effective membership).
        let proposed = proposed_grants(&state.replicas, space, &changes);
        if let Some(class) = proposed.refused.filter(|_| !signs_unchecked()) {
            return Err(Error::class(class));
        }
        if !signs_unchecked()
            && !self
                .shared
                .unchecked_ranks
                .load(std::sync::atomic::Ordering::Relaxed)
        {
            ranks_allow(replica, &self.device_id(), &changes)?;
        }
        // A self-removal never rotates: the leaver would hold the new key
        // (roster.md, "The event alone").
        let own = MemberRef::device(self.device_id());
        let rotates = changes.iter().any(|change| {
            (change.op == Op::Remove && !closes(replica, change) && change.member != Some(own))
                || (change.op == Op::Change && change.level == Some(Level::Read))
                || (change.op == Op::Grant
                    && change.history == Some(frasil_space::HistoryMode::FromNowOn))
        });
        // While its view is older than one it held, the one roster event
        // it signs is a removal that hands out no keys, after an own event
        // it holds placed: one that rotates would wrap the new keys for
        // every device of that older view, and one after an own event that
        // waits would stand on the event that waits, sealed under a state it
        // may follow (units.md, 3.15 Partial replicas, "Keeping what it
        // placed"). Checked before its twin is signed.
        let removal_only = !rotates
            && !changes.is_empty()
            && changes.iter().all(|change| change.op == Op::Remove)
            && Self::next(state, &space, &self.device_id())
                .1
                .is_none_or(|prev| replica.log().is_some_and(|log| log.contains(prev)));
        if !removal_only {
            Self::check_view_current(state, &space)?;
        }
        let is_break = changes.iter().any(|change| {
            change.op == Op::Grant && change.history == Some(frasil_space::HistoryMode::FromNowOn)
        });
        // A grant rotation only where keys.md requires one: a removal of a
        // member that propagates, or an admission "from now on" of one
        // (keys.md, "Checks against the event and its place", steps 5 to
        // 7).
        let me = MemberRef::device(self.device_id());
        let removes_propagating = changes.iter().any(|change| {
            change.op == Op::Remove
                && change.member.is_some_and(|m| {
                    m != me
                        && (replica.roster().state(&m).is_some_and(|s| s.propagates())
                            // A removal signed again after the checkpoint
                            // it was beside: a member there by its record.
                            || replica.checkpoint_facts().beside_propagates.contains(&m))
                })
        });
        let admits_propagating = changes.iter().any(|change| {
            change.op == Op::Grant
                && change.history == Some(frasil_space::HistoryMode::FromNowOn)
                && change.session.is_none()
        });
        let grant_rotation = replica.propagates(&self.device_id())
            && (removes_propagating || admits_propagating)
            && Self::draws_grant(replica);
        // The devices of members this event admits "with history", as the
        // states before the current one are wrapped for them: with the
        // upload seed only where the member's level writes (keys.md, "The
        // recipient bundle"). An invite key's wrap of the current state
        // carries it whatever the level (ext-invite-links.md, "Keys"); that
        // wrap is the newcomers' own delivery, not this.
        let with_history: Vec<Recipient> = changes
            .iter()
            .filter(|change| {
                change.op == Op::Grant
                    && change.history == Some(frasil_space::HistoryMode::WithHistory)
            })
            .flat_map(|change| {
                let writes = change.level >= Some(Level::Write);
                granted_recipients(change, &state.lists, Some(replica))
                    .into_iter()
                    .map(move |mut r| {
                        r.writes &= writes;
                        r
                    })
            })
            .filter(|r| Self::reaches_parent(replica, &state.replicas, &r.keys.device_id()))
            .collect();
        // States still owed to them once this event is committed.
        let mut later: Vec<RotationSet> = Vec::new();
        let sealing = if rotates {
            let recipients =
                self.recipients_after(replica, &changes, &state.lists, &state.replicas);
            // The devices the changes remove: reached before them and not
            // after (keys.md, "Deliveries").
            let staying: BTreeSet<DeviceId> =
                recipients.iter().map(|r| r.keys.device_id()).collect();
            let removed: Vec<Recipient> = if changes.iter().any(|c| c.op == Op::Remove) {
                self.recipients_after(replica, &[], &state.lists, &state.replicas)
                    .into_iter()
                    .filter(|r| !staying.contains(&r.keys.device_id()))
                    .collect()
            } else {
                Vec::new()
            };
            Sealing::Rotate {
                fresh: writer::Fresh::draw(&self.shared.platform)?,
                is_break,
                grant_rotation,
                recipients,
                removed,
                previous: Self::held_state(replica).ok(),
                previous_grant: Self::held_grant(replica),
            }
        } else {
            // A member raised from `read` lacks the upload seed: it
            // receives the current state as a delivery, as a newcomer does
            // (keys.md, "Checks against the event and its place").
            let newcomers: Vec<Recipient> = changes
                .iter()
                .flat_map(|change| {
                    let mut out = granted_recipients(change, &state.lists, Some(replica));
                    out.extend(raised_recipients(change, &state.lists, replica));
                    out
                })
                .filter(|r| Self::reaches_parent(replica, &state.replicas, &r.keys.device_id()))
                .collect();
            // Beside the current state, every state the newcomers admitted
            // "with history" are entitled to and would not derive from it
            // (keys.md, "Deliveries", items 2 and 5): what fits beside the
            // rest of the event (`writer::space_event`), the others in key
            // events that only deliver, once this one is committed.
            let mut others = Vec::new();
            if !with_history.is_empty() {
                others = replica
                    .with_history_owed()
                    .into_iter()
                    .filter_map(|delivered| {
                        let (content, _) = replica.state_key(&delivered)?;
                        Some((
                            HeldState {
                                upload: replica.state_upload(&delivered),
                                state: delivered,
                                content,
                            },
                            with_history.clone(),
                            Vec::new(),
                        ))
                    })
                    .collect();
            }
            Sealing::Under {
                state: Self::held_state(replica)?,
                grant: Self::held_grant(replica),
                recipients: newcomers,
                others,
            }
        };
        let mut administers = administer_changes(&changes, replica.roster());
        // "A lowering without a slot" (roster.md, 3.8): in the world of a
        // checkpoint whose record uses feature 4, a lowering of an
        // administrator that world makes no slot for takes no twin.
        let slotless: Vec<DeviceId> = administers
            .lowers
            .iter()
            .copied()
            .filter(|device| replica.lowers_without_twin(device))
            .collect();
        administers
            .lowers
            .retain(|device| !slotless.contains(device));
        // Spaces this event grants: a notice of each one's current grant
        // rotation, its heads in the refs as its known past (roster.md,
        // "Checks across logs"), and a space wrap to the new principal
        // where the grant counts (keys.md, "Notices and space principals").
        let mut notices = Vec::new();
        let mut principals = Vec::new();
        let mut refs = person_refs(&changes, &state.lists);
        refs.extend(cited);
        for change in changes.iter().filter(|c| c.op == Op::Grant) {
            let Some(member) = change.member.filter(|m| m.kind == MemberType::Space) else {
                continue;
            };
            let granted = EventId(member.id);
            // No notice of a space while an event of it that this space
            // names is one this device has not judged: the principal would
            // not be in force, and the wrap would seal this space's state
            // to one that event may have put out of force (keys.md, 3.4
            // Notices and space principals).
            if state
                .replicas
                .get(&granted)
                .is_some_and(|other| crate::maintenance::names_unjudged(replica, other, &granted))
            {
                return Err(Error::SyncBeforeWriting);
            }
            let (notice, heads) = self.notice_of(state, &granted)?;
            refs.extend(
                heads
                    .into_iter()
                    .map(|id| frasil_events::Ref { log: granted, id }),
            );
            // A grant that does not count in this device's view, the event
            // included, delivers nothing: no notice of the granted space and
            // no space wrap to it (keys.md, 3.4 Notices and space
            // principals).
            if proposed.uncounted.contains(&granted) && !signs_unchecked() {
                continue;
            }
            // A notice of a grant rotation that is a break stands only in an
            // event with `break` (keys.md, 3.2 Checking a space event's
            // body, the sealed part): in any other the body is void, and its
            // space wrap is sealed all the same (keys.md, 3.4 Notices and
            // space principals).
            if notice.from_now_on && !is_break && !signs_unchecked() {
                return Err(Error::NotAllowed(
                    "the granted space's grant rotation is a break: grant it from now on",
                ));
            }
            principals.push(writer::SpacePrincipal {
                space: granted,
                rotation: notice.rotation,
                public: notice.public.clone(),
                writes: change.level >= Some(Level::Write),
            });
            notices.push(notice);
        }
        // After the checks of what the device holds of a granted space,
        // which say to sync first.
        if !signs_unchecked() {
            grants_newcomers(replica, &changes)?;
        }
        refs.sort_unstable_by_key(|a| (a.log.0, a.id.0));
        refs.dedup();
        refs.truncate(64);
        if rotates {
            let removed: BTreeSet<MemberRef> = changes
                .iter()
                .filter(|c| c.op == Op::Remove)
                .filter_map(|c| c.member)
                .collect();
            principals.extend(
                replica
                    .sealed_principals()
                    .filter(|(t, ..)| !removed.contains(&MemberRef::space(t.0)))
                    .map(|(t, r, public, level)| writer::SpacePrincipal {
                        space: *t,
                        rotation: *r,
                        public: public.clone(),
                        writes: *level >= Level::Write,
                    }),
            );
        }
        let (seq, prev) = Self::next(state, &space, &self.device_id());
        // The checkpoints the roster event follows: its twin cites them and
        // declares the same cuts (roster.md, 3.15.8, twins and the skeleton).
        let cuts = replica.cuts_for(&replica.parents(prev))?;
        let mut plan = SpaceEventPlan {
            space,
            seq,
            prev,
            parents: Vec::new(),
            cuts,
            checkpoint: None,
            refs,
            changes: Some(changes),
            sealing,
            twin: None,
            notices,
            principals,
            grantless: !Self::draws_grant(replica),
        };
        // Before a lowering with no twin, the cut's slots that no entry
        // names are disowned (roster.md, 3.15.7, "Repair").
        if !slotless.is_empty() {
            self.disown_unnamed(state, &space, &slotless).await?;
        }
        if administers.changes_administration() {
            // The twin first, signed by this device's enrolled pseudonym,
            // its commitment from the roster event's body key (roster.md,
            // "The twin").
            let twin = self.sign_twin(state, &space, &plan, &administers).await?;
            plan.twin = Some(twin);
        }
        let replica = state.replicas.get(&space).ok_or(Error::UnknownSpace)?;
        plan.parents = replica.parents(prev);
        let mut cited = plan.parents.clone();
        cited.extend(plan.twin);
        plan.cuts = replica.cuts_for(&cited)?;
        let signed = writer::space_event(&self.shared.platform, &self.shared.keys.signer, plan)?;
        later.extend(signed.left.iter().cloned());
        let rotation = signed.fresh.as_ref().map(|fresh| RotationSecrets {
            content: Some(fresh.content.clone()),
            upload: Some(fresh.upload.clone()),
            grant: signed.grant_rotation.then(|| fresh.grant.clone()),
        });
        let records = keep(signed.id, &signed.wraps)?
            .into_iter()
            .map(|(table, item, value)| (table, item, Some(value)))
            .collect();
        state.meanwhile = removal_only.then_some(Meanwhile::Removal);
        let id = self
            .commit_own_keeping(state, space, &signed.signed, rotation, records)
            .await?;
        // An event that rotates delivers only its own state: what the
        // newcomers would not derive from it, now that it is current,
        // follows in key events that only deliver.
        if rotates && !with_history.is_empty() {
            later = state
                .replicas
                .get(&space)
                .map(Replica::with_history_owed)
                .unwrap_or_default();
        }
        let owed =
            (!later.is_empty()).then(|| with_history.iter().map(|r| r.keys.device_id()).collect());
        Ok((id, signed.wraps, owed))
    }

    /// A notice of a granted space's current grant rotation, and the
    /// newest space events of its log: this device must propagate there
    /// and hold the rotation's grant seed (keys.md, "Notices and space
    /// principals").
    pub(crate) fn notice_of(
        &self,
        state: &State,
        granted: &EventId,
    ) -> Result<(frasil_keys::body::Notice, Vec<EventId>)> {
        let replica = state.replicas.get(granted).ok_or(Error::NotAllowed(
            "the device does not hold the granted space",
        ))?;
        // The granted space's view names the grant key its members hold.
        Self::check_view_current(state, granted)?;
        if !replica.propagates(&self.device_id()) {
            return Err(Error::NotAllowed(
                "the device does not propagate in the granted space",
            ));
        }
        let grant_state = replica
            .grant_current()
            .ok_or(Error::NotAllowed("the granted space has no grant state"))?;
        let [rotation] = grant_state.ids() else {
            return Err(Error::NotAllowed(
                "the granted space's grant state must collapse first",
            ));
        };
        if replica.grant_unnoticed() {
            return Err(Error::NotAllowed(
                "the granted space's grant rotation does not count yet",
            ));
        }
        let seed = replica
            .secrets_of(rotation)
            .and_then(|s| s.grant.clone())
            .ok_or(Error::NotAllowed("the device lacks the grant seed"))?;
        let key = frasil_keys::derive::GrantKey::derive(&seed);
        let commitment = replica
            .event(*rotation)
            .and_then(crate::replica::visible)
            .and_then(|v| v.rotation().map(|r| r.grant_commitment));
        let from_now_on = commitment == Some(key.commitment(true));
        // The granted space's known past: its newest space events, which
        // a device of the granting space that holds the granted space's
        // log holds (roster.md, 3.11 "Known past").
        let mut heads = replica.citable_space_heads();
        #[cfg(test)]
        if GRANT_NAMES_HEADS.with(core::cell::Cell::get) {
            heads = replica.citable_heads();
        }
        heads.sort_unstable();
        Ok((
            frasil_keys::body::Notice {
                space: *granted,
                rotation: *rotation,
                public: key.public.clone(),
                from_now_on,
            },
            heads,
        ))
    }

    /// Grants a space (roster.md, "Grants of spaces and effective
    /// membership"): its members that propagate reach this space at the
    /// lower of the two levels, never above `write`. Where the grant counts
    /// in this device's view, it carries a notice of the granted space's
    /// grant key and seals it a space wrap; where it does not, as a grant of
    /// an unhosted space never does, it seals nothing to that space.
    ///
    /// The space is granted "with history", or "from now on" where the
    /// grant counts and the granted space's current grant rotation is a
    /// break, as after it admitted a member "from now on": this space then
    /// changes its key with the grant, and the granted space's devices read
    /// it from the grant on and nothing from before. None of them can open
    /// this space's genesis then, one admitted to the granted space with
    /// history included: each starts from a space snapshot that it asks a
    /// member of this space for (admission.md, 3.11 The newcomer's
    /// snapshot, "A newcomer through a granted space"), and reads nothing
    /// here until it has one.
    ///
    /// # Errors
    ///
    /// [`Error::NotAllowed`] unless this device administers this space and
    /// propagates in the granted one; `AlreadyMember` ([`Error::Class`])
    /// for a space the roster holds; [`Error::SyncBeforeWriting`] while an
    /// event of the granted space that this space names is one this device
    /// does not hold or has not judged; `GrantCycle` or `GrantTooDeep`
    /// ([`Error::Class`]) for a grant that would, over every roster this
    /// device holds, close a cycle or make a chain of granted spaces longer
    /// than 8 (roster.md, 3.3 Grants of spaces and effective membership):
    /// nothing is signed; as [`Engine::sign_roster`].
    pub async fn grant_space(
        &self,
        space: EventId,
        granted: EventId,
        level: Level,
    ) -> Result<EventId> {
        let mut change = Change::grant(
            MemberRef::space(granted.0),
            level.min(Level::Write),
            frasil_space::HistoryMode::WithHistory,
            frasil_space::Via::None,
        );
        // A space whose current grant rotation is a break is granted "from
        // now on" where the grant counts: its notice says so, and stands
        // only in an event with `break` (keys.md, 3.4 Notices and space
        // principals). One that does not count carries no notice.
        let from_now_on = {
            let state = self.lock().await;
            self.notice_of(&state, &granted)
                .is_ok_and(|(notice, _)| notice.from_now_on)
                && !proposed_grants(&state.replicas, space, std::slice::from_ref(&change))
                    .uncounted
                    .contains(&granted)
        };
        if from_now_on {
            change.history = Some(frasil_space::HistoryMode::FromNowOn);
        }
        self.sign_roster(space, vec![change]).await
    }

    /// Signs and commits the twin of a roster event that changes who
    /// administers (peers.md, "The skeleton", a change): it grants a slot to
    /// each device the event grants `administer`, its token sealed to the
    /// grantee, or lowers the slot of the device it lowers.
    async fn sign_twin(
        &self,
        state: &mut State,
        space: &EventId,
        plan: &SpaceEventPlan,
        administers: &frasil_peers::twins::AdministerChanges,
    ) -> Result<EventId> {
        let replica = state.replicas.get(space).ok_or(Error::UnknownSpace)?;
        let me = self.device_id();
        let my_slot = replica
            .slot_of(&me)
            .map(|info| info.slot)
            .ok_or(Error::NotAllowed("this device holds no administrator slot"))?;
        if Self::pseudonym_late(state, space) {
            return Err(Error::NotAllowed(
                "this pseudonym cannot sign a twin in the current skeleton",
            ));
        }
        let pseudonym = state
            .pseudonyms
            .get(space)
            .and_then(|held| held.iter().rfind(|(slot, _)| *slot == my_slot))
            .map(|(_, signer)| signer)
            .ok_or(Error::NotAllowed(
                "this device has not enrolled in its slot",
            ))?;
        // A fresh salt for each twin keeps c(R) unknown until the twin is
        // published (peers.md, "Skeleton derivations").
        let salt = *self.shared.platform.draw::<32>()?;
        let c = twin_commitment(&me, plan.seq, &twin_secret(&plan.body_key(&me)), &salt);
        let effect = if let Some(lowered) = administers.lowers.first() {
            let slot = replica
                .slot_of(lowered)
                .map(|info| info.slot)
                .ok_or(Error::NotAllowed("the lowered administrator has no slot"))?;
            ChangeEffect::Lower(slot)
        } else {
            // Each grantee's keys, which its device ID commits to: the
            // token is sealed to the X-Wing key among them.
            let keys: BTreeMap<DeviceId, &PublicKeys> = plan
                .changes
                .iter()
                .flatten()
                .filter_map(|change| change.keys.as_deref())
                .chain(
                    replica
                        .roster()
                        .members_in()
                        .filter_map(|(_, state)| state.keys.as_deref()),
                )
                .map(|keys| (keys.device_id(), keys))
                .collect_map();
            // The rank each grant gives, as the roster event sets it
            // (roster.md, 2.3 Changes, key 15; peers.md, the grant map's
            // `rank`).
            let ranks = frasil_space::state::administer_grant_ranks(
                plan.changes.as_deref().unwrap_or_default(),
                replica.roster(),
            );
            let mut grants = Vec::new();
            for (index, device) in administers.grants.iter().enumerate() {
                let xwing = keys
                    .get(device)
                    .and_then(|keys| keys.keys.xwing())
                    .ok_or(Error::NotAllowed("a granted device names no X-Wing key"))?;
                let slot = SlotRef::new(
                    c,
                    u8::try_from(index).map_err(|_| Error::Class("Malformed"))?,
                );
                grants.push(
                    grant_map_with(
                        space,
                        slot,
                        device,
                        &xwing[..],
                        &*self.shared.platform.draw::<32>()?,
                        &*self.shared.platform.draw::<64>()?,
                        ranks
                            .get(index)
                            .copied()
                            .unwrap_or(frasil_peers::limits::MAX_RANK),
                    )
                    .map_err(Error::class)?,
                );
            }
            ChangeEffect::Grants(grants)
        };
        let author = *pseudonym.device_id();
        let (seq, prev) = Self::next(state, space, &author);
        // A twin cites, beside skeleton events, the checkpoints its roster
        // event follows, and declares the same cuts (roster.md, 3.15.8);
        // never a late event but through its `prev`.
        let mut parents = replica.skeleton_heads_after(prev);
        parents.extend(plan.cuts.iter().copied());
        parents.sort_unstable();
        parents.dedup();
        let signed = writer::storage_event(
            pseudonym,
            *space,
            seq,
            prev,
            parents,
            plan.cuts.clone(),
            &StorageBody::Change {
                twin: c,
                salt,
                effect,
            },
        );
        self.commit_own(state, *space, &signed, None).await
    }

    /// roster.md, 3.15.7, "Repair": before a roster event that lowers
    /// `lowered`, administrators the world makes no slot for, with no twin,
    /// this device's pseudonym disowns each slot of the cut of the
    /// checkpoint in effect that is in and that no entry of its record
    /// names, unless another administrator of the roster still has no slot
    /// in that world. It leaves out a slot of a higher rank than its own
    /// (peers.md, 3.12, `HigherRank`), and disowns nothing while it holds
    /// no slot, or its pseudonym is late.
    async fn disown_unnamed(
        &self,
        state: &mut State,
        space: &EventId,
        lowered: &[DeviceId],
    ) -> Result<()> {
        let me = self.device_id();
        let replica = state.replicas.get(space).ok_or(Error::UnknownSpace)?;
        let Some(my_slot) = replica.slot_of(&me).map(|info| info.slot) else {
            return Ok(());
        };
        if Self::pseudonym_late(state, space) {
            return Ok(());
        }
        let others_lack = replica
            .roster()
            .members_in()
            .filter(|(_, state)| state.level == Level::Administer)
            .filter_map(|(member, _)| member.device_id())
            .any(|device| !lowered.contains(&device) && replica.lowers_without_twin(&device));
        let mine = replica
            .roster()
            .state(&MemberRef::device(me))
            .and_then(|state| state.rank)
            .unwrap_or_default();
        let unnamed: Vec<SlotId> = replica
            .unnamed_slots()
            .iter()
            .filter(|(_, rank)| *rank <= mine)
            .map(|(slot, _)| *slot)
            .collect();
        if others_lack || unnamed.is_empty() {
            return Ok(());
        }
        for slot in unnamed {
            let replica = state.replicas.get(space).ok_or(Error::UnknownSpace)?;
            let (_, mine_prev) = Self::next(state, space, &me);
            let cuts = replica.cuts_for(&replica.parents(mine_prev))?;
            let pseudonym = state
                .pseudonyms
                .get(space)
                .and_then(|held| held.iter().rfind(|(held, _)| *held == my_slot))
                .map(|(_, signer)| signer)
                .ok_or(Error::NotAllowed(
                    "this device has not enrolled in its slot",
                ))?;
            let author = *pseudonym.device_id();
            let (seq, prev) = Self::next(state, space, &author);
            let mut parents = replica.skeleton_heads_after(prev);
            parents.extend(cuts.iter().copied());
            parents.sort_unstable();
            parents.dedup();
            let signed = writer::storage_event(
                pseudonym,
                *space,
                seq,
                prev,
                parents,
                cuts,
                &StorageBody::Disown { slot },
            );
            self.commit_own(state, *space, &signed, None).await?;
        }
        Ok(())
    }

    /// Enrols a fresh pseudonym in this device's administrator slot, if it
    /// holds one it has not enrolled in (peers.md, "Enrolment"). An honest
    /// client enrols at its first sync after the grant.
    ///
    /// # Errors
    ///
    /// `BadToken` when the slot's token does not open; the store's.
    pub async fn enrol(&self, space: &EventId) -> Result<Option<EventId>> {
        let mut state = self.lock().await;
        self.enrol_locked(&mut state, space).await
    }

    /// As [`Self::enrol`], under the device's lock.
    pub(crate) async fn enrol_locked(
        &self,
        state: &mut State,
        space: &EventId,
    ) -> Result<Option<EventId>> {
        if Self::check_may_write_units(state, space).is_err() {
            return Ok(None);
        }
        let me = self.device_id();
        let Some(replica) = state.replicas.get(space) else {
            return Ok(None);
        };
        if replica.level_of(&me) != Some(Level::Administer) || replica.needs_later_version() {
            return Ok(None);
        }
        let Some(info) = replica.slot_of(&me).cloned() else {
            return Ok(None);
        };
        let held = state
            .pseudonyms
            .get(space)
            .is_some_and(|held| held.iter().any(|(slot, _)| *slot == info.slot));
        // A pseudonym whose enrolment neither the cut of the checkpoint the
        // device follows names nor follows that checkpoint is late: it is in
        // no skeleton after the cut. Once the device votes for the
        // checkpoint, it enrols the slot again after it, with the same
        // token: the new enrolment is the slot's vote for the cut (peers.md,
        // "Skeleton cuts", "A late enrolment").
        let stale = held && {
            let facts = replica.checkpoint_facts();
            let voted = |c: EventId| {
                replica.log().is_some_and(|log| {
                    log.chain(&me)
                        .iter()
                        .any(|&id| id == c || log.follows(id, c) == Ok(true))
                })
            };
            // Only under the checkpoint the device follows: a pending one
            // may never take effect, and an enrolment after it would then
            // be in no skeleton.
            facts
                .following
                .is_some_and(|c| Self::enrolment_late(state, space, &info.slot, c) && voted(c))
        };
        if replica.enrolled(&info.slot).is_some() || (!stale && held) {
            return Ok(None);
        }
        let token = if let Some(grant) = &info.grant {
            open_token(
                grant,
                space,
                info.slot.reference,
                &me,
                &self.shared.keys.xwing_seed,
            )
            .map_err(Error::class)?
        } else {
            // After truncation the cut keeps the slot's public keys, but
            // not the grant's sealed token. Its pseudonym record keeps the
            // token needed to enrol again.
            let Some(TableValue::Pseudonym(Pseudonym {
                token: Some(token), ..
            })) = state
                .vault
                .get(&space.0, Table::Pseudonym, &slot_item(info.slot))
                .await?
            else {
                return Ok(None);
            };
            zeroize::Zeroizing::new(*token.expose())
        };
        // The enrolment follows the checkpoint the device follows, and
        // cites no late event (it has no `prev`).
        let replica = state.replicas.get(space).ok_or(Error::UnknownSpace)?;
        let parents = replica.skeleton_heads_after(None);
        let cuts = replica.cuts_for(&parents)?;
        // Its binding is sealed under the secret of the checkpoint its cuts
        // name whose cut lists the slot, the smallest if several; else of
        // the roster event that made the slot (peers.md, 2.5, "After a
        // checkpoint").
        let listing = replica.log().and_then(|log| {
            cuts.iter()
                .copied()
                .filter(|&c| {
                    log.event(c)
                        .and_then(frasil_peers::skeleton::named_twin)
                        .and_then(|cut| log.event(cut))
                        .and_then(frasil_peers::cut::read_cut)
                        .is_some_and(|cut| cut.slots.iter().any(|entry| entry.slot == info.slot))
                })
                .min()
        });
        if info.grant.is_none() {
            let keys = frasil_peers::derive::SlotKeys::from_token(&token);
            let matches = listing
                .and_then(|checkpoint| {
                    let log = replica.log()?;
                    let cut = log
                        .event(checkpoint)
                        .and_then(frasil_peers::skeleton::named_twin)?;
                    let cut = log.event(cut).and_then(frasil_peers::cut::read_cut)?;
                    cut.slots.into_iter().find(|entry| entry.slot == info.slot)
                })
                .is_some_and(|entry| {
                    entry.slot_ed.as_ref() == Some(keys.ed_public())
                        && entry.slot_mldsa_hash == Some(keys.mldsa_hash())
                });
            if !matches {
                return Err(Error::Class("BadToken"));
            }
        }
        let sealed_by = listing.unwrap_or(info.origin);
        let body_key = replica.body_key(&sealed_by).ok_or(Error::NotAllowed(
            "the event the binding is sealed under is not opened",
        ))?;
        let ed = self.shared.platform.draw::<32>()?;
        let mldsa = self.shared.platform.draw::<32>()?;
        // A pseudonym has no X-Wing key (peers.md, "Skeleton derivations").
        let pseudonym = Signer::from_seeds(&ed, &mldsa, None);
        let signed = writer::enrolment(
            &self.shared.platform,
            &self.shared.keys.signer,
            &pseudonym,
            *space,
            info.slot,
            &token,
            &twin_secret(&body_key),
            parents,
            cuts,
        )?;
        let reading = self.read_timeline(state).await?;
        let event = frasil_events::decode(&signed).map_err(Error::class)?;
        let mut batch = Batch {
            signs: true,
            ..Batch::default()
        };
        state.vault.put(
            &mut batch,
            &space.0,
            Table::Pseudonym,
            &slot_item(info.slot),
            &TableValue::Pseudonym(Pseudonym {
                token: Some(StoredSecret::new(*token)),
                seeds: Some((StoredSecret::new(*ed), StoredSecret::new(*mldsa))),
            }),
        )?;
        put_own(state, &mut batch, space, &event, &pending_record(&event))?;
        state.vault.commit(batch).await?;
        let id = event.id();
        let replica = state.replicas.get_mut(space).ok_or(Error::UnknownSpace)?;
        let (placed, _) = replica.place(vec![event.clone()]);
        state
            .outboxes
            .entry(*space)
            .or_default()
            .add(*event.author(), 1, id);
        // The late pseudonym stays held beside the new one, newest last, so
        // that what it signed still reaches the peers.
        state
            .pseudonyms
            .entry(*space)
            .or_default()
            .push((info.slot, pseudonym));
        self.settle(state, *space, vec![id], reading).await?;
        let _ = self.shared.notices.send(Notice {
            space: *space,
            placed,
            withdrawn: Vec::new(),
            wanted: Vec::new(),
        });
        Ok(Some(id))
    }

    /// Grants a device directly (roster.md, "Changes"): at `level`, with
    /// history or from now on, admitted as `via` says. The grant carries the
    /// device's three keys and names it by the device ID they give; the
    /// caller learned that device ID in a way it trusts, an admission code,
    /// a person's list or a roster (roster.md, "A device's keys").
    ///
    /// # Errors
    ///
    /// As [`sign_roster`](Self::sign_roster).
    pub async fn grant_device(
        &self,
        space: EventId,
        keys: PublicKeys,
        level: Level,
        history: frasil_space::HistoryMode,
        via: frasil_space::Via,
    ) -> Result<EventId> {
        self.grant_device_at(space, keys, level, None, history, via)
            .await
    }

    /// [`Engine::grant_device`] at `level`, with `rank` exactly when `level`
    /// is `administer` ([`Engine::grant_administrator`]).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for `administer` without a rank, or a rank at
    /// another level; as [`Engine::grant_administrator`].
    pub async fn grant_device_at(
        &self,
        space: EventId,
        keys: PublicKeys,
        level: Level,
        rank: Option<u8>,
        history: frasil_space::HistoryMode,
        via: frasil_space::Via,
    ) -> Result<EventId> {
        let change = match (level, rank) {
            (Level::Administer, Some(rank)) => {
                Change::grant_administrator(keys, rank, history, via)
            }
            (Level::Administer, None) => {
                return Err(Error::Invalid(
                    "an administrator is granted at a rank: Engine::grant_administrator",
                ));
            }
            (_, Some(_)) => return Err(Error::Invalid("only an administrator has a rank")),
            (level, None) => Change::grant_device(keys, level, history, via),
        };
        self.sign_roster(space, vec![change]).await
    }

    /// Grants a device `administer` at `rank`, 0 to 255, a larger rank
    /// outranking a smaller one (roster.md, 2.3 Changes, "Ranks"): at most
    /// this device's own rank. Otherwise as [`Engine::grant_device`].
    ///
    /// # Errors
    ///
    /// `HigherRank` for a rank above this device's own; as
    /// [`sign_roster`](Self::sign_roster).
    pub async fn grant_administrator(
        &self,
        space: EventId,
        keys: PublicKeys,
        rank: u8,
        history: frasil_space::HistoryMode,
        via: frasil_space::Via,
    ) -> Result<EventId> {
        let change = Change::grant_administrator(keys, rank, history, via);
        self.sign_roster(space, vec![change]).await
    }

    /// Grants a device as the space's recovery member: `administer` at the
    /// top rank, marked `frasil.dormant` (roster.md, 3.15.7, "Dormant
    /// administrators"). Only a device at the top rank grants one.
    ///
    /// # Errors
    ///
    /// `HigherRank` unless this device holds the top rank; as
    /// [`Engine::grant_administrator`].
    pub async fn grant_recovery_member(
        &self,
        space: EventId,
        keys: PublicKeys,
        history: frasil_space::HistoryMode,
        via: frasil_space::Via,
    ) -> Result<EventId> {
        let mut change =
            Change::grant_administrator(keys, frasil_space::change::MAX_RANK, history, via);
        change.capabilities = Some(vec![frasil_space::Capability {
            name: frasil_space::checkpoint::DORMANT.to_owned(),
            mode: frasil_space::CapabilityMode::Extends,
        }]);
        self.sign_roster(space, vec![change]).await
    }

    /// Notes that the always-on peer `by` holds `ids` of a space: events it
    /// sent, listed as its heads or acknowledged. A peer is counted as
    /// reached from its first such note until [`Self::peer_gone`].
    #[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
    pub(crate) fn peer_holds(&self, space: EventId, by: [u8; 32], ids: &[EventId]) {
        let mut holdings = self
            .shared
            .peer_holdings
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        holdings
            .entry(space)
            .or_default()
            .entry(by)
            .or_default()
            .extend(ids.iter().copied());
    }

    /// The device IDs of the pseudonyms this device holds in a space.
    pub(crate) async fn pseudonym_ids(&self, space: &EventId) -> Vec<DeviceId> {
        self.lock().await.pseudonym_ids(space)
    }

    /// Notes that a peer answered `erased` for a space.
    #[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
    pub(crate) fn note_erased_at_peer(&self, space: EventId) {
        self.shared
            .erased_at_peer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(space);
    }

    /// Whether a peer answered `erased` for a space.
    pub(crate) fn erased_at_peer(&self, space: &EventId) -> bool {
        self.shared
            .erased_at_peer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(space)
    }

    /// Notes that the always-on peer `by` is no longer reached.
    #[cfg(any(feature = "server", feature = "iroh", feature = "server-socket"))]
    pub(crate) fn peer_gone(&self, by: [u8; 32]) {
        let mut holdings = self
            .shared
            .peer_holdings
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for peers in holdings.values_mut() {
            peers.remove(&by);
        }
    }

    /// What each always-on peer this device reaches in a space is known to
    /// hold: the events it sent, listed or acknowledged.
    fn peer_holdings_of(&self, state: &State, space: &EventId) -> Vec<BTreeSet<EventId>> {
        let holdings = self
            .shared
            .peer_holdings
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(peers) = holdings.get(space) else {
            return Vec::new();
        };
        peers
            .iter()
            .map(|(by, held)| {
                let mut held = held.clone();
                if let Some(acknowledged) = state
                    .outboxes
                    .get(space)
                    .and_then(|outbox| outbox.acknowledged(&Acknowledger::Peer(*by)))
                {
                    held.extend(acknowledged.iter().copied());
                }
                held
            })
            .collect()
    }

    /// Makes this device sign roster events without checking ranks first,
    /// as a client that does not check them would, so that a test can see
    /// what other replicas and peers make of the events (`HigherRank`,
    /// `RankInPlace`). Never for an application.
    #[doc(hidden)]
    pub fn sign_without_rank_checks(&self, on: bool) {
        self.shared
            .unchecked_ranks
            .store(on, std::sync::atomic::Ordering::Relaxed);
    }

    /// This device's rank in the space, while it administers there.
    pub async fn my_rank(&self, space: &EventId) -> Option<u8> {
        let me = MemberRef::device(self.device_id());
        self.read(space, |replica| {
            replica.roster().state(&me).and_then(|state| state.rank)
        })
        .await
        .ok()
        .flatten()
    }

    /// Removes a member (roster.md, "Changes"), with the rotation keys.md
    /// requires: the removed member receives nothing sealed after it.
    ///
    /// # Errors
    ///
    /// As [`sign_roster`](Self::sign_roster).
    pub async fn remove(&self, space: EventId, member: MemberRef) -> Result<EventId> {
        self.sign_roster(space, vec![Change::remove(member)]).await
    }

    /// Heals (keys.md, "Healing"): a key event that rotates, delivering the
    /// new state to every device of the merged roster and linking back to
    /// the state it heals.
    ///
    /// # Errors
    ///
    /// [`Error::NotAllowed`] unless this device writes in the space;
    /// [`Error::SyncBeforeWriting`]; the store's.
    pub async fn heal(&self, space: EventId) -> Result<EventId> {
        let mut state = self.lock().await;
        Self::check_may_sign(&state, &space)?;
        let replica = state.replicas.get(&space).ok_or(Error::UnknownSpace)?;
        if replica.level_of(&self.device_id()) < Some(Level::Write) {
            return Err(Error::NotAllowed("key events need write"));
        }
        // The heal renews the principals of granted spaces that owe a
        // response, where this device can notice them.
        let propagates = replica.propagates(&self.device_id());
        let owed: Vec<crate::maintenance::Owed> = self
            .owed(&state, &space)
            .into_iter()
            .filter(|o| propagates && (o.list || self.notice_of(&state, &o.granted).is_ok()))
            .collect();
        let breaks = owed.iter().any(|o| o.breaks);
        let id = self.rotate(&mut state, space, &owed, breaks).await?;
        drop(state);
        self.after_rotation(space, &owed).await?;
        Ok(id)
    }

    /// Fresh random bytes from the platform.
    ///
    /// # Errors
    ///
    /// [`Error::NoRandomness`].
    #[cfg_attr(not(feature = "adapter-records"), allow(dead_code))]
    pub(crate) fn nonce<const N: usize>(&self) -> Result<[u8; N]> {
        self.shared.platform.nonce::<N>()
    }

    /// The wall clock, in seconds since 1970-01-01T00:00:00Z, when known.
    #[cfg_attr(not(feature = "adapter-records"), allow(dead_code))]
    pub(crate) fn wall_clock(&self) -> Option<u64> {
        self.shared.platform.clock.wall()
    }

    /// A new document stream's opening: its type and a fresh salt
    /// (units.md, "Streams"). The stream exists from its first unit.
    ///
    /// # Errors
    ///
    /// [`Error::NoRandomness`].
    pub fn new_stream(&self, adapter_type: &str) -> Result<Opening> {
        Ok(Opening::with_salt(
            adapter_type,
            self.shared.platform.nonce::<16>()?,
        ))
    }

    /// Writes a unit (units.md, "What a writer does"): sealed under the
    /// current state of this device's view, citing every maximal space
    /// event among its parents, with `stream_prev` set to its previous unit
    /// in the stream. `content` comes from `content(seq)`, given the unit's
    /// `seq`, since an adapter may bind it (adapter-loro.md's
    /// incarnations).
    ///
    /// # Errors
    ///
    /// [`Error::NotAllowed`] unless this device writes in the space;
    /// [`Error::SyncBeforeWriting`]; the adapter's refusal; the store's.
    pub async fn write_unit(
        &self,
        space: EventId,
        stream: &Opening,
        content: impl FnOnce(&Replica, u64) -> Result<Vec<u8>>,
    ) -> Result<EventId> {
        self.write_in(
            space,
            stream.stream(),
            Some(stream.clone()),
            &stream.type_.clone(),
            content,
        )
        .await
    }

    /// Writes a unit of the system stream, of one of Frasil's own types.
    ///
    /// # Errors
    ///
    /// As [`write_unit`](Self::write_unit).
    pub async fn write_system(
        &self,
        space: EventId,
        adapter_type: &str,
        content: Vec<u8>,
    ) -> Result<EventId> {
        let system = self
            .read(&space, Replica::system_stream)
            .await?
            .ok_or(Error::NotAllowed("the genesis is not opened"))?;
        self.write_in(space, system, None, adapter_type, |_, _| Ok(content))
            .await
    }

    async fn write_in(
        &self,
        space: EventId,
        stream: StreamId,
        opening: Option<Opening>,
        adapter_type: &str,
        content: impl FnOnce(&Replica, u64) -> Result<Vec<u8>>,
    ) -> Result<EventId> {
        let mut state = self.lock_to_write().await;
        self.write_parts(
            &mut state,
            space,
            stream,
            opening,
            adapter_type,
            |replica, seq, _| {
                Ok(UnitParts {
                    content: content(replica, seq)?,
                    ..UnitParts::default()
                })
            },
        )
        .await
    }

    /// Writes a unit of these parts (units.md, "What a writer does"): sealed
    /// under the current state, citing the replica's heads, after this
    /// writer's previous unit in the stream. `parts` is given the replica,
    /// the unit's `seq` and its parents.
    pub(crate) async fn write_parts(
        &self,
        state: &mut State,
        space: EventId,
        stream: StreamId,
        opening: Option<Opening>,
        adapter_type: &str,
        parts: impl FnOnce(&Replica, u64, &[EventId]) -> Result<UnitParts>,
    ) -> Result<EventId> {
        // A unit after a waiting checkpoint may be this device's vote: its
        // own removals beside it go first (roster.md, 3.15.7, "Work
        // concurrent with a checkpoint").
        self.resign_beside_locked(state, space).await?;
        self.publish_own_lists(state, space).await?;
        // An agent's adds go first (ext-recovery-agent.md, "Relay and
        // veto").
        #[cfg(feature = "ext-recovery-agent")]
        self.relay_owed(state, space).await?;
        self.write_parts_now(state, space, stream, opening, adapter_type, parts)
            .await
    }

    /// Publishes the author's missing list copies before writing through a person.
    pub(crate) async fn publish_own_lists(&self, state: &mut State, space: EventId) -> Result<()> {
        let replica = state.replicas.get(&space).ok_or(Error::UnknownSpace)?;
        let system = replica
            .system_stream()
            .ok_or(Error::NotAllowed("the genesis is not opened"))?;
        let mut lists: Vec<_> = replica
            .roster()
            .members_in()
            .filter(|(member, grant)| {
                member.kind == MemberType::Person && grant.level >= Level::Write
            })
            .filter_map(|(member, _)| state.lists.get(&member.id))
            .filter(|list| list.held().writers().contains(&self.device_id().0))
            .collect();
        if lists.is_empty() {
            return Ok(());
        }
        let (_, prev) = Self::next(state, &space, &self.device_id());
        let held = replica.lists_at_base(&replica.parents(prev));
        // A current person path admits the first copy before a former
        // person's revocation is forwarded through that path.
        lists.sort_by_cached_key(|list| list.merge().active(&self.device_id()).is_none());
        let missing: Vec<Vec<u8>> = lists
            .into_iter()
            .flat_map(|list| {
                let adds = list
                    .merge()
                    .member(&self.device_id())
                    .map(|member| member.adds.clone())
                    .unwrap_or_default();
                let holding = list.held();
                if adds.iter().any(|add| {
                    held.iter()
                        .any(|copy| add == copy || holding.precedes(*add, *copy))
                }) {
                    return Vec::new();
                }
                let mut events = list.signed_events();
                // The author's add must fit in the first copy even when
                // the list spans several units.
                events.sort_by_cached_key(|signed| {
                    frasil_events::decode(signed).map_or(2, |event| {
                        if event.is_genesis() {
                            0
                        } else if adds.contains(&event.id()) {
                            1
                        } else {
                            2
                        }
                    })
                });
                events
            })
            .filter(|signed| {
                frasil_events::decode(signed).is_ok_and(|event| !held.contains(&event.id()))
            })
            .collect();
        for chunk in missing.chunks(frasil_units::limits::MAX_LIST_EVENTS) {
            let content = frasil_units::own::list_copy_content(chunk);
            Box::pin(self.write_parts_now(
                state,
                space,
                system,
                None,
                frasil_units::types::LIST,
                |_, _, _| {
                    Ok(UnitParts {
                        content,
                        ..UnitParts::default()
                    })
                },
            ))
            .await?;
        }
        Ok(())
    }

    /// Publishes this device's own list copy before a rotation or a
    /// collapse it signs in `space` (keys.md, 3.10 Cascades, "Before the
    /// cascade"). Without a hold, this is
    /// [`publish_own_lists`](Self::publish_own_lists). While the space
    /// waits for that event, it is the one event the device may sign
    /// there, and it has a path through a person only with an `add` of the
    /// device at its place (roster.md, 3.11 Checks across logs, "A list at
    /// an event's place"). When the one list, of persons the space grants
    /// at `write`, that lacks a copy of the device's `add` there holds the
    /// device active and whole, one `frasil:list` copy passes the hold:
    /// that `add` and the list events in its past, no other, when they fit
    /// in one copy. `check`
    /// runs first, so that a rotation that would fail leaves no copy
    /// behind. The list's later events follow the rotation. In every other
    /// case nothing passes: the copies are asked for as
    /// [`publish_own_lists`](Self::publish_own_lists) asks for them, and
    /// refused while a copy is missing.
    pub(crate) async fn publish_own_list_before_rotation(
        &self,
        state: &mut State,
        space: EventId,
        check: impl FnOnce(&Self, &State) -> Result<()>,
    ) -> Result<()> {
        if !self.cascade_waits(state, &space) {
            return self.publish_own_lists(state, space).await;
        }
        let Some(events) = self.own_add_copy(state, &space)? else {
            return self.publish_own_lists(state, space).await;
        };
        check(self, state)?;
        let replica = state.replicas.get(&space).ok_or(Error::UnknownSpace)?;
        let system = replica
            .system_stream()
            .ok_or(Error::NotAllowed("the genesis is not opened"))?;
        let content = frasil_units::own::list_copy_content(&events);
        Box::pin(self.write_chain_in(
            state,
            space,
            system,
            None,
            frasil_units::types::LIST,
            Hold::PassesOwnAddCopy,
            |_, _, _, _| {
                Ok(vec![UnitParts {
                    content,
                    ..UnitParts::default()
                }])
            },
        ))
        .await?;
        Ok(())
    }

    /// The signed list events of the one copy that may pass a hold before
    /// this device's rotation in `space`
    /// ([`publish_own_list_before_rotation`](Self::publish_own_list_before_rotation)):
    /// its `add` and the list events in that `add`'s past, in the list's
    /// order. `None` when it needs no copy, or when one copy cannot place
    /// its `add`: another list of a person the space grants at `write`
    /// that holds the device lacks a copy of its `add` too, the list does
    /// not hold the device active, the device holds it only from a list
    /// checkpoint on, or the events do not fit in one copy.
    fn own_add_copy(&self, state: &State, space: &EventId) -> Result<Option<Vec<Vec<u8>>>> {
        let replica = state.replicas.get(space).ok_or(Error::UnknownSpace)?;
        let me = self.device_id();
        let (_, prev) = Self::next(state, space, &me);
        let held = replica.lists_at_base(&replica.parents(prev));
        let lacking: Vec<_> = replica
            .roster()
            .members_in()
            .filter(|(member, grant)| {
                member.kind == MemberType::Person && grant.level >= Level::Write
            })
            .filter_map(|(member, _)| state.lists.get(&member.id))
            .filter(|list| list.held().writers().contains(&me.0))
            .filter(|list| {
                let holding = list.held();
                !list.merge().member(&me).is_some_and(|member| {
                    member.adds.iter().any(|add| {
                        held.iter()
                            .any(|copy| add == copy || holding.precedes(*add, *copy))
                    })
                })
            })
            .collect();
        let [list] = lacking.as_slice() else {
            return Ok(None);
        };
        let merged = list.merge();
        let (Some(whole), Some(&add)) = (
            list.whole(),
            merged.active(&me).and_then(|member| member.adds.first()),
        ) else {
            return Ok(None);
        };
        let events: Vec<Vec<u8>> = whole
            .signed_events()
            .into_iter()
            .filter(|signed| {
                frasil_events::decode(signed)
                    .is_ok_and(|event| event.id() == add || whole.log().precedes(event.id(), add))
            })
            .collect();
        Ok(
            (!events.is_empty() && events.len() <= frasil_units::limits::MAX_LIST_EVENTS)
                .then_some(events),
        )
    }

    /// [`write_parts`](Self::write_parts), with nothing written before.
    pub(crate) async fn write_parts_now(
        &self,
        state: &mut State,
        space: EventId,
        stream: StreamId,
        opening: Option<Opening>,
        adapter_type: &str,
        parts: impl FnOnce(&Replica, u64, &[EventId]) -> Result<UnitParts>,
    ) -> Result<EventId> {
        let units = self
            .write_chain_now(
                state,
                space,
                stream,
                opening,
                adapter_type,
                |replica, seq, parents, _| Ok(vec![parts(replica, seq, parents)?]),
            )
            .await?;
        units
            .last()
            .copied()
            .ok_or(Error::NotAllowed("no unit to write"))
    }

    /// [`write_chain_now`](Self::write_chain_now), after what
    /// [`write_parts`](Self::write_parts) writes before its unit.
    #[cfg(feature = "adapter-loro")]
    pub(crate) async fn write_chain(
        &self,
        state: &mut State,
        space: EventId,
        stream: StreamId,
        opening: Option<Opening>,
        adapter_type: &str,
        parts: impl FnOnce(
            &Replica,
            u64,
            &[EventId],
            &dyn Fn(&[u8]) -> Result<usize>,
        ) -> Result<Vec<UnitParts>>,
    ) -> Result<Vec<EventId>> {
        self.resign_beside_locked(state, space).await?;
        self.publish_own_lists(state, space).await?;
        #[cfg(feature = "ext-recovery-agent")]
        self.relay_owed(state, space).await?;
        self.write_chain_now(state, space, stream, opening, adapter_type, parts)
            .await
    }

    /// Writes a change as one or more units of these parts, as
    /// [`write_parts_now`](Self::write_parts_now) writes one, and returns
    /// their IDs in order. `parts` is given the replica, the first unit's
    /// `seq`, its parents, and a measure: how many bytes a signed unit with
    /// a given content would be in the first unit's place. Each unit is the
    /// next of this device's chain and of its units in the stream after the
    /// one before it, sealed under the same state, and all of them, with
    /// the records of each, go in one commit: a failure leaves none written.
    /// A unit over the limit on a signed unit (units.md, "Limits") is one:
    /// the commit decodes each unit first, and refuses it with `TooLarge`.
    async fn write_chain_now(
        &self,
        state: &mut State,
        space: EventId,
        stream: StreamId,
        opening: Option<Opening>,
        adapter_type: &str,
        parts: impl FnOnce(
            &Replica,
            u64,
            &[EventId],
            &dyn Fn(&[u8]) -> Result<usize>,
        ) -> Result<Vec<UnitParts>>,
    ) -> Result<Vec<EventId>> {
        self.write_chain_in(
            state,
            space,
            stream,
            opening,
            adapter_type,
            Hold::Refuses,
            parts,
        )
        .await
    }

    /// [`write_chain_now`](Self::write_chain_now), with what a hold before
    /// a rotation lets through ([`Hold`]).
    #[allow(clippy::too_many_arguments)]
    async fn write_chain_in(
        &self,
        state: &mut State,
        space: EventId,
        stream: StreamId,
        opening: Option<Opening>,
        adapter_type: &str,
        hold: Hold,
        parts: impl FnOnce(
            &Replica,
            u64,
            &[EventId],
            &dyn Fn(&[u8]) -> Result<usize>,
        ) -> Result<Vec<UnitParts>>,
    ) -> Result<Vec<EventId>> {
        Self::check_may_write_units(state, &space)?;
        self.seal_check(state, &space).await?;
        let replica = state.replicas.get(&space).ok_or(Error::UnknownSpace)?;
        if replica.level_of(&self.device_id()) < Some(Level::Write) && !signs_unchecked() {
            return Err(Error::NotAllowed("units need write"));
        }
        // Peers refuse a released stream's new units (peers.md, 3.18
        // Release and restore).
        if crate::release::released(replica, &stream) {
            return Err(Error::Released);
        }
        // A document whose earlier state came in a space snapshot the
        // device no longer finds takes no edit: it would rest on nothing.
        #[cfg(feature = "adapter-loro")]
        if crate::documents::lacks_its_past(replica, &stream) {
            return Err(Error::Class("Missing"));
        }
        // A partial replica holds every stream it writes in.
        #[cfg(feature = "partial-replicas")]
        if replica
            .held_streams()
            .is_some_and(|held| !held.contains(&stream))
            && replica.system_stream() != Some(stream)
        {
            let replica = state.replicas.get_mut(&space).ok_or(Error::UnknownSpace)?;
            let placed = replica.hold_stream(stream);
            if !placed.is_empty() {
                let reading = self.read_timeline(state).await?;
                self.settle(state, space, placed, reading).await?;
            }
        }
        if self.cascade_waits(state, &space) {
            // The rotation owed is a key change, which waits while the
            // view is not current: so does the unit (roster.md, 3.18
            // Handing out keys while an event waits, "What it still
            // signs").
            if Self::check_view_current(state, &space).is_err() {
                return Err(Error::SyncBeforeWriting);
            }
            if hold == Hold::Refuses {
                return Err(Error::RotationDue);
            }
        }
        let (key_reference, key) = self.sealing(state, &space)?;
        let replica = state.replicas.get(&space).ok_or(Error::UnknownSpace)?;
        let (seq, prev) = Self::next(state, &space, &self.device_id());
        let parents = replica.parents(prev);
        let cuts = replica.cuts_for(&parents)?;
        // Its statements just before it, in the same commit, when due
        // (crypto.md, 2.7, "When it is written"; units.md, 3.11 "Feature
        // statements").
        let (statement, seq, prev, parents) = self
            .statements(
                state,
                &space,
                adapter_type,
                &key_reference,
                &key,
                seq,
                prev,
                parents,
                &cuts,
            )
            .await?;
        let replica = state.replicas.get(&space).ok_or(Error::UnknownSpace)?;
        let stream_prev = match statement.last() {
            Some(id) if replica.system_stream() == Some(stream) => Some(id),
            _ => replica.last_unit_in(&stream, &self.device_id()),
        };
        let refs = Self::unit_refs(state, &space, &self.device_id());
        // One unit of these parts, at this place in the chain.
        let sign = |parts: UnitParts,
                    seq: u64,
                    prev: Option<EventId>,
                    parents: Vec<EventId>,
                    stream_prev: Option<EventId>|
         -> Result<Vec<u8>> {
            let mut inner = frasil_units::Inner::new(adapter_type, parts.content);
            inner.excluded = parts.excluded;
            inner.refs = refs.clone();
            #[cfg(feature = "ext-restricted-spaces")]
            {
                inner.copied_from = parts.copied_from;
            }
            if let Some(opening) = &opening {
                inner = inner.with_opening(opening.clone());
            }
            let mut objects = parts.objects;
            objects.sort_unstable();
            objects.dedup();
            let draft = Draft {
                log: space,
                seq,
                prev,
                parents,
                scheme: Scheme::Ed25519,
                stream,
                key_reference: key_reference.clone(),
                stream_prev,
                objects,
                compacts: parts.compacts,
                supersedes: parts.supersedes,
            };
            Ok(draft
                .write_with_cuts(
                    &self.shared.keys.signer,
                    &key,
                    &inner.encode(),
                    &self.shared.platform.nonce::<24>()?,
                    &cuts,
                )
                .signed)
        };
        // The last unit measured, kept: an edit that fits one unit is
        // measured with its own content, and that signed unit is the one
        // written, so it is signed once.
        let measured: std::sync::Mutex<Option<(Vec<u8>, Vec<u8>)>> = std::sync::Mutex::new(None);
        let measure = |content: &[u8]| -> Result<usize> {
            let parts = UnitParts {
                content: content.to_vec(),
                ..UnitParts::default()
            };
            let unit = sign(parts, seq, prev, parents.clone(), stream_prev)?;
            let len = unit.len();
            if let Ok(mut kept) = measured.lock() {
                *kept = Some((content.to_vec(), unit));
            }
            Ok(len)
        };
        let all = parts(replica, seq, &parents, &measure)?;
        let measured = measured.into_inner().ok().flatten();
        let mut signed: Vec<Vec<u8>> = Vec::with_capacity(all.len());
        // The IDs of the units before the last, which the commit returns.
        let mut ids: Vec<EventId> = Vec::with_capacity(all.len());
        let mut records = Vec::new();
        let mut stored = Vec::new();
        let (mut seq, mut prev, mut parents, mut stream_prev) = (seq, prev, parents, stream_prev);
        for mut parts in all {
            if let Some(before) = signed.last() {
                // The next of the chain: after the unit before it, which is
                // not placed yet.
                let before = frasil_events::decode(before).map_err(Error::class)?.id();
                ids.push(before);
                (seq, prev, parents) = after_statement(replica, Some(before), seq, prev, parents);
                stream_prev = Some(before);
            }
            records.append(&mut parts.records);
            stored.append(&mut parts.stored);
            let unit = match &measured {
                Some((content, unit)) if signed.is_empty() && measured_alike(&parts, content) => {
                    unit.clone()
                }
                _ => sign(parts, seq, prev, parents.clone(), stream_prev)?,
            };
            signed.push(unit);
        }
        let last = self
            .commit_units(state, space, statement, &signed, records, stored)
            .await?;
        ids.push(last);
        Ok(ids)
    }

    /// This device's statements that go just before its next unit in
    /// `space`, of type `adapter_type`, in the same commit, each when due:
    /// its key-set statement (crypto.md, 2.7, "When it is written"), then
    /// its feature statement (units.md, 3.11 "Feature statements"), each
    /// the next of its chain after the one before. Neither goes before a
    /// list copy, whose device-list events may be what makes this device a
    /// member, nor a feature statement before a unit that is one. Returns
    /// them, and the `seq`, `prev` and parents the unit then takes.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn statements(
        &self,
        state: &mut State,
        space: &EventId,
        adapter_type: &str,
        key_reference: &[u8],
        key: &frasil_keys::derive::Secret,
        seq: u64,
        prev: Option<EventId>,
        parents: Vec<EventId>,
        cuts: &[EventId],
    ) -> Result<(Statements, u64, Option<EventId>, Vec<EventId>)> {
        if adapter_type == frasil_units::types::LIST {
            return Ok((Statements::default(), seq, prev, parents));
        }
        let key_set = self
            .key_set_unit(state, space, key_reference, key, seq, prev, &parents, cuts)
            .await?;
        let replica = state.replicas.get(space).ok_or(Error::UnknownSpace)?;
        let (seq, prev, parents) = after_statement(
            replica,
            key_set.as_ref().map(|unit| unit.id),
            seq,
            prev,
            parents,
        );
        let features = if adapter_type == frasil_units::types::FEATURES {
            None
        } else {
            let stream_prev = match &key_set {
                Some(unit) => Some(unit.id),
                None => replica
                    .system_stream()
                    .and_then(|system| replica.last_unit_in(&system, &self.device_id())),
            };
            self.features_unit(
                state,
                space,
                key_reference,
                key,
                seq,
                prev,
                &parents,
                cuts,
                stream_prev,
            )?
        };
        let (seq, prev, parents) = after_statement(
            replica,
            features.as_ref().map(|unit| unit.id),
            seq,
            prev,
            parents,
        );
        Ok((Statements { key_set, features }, seq, prev, parents))
    }

    /// Commits an own unit, and the units that carry this device's
    /// statements just before it when due, with their records: those of
    /// the key-set statement, and its `key_set_written` record, go in the
    /// same commit (crypto.md, 2.7, "When it is written", "How often").
    pub(crate) async fn commit_unit(
        &self,
        state: &mut State,
        space: EventId,
        statement: Statements,
        signed: &[u8],
        records: Vec<(Table, Vec<u8>, Option<TableValue>)>,
        stored: Vec<crate::snapshots::ObjectPart>,
    ) -> Result<EventId> {
        self.commit_units(state, space, statement, &[signed], records, stored)
            .await
    }

    /// [`commit_unit`](Self::commit_unit) for own units that go in one
    /// commit, each the next of this device's chain after the one before;
    /// the last one's ID is returned.
    pub(crate) async fn commit_units(
        &self,
        state: &mut State,
        space: EventId,
        statement: Statements,
        signed: &[impl AsRef<[u8]>],
        mut records: Vec<(Table, Vec<u8>, Option<TableValue>)>,
        stored: Vec<crate::snapshots::ObjectPart>,
    ) -> Result<EventId> {
        let Statements {
            mut key_set,
            features,
        } = statement;
        if let Some(statement) = &mut key_set {
            records.push((
                Table::KeySetWritten,
                Vec::new(),
                Some(TableValue::KeySetWritten(statement.statement_seq())),
            ));
            records.append(&mut statement.records);
        }
        let mut events: Vec<&[u8]> = Vec::with_capacity(signed.len() + 2);
        if let Some(statement) = &key_set {
            events.push(&statement.signed);
        }
        if let Some(statement) = &features {
            events.push(&statement.signed);
        }
        events.extend(signed.iter().map(AsRef::as_ref));
        let id = self
            .commit_own_events(state, space, &events, None, records, stored)
            .await?;
        if let Some(statement) = &key_set {
            self.key_set_written(state, &space, statement).await?;
        }
        Ok(id)
    }

    /// The device's own events of a space in canonical order: for tests
    /// and for re-sending.
    pub async fn events(&self, space: &EventId) -> Vec<Vec<u8>> {
        let state = self.lock().await;
        let Some(log) = state.replicas.get(space).and_then(Replica::log) else {
            return Vec::new();
        };
        log.canonical()
            .into_iter()
            .filter_map(|id| log.event(id).map(Event::signed))
            .collect()
    }
}

/// Whether a replica takes `event`, handed over for `space`: an event of
/// that log it does not hold. An event of another kind than the base stub
/// that names it shows the stub false, and is taken (units.md, 3.9 "A
/// base"). So does a unit the replica asks for behind a stub of its base,
/// which it compares with the stub (units.md, 3.9 "A base", "Named
/// elsewhere").
fn takes_event(replica: &Replica, event: &Event, space: EventId) -> bool {
    (!replica.holds(event.id())
        || event.kind() != kind::UNIT && replica.base_stub_belied(event.id())
        || event.kind() == kind::UNIT && replica.asks_for(&event.id()))
        && event.log_id() == space
}

/// What a unit written while its space waits for a cascaded rotation does
/// (keys.md, 3.10 Cascades, "Before the cascade").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hold {
    /// It is refused, as every unit is.
    Refuses,
    /// It passes: the one copy of the author's own `add` that the rotation
    /// it is about to sign needs
    /// ([`Engine::publish_own_list_before_rotation`]).
    PassesOwnAddCopy,
}

/// Whether `event`, handed over for `space` and not taken
/// ([`takes_event`]), is a unit that a stub of the replica's base stands
/// for and that the replica does not hold in full: it is checked against
/// the stub as it arrives, whether or not the replica asked for it, and
/// not placed (units.md, 3.9 "A base", "Where it stops", "Provisional").
fn checks_against_base(replica: &Replica, event: &Event, space: EventId) -> bool {
    event.kind() == kind::UNIT && event.log_id() == space && replica.stub_unheld(&event.id())
}

/// Whether a replica takes `event` from a granted copy: as
/// [`takes_event`] says, or, for an event whose copy in the log failed its
/// ML-DSA-65 half, this other signed copy, which the log keeps in its place
/// (events.md, 2.5 and 3.3).
fn takes_copied(replica: &Replica, event: &Event, space: EventId) -> bool {
    takes_event(replica, event, space)
        || event.log_id() == space
            && replica.log().is_some_and(|log| {
                log.signature_state(event.id()) == Some(frasil_events::SignatureState::BadSignature)
                    && log
                        .event(event.id())
                        .is_some_and(|held| held.signature() != event.signature())
            })
}

/// Whether `event`, handed over for `space`, is another signed copy of an
/// event the replica holds whose ML-DSA-65 half has not verified: one that
/// failed, or that waits for its author's keys (events.md, 3.3 The
/// ML-DSA-65 half).
fn held_unverified(replica: &Replica, event: &Event, space: EventId) -> bool {
    event.log_id() == space
        && replica.log().is_some_and(|log| {
            log.signature_state(event.id())
                .is_some_and(|held| held != frasil_events::SignatureState::Verified)
                && log
                    .event(event.id())
                    .is_some_and(|held| held.signature() != event.signature())
        })
}

/// The events of a copy that the replica holds in another signed copy
/// whose ML-DSA-65 half is not checked yet (events.md, 3.3 The ML-DSA-65
/// half): once the author's keys are held, the held copy gives way to
/// this one if its half fails.
fn held_unchecked(replica: Option<&Replica>, events: &[Event]) -> Vec<Event> {
    let Some(log) = replica.and_then(Replica::log) else {
        return Vec::new();
    };
    events
        .iter()
        .filter(|event| {
            log.signature_state(event.id()) == Some(frasil_events::SignatureState::NoHybridKey)
                && log
                    .event(event.id())
                    .is_some_and(|held| held.signature() != event.signature())
        })
        .cloned()
        .collect()
}

/// The body keys of a copy that are those of its events: each matches the
/// commitment of a space event among `events` (keys.md, 2.6).
fn carried_body_keys(events: &[Event], keys: &[(EventId, [u8; 32])]) -> Vec<(EventId, [u8; 32])> {
    keys.iter()
        .filter(|(id, key)| {
            events.iter().any(|event| {
                event.id() == *id
                    && crate::replica::visible(event).is_some_and(|part| {
                        frasil_keys::derive::body_commitment(key) == part.commitment
                    })
            })
        })
        .copied()
        .collect()
}

/// A replica's states for the member handshake, newest first: the current
/// state, each of its rotations alone, then every other rotation held by
/// descending height.
#[cfg_attr(not(feature = "iroh"), allow(dead_code))]
fn member_states(replica: &Replica, limit: usize) -> Vec<((EventId, RotationSet), Secret)> {
    let space = replica.space();
    let mut out: Vec<((EventId, RotationSet), Secret)> = Vec::new();
    let push = |set: RotationSet, out: &mut Vec<((EventId, RotationSet), Secret)>| {
        if out.len() < limit
            && !out.iter().any(|((_, held), _)| *held == set)
            && let Some((key, _)) = replica.state_key(&set)
        {
            out.push(((space, set), key));
        }
    };
    if let Some(current) = replica.current().cloned() {
        push(current.clone(), &mut out);
        if current.len() > 1 {
            for id in current.ids() {
                push(RotationSet::single(*id), &mut out);
            }
        }
    }
    if let Some(log) = replica.log() {
        let mut rotations: Vec<(u64, EventId)> = log
            .canonical()
            .into_iter()
            .filter(|id| replica.secrets_held(id))
            .map(|id| (log.height(id).unwrap_or(0), id))
            .collect();
        rotations.sort_unstable_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
        for (_, id) in rotations {
            push(RotationSet::single(id), &mut out);
        }
    }
    out
}

/// Whether an event is a skeleton root (peers.md, "The skeleton").
#[cfg_attr(not(any(feature = "server", feature = "iroh")), allow(dead_code))]
pub(crate) fn is_root(log: &frasil_events::Log, id: EventId) -> bool {
    log.event(id).is_some_and(|event| {
        event.kind() == kind::STORAGE
            && matches!(
                StorageBody::read(event.unverified_body()),
                Ok(StorageBody::Root { .. })
            )
    })
}

/// A `pseudonym` record's item: the slot reference `[c, index, maker]`.
fn slot_item(slot: SlotId) -> Vec<u8> {
    slot.to_value().encode()
}

/// Reads a `pseudonym` record's item.
fn read_slot(item: &[u8]) -> Option<SlotId> {
    SlotId::read(&frasil_base::cbor::decode(item).ok()?).ok()
}

/// For a device a space reaches through a granted space in this device's
/// view, the event whose notice admitted the principal in force it reaches
/// the space through (keys.md, 3.4 Notices and space principals): the
/// event a snapshot for it is made at (admission.md, 3.11 The newcomer's
/// snapshot). `None` for a device the space does not reach that way, and
/// for one that holds the grant seed of no principal in force: this
/// device's view lacks the space's response to that device's admission, so
/// it holds no state of the space that the device can open. Of several
/// such principals, the one whose event comes first in canonical order.
fn reached_through_space(state: &State, replica: &Replica, device: &DeviceId) -> Option<EventId> {
    replica.level_of(device)?;
    let admitting: BTreeSet<EventId> = replica
        .principals()
        .iter()
        .filter_map(|(granted, rotation, ..)| {
            let through = state.replicas.get(granted).is_some_and(|other| {
                other.level_of(device).is_some()
                    && other.propagates(device)
                    && other
                        .facts()
                        .is_some_and(|facts| facts.grant_holders(*rotation).contains(&device.0))
            });
            through
                .then(|| replica.admitting_notice(*granted, *rotation))
                .flatten()
        })
        .collect();
    if admitting.len() < 2 {
        return admitting.into_iter().next();
    }
    replica
        .log()?
        .canonical()
        .into_iter()
        .find(|id| admitting.contains(id))
}

/// A `SnapshotWant` for a space (admission.md, 3.11 The newcomer's
/// snapshot). It names the system stream, or, while the replica cannot open
/// the genesis, 16 bytes of the space ID: a member answers with a whole
/// snapshot, every stream.
fn snapshot_want(replica: &Replica, space: EventId) -> SyncMessage {
    let named = replica.system_stream().unwrap_or_else(|| {
        let mut stream = [0; 16];
        stream.copy_from_slice(&space.0[..16]);
        stream
    });
    SyncMessage {
        space,
        message: frasil_units::messages::Message::SnapshotWant {
            streams: vec![named],
        },
    }
}

/// Whether the other side of a session holds every event the replica
/// holds, as the heads its last `Heads` named and those it last
/// acknowledged show. The log is walked once for each change of those
/// heads or of the replica's, and not at all when they name every head
/// of the replica.
fn holds_all_we_hold(
    replica: &Replica,
    session: &mut SyncSession,
    acknowledged: Option<&[EventId]>,
) -> bool {
    let Some(log) = replica.log() else {
        return false;
    };
    let mut known: Vec<EventId> = session.their_heads().unwrap_or_default().to_vec();
    known.extend(acknowledged.unwrap_or_default());
    let heads: Vec<EventId> = log.heads().to_vec();
    if heads.iter().all(|head| known.contains(head)) {
        return true;
    }
    if let Some(held) = session.holds_all_found(&known, &heads) {
        return held;
    }
    let past = crate::outbox::past_of(log, &known);
    let held = heads.iter().all(|head| past.contains(head));
    session.found_holds_all(known, heads, held);
    held
}

/// A `SnapshotWant` naming the documents behind their base whose fresh
/// history-free state a replica asks a member for (units.md, 3.8
/// Rebuilds, "A document behind its base"), the first 4,096.
fn fresh_states_want(space: EventId, mut streams: Vec<StreamId>) -> SyncMessage {
    streams.sort_unstable();
    streams.truncate(frasil_units::limits::MAX_MESSAGE_ITEMS);
    SyncMessage {
        space,
        message: frasil_units::messages::Message::SnapshotWant { streams },
    }
}

/// The messages among a session's actions.
/// An `ObjectChunks` message carrying one part of an object.
pub(crate) fn chunk_message(space: EventId, part: crate::snapshots::ObjectPart) -> SyncMessage {
    SyncMessage {
        space,
        message: frasil_units::messages::Message::ObjectChunks {
            locator: part.locator,
            header: part.header,
            index: part.index,
            chunk: part.chunk,
        },
    }
}

/// `ObjectHave` for the objects that the units among these messages'
/// events name and that the replica holds whole, if any.
fn announced_objects(replica: &Replica, messages: &[SyncMessage]) -> Option<SyncMessage> {
    let mut locators: BTreeSet<frasil_adapter::Locator> = BTreeSet::new();
    for message in messages {
        if let frasil_units::messages::Message::Events { events } = &message.message {
            for signed in events {
                if let Ok(event) = frasil_events::decode(signed)
                    && event.kind() == kind::UNIT
                    && let Ok(unit) = frasil_units::Unit::from_event(event)
                {
                    locators.extend(
                        unit.body
                            .objects
                            .iter()
                            .copied()
                            .filter(|l| replica.holds_object(l)),
                    );
                }
            }
        }
    }
    let space = messages.first()?.space;
    if locators.is_empty() {
        return None;
    }
    let mut locators: Vec<_> = locators.into_iter().collect();
    locators.truncate(frasil_units::limits::MAX_MESSAGE_ITEMS);
    Some(SyncMessage {
        space,
        message: frasil_units::messages::Message::ObjectHave {
            locators,
            counts: None,
        },
    })
}

/// The locators of an `ObjectHave`.
fn have_locators(have: &SyncMessage) -> &[frasil_adapter::Locator] {
    match &have.message {
        frasil_units::messages::Message::ObjectHave { locators, .. } => locators,
        _ => &[],
    }
}

fn sends(actions: Vec<Action>) -> Vec<SyncMessage> {
    actions
        .into_iter()
        .filter_map(|action| match action {
            Action::Send(message) => Some(message),
            _ => None,
        })
        .collect()
}

/// The refs of a roster event that grants persons: the heads of each
/// granted person's list, its known past (roster.md, "Checks across
/// logs").
fn person_refs(
    changes: &[Change],
    lists: &BTreeMap<[u8; 32], crate::lists::PersonList>,
) -> Vec<frasil_events::Ref> {
    let mut refs: Vec<frasil_events::Ref> = changes
        .iter()
        .filter(|c| c.op == Op::Grant)
        .filter_map(|c| c.member)
        .filter(|m| m.kind == MemberType::Person)
        .filter_map(|m| lists.get(&m.id).map(|list| (m.id, list)))
        .flat_map(|(person, list)| {
            list.heads().into_iter().map(move |id| frasil_events::Ref {
                log: EventId(person),
                id,
            })
        })
        .collect();
    refs.sort_unstable_by_key(|a| (a.log.0, a.id.0));
    refs.dedup();
    refs.truncate(64);
    refs
}

/// The recipients of a grant: the device it grants, or the devices the
/// person's merged list vouches for (identity.md, "What a list vouches
/// for").
fn granted_recipients(
    change: &Change,
    lists: &BTreeMap<[u8; 32], crate::lists::PersonList>,
    replica: Option<&Replica>,
) -> Vec<Recipient> {
    if change.op != Op::Grant {
        return Vec::new();
    }
    match change.member {
        Some(member) if member.kind == MemberType::Person => person_recipients(
            &member.id,
            change.level.unwrap_or(Level::Read),
            lists,
            replica,
        ),
        _ => granted_recipient(change).into_iter().collect(),
    }
}

/// The devices a change raises from `read` to a level that writes: each
/// lacks the upload seed of the current state, which a change that does not
/// rotate delivers to it (keys.md, "Deliveries").
fn raised_recipients(
    change: &Change,
    lists: &BTreeMap<[u8; 32], crate::lists::PersonList>,
    replica: &Replica,
) -> Vec<Recipient> {
    let (Op::Change, Some(member), Some(level)) = (change.op, change.member, change.level) else {
        return Vec::new();
    };
    let Some(before) = replica.roster().state(&member) else {
        return Vec::new();
    };
    if level < Level::Write || before.level >= Level::Write {
        return Vec::new();
    }
    match member.kind {
        MemberType::Device => before
            .keys
            .as_ref()
            .filter(|_| !replica.forked(&DeviceId(member.id)))
            .map(|keys| Recipient {
                keys: (**keys).clone(),
                writes: true,
                propagates: before.propagates(),
            })
            .into_iter()
            .collect(),
        MemberType::Person => person_recipients(&member.id, level, lists, Some(replica))
            .into_iter()
            .filter(|r| !replica.forked(&r.keys.device_id()))
            .collect(),
        _ => Vec::new(),
    }
}

/// The devices a person's merged list vouches for, as recipients at a
/// level: each active device, passkey member or recovery key, with the
/// X-Wing key its `add` names. Each receives the upload seed where the
/// person's level writes (keys.md, "The recipient bundle"), a recovery key
/// too: it signs no unit or key event, but the device it brings in writes
/// with what it holds (identity.md, "Kinds of list member").
///
/// In a space (`replica`), a space whose policy forbids agents wraps
/// nothing for a person whose merged list holds an active one, and with the
/// recovery agent each waiting list member the space vouches for is one
/// (identity.md, "What a list vouches for"; ext-recovery-agent.md, "The
/// waiting period").
#[cfg_attr(not(feature = "ext-recovery-agent"), allow(unused_variables))]
pub(crate) fn person_recipients(
    person: &[u8; 32],
    level: Level,
    lists: &BTreeMap<[u8; 32], crate::lists::PersonList>,
    replica: Option<&Replica>,
) -> Vec<Recipient> {
    let Some(list) = lists.get(person) else {
        return Vec::new();
    };
    let merged = list.merge();
    if replica.is_some_and(|r| r.policy().forbid_agents) && merged.holds_active_agent() {
        return Vec::new();
    }
    #[cfg(feature = "ext-recovery-agent")]
    let devices = {
        let none = BTreeSet::new();
        let vouched = replica
            .and_then(|r| r.vouched().get(person))
            .unwrap_or(&none);
        crate::recovery_agent::vouched_recipients(&merged, vouched)
    };
    #[cfg(not(feature = "ext-recovery-agent"))]
    let devices = merged.recipients();
    // The keys each `add` names, which its device ID commits to; a member
    // with no X-Wing key receives no wrap.
    devices
        .into_iter()
        .filter_map(|device| {
            let keys = merged.keys(&device)?;
            keys.xwing.as_ref()?;
            Some(Recipient {
                keys: keys.device_keys(),
                writes: level >= Level::Write,
                propagates: true,
            })
        })
        .collect()
}

/// A recipient for a device a change grants.
fn granted_recipient(change: &Change) -> Option<Recipient> {
    if change.op != Op::Grant {
        return None;
    }
    #[cfg(feature = "ext-invite-links")]
    if let Some(invite) = crate::invite_links::granted_invite(change) {
        return Some(invite);
    }
    let member = change.member?;
    if member.kind != MemberType::Device {
        return None;
    }
    let keys = change.keys.as_ref()?;
    Some(Recipient {
        keys: (**keys).clone(),
        writes: change.level >= Some(Level::Write),
        propagates: change.session.is_none(),
    })
}

fn secrets_of(bundle: &StoredBundle) -> RotationSecrets {
    let take = |slot: &Option<StoredSecret>| slot.as_ref().map(|s| Zeroizing::new(*s.expose()));
    RotationSecrets {
        content: take(&bundle.content),
        upload: take(&bundle.upload),
        grant: take(&bundle.grant),
    }
}

/// The log's `state` record, or an empty one when it has none.
pub(crate) async fn log_state(vault: &Vault, log: &[u8; 32]) -> Result<LogState> {
    for (_, value) in vault.scan(log, Table::State).await? {
        if let TableValue::State(state) = value {
            return Ok(state);
        }
    }
    Ok(LogState::default())
}

/// What a log keeps of its checkpoints in records of its own
/// (`frasil_store::checkpoint_state`): its record keys of kind 5 and its
/// `dropped` records. The events it keeps alone are read with its events.
///
/// # Errors
///
/// The store's.
pub(crate) async fn checkpoint_records(
    vault: &Vault,
    log: &[u8; 32],
) -> Result<frasil_store::checkpoint_state::CheckpointState> {
    let mut out = frasil_store::checkpoint_state::CheckpointState::default();
    for table in [Table::Key, Table::Dropped] {
        for (item, value) in vault.scan(log, table).await? {
            out.take(table, &item, &value);
        }
    }
    out.normalize();
    Ok(out)
}

/// Puts in `batch` the records of `checkpoints` the log does not hold yet
/// (at-rest.md, "Forgetting before a checkpoint"): a `key` record of kind 5
/// per record key, a `dropped` record per dropped event, and an `event`
/// record in state 6 per kept envelope, never in place of an `event`
/// record the log holds, unless `deleted` (deleted in the same batch) names
/// it. Returns whether it put any.
///
/// # Errors
///
/// The store's.
pub(crate) async fn put_checkpoint_records(
    vault: &Vault,
    batch: &mut Batch,
    log: &[u8; 32],
    checkpoints: &frasil_store::checkpoint_state::CheckpointState,
    deleted: &BTreeSet<[u8; 32]>,
) -> Result<bool> {
    let held = checkpoint_records(vault, log).await?;
    let mut put = false;
    for (table, item, value) in checkpoints.beyond(&held).records() {
        if table == Table::Event
            && !<[u8; 32]>::try_from(item.as_slice()).is_ok_and(|id| deleted.contains(&id))
            && vault.get(log, Table::Event, &item).await?.is_some()
        {
            continue;
        }
        vault.put(batch, log, table, &item, &value)?;
        put = true;
    }
    Ok(put)
}

/// Deletes in `batch` the `event` records in state 6 of the envelopes a
/// log no longer keeps nor holds aside (`released`), so that its store
/// holds what it keeps (at-rest.md, "Forgetting before a checkpoint" and
/// "Starting from a checkpoint"). A record in another state, an event the
/// log holds, stays. Returns whether it deleted any.
///
/// # Errors
///
/// The store's.
pub(crate) async fn delete_released_envelopes(
    vault: &Vault,
    batch: &mut Batch,
    log: &[u8; 32],
    released: &BTreeSet<EventId>,
) -> Result<bool> {
    let mut deleted = false;
    for id in released {
        if let Some(TableValue::Event(record)) = vault.get(log, Table::Event, &id.0).await?
            && record.state == frasil_store::tables::EventState::KeptAlone
        {
            vault.delete(batch, log, Table::Event, &id.0);
            deleted = true;
        }
    }
    Ok(deleted)
}

/// The `state` record to put for `state`, or `None` to delete it: a record
/// with no key is not kept (at-rest.md, "Records").
#[cfg(feature = "ext-invite-links")]
pub(crate) fn log_state_value(state: LogState) -> Option<TableValue> {
    (state != LogState::default()).then_some(TableValue::State(state))
}

/// Puts a rotation's secrets as a `key` record of kind 1.
pub(crate) fn put_rotation(
    vault: &Vault,
    batch: &mut Batch,
    space: &EventId,
    rotation: &EventId,
    secrets: &RotationSecrets,
) -> Result<()> {
    let wrap = |slot: &Option<Secret>| slot.as_ref().map(|s| StoredSecret::new(**s));
    let bundle = StoredBundle {
        content: wrap(&secrets.content),
        upload: wrap(&secrets.upload),
        grant: wrap(&secrets.grant),
    };
    if bundle.content.is_none() && bundle.grant.is_none() {
        return Ok(());
    }
    let mut item = vec![StoredKeyKind::Rotation.code()];
    item.extend_from_slice(&rotation.0);
    vault.put(
        batch,
        &space.0,
        Table::Key,
        &item,
        &TableValue::Key(KeyValue::Bundle(bundle)),
    )
}

/// Whether a unit of these parts is the one [`Engine::write_chain_now`]
/// measured with this content: nothing but the content, which records and
/// stored parts do not change.
fn measured_alike(parts: &UnitParts, content: &[u8]) -> bool {
    #[cfg(feature = "ext-restricted-spaces")]
    if parts.copied_from.is_some() {
        return false;
    }
    parts.content == content
        && parts.objects.is_empty()
        && parts.compacts.is_none()
        && parts.supersedes.is_empty()
        && parts.excluded.is_empty()
}

/// This device's statement units that go just before its next unit in a
/// space, in the same commit, in chain order: its key-set statement, then
/// its feature statement, each when due.
#[derive(Default)]
pub(crate) struct Statements {
    /// The unit that carries its key-set statement (crypto.md, 2.7).
    pub(crate) key_set: Option<crate::key_sets::StatementUnit>,
    /// The unit that carries its feature statement (units.md, 3.11).
    pub(crate) features: Option<crate::later_version::FeaturesUnit>,
}

impl Statements {
    /// The last of them, which the next unit follows.
    pub(crate) fn last(&self) -> Option<EventId> {
        self.features
            .as_ref()
            .map(|unit| unit.id)
            .or_else(|| self.key_set.as_ref().map(|unit| unit.id))
    }
}

/// The `seq`, `prev` and parents of an own unit that follows, in the same
/// commit, another own unit not placed yet: a unit that carries this
/// device's key-set or feature statement, if one is due (crypto.md, 2.7
/// Key sets, "Its place in the chain"; units.md, 3.11 "Feature
/// statements"), or the unit before it of a change written in several
/// ([`Engine::write_chain_now`]). `parents` are the earlier unit's.
/// That unit is the next one's `prev` and joins its parents; the old
/// `prev` leaves them unless it is a space event, so every space event the
/// earlier unit cites stays (units.md, 3.4 What a writer does, item 3).
/// A space event that is neither the checkpoint the device follows nor
/// after it leaves as well: the earlier unit cites it as its `prev` only,
/// and as a parent of the next it would make that one `MixedCut`
/// (roster.md, 3.15.1, "Mixed parents"; 3.15.7, "Following").
/// Past [`frasil_events::kind::MAX_PARENTS`] parents, the lowest of them
/// that is not a space event leaves (events.md, "Limits"), or the lowest
/// space event when every one is: the earlier unit cites it, and the write
/// goes on.
pub(crate) fn after_statement(
    replica: &Replica,
    statement: Option<EventId>,
    seq: u64,
    prev: Option<EventId>,
    mut parents: Vec<EventId>,
) -> (u64, Option<EventId>, Vec<EventId>) {
    let Some(unit) = statement else {
        return (seq, prev, parents);
    };
    let log = replica.log();
    let space = |id: &EventId| {
        log.and_then(|log| log.event(*id))
            .is_some_and(|e| e.kind() == kind::SPACE)
    };
    // As the fence keeps a parent that is not `prev`
    // (`crate::checkpoints::fence`).
    let fenced_out = |id: &EventId| {
        log.zip(replica.checkpoint_facts().following)
            .is_some_and(|(log, c)| log.contains(c) && *id != c && log.follows(*id, c) != Ok(true))
    };
    if let Some(prev) = prev
        && (!space(&prev) || fenced_out(&prev))
    {
        parents.retain(|parent| *parent != prev);
    }
    while parents.len() >= frasil_events::kind::MAX_PARENTS {
        let height = |id: &EventId| log.and_then(|log| log.height(*id));
        let lowest = parents
            .iter()
            .filter(|id| !space(id))
            .min_by_key(|id| (height(id), **id))
            .or_else(|| parents.iter().min_by_key(|id| (height(id), **id)))
            .copied();
        parents.retain(|parent| Some(*parent) != lowest);
    }
    parents.push(unit);
    parents.sort_unstable();
    parents.dedup();
    (seq.saturating_add(1), Some(unit), parents)
}

/// Puts an event a signing key of this device signed: its `event` record,
/// its `outbox` record and its tip. Every event this device signs is
/// committed through here, and none in a space it follows only to check a
/// welcome, which is no space of its yet (admission.md, 3.10 Welcomes,
/// "Taking a welcome").
///
/// # Errors
///
/// [`Error::UnknownSpace`] for a space being checked; the store's.
fn put_own(
    state: &State,
    batch: &mut Batch,
    space: &EventId,
    event: &Event,
    record: &EventRecord,
) -> Result<()> {
    if state.hidden(space) {
        return Err(Error::UnknownSpace);
    }
    let vault = &state.vault;
    let id = event.id();
    vault.put(
        batch,
        &space.0,
        Table::Event,
        &id.0,
        &TableValue::Event(record.clone()),
    )?;
    let mut item = event.author().0.to_vec();
    item.extend_from_slice(&event.seq().to_be_bytes());
    vault.put(
        batch,
        &space.0,
        Table::Outbox,
        &item,
        &TableValue::Outbox(id.0),
    )?;
    batch.tips.push(Tip {
        log: space.0,
        author: *event.author(),
        seq: event.seq(),
        event: id.0,
    });
    Ok(())
}

/// The most bytes an object's header record takes: a record any larger is
/// a chunk's, read only when the object is.
const OBJECT_HEADER_RECORD_BYTES: usize = 64 * 1024;

/// An own event's record before its verdict is reached.
/// An event's `event` record as the replica holds it: its verdict, flags
/// and first sight, and for a unit kept of a forgotten past what was frozen
/// of it (at-rest.md, keys 6 to 8; `crate::frozen`).
pub(crate) fn event_record(replica: &Replica, event: &Event, id: EventId) -> EventRecord {
    let (event_state, class) = replica.event_state(&id);
    let mut flags = 0;
    if replica.verified(&id) {
        flags |= FLAG_VERIFIED;
    }
    if replica.status(&id).is_some() && is_provisional(replica, &id)
        || replica.void_after_valid(&id)
    {
        flags |= FLAG_PROVISIONAL;
    }
    let (state, class, frozen) = match replica.frozen_content.get(&id) {
        Some(frozen) => {
            let (state, class, at_rest) = crate::frozen::record(frozen);
            (state, class, Some(at_rest))
        }
        None => (event_state, class.map(str::to_owned), None),
    };
    EventRecord {
        signed: event.signed(),
        state,
        flags,
        class,
        first_sight: replica.first_sight(&id).copied(),
        frozen,
    }
}

fn pending_record(event: &Event) -> EventRecord {
    EventRecord {
        signed: event.signed(),
        state: frasil_store::tables::EventState::Pending,
        flags: 0,
        class: None,
        first_sight: None,
        frozen: None,
    }
}

/// Whether a removal is an invite's close, which need not rotate
/// (ext-invite-links.md, "Keys").
#[cfg_attr(not(feature = "ext-invite-links"), allow(unused_variables))]
fn closes(replica: &Replica, change: &Change) -> bool {
    #[cfg(feature = "ext-invite-links")]
    if let Some(member) = &change.member {
        return crate::invite_links::is_close(replica, member);
    }
    false
}

/// Whether a space snapshot offered on a member connection is the
/// connection's: its `sender` is the device the connection identified
/// (units.md, "The space snapshot"; transport.md, "The member handshake:
/// the initiator, and Identify").
fn offered_by(signed: &[u8], space: &EventId, by: Acknowledger) -> bool {
    let Acknowledger::Member(remote) = by else {
        return false;
    };
    frasil_units::snapshot::SpaceSnapshot::read(signed, space, &())
        .is_ok_and(|read| read.unverified().sender.device_id().0 == remote)
}

/// Whether an event's verdict rests on a key received whole or handed
/// over.
fn is_provisional(replica: &Replica, id: &EventId) -> bool {
    let Some(event) = replica.event(*id) else {
        return false;
    };
    if event.kind() != kind::SPACE {
        return false;
    }
    let Some(visible) = crate::replica::visible(event) else {
        return false;
    };
    match visible.sealed_under() {
        Some(state) => replica
            .state_key(state)
            .is_some_and(|(_, provisional)| provisional),
        None => false,
    }
}

/// How many events the persons' lists the device keeps hold.
fn list_events(lists: &BTreeMap<[u8; 32], crate::lists::PersonList>) -> usize {
    lists.values().map(crate::lists::PersonList::len).sum()
}

/// A grant "from now on" needs a space snapshot whole of what came
/// before it, which a replica that misses the snapshot it started from
/// cannot make ([`Replica::snapshot_missing`]), nor one with a document
/// behind its base ([`Replica::behind_their_base`]): the grant is refused
/// before it is signed, whatever the way in (admission.md, "The
/// newcomer's snapshot").
pub(crate) fn refuses_from_now_on(replica: &Replica, changes: &[Change]) -> Result<()> {
    let from_now_on = changes.iter().any(|change| {
        change.op == Op::Grant && change.history == Some(frasil_space::HistoryMode::FromNowOn)
    });
    if !from_now_on {
        return Ok(());
    }
    if replica.snapshot_missing() {
        return Err(Error::NotAllowed(
            "the space snapshot this replica started from is missing",
        ));
    }
    if !replica.behind_their_base().is_empty() {
        return Err(Error::NotAllowed("a document is behind its base"));
    }
    Ok(())
}

/// roster.md, 3.6 Authority at the place, step 2, checked before signing
/// so that the device leaves no void event in the log: a grant names a
/// member the roster does not hold. The roster at the event's place is the
/// one this device holds, and it does not change between the event's
/// changes, so every replica would judge such a grant `AlreadyMember`,
/// beside a removal of the same member in the event too, and the wraps it
/// carries would be sealed all the same.
fn grants_newcomers(replica: &Replica, changes: &[Change]) -> Result<()> {
    let roster = replica.roster();
    if changes.iter().any(|change| {
        change.op == Op::Grant && change.member.is_some_and(|member| roster.is_in(&member))
    }) {
        return Err(Error::Class("AlreadyMember"));
    }
    Ok(())
}

/// What the grants and removals of spaces among `changes`, signed in
/// `space`, would do to the grant graph over every roster this device holds
/// (roster.md, 3.3 Grants of spaces and effective membership).
fn proposed_grants(
    replicas: &BTreeMap<EventId, Replica>,
    space: EventId,
    changes: &[Change],
) -> frasil_space::graph::Proposed {
    let named = |op: Op| -> BTreeSet<EventId> {
        changes
            .iter()
            .filter(|change| change.op == op)
            .filter_map(|change| change.member)
            .filter(|member| member.kind == MemberType::Space)
            .map(|member| EventId(member.id))
            .collect()
    };
    let (granted, removed) = (named(Op::Grant), named(Op::Remove));
    if granted.is_empty() {
        return frasil_space::graph::Proposed::default();
    }
    let spaces = replicas
        .iter()
        .filter_map(|(id, replica)| Some((*id, replica.space_grants()?)))
        .collect();
    frasil_space::graph::propose(&spaces, space, &granted, &removed)
}

/// Refuses, before a space of `kind` is made under `parent` to grant it,
/// the grant that the new space could not sign: one that would, over every
/// roster this device holds, pass the depth (roster.md, 3.3 Grants of
/// spaces and effective membership). The new space grants nothing else and
/// no space grants it, so its ID decides nothing here. Returns whether the
/// grant would count, and so carry a notice of `parent` (keys.md, 3.4
/// Notices and space principals).
#[cfg(feature = "ext-restricted-spaces")]
pub(crate) fn new_space_may_grant(
    replicas: &BTreeMap<EventId, Replica>,
    kind: frasil_space::DescriptorKind,
    parent: EventId,
) -> Result<bool> {
    let unmade = EventId([0xff; 32]);
    let mut spaces: BTreeMap<EventId, frasil_space::graph::SpaceGrants> = replicas
        .iter()
        .filter_map(|(id, replica)| Some((*id, replica.space_grants()?)))
        .collect();
    spaces.insert(
        unmade,
        frasil_space::graph::SpaceGrants {
            kind,
            parent: Some(parent),
            grants: Vec::new(),
        },
    );
    let proposed =
        frasil_space::graph::propose(&spaces, unmade, &BTreeSet::from([parent]), &BTreeSet::new());
    match proposed.refused {
        Some(class) => Err(Error::class(class)),
        None => Ok(!proposed.uncounted.contains(&parent)),
    }
}

/// roster.md, 2.3 Changes: capability names that begin `frasil.` are
/// Frasil's, and an application defines none. A client signs a reserved
/// capability only where a document of Frasil's sets it, as the guest
/// preset adds `frasil.nothing-at-rest`, or where a change carries it over
/// from the state the member holds now, as a change of a member's other
/// capabilities does; it refuses any other one an application asks for.
fn reserved_capabilities(replica: &Replica, changes: &[Change]) -> Result<()> {
    for change in changes {
        let held = (change.op == Op::Change)
            .then(|| change.member.and_then(|m| replica.roster().state(&m)))
            .flatten();
        for capability in change.capabilities.iter().flatten() {
            // `frasil.dormant` is Frasil's to set on an administrator
            // (roster.md, 3.15.7, "Dormant administrators").
            if capability.is_reserved()
                && !capability.is_set_by_frasil()
                && capability.name != frasil_space::checkpoint::DORMANT
                && !held.is_some_and(|state| state.capabilities.contains(capability))
            {
                return Err(Error::Invalid(
                    "a capability whose name begins frasil. is Frasil's, not the application's",
                ));
            }
        }
    }
    Ok(())
}

/// What a roster event that lowers an administrator asks of its twin in a
/// world (roster.md, 3.8): a twin that lowers a slot, no twin, or nothing
/// that passes.
#[derive(Debug, PartialEq, Eq)]
enum TwinNeed {
    Lowers(SlotId),
    None,
    Unsignable,
}

/// roster.md, 3.15.7, "A lowering while a checkpoint waits": while the
/// checkpoint this device follows waits for votes, a change that lowers an
/// administrator its record holds at `administer` is signed only when that
/// checkpoint's world asks of it what the world in effect asks: a twin that
/// lowers the slot its record names for the administrator, or no twin
/// where its record uses feature 4 and names none. Once the checkpoint
/// takes effect the event is judged in its world.
fn lowers_as_the_waiting_world_asks(replica: &Replica, changes: &[Change]) -> Result<()> {
    let facts = replica.checkpoint_facts();
    let Some(record) = facts
        .following
        .filter(|&following| Some(following) != facts.last())
        .filter(|following| facts.pending.iter().any(|p| p.checkpoint == *following))
        .and_then(|following| replica.checkpoints.records.get(&following))
    else {
        return Ok(());
    };
    for device in administer_changes(changes, replica.roster()).lowers {
        let Some(entry) = record
            .entry(&MemberRef::device(device))
            .filter(|entry| entry.is_in() && entry.level == Level::Administer)
        else {
            continue;
        };
        let now = if replica.lowers_without_twin(&device) {
            TwinNeed::None
        } else {
            replica
                .slot_of(&device)
                .map_or(TwinNeed::Unsignable, |info| TwinNeed::Lowers(info.slot))
        };
        let there = match &entry.slot {
            Some(slot) => u8::try_from(slot.index).map_or(TwinNeed::Unsignable, |index| {
                TwinNeed::Lowers(SlotId::new(slot.commitment, index, slot.maker))
            }),
            None if record.uses(frasil_space::checkpoint_record::FEATURE_SLOTS) => TwinNeed::None,
            None => TwinNeed::Unsignable,
        };
        if now != there {
            return Err(Error::NotAllowed(
                "the checkpoint this device follows waits for votes, and its world asks another twin of this change: make it again once that checkpoint has taken effect",
            ));
        }
    }
    Ok(())
}

/// roster.md, 3.6 Authority at the place, and 2.3 Changes, "Ranks", checked
/// before signing so that the device leaves no void event in the log: an
/// administrator is made at a rank; nobody grants above its own rank, nor
/// changes or removes an administrator of a higher rank; and a rank never
/// changes in place.
fn ranks_allow(replica: &Replica, me: &DeviceId, changes: &[Change]) -> Result<()> {
    let roster = replica.roster();
    let own = MemberRef::device(*me);
    let mine = roster.state(&own).and_then(|state| state.rank).unwrap_or(0);
    for change in changes {
        let makes = change.level == Some(Level::Administer)
            && change.member.is_some_and(|m| m.kind == MemberType::Device)
            && matches!(change.op, Op::Grant | Op::Change);
        if makes && change.rank.is_none() {
            return Err(Error::Invalid("an administrator is made at a rank"));
        }
        if change.rank.is_some_and(|rank| rank > mine) {
            return Err(Error::Class("HigherRank"));
        }
        let Some(member) = change.member.filter(|m| *m != own) else {
            continue;
        };
        let Some(state) = roster.state(&member) else {
            continue;
        };
        if state.level == Level::Administer && matches!(change.op, Op::Change | Op::Remove) {
            if state.rank.unwrap_or(0) > mine {
                return Err(Error::Class("HigherRank"));
            }
            if makes && change.rank != state.rank {
                return Err(Error::Class("RankInPlace"));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
std::thread_local! {
    /// Lets a test sign roster events without `administer`, and units
    /// without `write`, as a member that holds the space's keys can by
    /// hand: what replicas must judge.
    pub(crate) static SIGN_UNCHECKED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
std::thread_local! {
    /// Lets a test sign a grant of a space that names the granted space's
    /// heads of any kind, as a grant signed by an earlier version does.
    pub(crate) static GRANT_NAMES_HEADS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Whether a test lets this thread sign roster events without
/// `administer`; never outside tests.
pub(crate) fn signs_unchecked() -> bool {
    #[cfg(test)]
    return SIGN_UNCHECKED.with(std::cell::Cell::get);
    #[cfg(not(test))]
    false
}

/// The `event` record of a partial replica's witness: the signed unit, kept
/// alone and never judged (at-rest.md, the `event` table, state 6).
fn witness_record(event: &Event) -> EventRecord {
    EventRecord {
        signed: event.signed(),
        state: frasil_store::tables::EventState::KeptAlone,
        flags: 0,
        class: None,
        first_sight: None,
        frozen: None,
    }
}

/// How many passes opening runs at most to refresh the spaces whose refresh
/// needed objects the store holds, once those are read back.
const OPENING_FILLS: usize = 3;

/// Whether an `event` record shows a unit this device judged valid
/// before: state 1, or state 2 with flag `0x02`, which the device writes on
/// a snapshot unit it judged valid and then void (units.md, 3.7 Collecting,
/// "A snapshot that turns void"; at-rest.md, the `event` table).
fn held_valid(event: &Event, record: &EventRecord) -> bool {
    event.kind() == kind::UNIT
        && record.frozen.is_none()
        && (record.state == frasil_store::tables::EventState::Valid
            || record.state == frasil_store::tables::EventState::Refused
                && record.flags & FLAG_PROVISIONAL != 0)
}

/// Whether an `event` record keeps a space event's valid verdict with flag
/// `0x02`: one that rests on a key received whole or handed over, or the
/// device's own checkpoint kept before the settle that judged it
/// (at-rest.md, the `event` table).
fn provisional_valid(event: &Event, record: &EventRecord) -> bool {
    event.kind() == kind::SPACE
        && record.frozen.is_none()
        && record.state == frasil_store::tables::EventState::Valid
        && record.flags & FLAG_PROVISIONAL != 0
}

/// Whether an `event` record keeps a valid verdict this device reached
/// itself under keys it derived: state 1, no flag `0x02`, and not what
/// forgetting froze (units.md, 3.7 Collecting, "A checkpoint's past";
/// at-rest.md, the `event` table).
fn judged_whole(record: &EventRecord) -> bool {
    record.frozen.is_none()
        && record.state == frasil_store::tables::EventState::Valid
        && record.flags & FLAG_PROVISIONAL == 0
}

#[cfg(test)]
#[test]
fn only_a_derived_valid_verdict_counts_as_judged_whole() {
    use frasil_store::tables::{EventState, Frozen};
    let record = |state, flags, frozen| EventRecord {
        signed: Vec::new(),
        state,
        flags,
        class: None,
        first_sight: None,
        frozen,
    };
    assert!(judged_whole(&record(EventState::Valid, 0, None)));
    assert!(judged_whole(&record(
        EventState::Valid,
        FLAG_VERIFIED,
        None
    )));
    assert!(!judged_whole(&record(
        EventState::Valid,
        FLAG_PROVISIONAL,
        None
    )));
    assert!(!judged_whole(&record(
        EventState::Valid,
        FLAG_VERIFIED | FLAG_PROVISIONAL,
        None
    )));
    let frozen = Frozen {
        capabilities: Vec::new(),
        attribution: Vec::new(),
        voided_by: Vec::new(),
    };
    assert!(!judged_whole(&record(EventState::Valid, 0, Some(frozen))));
    for state in [
        EventState::Refused,
        EventState::Pending,
        EventState::HeldSealed,
        EventState::PendingNoHybridKey,
        EventState::KeptAlone,
    ] {
        assert!(!judged_whole(&record(state, 0, None)), "{state:?}");
    }
}

/// The verdict an `event` record keeps, as a replica that forgot holds it:
/// valid, or void with its class; `None` for a held or pending event.
fn recorded_status(record: &EventRecord) -> Option<frasil_space::Status> {
    match record.state {
        // Valid by the kind's own way: a skeleton event, an anchor or an
        // event of an ignorable kind is kept with no effect of its own; any
        // other, by the rules.
        frasil_store::tables::EventState::Valid => {
            let kept = frasil_events::decode(&record.signed).is_ok_and(|event| {
                matches!(event.kind(), kind::STORAGE | kind::ANCHOR)
                    || event.kind() >= kind::FIRST_IGNORABLE
            });
            Some(frasil_space::Status::Valid(match kept {
                true => frasil_space::Valid::Kept,
                false => frasil_space::Valid::Rules,
            }))
        }
        frasil_store::tables::EventState::Refused => {
            let class = frasil_space::RosterClass::from_name(record.class.as_deref()?)?;
            Some(frasil_space::Status::void_with(class))
        }
        _ => None,
    }
}
