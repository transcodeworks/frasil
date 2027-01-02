//! `frasil`'s integration tests, one module per area, built as one test
//! program.

mod support {
    pub mod provider;
    pub mod scripts;
}

mod administer;
mod admit_member;
mod app_feeds;
mod app_keys;
mod app_requests;
mod at_rest;
mod attribution;
mod base_stub_checkpoints;
mod blob_waits;
mod cascades;
#[cfg(feature = "ephemeral")]
mod channel;
mod checkpoint_answers;
mod checkpoint_past_measure;
mod checkpoints;
#[cfg(feature = "ext-restricted-spaces")]
mod collected_copies;
mod collected_last_event;
mod collected_unit_of_kept_past;
#[cfg(feature = "server-socket")]
mod collecting;
mod compacted_reopen;
mod compacted_with_checkpoints;
mod compaction;
mod connections;
mod core;
#[cfg(all(feature = "ext-deposit-tokens", feature = "server-socket"))]
mod deposit_tokens;
mod detected_loss;
mod divided_edits;
mod drive;
mod envelope_cuts;
mod ephemeral;
mod expected_person;
mod file_versions;
mod from_now_on;
mod grant_collapses;
mod grant_levels;
mod granted;
mod granted_checkpoints;
mod granted_copies;
mod guest_history;
mod guests;
mod held;
mod held_vectors;
mod history;
#[cfg(all(feature = "index", feature = "iroh"))]
mod index;
#[cfg(feature = "index-diesel")]
mod index_diesel;
mod invitation_cancel;
mod key_ring;
mod late_copies;
mod leave_requests;
mod leaving;
mod lent;
mod member_ack;
mod object_intake;
mod object_source;
mod object_sources;
mod partial_open;
mod partial_order;
mod pending_changes;
mod pending_limits;
mod persons;
mod readmission;
mod reads;
mod reads_keys;
mod records_metadata;
mod records_values;
mod recovery;
mod recovery_agent;
mod reentries;
mod refusals;
#[cfg(feature = "server-socket")]
mod refused_for_now;
mod reopened_in_any_order;
mod reserved_capabilities;
mod restricted;
mod restricted_late;
mod rewrite_measure;
mod root_adapters;
mod set_text;
mod snapshot_streams;
mod space_file_vectors;
mod space_files;
mod stack;
mod state_size;
mod stubs;
mod toolkit;
mod uncounted_body_keys;
mod unhosted;
mod unjudged_removals;
mod unlock_keys;
mod vectors;
mod waiting_checkpoints;
mod waiting_edits;
mod waits_below;
mod waits_further_below;
mod welcome_checks;
mod welcome_policy;
