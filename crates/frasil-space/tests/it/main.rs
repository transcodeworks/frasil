//! `frasil-space`'s integration tests, one module per area, built as one
//! test program.

mod common;
mod model;
mod support {
    pub mod summary;
}

mod across_list_checkpoints;
mod bound_keys;
mod checkpoint_model;
mod checkpoints;
mod derived;
mod ext_guests;
mod ext_invite_links;
mod ext_recovery_agent;
mod ext_restricted_spaces;
mod ext_unhosted_spaces;
mod formats;
mod graph;
mod held_spaces;
mod histories;
mod keygraph;
mod keygraph_checkpoint;
mod keygraph_fenced;
mod partial;
mod recipients;
mod record_forms;
mod refused;
mod standing;
mod twins;
mod unopened;
