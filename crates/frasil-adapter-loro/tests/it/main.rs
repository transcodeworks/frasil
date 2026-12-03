//! `frasil-adapter-loro`'s integration tests, one module per area, built as
//! one test program.

// `tests/support` stays beside this program: the library's unit tests
// include its `crafted.rs` too.
#[path = "../support/mod.rs"]
mod support;

mod adapter_loro;
mod crafted_blobs;
mod honest_exports;
mod loro;
mod orders;
mod snapshot_states;
mod writer_limits;
