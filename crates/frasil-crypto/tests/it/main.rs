//! `frasil-crypto`'s integration tests, one module per area, built as one
//! test program.
//!
//! `tests/wasm_randomness.rs` is a program of its own: it builds for
//! wasm32 only, and `scripts/check-wasm.sh` runs it by name.

mod continuity_keys;
mod key_sets;
mod keys_and_wraps;
mod mldsa65_known_answers;
mod properties;
mod schemes;
mod wycheproof;
