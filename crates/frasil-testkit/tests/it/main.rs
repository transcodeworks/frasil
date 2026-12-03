//! `frasil-testkit`'s integration tests, one module per area, built as one
//! test program.

mod claims;
#[cfg(feature = "devices")]
mod devices;
mod vectors;
