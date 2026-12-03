//! `state` key 4, `left` (at-rest.md, "Records"; admission.md, 3.17 Leave
//! requests): before it sends a leave request, the device keeps the grants
//! the request names, so that it seals nothing more in the space after a
//! restart either (`Left`).

use crate::tables::{LogState, TableValue};

/// The `state` record once this device has sent a leave request naming
/// `grants`: the log's base and last sync, as held, with key 4 set.
pub fn with_left(held: Option<&LogState>, grants: Vec<[u8; 32]>) -> TableValue {
    let mut state = held.cloned().unwrap_or_default();
    state.left = Some(grants);
    TableValue::State(state)
}

/// The grants a `state` record keeps as key 4, if any.
pub fn left(value: &TableValue) -> Option<&[[u8; 32]]> {
    match value {
        TableValue::State(state) => state.left.as_deref(),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tables::Table;

    #[test]
    fn key_4_reads_back() {
        let value = with_left(None, vec![[3; 32], [4; 32]]);
        assert_eq!(left(&value), Some(&[[3; 32], [4; 32]][..]));
        let bytes = value.encode();
        let read = TableValue::read(Table::State, &[], &bytes, Some(&[1; 32])).unwrap();
        assert_eq!(read, value);
    }
}
