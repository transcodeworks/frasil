//! [`Libraries::since_read`]: a reading of the records taken while memory
//! changed keeps each record memory changed meanwhile, a change undone
//! among them, and takes every other one as it found it.

use super::*;

fn library(name: &str) -> LibraryId {
    LibraryId::new(name).unwrap()
}

fn at() -> Reading {
    Reading {
        timeline: 1,
        wall: Some(1),
        run: 1,
    }
}

fn attach(libraries: &mut Libraries, space: u8, to: &LibraryId) {
    libraries.attach(EventId([space; 32]), to, None, at());
}

fn spaces(libraries: &Libraries, of: &LibraryId) -> Vec<u8> {
    libraries.members(of).map(|space| space.0[0]).collect()
}

fn state(libraries: &Libraries, of: &LibraryId) -> Option<LibraryState> {
    libraries.library(of).map(|library| library.state)
}

fn set_state(libraries: &mut Libraries, of: &LibraryId, to: LibraryState) {
    let update = LibraryUpdate {
        state: Some(to),
        ..LibraryUpdate::default()
    };
    libraries.update(of, update).unwrap();
}

/// A space detached while the records are read stays detached, though the
/// reading found it attached; one another node attached is taken, and a
/// library's spaces follow.
#[test]
fn a_removal_during_the_reading_stays() {
    let (a, b) = (library("project:a"), library("project:b"));
    let mut held = Libraries::new(LibrarySettings::default());
    attach(&mut held, 1, &a);
    attach(&mut held, 2, &a);
    let mut read = held.clone();
    attach(&mut read, 3, &b);
    held.reading();
    held.detach(&EventId([1; 32]), at()).unwrap();
    let touched = held.read_ends();
    held.since_read(touched, read);
    assert!(held.attachment(&EventId([1; 32])).is_none());
    assert!(held.detached_at(&EventId([1; 32])).is_some());
    assert_eq!(spaces(&held, &a), [2]);
    assert_eq!(spaces(&held, &b), [3]);
}

/// A space another node moved to another library is a member of that one
/// alone, as is one this node moved meanwhile, which the reading found
/// where it was.
#[test]
fn a_space_moved_between_libraries_is_a_member_of_one() {
    let (a, b) = (library("project:a"), library("project:b"));
    let mut held = Libraries::new(LibrarySettings::default());
    attach(&mut held, 1, &a);
    attach(&mut held, 2, &a);
    // Another node moved space 1 to `b`.
    let mut read = held.clone();
    attach(&mut read, 1, &b);
    // This node moves space 2 to `b` while the reading runs.
    held.reading();
    attach(&mut held, 2, &b);
    let touched = held.read_ends();
    held.since_read(touched, read);
    assert!(spaces(&held, &a).is_empty());
    assert_eq!(spaces(&held, &b), [1, 2]);
    let library_of = |space: u8| {
        held.attachment(&EventId([space; 32]))
            .map(|attachment| attachment.library.clone())
    };
    assert_eq!(library_of(1), Some(b.clone()));
    assert_eq!(library_of(2), Some(b));
}

/// A record another node deleted at rest, which memory did not change,
/// goes: here a hold and a used ticket.
#[test]
fn a_record_deleted_at_rest_by_another_node_goes() {
    let a = library("project:a");
    let mut held = Libraries::new(LibrarySettings::default());
    attach(&mut held, 1, &a);
    let hold = Hold {
        source: [2; 32],
        access: [3; 32],
        at: at(),
    };
    held.add_hold(EventId([1; 32]), [7; 64], hold).unwrap();
    held.apply(Record::Ticket([4; 16], u64::MAX));
    let read = Libraries::from_records(
        LibrarySettings::default(),
        None,
        [Record::Attachment(
            [1; 32],
            Attachment {
                library: a.clone(),
                ticket: None,
                at: at(),
            },
        )],
    );
    held.reading();
    let touched = held.read_ends();
    held.since_read(touched, read);
    assert!(held.holds().is_empty());
    assert!(held.tickets_used().is_empty());
    assert_eq!(spaces(&held, &a), [1]);
}

/// The operator suspends a library and opens it again while the records
/// are read, which find it suspended in between: it stays open, as memory
/// and the records have it. A hand-over begun, called off and begun again
/// meanwhile stays begun.
#[test]
fn a_change_undone_during_the_reading_stays_undone() {
    let a = library("project:a");
    let mut held = Libraries::new(LibrarySettings::default());
    attach(&mut held, 1, &a);
    let mut read = held.clone();
    held.reading();
    set_state(&mut held, &a, LibraryState::Suspended);
    set_state(&mut read, &a, LibraryState::Suspended);
    set_state(&mut held, &a, LibraryState::Open);
    let frozen = BTreeSet::from([EventId([1; 32])]);
    held.begin_handing(&a, &frozen);
    held.end_handing(&a);
    held.begin_handing(&a, &frozen);
    let touched = held.read_ends();
    held.since_read(touched, read);
    assert_eq!(state(&held, &a), Some(LibraryState::Open));
    assert!(held.handing().contains(&a));
    assert_eq!(held.frozen(&a), Some(&frozen));
}

/// Memory read whole again while a reading runs, as after a commit that
/// failed, is kept whole: when it was read is not known to the reading,
/// which `reload_libraries` then counts as failed.
#[test]
fn memory_replaced_during_the_reading_is_kept() {
    let (a, b) = (library("project:a"), library("project:b"));
    let mut held = Libraries::new(LibrarySettings::default());
    attach(&mut held, 1, &a);
    let read = held.clone();
    held.reading();
    let mut fresh = Libraries::new(LibrarySettings::default());
    attach(&mut fresh, 1, &b);
    held.replace(fresh);
    let touched = held.read_ends();
    held.since_read(touched, read);
    assert_eq!(spaces(&held, &b), [1]);
    assert!(spaces(&held, &a).is_empty());
}
