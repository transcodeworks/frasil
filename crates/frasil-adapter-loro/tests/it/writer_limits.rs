//! A writer runs step 4 of the checks on what it is about to sign
//! (adapter-loro.md, 3.1 Writing): operations past its limits are written in
//! more than one unit, each of which passes, or not at all.

use frasil_adapter_loro::write::{WriteError, Writer, export_since};
use frasil_adapter_loro::{BlobMeta, Content, Incarnation};
use loro::LoroDoc;

fn incarnation() -> Incarnation {
    Incarnation {
        space: [1; 32],
        stream: [2; 16],
        author: [3; 32],
        incarnation: 1,
    }
}

#[test]
fn an_update_over_a_limit_is_divided_into_units_that_each_pass() {
    let doc = LoroDoc::new();
    let mut writer = Writer::new(&doc, incarnation()).unwrap();
    let peer = incarnation().peer();
    // One commit of more operations than a unit may carry: 2^20 + 16 rows
    // in the operations tables.
    let map = doc.get_map("m");
    for i in 0..(1i64 << 20) + 16 {
        map.insert(&format!("k{}", i % 1024), i).unwrap();
    }
    doc.commit();
    let end = doc.oplog_vv().get(&peer).copied().unwrap();
    // One blob of them all: every replica refuses it.
    let (whole, _) = export_since(&doc, peer, 0).unwrap().unwrap();
    assert!(BlobMeta::read(&whole).is_none());
    // As one unit, the writer does not write them.
    let mut single = writer;
    assert!(matches!(
        single.edit(&doc),
        Err(WriteError::OverLimit { .. })
    ));
    // As edits, it divides them.
    let contents = writer.edits(&doc).unwrap();
    assert!(contents.len() >= 2, "{} units", contents.len());
    let replica = LoroDoc::new();
    let mut next = 0;
    for content in &contents {
        let Content::Ops { blob, .. } = content else {
            panic!("an edit");
        };
        let meta = BlobMeta::read(blob).expect("each unit passes step 4");
        let span = meta.spans[&peer];
        assert_eq!(span.start, next);
        next = span.end;
        replica.import(blob).unwrap();
    }
    assert_eq!(next, end);
    assert_eq!(replica.get_deep_value(), doc.get_deep_value());
    assert!(writer.edits(&doc).unwrap().is_empty());
}

/// Many small operations in one commit: about `n` times 40 bytes of
/// Loro's.
fn many(doc: &LoroDoc, n: usize) {
    let text = doc.get_text("t");
    let map = doc.get_map("m");
    for i in 0..n {
        text.insert(text.len_unicode(), &format!("{i:07} {}\n", i * 7919))
            .unwrap();
        if i % 3 == 0 {
            map.insert(&format!("k{i}"), i as i64).unwrap();
        }
    }
}

/// Whether `content` is at most `most` bytes.
fn at_most(most: usize) -> impl Fn(&Content) -> bool {
    move |content: &Content| content.encode().len() <= most
}

#[test]
fn operations_over_a_byte_budget_are_divided_in_counter_order_at_change_ends() {
    let doc = LoroDoc::new();
    let mut writer = Writer::new(&doc, incarnation()).unwrap();
    let peer = incarnation().peer();
    many(&doc, 60_000);
    doc.commit();
    let end = doc.oplog_vv().get(&peer).copied().unwrap();
    let (whole, _) = export_since(&doc, peer, 0).unwrap().unwrap();
    let most = 300_000;
    assert!(whole.len() > 3 * most, "{} bytes", whole.len());

    let contents = writer.edits_fitting(&doc, at_most(most)).unwrap();
    assert!(contents.len() >= 4, "{} units", contents.len());
    let mut next = 0;
    let mut blobs = Vec::new();
    for content in &contents {
        assert!(content.encode().len() <= most);
        let Content::Ops {
            blob, incarnation, ..
        } = content
        else {
            panic!("an edit");
        };
        assert_eq!(*incarnation, 1);
        let meta = BlobMeta::read(blob).expect("each unit passes step 4");
        let span = meta.spans[&peer];
        assert_eq!(span.start, next);
        // Each ends where one of Loro's changes ends.
        let change = doc.get_change(loro::ID::new(peer, span.end - 1)).unwrap();
        assert_eq!(change.id.counter + change.len as i32, span.end);
        next = span.end;
        blobs.push(blob.clone());
    }
    assert_eq!(next, end);
    // Each takes as many changes as fit: no two after each other fit as one.
    assert!(
        contents
            .windows(2)
            .all(|pair| pair[0].encode().len() + pair[1].encode().len() > most)
    );
    // In order, or last first: the same document.
    for order in [blobs.clone(), blobs.iter().rev().cloned().collect()] {
        let replica = LoroDoc::new();
        for blob in &order {
            replica.import(blob).unwrap();
        }
        assert_eq!(replica.get_deep_value(), doc.get_deep_value());
    }
    assert!(
        writer
            .edits_fitting(&doc, at_most(most))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn operations_that_fit_are_one_unit_as_an_edit_writes_it() {
    let doc = LoroDoc::new();
    let writer = Writer::new(&doc, incarnation()).unwrap();
    many(&doc, 5_000);
    let mut single = writer;
    let one = single.edit(&doc).unwrap().unwrap();
    let mut fitting = writer;
    let contents = fitting
        .edits_fitting(&doc, at_most(one.encode().len()))
        .unwrap();
    assert_eq!(contents, [one]);
    assert_eq!(fitting, single);
}

#[test]
fn a_change_over_the_byte_budget_is_not_written() {
    let doc = LoroDoc::new();
    let mut writer = Writer::new(&doc, incarnation()).unwrap();
    let peer = incarnation().peer();
    many(&doc, 1_000);
    doc.commit();
    // One operation: one change, whatever its size.
    doc.get_map("m")
        .insert("long", "x".repeat(400_000))
        .unwrap();
    doc.commit();
    many(&doc, 1_000);
    let before = writer;
    let refused = writer.edits_fitting(&doc, at_most(300_000));
    assert!(
        matches!(refused, Err(WriteError::OverLimit { peer: p, .. }) if p == peer),
        "{refused:?}"
    );
    assert_eq!(writer, before, "nothing is taken");
    // With room for it, it goes.
    let contents = writer.edits_fitting(&doc, at_most(500_000)).unwrap();
    assert!(!contents.is_empty());
}
