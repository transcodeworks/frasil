//! keys.json's `fenced_heals` (keys.md, section 3.9 "Healing"): the heal
//! test at a device behind a waiting checkpoint's fence ([roster.md],
//! 3.15.7 "Following"). Each checkpoint names the events beyond the
//! device's fence, whether it avoids the checkpoint, and the state it uses
//! in each graph. No test is made of a current state that holds a rotation
//! beyond the fence; the used-outside test is made of the state it uses,
//! or, at a device that avoids the checkpoint and has none, of the current
//! state in its place.
//!
//! [roster.md]: ../../../../docs/spec/roster.md

use crate::model;

use frasil_space::keygraph::{Holdings, Kind, heal_due, outside_derives};
use model::Model;
use serde_json::{Value as Json, json};
use std::collections::BTreeSet;

fn text<'a>(value: &'a Json, key: &str) -> &'a str {
    value[key]
        .as_str()
        .unwrap_or_else(|| panic!("{key} is not a string"))
}

#[test]
fn fenced_heals() {
    let mut failures = Vec::new();
    let mut seen = 0;
    let histories: Json = frasil_testkit::vectors::family("keys.json", "fenced_heals");
    for history in histories.as_array().unwrap() {
        let name = text(history, "name");
        for checkpoint in history["checkpoints"].as_array().unwrap() {
            let model = Model::new(history, checkpoint);
            let label = format!("{name} / {}", text(checkpoint, "name"));
            let graph = model.key_graph();
            let artifacts = model.artifacts(&checkpoint["artifacts"]);
            let fence = &checkpoint["fence"];
            let beyond: BTreeSet<&str> = fence["beyond"]
                .as_array()
                .unwrap()
                .iter()
                .map(|l| l.as_str().unwrap())
                .collect();
            let avoiding = fence["avoiding"].as_bool().unwrap();
            for (kind, key) in [(Kind::Content, "content"), (Kind::Grant, "grant")] {
                let holdings = Holdings::new(&graph, &artifacts, kind);
                let current = graph.current(kind);
                let uncitable = current.as_ref().is_some_and(|state| {
                    model
                        .state_name(state)
                        .split('+')
                        .any(|label| beyond.contains(label))
                });
                let used = fence["used"][key]
                    .as_str()
                    .map(|state| model.state(state))
                    .or_else(|| current.clone().filter(|_| uncitable && avoiding));
                let due = (!uncitable)
                    .then(|| heal_due(&graph, &holdings, kind))
                    .flatten();
                let got = match (due, &current, &used) {
                    (Some(heal), Some(state), _) => {
                        json!({"heal": heal.name(), "state": model.state_name(state)})
                    }
                    (None, _, Some(state)) if outside_derives(&graph, &holdings, kind, state) => {
                        json!({"heal": "outside", "state": model.state_name(state)})
                    }
                    _ => json!({"heal": null, "state": null}),
                };
                let want = &checkpoint["fenced_heal"][key];
                if got != *want {
                    failures.push(format!("{label}: {key}\n  got  {got}\n  want {want}"));
                }
                seen += 1;
            }
        }
    }
    assert!(seen >= 8, "{seen} cases");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
