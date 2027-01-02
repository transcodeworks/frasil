//! Where a space stands with the sources the device syncs it with: its
//! status, the waits for it to be caught up, and a feed of its changes for
//! the TypeScript layer's observed store.

use crate::convert::{Obj, array};
use crate::error::{Js, invalid};
use crate::promise;
use crate::space::Space;
use frasil::{SyncSource, SyncState, SyncStatus};
use js_sys::Promise;
use std::cell::RefCell;
use std::rc::Rc;
use wasm_bindgen::prelude::*;

/// A state as the TypeScript layer names it.
pub(crate) fn state_name(state: SyncState) -> &'static str {
    match state {
        SyncState::CatchingUp => "catchingUp",
        SyncState::CaughtUp => "caughtUp",
        SyncState::Away => "away",
        _ => "notYet",
    }
}

/// A source: `{ peer }` by its URL, or `{ member }` by its ID.
fn source_out(source: &SyncSource) -> JsValue {
    match source {
        SyncSource::Peer(url) => Obj::new().set("peer", url.as_str()).build(),
        SyncSource::Member(id) => Obj::new().set("member", id.to_string()).build(),
        _ => Obj::new().build(),
    }
}

/// A status as the TypeScript layer reads it.
fn status_out(status: &SyncStatus) -> JsValue {
    Obj::new()
        .set("state", state_name(status.state))
        .set(
            "sources",
            array(&status.sources, |source| {
                Obj::new()
                    .set("source", source_out(&source.source))
                    .set("listed", source.listed)
                    .set("caughtUp", source.caught_up)
                    .build()
            }),
        )
        .set(
            "caughtUpAt",
            status
                .caught_up_at
                .map_or(JsValue::NULL, |at| JsValue::from_f64(at as f64)),
        )
        .set("caughtUpWith", array(&status.caught_up_with, source_out))
        .set("pendingChanges", JsValue::from(status.pending_changes))
        .set("paused", status.paused)
        .build()
}

#[wasm_bindgen]
impl Space {
    /// Where the space stands with the sources this device syncs it with,
    /// as `{ state, sources, caughtUpAt, caughtUpWith, pendingChanges,
    /// paused }`.
    #[wasm_bindgen(js_name = syncStatus)]
    pub fn sync_status(&self) -> Promise {
        let space = self.inner.clone();
        promise(async move { Ok(status_out(&space.sync_status().await)) })
    }

    /// Resolves with the status as soon as the space is caught up, at once
    /// when it is; rejects with `timeout` after `within_ms` milliseconds,
    /// and with `not_allowed` once the device closes.
    #[wasm_bindgen(js_name = waitCaughtUp)]
    pub fn wait_caught_up(&self, within_ms: f64) -> Promise {
        let space = self.inner.clone();
        let within = crate::reads::wait(within_ms);
        promise(async move { Ok(status_out(&space.wait_caught_up(within).await.js()?)) })
    }

    /// As `waitCaughtUp`, until the device is caught up with an always-on
    /// peer.
    #[wasm_bindgen(js_name = waitCaughtUpWithPeer)]
    pub fn wait_caught_up_with_peer(&self, within_ms: f64) -> Promise {
        let space = self.inner.clone();
        let within = crate::reads::wait(within_ms);
        promise(async move {
            Ok(status_out(
                &space.wait_caught_up_with_peer(within).await.js()?,
            ))
        })
    }

    /// The changes of the space's status from now on.
    #[wasm_bindgen(js_name = syncChanges)]
    pub fn sync_changes(&self) -> SyncChanges {
        SyncChanges {
            inner: Rc::new(RefCell::new(Some(self.inner.observe_sync()))),
        }
    }
}

/// The changes of a space's status, as `Space.syncChanges()` gives them.
#[wasm_bindgen]
pub struct SyncChanges {
    inner: Rc<RefCell<Option<frasil::Observed<SyncStatus>>>>,
}

#[wasm_bindgen]
impl SyncChanges {
    /// Resolves to `true` at the next change of the status, `undefined`
    /// once the device is gone. One call at a time.
    pub fn next(&self) -> Result<Promise, JsValue> {
        let slot = self.inner.clone();
        let mut feed = slot
            .try_borrow_mut()
            .ok()
            .and_then(|mut held| held.take())
            .ok_or_else(|| invalid("SyncChanges.next is already waiting."))?;
        Ok(promise(async move {
            let changed = feed.changed().await.is_some();
            if let Ok(mut back) = slot.try_borrow_mut() {
                *back = Some(feed);
            }
            Ok(if changed {
                JsValue::TRUE
            } else {
                JsValue::UNDEFINED
            })
        }))
    }
}
