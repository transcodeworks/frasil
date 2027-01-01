//! What the browser tells a device of its network and of its page: the
//! global `offline` and `online` events, in a page and in a worker, and
//! the page's `visibilitychange`.
//!
//! A page can neither send nor see a WebSocket Ping, so a socket that stops
//! carrying with no error is found lost only when the browser's own
//! connection gives up (transport.md, 3.15, "Keep-alive and silent loss").
//! These events let the device find it sooner when the browser saw the
//! network go: [`Network`] hands them to the device, which tells each of
//! its connections ([`PeerHandle::offline`](crate::peer::PeerHandle::offline),
//! [`PeerHandle::online`](crate::peer::PeerHandle::online),
//! [`PeerHandle::redial_soon`](crate::peer::PeerHandle::redial_soon)). No
//! timer is involved, so a hidden page's throttled timers neither delay
//! nor fake them.

use js_sys::{Function, Reflect};
use std::rc::Rc;
use wasm_bindgen::prelude::*;
use wasm_bindgen::{JsCast, JsValue};

/// What the browser told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Change {
    /// `offline`: the browser finds the network gone. It may be wrong, and
    /// a socket may survive it.
    Offline,
    /// `online`: the browser finds the network back. It is told whether or
    /// not this device heard an `offline` before it, as it did not when
    /// the page opened offline: a connection that waits to dial acts on
    /// any, and each connection knows whether its transport ran at an
    /// `offline`.
    Online,
    /// The page became visible.
    Shown,
}

/// A listener on an event target, taken off it when dropped.
struct Listener {
    target: JsValue,
    kind: &'static str,
    handler: Closure<dyn FnMut()>,
}

impl Drop for Listener {
    fn drop(&mut self) {
        // Taken off before the handler is freed, so that it is never
        // called once freed.
        let _ = call(
            &self.target,
            "removeEventListener",
            self.kind,
            self.handler.as_ref(),
        );
    }
}

/// Calls `target[method](kind, handler)`: `None` when `target` has no such
/// method, as in a host that is no browser, or when it threw.
fn call(target: &JsValue, method: &str, kind: &str, handler: &JsValue) -> Option<()> {
    let function: Function = Reflect::get(target, &JsValue::from_str(method))
        .ok()?
        .dyn_into()
        .ok()?;
    function
        .call2(target, &JsValue::from_str(kind), handler)
        .ok()
        .map(|_| ())
}

/// Adds `handler` to `target` for events of `kind`: `None` when `target`
/// takes no listeners.
fn listen(target: &JsValue, kind: &'static str, handler: Closure<dyn FnMut()>) -> Option<Listener> {
    call(target, "addEventListener", kind, handler.as_ref())?;
    Some(Listener {
        target: target.clone(),
        kind,
        handler,
    })
}

/// A device's listeners on the global scope and, in a page, on its
/// document: one of each kind, whatever the number of its connections. It
/// holds nothing of the device, whose callback it was given; dropped, it
/// takes them off and calls that callback no more.
pub(crate) struct Network {
    _listeners: Vec<Listener>,
}

impl Network {
    /// Listens for `offline` and `online` on the global scope, where a
    /// page's window and a worker's scope both raise them, and, where there
    /// is a `document`, for the page becoming visible: each is handed to
    /// `on` as a [`Change`]. A host that has none of these, such as a
    /// wasm host that is no browser, adds nothing, and `on` is never
    /// called.
    pub(crate) fn listen(on: impl Fn(Change) + 'static) -> Self {
        let on: Rc<dyn Fn(Change)> = Rc::new(on);
        let global = JsValue::from(js_sys::global());
        let mut listeners = Vec::new();

        let told = on.clone();
        let handler = Closure::<dyn FnMut()>::new(move || told(Change::Offline));
        listeners.extend(listen(&global, "offline", handler));

        let told = on.clone();
        let handler = Closure::<dyn FnMut()>::new(move || told(Change::Online));
        listeners.extend(listen(&global, "online", handler));

        let document = Reflect::get(&global, &JsValue::from_str("document")).unwrap_or_default();
        if document.is_object() {
            let page = document.clone();
            let handler = Closure::<dyn FnMut()>::new(move || {
                let state = Reflect::get(&page, &JsValue::from_str("visibilityState"))
                    .ok()
                    .and_then(|state| state.as_string());
                if state.as_deref() == Some("visible") {
                    on(Change::Shown);
                }
            });
            listeners.extend(listen(&document, "visibilitychange", handler));
        }
        Self {
            _listeners: listeners,
        }
    }
}
