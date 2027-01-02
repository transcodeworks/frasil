//! `frasil::Error` as a JavaScript `Error` named `FrasilError`.
//!
//! Every error carries three fields besides its message:
//!
//! - `code`, stable: [`frasil::Error::code`]. For a check of the
//!   specification that failed, it is the class in snake case, as the wire
//!   writes it (overview.md, "Error classes"). For the client's own
//!   failures it is the variant's name in snake case: `store`, `conflict`,
//!   `no_randomness`, `unknown_space`, `unknown_stream`, `not_allowed`,
//!   `sync_before_writing`, `rotation_due`, `adapter`,
//!   `operation_too_large`, `connection`, `peer_refused`, `timeout`, `delayed`,
//!   `limit_passed`, `unsupported`, `released`, `incompatible_data`,
//!   `other_revision`, `needs_later_version`, `unhosted`; and
//!   `invalid_input` for an argument that does not read. This binding adds
//!   `cancelled` for a reader's call that was asked to stop, and `index` for
//!   a failure of the local index that is not Frasil's own.
//! - `class`, for a failed check of the specification: the class as the
//!   specification names it, such as `Malformed`.
//! - `whatToDo`: `frasil::Error::what_to_do`, a sentence an application can
//!   show or log.
//! - `status` and `peerCode`, for `peer_refused`, when the refusal carried
//!   them: `frasil::Error::peer_status` and `frasil::Error::peer_code`.

use frasil::Error;
use js_sys::Reflect;
use wasm_bindgen::JsValue;

/// The name every error this binding throws carries.
const NAME: &str = "FrasilError";

/// `error` as the value JavaScript receives.
pub(crate) fn error(error: Error) -> JsValue {
    let class = error.class_name().map(JsValue::from_str);
    let value = with_code(&error.code(), &error.to_string(), error.what_to_do(), class);
    // Defining properties on a fresh `Error` cannot fail.
    if let Some(status) = error.peer_status() {
        let _ = Reflect::set(&value, &"status".into(), &status.into());
    }
    if let Some(code) = error.peer_code() {
        let _ = Reflect::set(&value, &"peerCode".into(), &code.into());
    }
    value
}

/// An error with this code, message, advice and class.
fn with_code(code: &str, message: &str, what_to_do: &str, class: Option<JsValue>) -> JsValue {
    let error = js_sys::Error::new(message);
    error.set_name(NAME);
    // Defining properties on a fresh `Error` cannot fail.
    let _ = Reflect::set(&error, &"code".into(), &code.into());
    let _ = Reflect::set(&error, &"whatToDo".into(), &what_to_do.into());
    if let Some(class) = class {
        let _ = Reflect::set(&error, &"class".into(), &class);
    }
    error.into()
}

/// An index's error as the value JavaScript receives: Frasil's own as
/// [`error`] gives them, the others under `index`.
#[cfg(feature = "index")]
pub(crate) fn index_error(failure: frasil::index::Error) -> JsValue {
    match failure {
        frasil::index::Error::Frasil(inner) => error(inner),
        other => with_code(
            "index",
            &other.to_string(),
            "Check the query or the schema; the index rebuilds from the device's replicas.",
            None,
        ),
    }
}

/// Converts `frasil`'s results for JavaScript with `?`.
pub(crate) trait Js<T> {
    /// The result, with the error converted.
    fn js(self) -> Result<T, JsValue>;
}

impl<T> Js<T> for frasil::Result<T> {
    fn js(self) -> Result<T, JsValue> {
        self.map_err(error)
    }
}

/// A call that was asked to stop before it ended: `cancelled`. The
/// TypeScript layer asks, and gives its caller the reason it was given.
pub(crate) fn cancelled() -> JsValue {
    with_code(
        "cancelled",
        "the call was cancelled",
        "Call again; nothing was changed.",
        None,
    )
}

/// An argument JavaScript passed that does not convert: `invalid_input`.
pub(crate) fn invalid(message: &str) -> JsValue {
    with_code(
        "invalid_input",
        message,
        Error::Invalid("").what_to_do(),
        None,
    )
}
