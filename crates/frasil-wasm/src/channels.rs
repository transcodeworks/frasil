//! A space's named live channels (ext-ephemeral.md), as a JavaScript
//! class over bytes: `frasil::RawChannel`, its messages and its values.
//!
//! The TypeScript layer encodes a typed channel's data as the UTF-8 of
//! `JSON.stringify` and decodes what arrives with `JSON.parse`, so that a
//! browser and a device on `frasil`'s typed `Channel` read each other's
//! messages and values. Presence is the channel named `presence`, which
//! the TypeScript layer reads with presence's calls.
//!
//! - A sender crosses as `{ device, person, level }`: the device's and the
//!   person's IDs as hex (`person` is `undefined` when this device does
//!   not know it) and the level's name.
//! - A message crosses as `{ from, data }`, and a value as
//!   `{ from, data, age }`, `data` a `Uint8Array` and `age` in
//!   milliseconds.

use crate::convert::{Obj, array, bytes, id, items};
use crate::error::{Js, invalid};
use crate::promise;
use crate::space::Space;
use crate::streams::Document;
use frasil::{ChannelValue, MemberId, Sender, StreamId};
use js_sys::Promise;
use std::cell::RefCell;
use std::rc::Rc;
use wasm_bindgen::prelude::*;

/// A named live channel of a space, over bytes.
#[wasm_bindgen]
pub struct Channel {
    inner: frasil::RawChannel,
}

#[wasm_bindgen]
impl Space {
    /// The space's live channel of `name` (`frasil::Space::raw_channel`):
    /// `invalid_input` for a name the channel refuses.
    #[wasm_bindgen(js_name = rawChannel)]
    pub fn raw_channel(&self, name: String) -> Result<Channel, JsValue> {
        let inner = self.inner().raw_channel(&name).js()?;
        Ok(Channel { inner })
    }
}

#[wasm_bindgen]
impl Document {
    /// The space's live channel of `name`, narrowed to this document.
    #[wasm_bindgen(js_name = rawChannel)]
    pub fn raw_channel(&self, name: String) -> Result<Channel, JsValue> {
        let inner = self
            .inner
            .space()
            .raw_channel(&name)
            .js()?
            .scoped(self.inner.id());
        Ok(Channel { inner })
    }
}

/// A sender as JavaScript receives it.
fn sender(from: &Sender) -> JsValue {
    Obj::new()
        .set("device", from.device.to_string())
        .set(
            "person",
            from.person
                .map_or(JsValue::UNDEFINED, |person| person.to_string().into()),
        )
        .set("level", from.level.name())
        .build()
}

/// A value as JavaScript receives it.
fn value(held: &ChannelValue<Vec<u8>>) -> JsValue {
    Obj::new()
        .set("from", sender(&held.from))
        .set("data", bytes(&held.data))
        .set("age", JsValue::from_f64(held.age.as_secs_f64() * 1000.0))
        .build()
}

/// A list of values as JavaScript receives it.
fn values(held: &[ChannelValue<Vec<u8>>]) -> JsValue {
    array(held, value)
}

#[wasm_bindgen]
impl Channel {
    /// The same name, narrowed to a stream: 32 hex digits.
    pub fn scoped(&self, stream: String) -> Result<Channel, JsValue> {
        let stream = id::<StreamId>(&stream)?;
        Ok(Channel {
            inner: self.inner.scoped(stream),
        })
    }

    /// Sends a message to every member connected now.
    pub fn send(&self, data: Vec<u8>) -> Promise {
        let channel = self.inner.clone();
        promise(async move {
            channel.send(&data).await.js()?;
            Ok(JsValue::UNDEFINED)
        })
    }

    /// Sends a message to 1 to 16 devices, an array of their IDs.
    #[wasm_bindgen(js_name = sendTo)]
    pub fn send_to(&self, devices: JsValue, data: Vec<u8>) -> Result<Promise, JsValue> {
        let devices = items(&devices, "the devices")?
            .iter()
            .map(|device| {
                device
                    .as_string()
                    .ok_or_else(|| invalid("each device is an ID."))
                    .and_then(|text| id::<MemberId>(&text))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let channel = self.inner.clone();
        Ok(promise(async move {
            channel.send_to(&devices, &data).await.js()?;
            Ok(JsValue::UNDEFINED)
        }))
    }

    /// The messages other devices send, from when the promise resolves.
    pub fn subscribe(&self) -> Promise {
        let channel = self.inner.clone();
        promise(async move {
            let messages = channel.subscribe().await.js()?;
            Ok(Messages {
                inner: Rc::new(RefCell::new(Some(messages))),
            }
            .into())
        })
    }

    /// Sets this device's value. Empty data is refused: clear instead.
    pub fn set(&self, data: Vec<u8>) -> Promise {
        let channel = self.inner.clone();
        promise(async move {
            channel.set(&data).await.js()?;
            Ok(JsValue::UNDEFINED)
        })
    }

    /// Clears this device's value.
    pub fn clear(&self) -> Promise {
        let channel = self.inner.clone();
        promise(async move {
            channel.clear().await.js()?;
            Ok(JsValue::UNDEFINED)
        })
    }

    /// This device's own value, `undefined` when it has set none.
    pub fn mine(&self) -> JsValue {
        self.inner
            .mine()
            .map_or(JsValue::UNDEFINED, |data| bytes(&data))
    }

    /// This device's own value as an entry, `undefined` when it has set
    /// none (`frasil::RawChannel::me`).
    pub fn me(&self) -> Promise {
        let channel = self.inner.clone();
        promise(async move {
            Ok(channel
                .me()
                .await
                .map_or(JsValue::UNDEFINED, |own| value(&own)))
        })
    }

    /// The other devices' values held now.
    pub fn values(&self) -> Promise {
        let channel = self.inner.clone();
        promise(async move { Ok(values(&channel.values().await)) })
    }

    /// The other devices' values now, and again after each change.
    pub fn watch(&self) -> ChannelValues {
        ChannelValues {
            inner: Rc::new(RefCell::new(Some(self.inner.watch()))),
        }
    }
}

/// The messages of a channel, from the moment the subscription started.
#[wasm_bindgen]
pub struct Messages {
    /// Lent to the one `next()` in flight, and given back when it settles.
    inner: Rc<RefCell<Option<frasil::Messages<Vec<u8>>>>>,
}

#[wasm_bindgen]
impl Messages {
    /// The next message, `{ from, data }`; `undefined` once the device is
    /// gone. One call at a time.
    pub fn next(&self) -> Result<Promise, JsValue> {
        let slot = self.inner.clone();
        let mut messages = slot
            .try_borrow_mut()
            .ok()
            .and_then(|mut held| held.take())
            .ok_or_else(|| invalid("Messages.next is already waiting."))?;
        Ok(promise(async move {
            let message = messages.next().await;
            if let Ok(mut back) = slot.try_borrow_mut() {
                *back = Some(messages);
            }
            Ok(message.map_or(JsValue::UNDEFINED, |message| {
                Obj::new()
                    .set("from", sender(&message.from))
                    .set("data", bytes(&message.data))
                    .build()
            }))
        }))
    }
}

/// The values of a channel, each time they change.
#[wasm_bindgen]
pub struct ChannelValues {
    /// Lent to the one `next()` in flight, and given back when it settles.
    inner: Rc<RefCell<Option<frasil::Values<Vec<u8>>>>>,
}

#[wasm_bindgen]
impl ChannelValues {
    /// The values now, at the first call; then the values once they have
    /// changed; `undefined` once the device is gone. One call at a time.
    pub fn next(&self) -> Result<Promise, JsValue> {
        let slot = self.inner.clone();
        let mut watch = slot
            .try_borrow_mut()
            .ok()
            .and_then(|mut held| held.take())
            .ok_or_else(|| invalid("ChannelValues.next is already waiting."))?;
        Ok(promise(async move {
            let list = watch.next().await;
            if let Ok(mut back) = slot.try_borrow_mut() {
                *back = Some(watch);
            }
            Ok(list.map_or(JsValue::UNDEFINED, |list| values(&list)))
        }))
    }
}

#[cfg(test)]
mod tests {
    //! The data of a typed channel as the TypeScript layer writes it, the
    //! UTF-8 of `JSON.stringify`, beside what `frasil`'s typed channel
    //! writes, `serde_json::to_vec`: the same bytes for strings, booleans,
    //! integers, `null`, arrays, and objects whose keys are in the
    //! struct's order; integral floats differ in form, and each side
    //! reads the other's.

    use crate::convert::Obj;
    use js_sys::{Array, JSON};
    use serde::{Deserialize, Serialize};
    use wasm_bindgen::JsValue;

    /// The bytes the TypeScript layer sends for `value`.
    fn stringified(value: &JsValue) -> Vec<u8> {
        JSON::stringify(value)
            .ok()
            .and_then(|text| text.as_string())
            .map(String::into_bytes)
            .unwrap_or_default()
    }

    #[derive(Serialize, Deserialize, Debug, PartialEq)]
    struct Here {
        name: String,
        colour: String,
        away: bool,
        tabs: u32,
        since: i64,
        doing: Option<String>,
        tags: Vec<String>,
    }

    #[derive(Serialize, Deserialize, Debug, PartialEq)]
    struct Cursor {
        x: f32,
        y: f64,
    }

    /// Text that JSON escapes, and text it carries as it is.
    const AWKWARD: &str =
        "\"quoted\" \\ back\nline\ttab\r\u{1}\u{1f}\u{7f} é 文字 🙂 </script> \u{2028}";

    #[wasm_bindgen_test::wasm_bindgen_test]
    fn a_browser_writes_the_bytes_a_typed_channel_writes() {
        // A struct, its fields in order.
        let here = Here {
            name: AWKWARD.to_owned(),
            colour: "#7a5cff".to_owned(),
            away: false,
            tabs: 3,
            since: -9_007_199_254_740_991,
            doing: None,
            tags: vec!["a".to_owned(), String::new()],
        };
        let tags = Array::new();
        tags.push(&"a".into());
        tags.push(&"".into());
        let object = Obj::new()
            .set("name", AWKWARD)
            .set("colour", "#7a5cff")
            .set("away", false)
            .set("tabs", 3)
            .set("since", -9_007_199_254_740_991.0)
            .set("doing", JsValue::NULL)
            .set("tags", tags)
            .build();
        let rust = serde_json::to_vec(&here).unwrap_or_default();
        assert_eq!(stringified(&object), rust);

        // Bare values.
        for (value, rust) in [
            (JsValue::TRUE, serde_json::to_vec(&true)),
            (JsValue::from_str(AWKWARD), serde_json::to_vec(AWKWARD)),
            (JsValue::from_f64(42.0), serde_json::to_vec(&42_u8)),
            (JsValue::from_f64(0.1), serde_json::to_vec(&0.1_f64)),
            (JsValue::from_f64(-2.5), serde_json::to_vec(&-2.5_f32)),
            (JsValue::NULL, serde_json::to_vec(&None::<u8>)),
        ] {
            assert_eq!(stringified(&value), rust.unwrap_or_default());
        }
    }

    #[wasm_bindgen_test::wasm_bindgen_test]
    fn integral_floats_differ_in_form_and_each_side_reads_the_other() {
        let rust = Cursor { x: 120.0, y: 48.0 };
        let written = serde_json::to_vec(&rust).unwrap_or_default();
        assert_eq!(written, br#"{"x":120.0,"y":48.0}"#);
        let object = Obj::new().set("x", 120.0).set("y", 48.0).build();
        let browser = stringified(&object);
        assert_eq!(browser, br#"{"x":120,"y":48}"#);
        // Rust reads the browser's.
        assert_eq!(serde_json::from_slice::<Cursor>(&browser).ok(), Some(rust));
        // The browser reads Rust's.
        let text = String::from_utf8(written).unwrap_or_default();
        let read = JSON::parse(&text).unwrap_or(JsValue::UNDEFINED);
        assert_eq!(stringified(&read), browser);
    }

    #[wasm_bindgen_test::wasm_bindgen_test]
    fn a_missing_field_reads_as_none_and_none_writes_null() {
        // `undefined` is left out by the browser: an `Option` field reads
        // it as `None`. `None` is written as `null`, which the browser
        // reads as `null`.
        let object = Obj::new()
            .set("name", "Ada")
            .set("colour", "#000")
            .set("away", true)
            .set("tabs", 1)
            .set("since", 0)
            .set("doing", JsValue::UNDEFINED)
            .set("tags", Array::new())
            .build();
        let read: Option<Here> = serde_json::from_slice(&stringified(&object)).ok();
        assert_eq!(read.map(|here| here.doing), Some(None));
    }

    /// What a typed channel of `T` reads of the bytes a browser sends for
    /// `value`: `None` is a value the device skips and counts.
    fn read<T: serde::de::DeserializeOwned>(value: &JsValue) -> Option<T> {
        serde_json::from_slice(&stringified(value)).ok()
    }

    #[derive(Deserialize, Debug, PartialEq)]
    struct Cell {
        column: u32,
        row: i64,
    }

    #[wasm_bindgen_test::wasm_bindgen_test]
    fn an_integer_field_reads_a_browsers_whole_number_and_refuses_a_fraction() {
        // The browser has one number type and writes a whole number with
        // no fraction, which an integer field reads.
        let whole = Obj::new().set("column", 120.0).set("row", -3.0).build();
        assert_eq!(stringified(&whole), br#"{"column":120,"row":-3}"#);
        assert_eq!(
            read::<Cell>(&whole),
            Some(Cell {
                column: 120,
                row: -3
            })
        );
        // A fraction, and a negative number in an unsigned field, are
        // refused.
        let fraction = Obj::new().set("column", 120.5).set("row", 0).build();
        assert_eq!(read::<Cell>(&fraction), None);
        let negative = Obj::new().set("column", -1).set("row", 0).build();
        assert_eq!(read::<Cell>(&negative), None);
        // Past 2^53 the browser holds the nearest number, not the integer.
        let large = serde_json::to_string(&u64::MAX).unwrap_or_default();
        assert_eq!(large, "18446744073709551615");
        let held = JSON::parse(&large).unwrap_or(JsValue::UNDEFINED);
        assert_eq!(stringified(&held), b"18446744073709552000");
        assert_eq!(read::<u64>(&held), None);
    }

    #[wasm_bindgen_test::wasm_bindgen_test]
    fn what_json_cannot_say_a_typed_channel_refuses() {
        // `NaN` and the infinities are `null` from both sides, which a
        // float field refuses and an `Option` of one reads as `None`.
        let nowhere = Obj::new()
            .set("x", f64::NAN)
            .set("y", f64::INFINITY)
            .build();
        assert_eq!(stringified(&nowhere), br#"{"x":null,"y":null}"#);
        assert_eq!(read::<Cursor>(&nowhere), None);
        let rust = Cursor {
            x: f32::NAN,
            y: f64::NEG_INFINITY,
        };
        assert_eq!(
            serde_json::to_vec(&rust).unwrap_or_default(),
            br#"{"x":null,"y":null}"#
        );
        assert_eq!(
            read::<Option<f64>>(&JsValue::from_f64(f64::NAN)),
            Some(None)
        );
        // A field left out, as one set to `undefined` is, is refused
        // where the field is no `Option`.
        let half = Obj::new()
            .set("x", 1.5)
            .set("y", JsValue::UNDEFINED)
            .build();
        assert_eq!(stringified(&half), br#"{"x":1.5}"#);
        assert_eq!(read::<Cursor>(&half), None);
        // Bytes are an array of numbers in Rust and an object of indexes
        // from a `Uint8Array`; a `Map` is `{}`.
        let bytes = JsValue::from(js_sys::Uint8Array::from(&[1_u8, 2][..]));
        assert_eq!(stringified(&bytes), br#"{"0":1,"1":2}"#);
        assert_eq!(read::<Vec<u8>>(&bytes), None);
        assert_eq!(serde_json::to_vec(&[1_u8, 2]).unwrap_or_default(), b"[1,2]");
        let numbers = Array::new();
        numbers.push(&1.into());
        numbers.push(&2.into());
        assert_eq!(read::<Vec<u8>>(&numbers.into()), Some(vec![1, 2]));
        assert_eq!(stringified(&js_sys::Map::new().into()), b"{}");
        // Half of a character outside the basic plane, as a string cut in
        // the middle of an emoji holds, is escaped by the browser and
        // refused as a string.
        let cut = JsValue::from(js_sys::JsString::from_char_code2(0x61, 0xd83d));
        assert_eq!(stringified(&cut), br#""a\ud83d""#);
        assert_eq!(read::<String>(&cut), None);
    }
}
