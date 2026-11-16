// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The JSON this plugin WRITES: a minimal, allocation-light writer whose bytes match what serde_json wrote
//! for the 1.5.5 projection (strings escaped as serde_json escapes them, floats by ryu, keys in the order the
//! caller emits them). Reading is sonic-rs (`settings`, `reply`, `projection`).

use std::io::Write as _;

/// `text` as a JSON string, escaped as serde_json escapes it: `"` `\` and the short controls by their short
/// form, every other byte below 0x20 as `\u00xx` (lower-case hex), everything else as is.
pub(crate) fn string(out: &mut Vec<u8>, text: &str) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push(b'"');
    for &b in text.as_bytes() {
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            0x08 => out.extend_from_slice(b"\\b"),
            0x0c => out.extend_from_slice(b"\\f"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            0..=0x1f => {
                out.extend_from_slice(b"\\u00");
                out.push(HEX[usize::from(b >> 4)]);
                out.push(HEX[usize::from(b & 0xf)]);
            }
            _ => out.push(b),
        }
    }
    out.push(b'"');
}

/// A float as JSON: ryu's shortest text, `null` for a value JSON cannot carry (NaN, infinity).
pub(crate) fn float(out: &mut Vec<u8>, value: f64) {
    if value.is_finite() {
        out.extend_from_slice(ryu::Buffer::new().format_finite(value).as_bytes());
    } else {
        out.extend_from_slice(b"null");
    }
}

/// An object under construction: members are written in the order they are added.
pub(crate) struct Obj<'a> {
    out: &'a mut Vec<u8>,
    first: bool,
}

impl<'a> Obj<'a> {
    pub(crate) fn open(out: &'a mut Vec<u8>) -> Self {
        out.push(b'{');
        Obj { out, first: true }
    }

    fn key(&mut self, name: &str) {
        if !self.first {
            self.out.push(b',');
        }
        self.first = false;
        string(self.out, name);
        self.out.push(b':');
    }

    pub(crate) fn str(&mut self, name: &str, value: &str) {
        self.key(name);
        string(self.out, value);
    }

    pub(crate) fn uint(&mut self, name: &str, value: u64) {
        self.key(name);
        // A write into a Vec cannot fail.
        let _ = write!(self.out, "{value}");
    }

    pub(crate) fn int(&mut self, name: &str, value: i64) {
        self.key(name);
        let _ = write!(self.out, "{value}");
    }

    pub(crate) fn bool(&mut self, name: &str, value: bool) {
        self.key(name);
        self.out
            .extend_from_slice(if value { b"true" } else { b"false" });
    }

    pub(crate) fn float(&mut self, name: &str, value: f64) {
        self.key(name);
        float(self.out, value);
    }

    /// A member whose value `fill` writes (an object, an array).
    pub(crate) fn with(&mut self, name: &str, fill: impl FnOnce(&mut Vec<u8>)) {
        self.key(name);
        fill(self.out);
    }

    pub(crate) fn close(self) {
        self.out.push(b'}');
    }
}

/// An array whose elements `each` writes, comma-separated.
pub(crate) fn array<T>(
    out: &mut Vec<u8>,
    items: impl IntoIterator<Item = T>,
    mut each: impl FnMut(&mut Vec<u8>, T),
) {
    out.push(b'[');
    for (i, item) in items.into_iter().enumerate() {
        if i != 0 {
            out.push(b',');
        }
        each(out, item);
    }
    out.push(b']');
}
