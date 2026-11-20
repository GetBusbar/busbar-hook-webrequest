// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The JSON this plugin WRITES: the 1.5.5 byte spelling and member order, written directly into guarded
//! storage. Reading remains sonic-rs. Every write failure reaches the caller as `Full`.

use std::io::Write as _;

use busbar_plugin_abi::records::Full;
use busbar_plugin_abi::secure::SecureVec;

/// `text` as a JSON string, escaped as serde_json escapes it.
pub(crate) fn string(out: &mut impl std::io::Write, text: &str) -> Result<(), Full> {
    string_parts(out, std::iter::once(text))
}

/// Concatenate borrowed text parts inside one JSON string, without an owned plaintext staging buffer. The bytes
/// between two escapes are written in one write.
pub(crate) fn string_parts<'a>(
    out: &mut impl std::io::Write,
    parts: impl IntoIterator<Item = &'a str>,
) -> Result<(), Full> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.write_all(b"\"").map_err(|_| Full)?;
    for text in parts {
        let bytes = text.as_bytes();
        // Where the bytes not yet written start.
        let mut plain = 0;
        for (at, &b) in bytes.iter().enumerate() {
            let hex;
            let escaped: &[u8] = match b {
                b'"' => b"\\\"",
                b'\\' => b"\\\\",
                0x08 => b"\\b",
                0x0c => b"\\f",
                b'\n' => b"\\n",
                b'\r' => b"\\r",
                b'\t' => b"\\t",
                0..=0x1f => {
                    hex = [
                        b'\\',
                        b'u',
                        b'0',
                        b'0',
                        HEX[usize::from(b >> 4)],
                        HEX[usize::from(b & 0xf)],
                    ];
                    &hex
                }
                _ => continue,
            };
            out.write_all(&bytes[plain..at]).map_err(|_| Full)?;
            out.write_all(escaped).map_err(|_| Full)?;
            plain = at + 1;
        }
        out.write_all(&bytes[plain..]).map_err(|_| Full)?;
    }
    out.write_all(b"\"").map_err(|_| Full)
}

/// An object under construction: members are written in the order they are added.
pub(crate) struct Obj<'a> {
    out: &'a mut SecureVec,
    first: bool,
}

impl<'a> Obj<'a> {
    pub(crate) fn open(out: &'a mut SecureVec) -> Result<Self, Full> {
        out.write_all(b"{").map_err(|_| Full)?;
        Ok(Obj { out, first: true })
    }

    fn key(&mut self, name: &str) -> Result<(), Full> {
        if !self.first {
            self.out.write_all(b",").map_err(|_| Full)?;
        }
        self.first = false;
        string(self.out, name)?;
        self.out.write_all(b":").map_err(|_| Full)
    }

    pub(crate) fn str(&mut self, name: &str, value: &str) -> Result<(), Full> {
        self.key(name)?;
        string(self.out, value)
    }

    pub(crate) fn uint(&mut self, name: &str, value: u64) -> Result<(), Full> {
        self.key(name)?;
        write!(self.out, "{value}").map_err(|_| Full)
    }

    pub(crate) fn int(&mut self, name: &str, value: i64) -> Result<(), Full> {
        self.key(name)?;
        write!(self.out, "{value}").map_err(|_| Full)
    }

    pub(crate) fn bool(&mut self, name: &str, value: bool) -> Result<(), Full> {
        self.key(name)?;
        self.out
            .write_all(if value { b"true" } else { b"false" })
            .map_err(|_| Full)
    }

    /// A float member: ryu's shortest text, `null` for a value JSON cannot carry.
    pub(crate) fn float(&mut self, name: &str, value: f64) -> Result<(), Full> {
        self.key(name)?;
        if value.is_finite() {
            self.out
                .write_all(ryu::Buffer::new().format_finite(value).as_bytes())
        } else {
            self.out.write_all(b"null")
        }
        .map_err(|_| Full)
    }

    /// A member whose value `fill` writes.
    pub(crate) fn with(
        &mut self,
        name: &str,
        fill: impl FnOnce(&mut SecureVec) -> Result<(), Full>,
    ) -> Result<(), Full> {
        self.key(name)?;
        fill(self.out)
    }

    pub(crate) fn close(self) -> Result<(), Full> {
        self.out.write_all(b"}").map_err(|_| Full)
    }
}

/// An array whose elements `each` writes, comma-separated.
pub(crate) fn array<T>(
    out: &mut SecureVec,
    items: impl IntoIterator<Item = T>,
    mut each: impl FnMut(&mut SecureVec, T) -> Result<(), Full>,
) -> Result<(), Full> {
    out.write_all(b"[").map_err(|_| Full)?;
    for (i, item) in items.into_iter().enumerate() {
        if i != 0 {
            out.write_all(b",").map_err(|_| Full)?;
        }
        each(out, item)?;
    }
    out.write_all(b"]").map_err(|_| Full)
}
