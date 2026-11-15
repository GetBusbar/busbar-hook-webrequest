// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The wiping owners the request-path modules hold, named here (outside the request-path marker) so
//! the marked modules name no `zeroize` item: readable transient text and URL fragments use the
//! SDK's secure types. SDK `Held` remains opaque and is reserved for material that must not be
//! read back by plugin code.

use busbar_contract::secure::{SecureString, SecureVec};

/// Transient readable text, wiped on drop.
pub(crate) type Text = SecureString;
/// Transient readable URL fragments, each wiped on drop.
pub(crate) type Parts = Vec<SecureString>;

/// Owns a value and wipes it when dropped, on return and on unwind alike.
struct WipeOnDrop<R: zeroize::Zeroize>(R);

impl<R: zeroize::Zeroize> Drop for WipeOnDrop<R> {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

/// `read` over `value`, then `value` wiped (also when `read` unwinds).
pub(crate) fn read_wiped<R: zeroize::Zeroize, T>(value: R, read: impl FnOnce(&R) -> T) -> T {
    let owned = WipeOnDrop(value);
    read(&owned.0)
}

/// `value` as an owned wiping bytes owner for the SDK's captured credential.
pub(crate) fn captured_bytes(value: Vec<u8>) -> SecureVec {
    SecureVec::from(value)
}
