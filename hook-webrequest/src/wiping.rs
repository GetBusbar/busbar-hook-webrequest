// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The wiping owners the request-path modules hold, named here (outside the request-path marker) so
//! the marked modules name no `zeroize` type: readable transient text and URL fragments use the
//! standard wiping owner. SDK `Held` remains opaque and is reserved for material that must not be
//! read back by plugin code.

use zeroize::Zeroizing;

/// Transient readable text, wiped on drop.
pub(crate) type Text = Zeroizing<String>;
/// Transient readable URL fragments, wiped on drop.
pub(crate) type Parts = Zeroizing<Vec<String>>;

/// `value` under the standard wiping owner.
pub(crate) fn wiping<T: zeroize::Zeroize>(value: T) -> impl std::ops::Deref<Target = T> {
    Zeroizing::new(value)
}

/// `value` as an owned wiping bytes owner for the SDK's captured credential.
pub(crate) fn captured_bytes(value: Vec<u8>) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(value)
}
