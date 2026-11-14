// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The **webrequest forwarder as a droppable busbar plugin** — the `cdylib` a signed tarball of the
//! forwarder carries (`kind: hook`, alias `webrequest`).
//!
//! The logic crate re-exported whole, and its door (`busbar_hook_webrequest::door`) exported as
//! this image's ONE symbol, `busbar_plugin_door` (`export_door!`). The logic crate holds no `unsafe`
//! and exports nothing, so a build that links it carries no door symbol.

#![forbid(unsafe_code)]

pub use busbar_hook_webrequest::{door, MACRO_DOOR};

/// The exported door, behind `dropped-in` (the cdylib build only): the macro's `#[unsafe(no_mangle)]` symbol
/// is the one export, and needs no `unsafe_code` allowance.
#[cfg(feature = "dropped-in")]
busbar_contract::export_door!(busbar_hook_webrequest::door);
