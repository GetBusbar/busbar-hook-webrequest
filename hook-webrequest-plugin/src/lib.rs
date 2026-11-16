// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `webrequest` hook as a droppable busbar plugin: the `cdylib` a signed tarball carries (`kind: hook`,
//! identity `busbar-hook-webrequest`, former names `webrequest` and `busbar-webrequest`). It re-exports the logic
//! crate's header and, built with the `dropped-in` feature, exports it as this image's ONE symbol,
//! `busbar_plugin`, with `busbar_plugin_abi::export!`.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

pub use busbar_hook_webrequest::PLUGIN;

#[cfg(feature = "dropped-in")]
busbar_plugin_abi::export!(busbar_hook_webrequest::PLUGIN);
