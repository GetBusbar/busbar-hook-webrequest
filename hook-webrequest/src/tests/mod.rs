// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Unit tests of the plugin's own meaning: the settings and their `migrate`, the projection, the reply rules.
//! The plugin itself is driven through the SDK's suites in `hook-webrequest-plugin/tests/conformance.rs`.

mod forwarder_tests;
mod generic_view;
mod projection_tests;
mod reply_tests;
mod settings_tests;
