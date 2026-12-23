// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Webrequest hook plugin: forwards hook decision points as HTTP POST requests via core FETCH
//! and lowers the target's JSON response into a hook verdict.
#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]
#![deny(missing_docs)]

mod cold;

#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod forwarder;
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod json;
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod projection;
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod reply;
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod reply_tree;
mod settings;

#[cfg(test)]
mod tests;

pub use forwarder::Webrequest;

/// Hook alias used in configuration (`module: webrequest`).
pub const ALIAS: &str = "webrequest";

pub(crate) const FORWARD_FAILED: u16 = 7151;
pub(crate) const NOTIFY_DROPPED: u16 = 7152;
pub(crate) const SETTINGS_REFUSED: u16 = 7153;
pub(crate) const TIMEOUT_CLAMPED: u16 = 7154;

/// Diagnostic error codes emitted by this plugin (strictly ascending).
pub const ERRORS: &[u16] = &[
    FORWARD_FAILED,
    NOTIFY_DROPPED,
    SETTINGS_REFUSED,
    TIMEOUT_CLAMPED,
];

busbar_plugin_sdk::typed_plugin!(Hook, Webrequest, former_names: "webrequest,busbar-webrequest");
