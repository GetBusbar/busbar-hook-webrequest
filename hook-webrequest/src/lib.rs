// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The **`webrequest`** hook's logic: a transparent HTTP forwarder that POSTs each hook decision point's
//! projection (`decide`, `transform`, `notify`) to an operator-configured URL and returns the target's JSON
//! reply as the hook's verdict.
//!
//! On the MIN-3 interface this plugin is small. It opens no socket, dials nothing, does no TLS, enforces no
//! timeout, scrubs no text and runs no runtime: the one HTTP exchange is a FETCH Need that core serves under the
//! loopback-allowed egress class, `check` states the URL as the endpoint that Need will use, and core judges it
//! (scheme, loopback, private and metadata hosts, `insecure_transport`), applies `limits.timeout_ms` and scrubs
//! what the plugin says. What stays here is the plugin's own meaning:
//!
//! * `settings`, the settings document, its validation and its `migrate` module (the 1.x `timeout_ms`
//!   becomes core's `limits.timeout_ms` when `open` converts the bag);
//! * `projection`, the generic hook view's records as the op envelope JSON, in the 1.5.5 spelling and member order;
//! * `reply`, the status rule, the caps, and what the target's JSON means as a verdict;
//! * `forwarder`, the typed `Plugin` and `Hook` impls over them (`on_io`).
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
mod settings;

#[cfg(test)]
mod tests;

pub use forwarder::Webrequest;

/// The alias a hook reference names this plugin by (`module: webrequest`).
pub const ALIAS: &str = "webrequest";

/// The error number a failed `decide` or `transform` is raised under.
pub(crate) const FORWARD_FAILED: u16 = 7151;
/// The error number a dropped `notify` is logged under.
pub(crate) const NOTIFY_DROPPED: u16 = 7152;
/// The error number a refused settings document (`check` and `open`) is raised under.
pub(crate) const SETTINGS_REFUSED: u16 = 7153;
/// The error number a clamped 1.x `timeout_ms` is logged under.
pub(crate) const TIMEOUT_CLAMPED: u16 = 7154;

/// The error numbers this plugin's Fails and log lines may carry (D_ERRORS), strictly ascending. The docs text
/// is `docs/diagnostics.json`; C-ERRORS keeps the two equal.
pub const ERRORS: &[u16] = &[
    FORWARD_FAILED,
    NOTIFY_DROPPED,
    SETTINGS_REFUSED,
    TIMEOUT_CLAMPED,
];

// The hook kind, this type, and its former names: `module: webrequest` and the 1.5.5 name `busbar-webrequest`
// find this plugin (IF §12.10 item 2).
busbar_plugin_sdk::typed_plugin!(Hook, Webrequest, former_names: "webrequest,busbar-webrequest");
