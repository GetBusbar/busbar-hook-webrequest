// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Diagnostics for failed requests and refused settings.

use busbar_plugin_sdk::http1;
use busbar_plugin_sdk::typed::hook::Point;
use busbar_plugin_sdk::typed::NeedErr;

use crate::reply::{Failure, MAX_REPLY_BYTES};
use crate::ALIAS;

#[cold]
pub(crate) fn invalid_url_encoding() -> String {
    format!("{ALIAS}: settings.url is not UTF-8")
}

#[cold]
pub(crate) fn unsupported_point(point: Point) -> String {
    format!("{ALIAS}: no such decision point ({})", point.number())
}

#[cold]
pub(crate) fn duplicate_view_key(what: &str) -> String {
    format!("{ALIAS}: the view states one {what} key twice")
}

#[cold]
pub(crate) fn malformed(why: &str) -> String {
    format!("{ALIAS}: {why}")
}

#[cold]
pub(crate) fn empty_reply(status: u16) -> String {
    format!("{ALIAS}: empty reply (HTTP status {status})")
}

#[cold]
pub(crate) fn invalid_json(len: usize, too_deep: bool) -> String {
    if too_deep {
        format!("{ALIAS}: reply exceeded max nesting depth ({len} bytes)")
    } else {
        format!("{ALIAS}: invalid JSON reply ({len} bytes)")
    }
}

#[cold]
pub(crate) fn status_failure(status: u16) -> Failure {
    match status {
        400..=599 => Failure {
            text: error_status(status),
            status: Some(status),
        },
        300..=399 => format!(
            "{ALIAS}: target answered a redirect that was not followed (HTTP status {status})"
        )
        .into(),
        100..=199 | 600..=999 => {
            format!("{ALIAS}: target answered a non-success HTTP status ({status})").into()
        }
        _ => format!("{ALIAS}: target answered no valid HTTP status (got {status})").into(),
    }
}

/// The failure for an error status (4xx/5xx), worded without the URL and with the canonical reason phrase (the
/// FETCH answer carries none).
#[cold]
fn error_status(code: u16) -> String {
    let class = if code < 500 { "client" } else { "server" };
    let phrase = http1::reason_phrase(code).unwrap_or("<unknown status code>");
    format!("{ALIAS}: target returned an error status: HTTP status {class} error ({code} {phrase})")
}

/// The failure for a body past [`MAX_REPLY_BYTES`].
#[cold]
pub(crate) fn cap_exceeded() -> String {
    format!("{ALIAS}: response exceeded {MAX_REPLY_BYTES} byte cap")
}

/// The text a transport failure is worded in: a fixed prefix, never the target.
#[cold]
pub(crate) fn transport_text(e: NeedErr) -> String {
    match e {
        NeedErr::Limit => cap_exceeded(),
        _ => format!("{ALIAS}: request failed: error sending request"),
    }
}

/// A tap's transport failure: its status-only FETCH states no body cap, so a limit is core's, not the reply cap.
#[cold]
pub(crate) fn tap_transport_text(e: NeedErr) -> String {
    match e {
        NeedErr::Limit => format!("{ALIAS}: request failed: a core limit was exceeded"),
        NeedErr::Timeout => format!("{ALIAS}: request failed: timed out"),
        _ => transport_text(e),
    }
}
