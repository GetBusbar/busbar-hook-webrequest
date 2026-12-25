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

/// Formats 4xx/5xx errors with canonical reason phrases without echoing the target URL.
#[cold]
fn error_status(code: u16) -> String {
    let class = if code < 500 { "client" } else { "server" };
    let phrase = http1::reason_phrase(code).unwrap_or("<unknown status code>");
    format!("{ALIAS}: target returned an error status: HTTP status {class} error ({code} {phrase})")
}

#[cold]
pub(crate) fn cap_exceeded() -> String {
    format!("{ALIAS}: response exceeded {MAX_REPLY_BYTES} byte cap")
}

/// A FETCH answers `Limit` for an oversized reply and for a request that does not fit core's buffer, and does not
/// say which.
#[cold]
fn limit_exceeded() -> String {
    format!(
        "{ALIAS}: the reply exceeded {MAX_REPLY_BYTES} bytes, or the request exceeded core's limit"
    )
}

/// Formats transport errors with a fixed prefix so target details are never leaked.
#[cold]
pub(crate) fn transport_text(e: NeedErr) -> String {
    match e {
        NeedErr::Limit => limit_exceeded(),
        NeedErr::Timeout => format!("{ALIAS}: request failed: timed out"),
        NeedErr::Denied => format!("{ALIAS}: request failed: egress denied"),
        NeedErr::Tls => format!("{ALIAS}: request failed: TLS error"),
        NeedErr::Closed => format!("{ALIAS}: request failed: connection closed"),
        NeedErr::Unavailable => format!("{ALIAS}: request failed: target unavailable"),
        NeedErr::Absent => format!("{ALIAS}: request failed: target not found"),
        NeedErr::Taken => format!("{ALIAS}: request failed: conflict"),
        NeedErr::Skipped => format!("{ALIAS}: request failed: request skipped"),
        NeedErr::Invalid => format!("{ALIAS}: request failed: invalid request"),
    }
}

#[cold]
pub(crate) fn notify_view_dropped(text: &str) -> String {
    if text.is_empty() {
        format!("{ALIAS}: malformed view; notify dropped")
    } else {
        format!("{text}; notify dropped")
    }
}

/// Tap FETCHes are status-only (no reply cap), so `Limit` indicates a core limit.
#[cold]
pub(crate) fn tap_transport_text(e: NeedErr) -> String {
    match e {
        NeedErr::Limit => format!("{ALIAS}: request failed: a core limit was exceeded"),
        _ => transport_text(e),
    }
}
