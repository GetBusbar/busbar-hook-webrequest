// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE COLD SIBLING of the request-path modules (LINT-RULES LR-157): the failure text a forwarded
//! op words only when it fails, kept out of line and outside the request-path marker. Nothing here
//! runs for an op that succeeds.

use std::fmt::Write as _;

use crate::reply::{LoggablePhrase, MAX_PHRASE_CHARS, REQUEST_FAILED};
use crate::ALIAS;

/// [`REQUEST_FAILED`] with the host's `cause` after it, written once.
#[cold]
#[inline(never)]
pub fn request_failed_with(cause: &str) -> String {
    format!("{REQUEST_FAILED}: {cause}")
}

/// The oversize-reply failure text, fixed; `MAX_REPLY_BYTES` is written out and pinned in `reply`.
pub(crate) const CAP_EXCEEDED: &str = concat!(alias_lit!(), ": response exceeded 65536 byte cap");

/// The failure for a body past `MAX_REPLY_BYTES`.
#[cold]
#[inline(never)]
pub fn cap_exceeded() -> String {
    owned(CAP_EXCEEDED)
}

/// The failure for an error status (4xx/5xx), worded without the URL. `phrase` is the reason phrase
/// the server actually sent (the exchange's response head: the wire phrase on HTTP/1.1); when it is
/// absent or empty (h2 has none) the canonical phrase stands.
#[cold]
#[inline(never)]
pub fn error_status(code: u16, phrase: Option<&str>) -> String {
    let (class, status) = match http::StatusCode::from_u16(code) {
        Ok(c) if c.is_client_error() => ("client", c),
        Ok(c) => ("server", c),
        Err(_) => ("server", http::StatusCode::INTERNAL_SERVER_ERROR),
    };
    let phrase = phrase.filter(|p| !p.is_empty());
    // The words around the status, and the phrase as sent (escaping may grow it).
    let mut out = String::with_capacity(
        ALIAS.len() + 80 + phrase.map_or(32, |p| p.len().min(MAX_PHRASE_CHARS * 4) + 8),
    );
    let _ = write!(
        out,
        "{ALIAS}: target returned an error status: HTTP status {class} error ("
    );
    let _ = match phrase {
        Some(p) => write!(out, "{} {})", status.as_u16(), LoggablePhrase(p)),
        None => write!(out, "{status})"),
    };
    out
}

/// The failure for a reply whose status is no three-digit HTTP status code.
#[cold]
#[inline(never)]
pub fn not_a_status(code: u16) -> String {
    format!("{ALIAS}: target answered no valid HTTP status (got {code})")
}

/// The failure for a final response outside the operation's accepted status classes.
#[cold]
#[inline(never)]
pub fn non_success_status(code: u16) -> String {
    format!("{ALIAS}: target answered a non-success HTTP status ({code})")
}

/// The failure for a redirect (3xx), which is never followed.
#[cold]
#[inline(never)]
pub fn redirect_not_followed(code: u16) -> String {
    format!("{ALIAS}: target answered a redirect that was not followed (HTTP status {code})")
}

/// The failure for a reply nested past the depth floor.
#[cold]
#[inline(never)]
pub fn too_deep(len: usize) -> String {
    format!("{ALIAS}: reply exceeded max nesting depth ({len} bytes)")
}

/// The failure for a reply that is not JSON.
#[cold]
#[inline(never)]
pub fn invalid_json(len: usize) -> String {
    format!("{ALIAS}: invalid JSON reply ({len} bytes)")
}

/// A fixed refusal or failure text, owned for the error it travels in.
#[cold]
#[inline(never)]
pub fn owned(text: &str) -> String {
    text.to_owned()
}

/// The failure for an op envelope that cannot be serialized.
#[cold]
#[inline(never)]
pub fn envelope_unserializable(e: &serde_json::Error) -> String {
    format!("{ALIAS}: failed to serialize op envelope: {e}")
}

/// The host's words for a failed exchange, rendered once (the caller keeps them in wiping custody).
#[cold]
#[inline(never)]
pub fn rendered(failure: &dyn std::fmt::Display) -> String {
    failure.to_string()
}

/// The failure for an empty reply, whatever its status.
#[cold]
#[inline(never)]
pub fn empty_reply(status: u16) -> String {
    format!("{ALIAS}: empty reply (HTTP status {status})")
}
