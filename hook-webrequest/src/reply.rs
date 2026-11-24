// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The reply rules: the status rule, the body cap, the nesting-depth guard, what the target's JSON means (the
//! 1.5.5 reply lowering, which busbar's SDK did and a plugin does now), and the hook records it becomes.
//!
//! The reply is the operator's service's answer: `{"reject": {..}}`, `{"restrict": {"tags_any": [..]}}`,
//! `{"order": [..]}`, `{"prioritize": [..]}`, `{"abstain": true}` or `{}` at a decision point, and
//! `{"rewrite": <document>}` (a JSON object or array) or `{"rewrite_base64": "<base64>"}` at a rewrite point: the
//! replacement content document, opaque to this hook, which core hands to the plane that declared its type. A
//! reject or restrict always takes precedence.

use busbar_plugin_abi::hook::{self, tag as htag, Verdict};
use busbar_plugin_abi::records::{Full, Reply, Writer as _};
use sonic_rs::{JsonContainerTrait as _, JsonValueTrait as _};

use crate::ALIAS;

/// Maximum reply body accepted from the target, in bytes: the reply is a small ranking or verdict object, so a
/// body past this is a hostile or buggy target. The FETCH states it as its `max_body`.
pub(crate) const MAX_REPLY_BYTES: usize = 64 * 1024;

/// Maximum JSON nesting depth accepted in a reply (busbar's `MAX_JSON_DEPTH`, a security floor).
pub(crate) const MAX_REPLY_DEPTH: usize = 128;

const INVALID_REPLY: &str = "hook reply must be a JSON object";
const INVALID_DECISION: &str = "hook decision reply has invalid order or abstain fields";
const INVALID_RESTRICTION: &str = "hook restriction must contain a tags_any array of strings";
const INVALID_REWRITE: &str =
    "hook rewrite must be a JSON object or array, or rewrite_base64 a base64 string, not both";

/// Why a target's answer is no usable reply.
#[derive(Debug)]
pub(crate) struct Failure {
    /// The words, in this plugin's own, never the url.
    pub(crate) text: String,
    /// The error status (4xx or 5xx) the target answered, when that is why: the Fail's backend-status fact.
    pub(crate) status: Option<u16>,
}

impl From<String> for Failure {
    fn from(text: String) -> Self {
        Failure { text, status: None }
    }
}

/// What a decision point's reply means. Its text is borrowed from the parsed reply.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Decision<'a> {
    /// No opinion.
    Abstain,
    /// Prefer this order of candidate indices (an empty order is an abstain).
    Prefer(Vec<u32>),
    /// Prefer an unordered set (an empty set is an abstain).
    Prioritize(Vec<u32>),
    /// Refuse the request. `status` is the hook's own opinion, `None` when it stated none that fits.
    Reject {
        status: Option<u16>,
        message: &'a str,
    },
    /// Narrow to the candidates carrying any of these tags.
    Restrict(Vec<&'a str>),
}

/// What a rewrite point's reply means. Its text is borrowed from the parsed reply.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Rewrite<'a> {
    /// No change.
    Abstain,
    /// Rewrite the request: the replacement content document's bytes, opaque here.
    Replace(Vec<u8>),
    /// Refuse the request.
    Reject {
        status: Option<u16>,
        message: &'a str,
    },
}

/// Whether `bytes` nest deeper than `max` (a scan, so a deeply nested body is refused BEFORE it is parsed).
pub(crate) fn exceeds_max_depth(bytes: &[u8], max: usize) -> bool {
    let (mut depth, mut in_string, mut escaped) = (0usize, false, false);
    for &b in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > max {
                    return true;
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    false
}

/// Whether `status` fits the three-digit HTTP status field (a syntax check, not a success predicate).
fn is_status_code(status: u16) -> bool {
    (100..1000).contains(&status)
}

/// The body of a 2xx answer to a decision or rewrite op, parsed.
///
/// Only a 2xx response carries a reply. Redirects are never followed; every other final status fails the call so
/// the host applies `on_error`. An EMPTY body is a failure whatever the status, a `204` included: an abstain is a
/// deliberate `{}` or `{"abstain":true}`, never a missing body. A body that is not JSON (or is too deep) fails.
///
/// # Errors
/// The failure text.
pub(crate) fn interpret(status: u16, body: &[u8]) -> Result<sonic_rs::Value, Failure> {
    check_status(status, false)?;
    if body.len() > MAX_REPLY_BYTES {
        return Err(cap_exceeded().into());
    }
    if body.is_empty() {
        return Err(format!("{ALIAS}: empty reply (HTTP status {status})").into());
    }
    if exceeds_max_depth(body, MAX_REPLY_DEPTH) {
        return Err(format!(
            "{ALIAS}: reply exceeded max nesting depth ({} bytes)",
            body.len()
        )
        .into());
    }
    sonic_rs::from_slice(body)
        .map_err(|_| format!("{ALIAS}: invalid JSON reply ({} bytes)", body.len()).into())
}

/// Whether a `notify` was delivered: a 2xx or 3xx answer acknowledges delivery without following a redirect or
/// reading the body. A tap's answer carries no meaning, so a `204` is no warning.
///
/// # Errors
/// The failure text for any other final status.
pub(crate) fn delivered(status: u16) -> Result<(), Failure> {
    check_status(status, true)
}

fn check_status(status: u16, accept_redirect: bool) -> Result<(), Failure> {
    if !is_status_code(status) {
        return Err(format!("{ALIAS}: target answered no valid HTTP status (got {status})").into());
    }
    if (400..600).contains(&status) {
        return Err(Failure {
            text: error_status(status),
            status: Some(status),
        });
    }
    if (300..400).contains(&status) {
        if accept_redirect {
            return Ok(());
        }
        return Err(format!(
            "{ALIAS}: target answered a redirect that was not followed (HTTP status {status})"
        )
        .into());
    }
    if !(200..300).contains(&status) {
        return Err(
            format!("{ALIAS}: target answered a non-success HTTP status ({status})").into(),
        );
    }
    Ok(())
}

/// The failure for an error status (4xx/5xx), worded without the URL and with the canonical reason phrase (the
/// FETCH answer carries none).
fn error_status(code: u16) -> String {
    let class = if code < 500 { "client" } else { "server" };
    // The registered phrases, as the `http` crate words them (a test holds the two equal).
    let phrase = match code {
        400 => "Bad Request",
        401 => "Unauthorized",
        402 => "Payment Required",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        406 => "Not Acceptable",
        407 => "Proxy Authentication Required",
        408 => "Request Timeout",
        409 => "Conflict",
        410 => "Gone",
        411 => "Length Required",
        412 => "Precondition Failed",
        413 => "Payload Too Large",
        414 => "URI Too Long",
        415 => "Unsupported Media Type",
        416 => "Range Not Satisfiable",
        417 => "Expectation Failed",
        418 => "I'm a teapot",
        421 => "Misdirected Request",
        422 => "Unprocessable Entity",
        423 => "Locked",
        424 => "Failed Dependency",
        425 => "Too Early",
        426 => "Upgrade Required",
        428 => "Precondition Required",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        451 => "Unavailable For Legal Reasons",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported",
        506 => "Variant Also Negotiates",
        507 => "Insufficient Storage",
        508 => "Loop Detected",
        510 => "Not Extended",
        511 => "Network Authentication Required",
        _ => "<unknown status code>",
    };
    format!("{ALIAS}: target returned an error status: HTTP status {class} error ({code} {phrase})")
}

/// The failure for a body past [`MAX_REPLY_BYTES`].
pub(crate) fn cap_exceeded() -> String {
    format!("{ALIAS}: response exceeded {MAX_REPLY_BYTES} byte cap")
}

/// A reject's status as the hook stated it: an integer that fits a `u16`, else none (core then answers 403).
fn reject_of(r: &sonic_rs::Value) -> (Option<u16>, &str) {
    let status = r
        .get("status")
        .and_then(|s| s.as_i64())
        .and_then(|s| u16::try_from(s).ok());
    let message = r.get("message").and_then(|m| m.as_str()).unwrap_or("");
    (status, message)
}

/// A present reply verb: anything but explicit false or null. Refusal verbs stay conservative: malformed details
/// cannot turn an expressed refusal into permission.
fn verb(v: Option<&sonic_rs::Value>) -> Option<&sonic_rs::Value> {
    v.filter(|v| !v.is_null() && v.as_bool() != Some(false))
}

/// Read a decision reply. Malformed decision fields fail the call so the configured failure policy applies; a
/// reject or restrict always takes precedence.
///
/// # Errors
/// The failure text.
pub(crate) fn lower_decision(reply: &sonic_rs::Value) -> Result<Decision<'_>, &'static str> {
    if !reply.is_object() {
        return Err(INVALID_REPLY);
    }
    if let Some(r) = verb(reply.get("reject")) {
        let (status, message) = reject_of(r);
        return Ok(Decision::Reject { status, message });
    }
    if let Some(r) = verb(reply.get("restrict")) {
        let Some(tags) = r.get("tags_any").and_then(|t| t.as_array()) else {
            return Err(INVALID_RESTRICTION);
        };
        let mut kept = Vec::new();
        for tag in tags.iter() {
            // A NUL is the wire's tag separator: a tag holding one would split into two on the host.
            let Some(tag) = tag.as_str().filter(|t| !t.contains('\0')) else {
                return Err(INVALID_RESTRICTION);
            };
            let tag = tag.trim();
            if !tag.is_empty() {
                kept.push(tag);
            }
        }
        return Ok(Decision::Restrict(kept));
    }
    let order = optional_indices(reply.get("order"))?;
    let prioritize = optional_indices(reply.get("prioritize"))?;
    let abstain = match reply.get("abstain").filter(|v| !v.is_null()) {
        None => false,
        Some(v) => v.as_bool().ok_or(INVALID_DECISION)?,
    };
    if abstain {
        return Ok(Decision::Abstain);
    }
    if let Some(set) = prioritize {
        return if order.is_some() {
            Err(INVALID_DECISION)
        } else {
            Ok(Decision::Prioritize(set))
        };
    }
    Ok(order.map_or(Decision::Abstain, Decision::Prefer))
}

/// `Some(indices)` for an array of candidate indices, `None` for an absent or null member, an error for anything
/// else.
fn optional_indices(v: Option<&sonic_rs::Value>) -> Result<Option<Vec<u32>>, &'static str> {
    let Some(v) = v.filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    v.as_array()
        .and_then(|items| {
            items
                .iter()
                .map(|i| i.as_u64().and_then(|i| u32::try_from(i).ok()))
                .collect()
        })
        .map(Some)
        .ok_or(INVALID_DECISION)
}

/// Read a rewrite reply. A malformed requested rewrite fails the call; decision-only fields cannot discard a
/// valid rewrite or an explicit rejection.
///
/// # Errors
/// The failure text.
pub(crate) fn lower_rewrite(reply: &sonic_rs::Value) -> Result<Rewrite<'_>, &'static str> {
    if !reply.is_object() {
        return Err(INVALID_REPLY);
    }
    if let Some(r) = verb(reply.get("reject")) {
        let (status, message) = reject_of(r);
        return Ok(Rewrite::Reject { status, message });
    }
    match (
        verb(reply.get("rewrite")),
        verb(reply.get("rewrite_base64")),
    ) {
        (None, None) => {
            if reply
                .get("abstain")
                .is_some_and(|v| !v.is_null() && !v.is_boolean())
            {
                return Err(INVALID_DECISION);
            }
            Ok(Rewrite::Abstain)
        }
        // The document is the plane's: this hook checks only that it is one (an object or an array) and
        // passes its bytes on; the plane that declared the content type judges it.
        (Some(doc), None) if doc.is_object() || doc.is_array() => sonic_rs::to_vec(doc)
            .map(Rewrite::Replace)
            .map_err(|_| INVALID_REWRITE),
        (None, Some(encoded)) => {
            use base64::Engine as _;
            let text = encoded.as_str().ok_or(INVALID_REWRITE)?;
            base64::engine::general_purpose::STANDARD
                .decode(text)
                .map(Rewrite::Replace)
                .map_err(|_| INVALID_REWRITE)
        }
        _ => Err(INVALID_REWRITE),
    }
}

fn head(verb: u32, reject_status: u32) -> Result<Reply, Full> {
    let mut reply = Reply::new();
    reply.put_pod(
        htag::VERDICT,
        &Verdict {
            verb,
            reject_status,
        },
    )?;
    Ok(reply)
}

/// The answer for no opinion: VERDICT abstain alone.
pub(crate) fn abstain() -> Result<Reply, Full> {
    head(hook::VERB_ABSTAIN, 0)
}

fn reject(status: Option<u16>, message: &str) -> Result<Reply, Full> {
    let mut reply = head(hook::VERB_REJECT, u32::from(status.unwrap_or(0)))?;
    reply.put_text(htag::MESSAGE, message)?;
    Ok(reply)
}

/// The records a decision answers with: VERDICT, then ORDER | RESTRICT* | MESSAGE.
pub(crate) fn decision_answer(decision: &Decision<'_>) -> Result<Reply, Full> {
    match decision {
        Decision::Abstain => abstain(),
        Decision::Prefer(order) | Decision::Prioritize(order) if order.is_empty() => abstain(),
        Decision::Prefer(order) => ordered(hook::VERB_PREFER, order),
        Decision::Prioritize(set) => ordered(hook::VERB_PRIORITIZE, set),
        Decision::Reject { status, message } => reject(*status, message),
        Decision::Restrict(tags) => {
            let mut reply = head(hook::VERB_RESTRICT, 0)?;
            for tag in tags {
                reply.put_text(htag::RESTRICT, tag)?;
            }
            Ok(reply)
        }
    }
}

fn ordered(verb: u32, order: &[u32]) -> Result<Reply, Full> {
    let mut reply = head(verb, 0)?;
    reply.put_u32s(htag::ORDER, |words| {
        for index in order {
            words.push(*index)?;
        }
        Ok(())
    })?;
    Ok(reply)
}

/// The records a rewrite answers with: VERDICT, then REWRITE | MESSAGE.
pub(crate) fn rewrite_answer(rewrite: &Rewrite<'_>) -> Result<Reply, Full> {
    match rewrite {
        Rewrite::Abstain => abstain(),
        Rewrite::Reject { status, message } => reject(*status, message),
        Rewrite::Replace(body) => {
            let mut reply = head(hook::VERB_REWRITE, 0)?;
            reply.put(htag::REWRITE, body)?;
            Ok(reply)
        }
    }
}
