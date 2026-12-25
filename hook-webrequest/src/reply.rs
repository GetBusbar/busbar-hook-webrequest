// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Validates HTTP replies from the hook target and lowers JSON verdicts into hook opinions.
//! Reject and restrict take precedence; malformed or ambiguous replies fail closed.

use busbar_plugin_sdk::codec;
use busbar_plugin_sdk::json as sdk_json;
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::typed::hook::OpinionIo;
use busbar_plugin_sdk::typed::Full;

use crate::cold;
use crate::reply_tree::Members;
pub(crate) use crate::reply_tree::{parse_reply, ReplyValue};

/// Maximum response body size accepted from the hook target (also set as FETCH `max_body`).
pub(crate) const MAX_REPLY_BYTES: usize = 64 * 1024;

const INVALID_REPLY: &str = "hook reply must be a JSON object";
pub(crate) const INVALID_DECISION: &str =
    "hook decision reply has invalid order, prioritize or abstain fields";
pub(crate) const UNKNOWN_DECISION_FIELD: &str =
    "hook decision reply has an unknown field and no verdict";
pub(crate) const REWRITE_AT_SCREEN: &str =
    "hook decision reply at the send or output stage cannot rewrite the content";
pub(crate) const VERDICT_AT_SCREEN: &str =
    "hook decision reply at the send or output stage can only reject or abstain";
pub(crate) const INVALID_REWRITE_REPLY: &str =
    "hook rewrite reply has an invalid abstain field or an unknown field";
const INVALID_RESTRICTION: &str = "hook restriction must contain a tags_any array of strings";
const INVALID_REWRITE: &str =
    "hook rewrite must be a JSON object or array, or rewrite_base64 a base64 string, not both";

/// Top-level keys recognized in replies; unknown keys without an active verdict fail closed.
const KNOWN_REPLY_KEYS: &[&str] = &[
    "reject",
    "restrict",
    "order",
    "prioritize",
    "abstain",
    "rewrite",
    "rewrite_base64",
    "report",
];

#[derive(Debug)]
pub(crate) struct Failure {
    /// Diagnostic message without echoing the target URL.
    pub(crate) text: String,
    /// Upstream 4xx/5xx status code, if the failure came from an error response.
    pub(crate) status: Option<u16>,
}

impl From<String> for Failure {
    fn from(text: String) -> Self {
        Failure { text, status: None }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Decision<'a> {
    Abstain,
    Prefer(&'a [ReplyValue]),
    Prioritize(&'a [ReplyValue]),
    Reject {
        status: Option<u16>,
        message: &'a str,
    },
    Restrict(&'a [ReplyValue]),
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Rewrite<'a> {
    Abstain,
    Replace(&'a [u8]),
    Reject {
        status: Option<u16>,
        message: &'a str,
    },
}

/// Parses a 2xx JSON reply within `MAX_REPLY_BYTES` and `MAX_JSON_DEPTH`, rejecting empty bodies and duplicate keys.
pub(crate) fn interpret(status: u16, body: &[u8]) -> Result<ReplyValue, Failure> {
    check_status(status, false)?;
    if body.len() > MAX_REPLY_BYTES {
        return Err(cold::cap_exceeded().into());
    }
    if body.is_empty() {
        return Err(cold::empty_reply(status).into());
    }
    if sdk_json::exceeds_max_depth(body, sdk_json::MAX_JSON_DEPTH) {
        return Err(cold::invalid_json(body.len(), true).into());
    }
    let value = parse_reply(body).map_err(|_| cold::invalid_json(body.len(), false))?;
    if has_duplicate_keys(&value) {
        return Err(cold::malformed("invalid JSON reply: duplicate object key").into());
    }
    Ok(value)
}

/// Rejects duplicate keys anywhere in the JSON tree, including ignored subtrees.
fn has_duplicate_keys(value: &ReplyValue) -> bool {
    match value {
        ReplyValue::Array(items) => items.iter().any(has_duplicate_keys),
        ReplyValue::Object(members) => {
            members.repeated() || members.values().any(has_duplicate_keys)
        }
        _ => false,
    }
}

fn all_known_reply_keys(members: &Members) -> bool {
    members.keys().all(|key| KNOWN_REPLY_KEYS.contains(&key))
}

/// Accepts 2xx or 3xx for `notify` taps without following redirects or reading a body.
pub(crate) fn delivered(status: u16) -> Result<(), Failure> {
    check_status(status, true)
}

fn check_status(status: u16, accept_redirect: bool) -> Result<(), Failure> {
    match status {
        200..=299 => Ok(()),
        300..=399 if accept_redirect => Ok(()),
        _ => Err(cold::status_failure(status)),
    }
}

/// Extracts an optional `u16` status (core defaults to 403 when absent) and message.
fn reject_of(r: &ReplyValue) -> (Option<u16>, &str) {
    let status = r
        .get("status")
        .and_then(|s| s.as_i64())
        .and_then(|s| u16::try_from(s).ok());
    let message = r.get("message").and_then(|m| m.as_str()).unwrap_or("");
    (status, message)
}

/// Treats any value other than `null` or `false` as present so malformed refusals fail closed.
fn verb(v: Option<&ReplyValue>) -> Option<&ReplyValue> {
    v.filter(|v| !v.is_null() && v.as_bool() != Some(false))
}

/// Lowers a decision reply; reject and restrict take precedence and malformed fields fail closed.
pub(crate) fn lower_decision(reply: &ReplyValue) -> Result<Decision<'_>, &'static str> {
    let Some(members) = reply.as_object() else {
        return Err(INVALID_REPLY);
    };
    if let Some(r) = verb(reply.get("reject")) {
        let (status, message) = reject_of(r);
        return Ok(Decision::Reject { status, message });
    }
    if let Some(r) = verb(reply.get("restrict")) {
        let Some(tags) = r.get("tags_any").and_then(|t| t.as_array()) else {
            return Err(INVALID_RESTRICTION);
        };
        // NUL is the wire tag separator; reject tags containing it to prevent splitting on the host.
        if tags
            .iter()
            .any(|tag| tag.as_str().is_none_or(|t| t.contains('\0')))
        {
            return Err(INVALID_RESTRICTION);
        }
        return Ok(Decision::Restrict(tags));
    }
    let order = optional_indices(reply.get("order"))?;
    let prioritize = optional_indices(reply.get("prioritize"))?;
    let abstain = optional_abstain(reply, INVALID_DECISION)?;
    if abstain == Some(true) {
        return Ok(Decision::Abstain);
    }
    if order.is_some() && prioritize.is_some() {
        return Err(INVALID_DECISION);
    }
    if let Some(set) = prioritize.filter(|s| !s.is_empty()) {
        return Ok(Decision::Prioritize(set));
    }
    if let Some(order) = order.filter(|o| !o.is_empty()) {
        return Ok(Decision::Prefer(order));
    }
    if abstain == Some(false) {
        return Err(INVALID_DECISION);
    }
    if !all_known_reply_keys(members) {
        return Err(UNKNOWN_DECISION_FIELD);
    }
    Ok(Decision::Abstain)
}

/// Decision lowering where the service screens content (`send` and `output`). Core would release the content on an
/// ordering or a restriction, so anything other than a reject or an abstain fails instead.
pub(crate) fn lower_screen_decision(reply: &ReplyValue) -> Result<Decision<'_>, &'static str> {
    let rewrites =
        verb(reply.get("rewrite")).is_some() || verb(reply.get("rewrite_base64")).is_some();
    if rewrites && verb(reply.get("reject")).is_none() {
        return Err(REWRITE_AT_SCREEN);
    }
    match lower_decision(reply)? {
        decision @ (Decision::Reject { .. } | Decision::Abstain) => Ok(decision),
        // An empty order or set is an abstain at every stage.
        Decision::Prefer([]) | Decision::Prioritize([]) => Ok(Decision::Abstain),
        _ => Err(VERDICT_AT_SCREEN),
    }
}

fn index(v: &ReplyValue) -> Option<u32> {
    v.as_u64().and_then(|i| u32::try_from(i).ok())
}

fn optional_indices(v: Option<&ReplyValue>) -> Result<Option<&[ReplyValue]>, &'static str> {
    let Some(v) = v.filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    v.as_array()
        .filter(|items| items.iter().all(|i| index(i).is_some()))
        .map(Some)
        .ok_or(INVALID_DECISION)
}

fn optional_abstain(reply: &ReplyValue, err: &'static str) -> Result<Option<bool>, &'static str> {
    match reply.get("abstain").filter(|v| !v.is_null()) {
        None => Ok(None),
        Some(v) => v.as_bool().map(Some).ok_or(err),
    }
}

/// Lowers a rewrite reply; `reject` takes precedence and malformed rewrites fail closed.
pub(crate) fn lower_rewrite<'a>(
    reply: &'a ReplyValue,
    scratch: &'a mut SecureVec,
) -> Result<Rewrite<'a>, &'static str> {
    scratch.clear();
    let Some(members) = reply.as_object() else {
        return Err(INVALID_REPLY);
    };
    if let Some(r) = verb(reply.get("reject")) {
        let (status, message) = reject_of(r);
        return Ok(Rewrite::Reject { status, message });
    }
    match (
        verb(reply.get("rewrite")),
        verb(reply.get("rewrite_base64")),
    ) {
        (None, None) => {
            let abstain = optional_abstain(reply, INVALID_REWRITE_REPLY)?;
            if abstain == Some(true) {
                return Ok(Rewrite::Abstain);
            }
            if abstain == Some(false) || !all_known_reply_keys(members) {
                return Err(INVALID_REWRITE_REPLY);
            }
            Ok(Rewrite::Abstain)
        }
        (Some(doc), None) if doc.is_object() || doc.is_array() => {
            if doc.write_json(scratch).is_err() {
                scratch.clear();
                return Err(INVALID_REWRITE);
            }
            Ok(Rewrite::Replace(scratch.as_slice()))
        }
        (None, Some(encoded)) => {
            let text = encoded.as_str().ok_or(INVALID_REWRITE)?;
            *scratch = codec::base64_decode(text.as_bytes()).ok_or(INVALID_REWRITE)?;
            Ok(Rewrite::Replace(scratch.as_slice()))
        }
        _ => Err(INVALID_REWRITE),
    }
}

/// Sink abstraction so reply lowering can be unit-tested without an SDK `OpinionIo`.
pub(crate) trait Say {
    fn abstain(&mut self) -> Result<(), Full>;
    fn prefer(&mut self, order: impl Iterator<Item = u32>) -> Result<(), Full>;
    fn prioritize(&mut self, set: impl Iterator<Item = u32>) -> Result<(), Full>;
    fn restrict<'a>(&mut self, tags: impl Iterator<Item = &'a str>) -> Result<(), Full>;
    fn reject(&mut self, status: Option<u16>, message: &str) -> Result<(), Full>;
    fn rewrite(&mut self, body: &[u8]) -> Result<(), Full>;
}

impl Say for OpinionIo {
    fn abstain(&mut self) -> Result<(), Full> {
        OpinionIo::abstain(self)
    }
    fn prefer(&mut self, order: impl Iterator<Item = u32>) -> Result<(), Full> {
        OpinionIo::prefer(self, order)
    }
    fn prioritize(&mut self, set: impl Iterator<Item = u32>) -> Result<(), Full> {
        OpinionIo::prioritize(self, set)
    }
    fn restrict<'a>(&mut self, tags: impl Iterator<Item = &'a str>) -> Result<(), Full> {
        OpinionIo::restrict(self, tags)
    }
    fn reject(&mut self, status: Option<u16>, message: &str) -> Result<(), Full> {
        OpinionIo::reject(self, status, message)
    }
    fn rewrite(&mut self, body: &[u8]) -> Result<(), Full> {
        OpinionIo::rewrite(self, body)
    }
}

pub(crate) fn decision_answer(out: &mut impl Say, decision: &Decision<'_>) -> Result<(), Full> {
    match decision {
        Decision::Abstain => out.abstain(),
        Decision::Prefer(order) | Decision::Prioritize(order) if order.is_empty() => out.abstain(),
        Decision::Prefer(order) => out.prefer(order.iter().filter_map(index)),
        Decision::Prioritize(set) => out.prioritize(set.iter().filter_map(index)),
        Decision::Reject { status, message } => out.reject(*status, message),
        Decision::Restrict(tags) => out.restrict(
            tags.iter()
                .filter_map(|t| t.as_str())
                .map(str::trim)
                .filter(|t| !t.is_empty()),
        ),
    }
}

pub(crate) fn rewrite_answer(out: &mut impl Say, rewrite: &Rewrite<'_>) -> Result<(), Full> {
    match rewrite {
        Rewrite::Abstain => out.abstain(),
        Rewrite::Reject { status, message } => out.reject(*status, message),
        Rewrite::Replace(body) => out.rewrite(body),
    }
}
