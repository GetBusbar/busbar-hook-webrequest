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

use std::collections::BTreeSet;

use busbar_plugin_sdk::codec;
use busbar_plugin_sdk::http1;
use busbar_plugin_sdk::json::{
    self as sdk_json, JsonContainerTrait as _, JsonValueMutTrait as _, JsonValueTrait as _, Value,
};
use busbar_plugin_sdk::typed::hook::OpinionIo;
use busbar_plugin_sdk::typed::Full;

use crate::ALIAS;

/// Maximum reply body accepted from the target, in bytes: the reply is a small ranking or verdict object, so a
/// body past this is a hostile or buggy target. The FETCH states it as its `max_body`.
pub(crate) const MAX_REPLY_BYTES: usize = 64 * 1024;

const INVALID_REPLY: &str = "hook reply must be a JSON object";
pub(crate) const INVALID_DECISION: &str =
    "hook decision reply has invalid order, prioritize or abstain fields";
pub(crate) const UNKNOWN_DECISION_FIELD: &str =
    "hook decision reply has an unknown field and no verdict";
pub(crate) const REWRITE_AT_OUTPUT: &str =
    "hook decision reply at the output stage cannot rewrite the output";
pub(crate) const INVALID_REWRITE_REPLY: &str =
    "hook rewrite reply has an invalid abstain field or an unknown field";
const INVALID_RESTRICTION: &str = "hook restriction must contain a tags_any array of strings";
const INVALID_REWRITE: &str =
    "hook rewrite must be a JSON object or array, or rewrite_base64 a base64 string, not both";

/// Top-level keys recognized across decision and rewrite replies. Any other key on a reply that
/// expresses no active verdict fails the call instead of silently becoming an abstention.
const KNOWN_REPLY_KEYS: &[&str] = &[
    "reject",
    "restrict",
    "order",
    "prioritize",
    "abstain",
    "rewrite",
    "rewrite_base64",
];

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
pub(crate) fn interpret(status: u16, body: &[u8]) -> Result<Value, Failure> {
    check_status(status, false)?;
    if body.len() > MAX_REPLY_BYTES {
        return Err(cap_exceeded().into());
    }
    if body.is_empty() {
        return Err(format!("{ALIAS}: empty reply (HTTP status {status})").into());
    }
    let mut value: Value = sdk_json::parse(body).map_err(|_| {
        if sdk_json::exceeds_max_depth(body, sdk_json::MAX_JSON_DEPTH) {
            format!(
                "{ALIAS}: reply exceeded max nesting depth ({} bytes)",
                body.len()
            )
        } else {
            format!("{ALIAS}: invalid JSON reply ({} bytes)", body.len())
        }
    })?;
    if has_duplicate_keys(&value) {
        return Err(format!("{ALIAS}: invalid JSON reply: duplicate object key").into());
    }
    normalize_objects(&mut value);
    Ok(value)
}

/// Whether any object in `value` states the same key more than once. Must run before
/// [`normalize_objects`] collapses duplicate keys via `as_object_mut`.
fn has_duplicate_keys(value: &Value) -> bool {
    if let Some(items) = value.as_array() {
        return items.iter().any(has_duplicate_keys);
    }
    let Some(members) = value.as_object() else {
        return false;
    };
    let mut seen = BTreeSet::new();
    for (key, member) in members.iter() {
        if !seen.insert(key) || has_duplicate_keys(member) {
            return true;
        }
    }
    false
}

/// Normalize every object into key-sorted map form, matching `sdk_json::parse_value`.
fn normalize_objects(value: &mut Value) {
    if let Some(items) = value.as_array_mut() {
        items.iter_mut().for_each(normalize_objects);
        return;
    }
    let Some(members) = value.as_object_mut() else {
        return;
    };
    members
        .iter_mut()
        .for_each(|(_, member)| normalize_objects(member));
}

fn all_known_reply_keys(members: &sdk_json::Map) -> bool {
    members.iter().all(|(k, _)| KNOWN_REPLY_KEYS.contains(&k))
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
    let phrase = http1::reason_phrase(code).unwrap_or("<unknown status code>");
    format!("{ALIAS}: target returned an error status: HTTP status {class} error ({code} {phrase})")
}

/// The failure for a body past [`MAX_REPLY_BYTES`].
pub(crate) fn cap_exceeded() -> String {
    format!("{ALIAS}: response exceeded {MAX_REPLY_BYTES} byte cap")
}

/// A reject's status as the hook stated it: an integer that fits a `u16`, else none (core then answers 403).
fn reject_of(r: &Value) -> (Option<u16>, &str) {
    let status = r
        .get("status")
        .and_then(|s| s.as_i64())
        .and_then(|s| u16::try_from(s).ok());
    let message = r.get("message").and_then(|m| m.as_str()).unwrap_or("");
    (status, message)
}

/// A present reply verb: anything but explicit false or null. Refusal verbs stay conservative: malformed details
/// cannot turn an expressed refusal into permission.
fn verb(v: Option<&Value>) -> Option<&Value> {
    v.filter(|v| !v.is_null() && v.as_bool() != Some(false))
}

/// Read a decision reply. Malformed decision fields fail the call so the configured failure policy applies; a
/// reject or restrict always takes precedence.
///
/// # Errors
/// The failure text.
pub(crate) fn lower_decision(reply: &Value) -> Result<Decision<'_>, &'static str> {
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
    let abstain = optional_abstain(reply, INVALID_DECISION)?;
    if abstain == Some(true) {
        return Ok(Decision::Abstain);
    }
    if let Some(set) = prioritize {
        return if order.is_some() {
            Err(INVALID_DECISION)
        } else {
            Ok(Decision::Prioritize(indices(set)))
        };
    }
    if let Some(order) = order {
        return Ok(Decision::Prefer(indices(order)));
    }
    if abstain == Some(false) {
        return Err(INVALID_DECISION);
    }
    if !all_known_reply_keys(members) {
        return Err(UNKNOWN_DECISION_FIELD);
    }
    Ok(Decision::Abstain)
}

/// Read a decision reply at the output stage. A rewrite cannot be relayed there, so unless a reject wins it
/// fails the call instead of lowering to an abstain, which core would take as release.
///
/// # Errors
/// The failure text.
pub(crate) fn lower_output_decision(reply: &Value) -> Result<Decision<'_>, &'static str> {
    let rewrites =
        verb(reply.get("rewrite")).is_some() || verb(reply.get("rewrite_base64")).is_some();
    if rewrites && verb(reply.get("reject")).is_none() {
        return Err(REWRITE_AT_OUTPUT);
    }
    lower_decision(reply)
}

/// One candidate index: a non-negative integer that fits a `u32`.
fn index(v: &Value) -> Option<u32> {
    v.as_u64().and_then(|i| u32::try_from(i).ok())
}

/// `Some(array)` for an array of candidate indices, `None` for an absent or null member, an error for anything
/// else. Checked in place, so only the verdict chosen is materialized ([`indices`]).
fn optional_indices(v: Option<&Value>) -> Result<Option<&sdk_json::Array>, &'static str> {
    let Some(v) = v.filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    v.as_array()
        .filter(|items| items.iter().all(|i| index(i).is_some()))
        .map(Some)
        .ok_or(INVALID_DECISION)
}

/// The indices of an array [`optional_indices`] accepted.
fn indices(items: &sdk_json::Array) -> Vec<u32> {
    items.iter().filter_map(index).collect()
}

/// `Some(flag)` for a boolean `abstain` member, `None` for an absent or null one, `err` for anything else.
fn optional_abstain(reply: &Value, err: &'static str) -> Result<Option<bool>, &'static str> {
    match reply.get("abstain").filter(|v| !v.is_null()) {
        None => Ok(None),
        Some(v) => v.as_bool().map(Some).ok_or(err),
    }
}

/// Read a rewrite reply. A malformed requested rewrite fails the call; decision-only fields cannot discard a
/// valid rewrite or an explicit rejection.
///
/// # Errors
/// The failure text.
pub(crate) fn lower_rewrite(reply: &Value) -> Result<Rewrite<'_>, &'static str> {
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
        // The document is the plane's: this hook checks only that it is one (an object or an array) and
        // passes its bytes on; the plane that declared the content type judges it.
        (Some(doc), None) if doc.is_object() || doc.is_array() => sdk_json::to_vec(doc)
            .map(Rewrite::Replace)
            .map_err(|_| INVALID_REWRITE),
        (None, Some(encoded)) => {
            let text = encoded.as_str().ok_or(INVALID_REWRITE)?;
            codec::base64_decode(text.as_bytes())
                .map(|bytes| Rewrite::Replace(bytes.into_vec()))
                .ok_or(INVALID_REWRITE)
        }
        _ => Err(INVALID_REWRITE),
    }
}

/// The six opinions a hook can give, so the lowering can be driven without the SDK's sink (the production one is
/// [`OpinionIo`]).
pub(crate) trait Say {
    fn abstain(&mut self) -> Result<(), Full>;
    fn prefer(&mut self, order: &[u32]) -> Result<(), Full>;
    fn prioritize(&mut self, set: &[u32]) -> Result<(), Full>;
    fn restrict(&mut self, tags: &[&str]) -> Result<(), Full>;
    fn reject(&mut self, status: Option<u16>, message: &str) -> Result<(), Full>;
    fn rewrite(&mut self, body: &[u8]) -> Result<(), Full>;
}

impl Say for OpinionIo {
    fn abstain(&mut self) -> Result<(), Full> {
        OpinionIo::abstain(self)
    }
    fn prefer(&mut self, order: &[u32]) -> Result<(), Full> {
        OpinionIo::prefer(self, order.iter().copied())
    }
    fn prioritize(&mut self, set: &[u32]) -> Result<(), Full> {
        OpinionIo::prioritize(self, set.iter().copied())
    }
    fn restrict(&mut self, tags: &[&str]) -> Result<(), Full> {
        OpinionIo::restrict(self, tags.iter().copied())
    }
    fn reject(&mut self, status: Option<u16>, message: &str) -> Result<(), Full> {
        OpinionIo::reject(self, status, message)
    }
    fn rewrite(&mut self, body: &[u8]) -> Result<(), Full> {
        OpinionIo::rewrite(self, body)
    }
}

/// The opinion a decision gives: no opinion, an order, a set, a restriction or a refusal.
pub(crate) fn decision_answer(out: &mut impl Say, decision: &Decision<'_>) -> Result<(), Full> {
    match decision {
        Decision::Abstain => out.abstain(),
        Decision::Prefer(order) | Decision::Prioritize(order) if order.is_empty() => out.abstain(),
        Decision::Prefer(order) => out.prefer(order),
        Decision::Prioritize(set) => out.prioritize(set),
        Decision::Reject { status, message } => out.reject(*status, message),
        Decision::Restrict(tags) => out.restrict(tags),
    }
}

/// The opinion a rewrite gives: no change, a replacement document or a refusal.
pub(crate) fn rewrite_answer(out: &mut impl Say, rewrite: &Rewrite<'_>) -> Result<(), Full> {
    match rewrite {
        Rewrite::Abstain => out.abstain(),
        Rewrite::Reject { status, message } => out.reject(*status, message),
        Rewrite::Replace(body) => out.rewrite(body),
    }
}
