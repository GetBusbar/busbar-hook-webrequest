// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The projection: the view's records forwarded as JSON, generically (IF §8.4; OP-H3). The hook knows only the
//! hook kind's view: the member group, the declared projection fields and the typed content document (both
//! opaque here), the candidates (member, providers-library entry, tags, labels, cost
//! terms and live signals), the budget buckets, the caller and the stage. It names no plane and reads no plane's
//! request format.
//!
//! The envelope's keys are written in byte order with `op` last, and an optional member is present exactly when
//! its record or presence bit is. [`View`] reads the records; [`write`] writes the JSON.
//!
//! An output gate receives a `decide` envelope with `stage.at` set to `"output"`.
//! As on input, `request.content_type` names the plane's document type. JSON travels
//! verbatim in `request.content` and other bytes travel in `request.content_base64`.

use std::collections::BTreeMap;
use std::io::Write as _;

use busbar_plugin_abi::fail::{failed, Fail};
use busbar_plugin_abi::hook::{self, tag as htag, BudgetRec, CandidateRec, CostTermRec};
use busbar_plugin_abi::records::{tag, FactRec, FactTextRec, Full, Rec, RecErr, Records};
use busbar_plugin_abi::secure::{SecureVec, Tail};

use crate::json::{self, array, Obj};
use crate::ALIAS;

/// Which decision point the projection is for: the `op` the envelope carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Op {
    /// POINT_ROUTE.
    Decide,
    /// POINT_REWRITE.
    Transform,
    /// POINT_NOTIFY.
    Notify,
}

impl Op {
    /// The op of a decision point, `None` for a point this hook does not serve.
    pub(crate) fn of(point: u32) -> Option<Op> {
        match point {
            hook::POINT_ROUTE => Some(Op::Decide),
            hook::POINT_REWRITE => Some(Op::Transform),
            hook::POINT_NOTIFY => Some(Op::Notify),
            _ => None,
        }
    }

    /// The word the envelope's `op` member carries.
    const fn word(self) -> &'static str {
        match self {
            Op::Decide => "decide",
            Op::Transform => "transform",
            Op::Notify => "notify",
        }
    }
}

/// One term of a candidate's cost recipe: its record and its class.
struct Cost<'a> {
    rec: CostTermRec,
    class: &'a str,
}

/// One routing candidate: its record and its nested parts.
struct Candidate<'a> {
    rec: CandidateRec,
    member: &'a str,
    provider: &'a str,
    tier: Option<&'a str>,
    tags: Vec<&'a str>,
    /// The member's opaque tags as key/value pairs, keys in byte order (a key stated twice is refused).
    labels: BTreeMap<&'a str, &'a str>,
    costs: Vec<Cost<'a>>,
}

/// One budget bucket: its record and its nested texts.
struct Bucket<'a> {
    rec: BudgetRec,
    id: &'a str,
    period: &'a str,
    group: Option<&'a str>,
}

/// The view's records, read once. Text is borrowed from the view for the call. A tap (`Op::Notify`) keeps no
/// candidates, no budget and no user.
#[derive(Default)]
struct View<'a> {
    tap: bool,
    /// Input length for estimating output capacity, excluding record bodies omitted from the projection.
    projected_input_len: usize,
    group: Option<&'a str>,
    content_type: Option<&'a str>,
    /// The plane's projection fields, keys in byte order (a key stated twice is refused).
    fields: BTreeMap<&'a str, &'a str>,
    content: Option<&'a [u8]>,
    budget_remaining: Option<i64>,
    user: Option<&'a str>,
    key_id: Option<&'a str>,
    key_name: Option<&'a str>,
    stage: Option<u64>,
    stage_member: Option<&'a str>,
    attempt: Option<u64>,
    outcome: Option<&'a str>,
    previous_failure: Option<&'a str>,
    status: Option<u64>,
    remaining_candidates: Option<u64>,
    candidates: Vec<Candidate<'a>>,
    buckets: Vec<Bucket<'a>>,
}

/// Why a view cannot be projected: a record that does not read, or a key stated twice (two values for one JSON
/// member would let the target and core read different requests).
enum Bad {
    Rec(RecErr),
    Twice(&'static str),
}

impl From<RecErr> for Bad {
    fn from(e: RecErr) -> Self {
        Bad::Rec(e)
    }
}

impl From<Bad> for Fail {
    fn from(bad: Bad) -> Self {
        match bad {
            Bad::Rec(e) => Fail::from(e),
            Bad::Twice(what) => Fail::failed_because(
                failed::F_PROTOCOL,
                format!("{ALIAS}: the view states one {what} key twice"),
            ),
        }
    }
}

/// Insert `key` once; a second value for it is the view's fault.
fn once<'a>(
    map: &mut BTreeMap<&'a str, &'a str>,
    (key, value): (&'a str, &'a str),
    what: &'static str,
) -> Result<(), Bad> {
    match map.insert(key, value) {
        None => Ok(()),
        Some(_) => Err(Bad::Twice(what)),
    }
}

/// A pair-shape record whose value is text.
fn text_pair<'a>(rec: &Rec<'a>) -> Result<(&'a str, &'a str), RecErr> {
    let (key, value) = rec.pair()?;
    Ok((key, core::str::from_utf8(value).map_err(|_| RecErr::Utf8)?))
}

impl<'a> View<'a> {
    /// Read `bytes`, the view core built. A record this reader does not know is skipped (a signal key of
    /// another consumer, a part the grant withheld); a malformed record is the view's fault, in a tap too.
    fn read(bytes: &'a [u8], tap: bool) -> Result<Self, Bad> {
        let mut view = View {
            tap,
            projected_input_len: bytes.len(),
            ..View::default()
        };
        for rec in Records::new(bytes) {
            let rec = rec?;
            match rec.tag {
                tag::FACT => view.fact(rec.pod::<FactRec>()?),
                tag::FACT_TEXT => {
                    let (head, text) = rec.pod_tail::<FactTextRec>()?;
                    let text = core::str::from_utf8(text).map_err(|_| RecErr::Utf8)?;
                    view.fact_text(head.key, text);
                }
                htag::P_FIELD => once(&mut view.fields, text_pair(&rec)?, "projection field")?,
                htag::CONTENT => view.content = Some(rec.body),
                htag::CANDIDATE => {
                    let candidate = candidate(&rec, tap)?;
                    if tap {
                        view.projected_input_len -= rec.body.len();
                    } else {
                        view.candidates.push(candidate);
                    }
                }
                htag::BUDGET => {
                    let bucket = bucket(&rec)?;
                    if tap {
                        view.projected_input_len -= rec.body.len();
                    } else {
                        view.buckets.push(bucket);
                    }
                }
                _ => view.projected_input_len -= rec.body.len(),
            }
        }
        Ok(view)
    }

    fn fact(&mut self, f: FactRec) {
        match f.key {
            // The wire carries an i64 in the u64 a FACT holds.
            hook::S_BUDGET_REMAINING_MICROS if !self.tap => {
                self.budget_remaining = Some(f.value as i64);
            }
            hook::S_ATTEMPT => self.attempt = Some(f.value),
            hook::S_STATUS => self.status = Some(f.value),
            hook::S_REMAINING_CANDIDATES => self.remaining_candidates = Some(f.value),
            hook::S_STAGE => self.stage = Some(f.value),
            _ => {}
        }
    }

    fn fact_text(&mut self, key: u32, text: &'a str) {
        match key {
            hook::S_GROUP => self.group = Some(text),
            hook::S_CONTENT_TYPE => self.content_type = Some(text),
            hook::S_USER_SUBJECT if !self.tap => self.user = Some(text),
            hook::S_KEY_ID if !self.tap => self.key_id = Some(text),
            hook::S_KEY_NAME if !self.tap => self.key_name = Some(text),
            hook::S_STAGE_MEMBER => self.stage_member = Some(text),
            hook::S_OUTCOME => self.outcome = Some(text),
            hook::S_PREVIOUS_FAILURE => self.previous_failure = Some(text),
            _ => {}
        }
    }
}

fn candidate<'a>(rec: &Rec<'a>, tap: bool) -> Result<Candidate<'a>, Bad> {
    let (head, parts) = rec.pod_tail::<CandidateRec>()?;
    let mut c = Candidate {
        rec: head,
        member: "",
        provider: "",
        tier: None,
        tags: Vec::new(),
        labels: BTreeMap::new(),
        costs: Vec::new(),
    };
    for part in Records::new(parts) {
        let part = part?;
        match part.tag {
            htag::C_MEMBER => c.member = part.text()?,
            htag::C_PROVIDER => c.provider = part.text()?,
            htag::C_TIER => c.tier = Some(part.text()?),
            htag::C_TAG => {
                let tag = part.text()?;
                if !tap {
                    c.tags.push(tag);
                }
            }
            htag::C_TAG_PAIR => once(&mut c.labels, text_pair(&part)?, "candidate label")?,
            htag::C_COST_TERM => {
                let (rec, class) = part.pod_tail::<CostTermRec>()?;
                let class = core::str::from_utf8(class).map_err(|_| RecErr::Utf8)?;
                if !tap {
                    c.costs.push(Cost { rec, class });
                }
            }
            _ => {}
        }
    }
    Ok(c)
}

fn bucket<'a>(rec: &Rec<'a>) -> Result<Bucket<'a>, RecErr> {
    let (head, tail) = rec.pod_tail::<BudgetRec>()?;
    let mut b = Bucket {
        rec: head,
        id: "",
        period: "",
        group: None,
    };
    for part in Records::new(tail) {
        let part = part?;
        match part.tag {
            htag::B_ID => b.id = part.text()?,
            htag::B_PERIOD => b.period = part.text()?,
            htag::B_GROUP => b.group = Some(part.text()?),
            _ => {}
        }
    }
    Ok(b)
}

/// An impossible first byte rules out JSON without handing the entire content to the DOM parser.
fn is_json_content(content: &[u8]) -> bool {
    match content.first() {
        Some(b'{' | b'[' | b'"' | b'-' | b't' | b'f' | b'n')
        | Some(b'0'..=b'9')
        | Some(b' ' | b'\t' | b'\r' | b'\n') => {
            sonic_rs::from_slice::<sonic_rs::Value>(content).is_ok()
        }
        _ => false,
    }
}

/// The op envelope for `op` over the view `bytes`: `{"candidates":[..],"context":{..},"request":{..},
/// "stage"?:{..},"op":".."}`. A tap (`Op::Notify`) carries no candidates, no budget and no user.
///
/// # Errors
/// The view is malformed or states one key twice (core's fault).
pub(crate) fn write(op: Op, bytes: &[u8]) -> Result<SecureVec, Fail> {
    let view = View::read(bytes, op == Op::Notify)?;
    // A content document that is JSON travels as JSON; any other content travels as base64 text. The hook
    // never reads it: it is the plane's document, of the plane's declared type.
    let json_content = view.content.filter(|content| is_json_content(content));
    // Verbatim JSON needs no expansion allowance. Keep the existing headroom for base64 and record metadata.
    let verbatim_len = json_content.map_or(0, <[u8]>::len);
    let room = view
        .projected_input_len
        .saturating_add((view.projected_input_len - verbatim_len) / 3)
        .saturating_add(1024);
    let mut out = SecureVec::with_capacity(room).map_err(|_| Full)?;
    let mut env = Obj::open(&mut out)?;
    env.with("candidates", |out| {
        array(out, &view.candidates, candidate_json)
    })?;
    env.with("context", |out| {
        let mut ctx = Obj::open(out)?;
        if !view.buckets.is_empty() {
            ctx.with("budget", |out| array(out, &view.buckets, bucket_json))?;
        }
        if let Some(remaining) = view.budget_remaining {
            ctx.int("budget_remaining", remaining)?;
        }
        ctx.close()
    })?;
    env.with("request", |out| {
        request_json(out, &view, json_content.is_some())
    })?;
    // The stage object exists exactly for a stage this image names (STAGE_CANDIDATE, STAGE_ROUTING,
    // STAGE_RESPONSE, STAGE_OUTPUT). The host never sends an image a stage its hook version lacks, so the absent arm is
    // unreachable by contract; it writes no `stage` member rather than a guessed word.
    if let Some(at) = view.stage.and_then(stage_word) {
        env.with("stage", |out| stage_json(out, &view, at))?;
    }
    // `op` goes last, after the sorted members.
    env.str("op", op.word())?;
    env.close()?;
    Ok(out)
}

/// A key → text object, keys in byte order.
fn pairs_json(out: &mut SecureVec, pairs: &BTreeMap<&str, &str>) -> Result<(), Full> {
    let mut o = Obj::open(out)?;
    for (key, value) in pairs {
        o.str(key, value)?;
    }
    o.close()
}

fn cost_json(out: &mut SecureVec, c: &Cost<'_>) -> Result<(), Full> {
    let mut o = Obj::open(out)?;
    o.str("class", c.class)?;
    o.float("expected_units", c.rec.expected_units)?;
    // An unpriced term has no price (never zero): `null`.
    if c.rec.flags & hook::COST_UNPRICED != 0 {
        o.with("price_per_unit", |out| {
            out.write_all(b"null").map_err(|_| Full)
        })?;
    } else {
        o.float("price_per_unit", c.rec.price_per_unit)?;
    }
    o.close()
}

fn candidate_json(out: &mut SecureVec, c: &Candidate<'_>) -> Result<(), Full> {
    let r = &c.rec;
    let mut o = Obj::open(out)?;
    o.uint("available_concurrency", u64::from(r.available_concurrency))?;
    if r.flags & hook::C_HAS_BUDGET != 0 {
        o.int("budget_remaining", r.budget_remaining_micros)?;
    }
    if !c.costs.is_empty() {
        o.with("cost", |out| array(out, &c.costs, cost_json))?;
    }
    o.uint("idx", u64::from(r.index))?;
    if !c.labels.is_empty() {
        o.with("labels", |out| pairs_json(out, &c.labels))?;
    }
    if r.flags & hook::C_HAS_LATENCY != 0 {
        o.float("latency_ms", r.latency_ms as f64)?;
    }
    o.str("member", c.member)?;
    o.str("provider", c.provider)?;
    if r.flags & hook::C_HAS_RATE_HEADROOM != 0 {
        o.float(
            "rate_headroom",
            f64::from(r.rate_headroom_ppm) / 1_000_000.0,
        )?;
    }
    if !c.tags.is_empty() {
        o.with("tags", |out| {
            array(out, c.tags.iter().copied(), json::string)
        })?;
    }
    if let Some(tier) = c.tier {
        o.str("tier", tier)?;
    }
    o.uint("weight", u64::from(r.weight))?;
    o.close()
}

fn bucket_json(out: &mut SecureVec, b: &Bucket<'_>) -> Result<(), Full> {
    let mut o = Obj::open(out)?;
    o.str("bucket_id", b.id)?;
    o.with("budget_group", |out| match b.group {
        Some(group) => json::string(out, group),
        None => out.write_all(b"null").map_err(|_| Full),
    })?;
    o.str("budget_period", b.period)?;
    o.int("remaining_micros", b.rec.remaining_micros)?;
    let spend = if b.rec.flags & hook::B_HAS_SPEND != 0 {
        b.rec.spend_micros_at_current_rate
    } else {
        0
    };
    o.int("spend_micros_at_current_rate", spend)?;
    o.uint("window_start", b.rec.window_start_s)?;
    o.close()
}

/// The content document as base64 text, encoded straight into the guarded body.
fn base64_json(out: &mut SecureVec, content: &[u8]) -> Result<(), Full> {
    use base64::Engine as _;
    let len = base64::encoded_len(content.len(), true).ok_or(Full)?;
    out.write_all(b"\"").map_err(|_| Full)?;
    out.read_into(len, Tail::Wipe, |tail| {
        base64::engine::general_purpose::STANDARD
            .encode_slice(content, tail)
            .map_err(|_| std::io::Error::other("content encoding size"))
    })
    .map_err(|_| Full)?
    .map_err(|_| Full)?;
    out.write_all(b"\"").map_err(|_| Full)
}

fn request_json(out: &mut SecureVec, v: &View<'_>, json_content: bool) -> Result<(), Full> {
    let mut o = Obj::open(out)?;
    if let Some(content) = v.content {
        if json_content {
            o.with("content", |out| out.write_all(content).map_err(|_| Full))?;
        } else {
            o.with("content_base64", |out| base64_json(out, content))?;
        }
    }
    if let Some(content_type) = v.content_type {
        o.str("content_type", content_type)?;
    }
    o.with("fields", |out| pairs_json(out, &v.fields))?;
    if let Some(group) = v.group {
        o.str("group", group)?;
    }
    if v.key_id.is_some() || v.key_name.is_some() || v.user.is_some() {
        o.with("user", |out| {
            let mut u = Obj::open(out)?;
            if let Some(id) = v.key_id {
                u.str("key_id", id)?;
            }
            if let Some(name) = v.key_name {
                u.str("key_name", name)?;
            }
            if let Some(user) = v.user {
                u.str("user", user)?;
            }
            u.close()
        })?;
    }
    o.close()
}

/// The projection's word for an operator stage (`stage.at`), each named by its constant.
fn stage_word(stage: u64) -> Option<&'static str> {
    match stage {
        hook::STAGE_CANDIDATE => Some("candidate"),
        hook::STAGE_ROUTING => Some("routing"),
        hook::STAGE_RESPONSE => Some("response"),
        hook::STAGE_OUTPUT => Some("output"),
        _ => None,
    }
}

fn stage_json(out: &mut SecureVec, v: &View<'_>, at: &str) -> Result<(), Full> {
    let mut o = Obj::open(out)?;
    o.str("at", at)?;
    if let Some(attempt) = v.attempt {
        o.uint("attempt_number", attempt)?;
    }
    if let Some(member) = v.stage_member {
        o.str("member", member)?;
    }
    if let Some(outcome) = v.outcome {
        o.str("outcome", outcome)?;
    }
    if let Some(previous) = v.previous_failure {
        o.str("previous_failure", previous)?;
    }
    if let Some(remaining) = v.remaining_candidates {
        o.uint("remaining_candidates", remaining)?;
    }
    if let Some(status) = v.status {
        o.uint("status", status)?;
    }
    o.close()
}
