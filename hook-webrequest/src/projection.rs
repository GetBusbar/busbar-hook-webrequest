// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Projects generic hook views into JSON envelopes (`decide`, `transform`, `notify`) with keys in byte order
//! and `op` last. JSON content travels verbatim; non-JSON content travels base64-encoded.

use std::collections::BTreeMap;
use std::io::Write as _;

use busbar_plugin_sdk::secure::{SecureVec, Tail};
use busbar_plugin_sdk::typed::hook::{
    stage, text, BudgetPart, Candidate as Cand, Item, Malformed, Part, Point, Signal, View as Lent,
};
use busbar_plugin_sdk::typed::{failed, Fail, Full};

use crate::cold;
use crate::json::{self, array, Obj};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Op {
    Decide,
    Transform,
    Notify,
}

impl Op {
    pub(crate) fn of(point: Point) -> Option<Op> {
        match point {
            Point::ROUTE => Some(Op::Decide),
            Point::REWRITE => Some(Op::Transform),
            Point::NOTIFY => Some(Op::Notify),
            _ => None,
        }
    }

    const fn word(self) -> &'static str {
        match self {
            Op::Decide => "decide",
            Op::Transform => "transform",
            Op::Notify => "notify",
        }
    }
}

struct Cost<'a> {
    class: &'a str,
    price_per_unit: Option<f64>,
    expected_units: f64,
}

struct Candidate<'a> {
    index: u32,
    latency_ms: Option<u64>,
    budget_remaining: Option<i64>,
    rate_headroom_ppm: Option<u32>,
    weight: u32,
    available_concurrency: u32,
    member: &'a str,
    provider: &'a str,
    tier: Option<&'a str>,
    tags: Vec<&'a str>,
    labels: BTreeMap<&'a str, &'a str>,
    costs: Vec<Cost<'a>>,
}

struct Bucket<'a> {
    remaining_micros: i64,
    spend_micros_at_current_rate: Option<i64>,
    window_start_s: u64,
    id: &'a str,
    period: &'a str,
    group: Option<&'a str>,
}

#[derive(Default)]
struct View<'a> {
    tap: bool,
    /// Estimated projected input bytes, excluding records omitted from the envelope.
    projected_input_len: usize,
    group: Option<&'a str>,
    content_type: Option<&'a str>,
    fields: BTreeMap<&'a str, &'a str>,
    content: Option<&'a [u8]>,
    /// The bytes released just before `content`.
    prior_tail: Option<&'a [u8]>,
    budget_remaining: Option<i64>,
    user: Option<&'a str>,
    key_id: Option<&'a str>,
    key_name: Option<&'a str>,
    stage: Option<u64>,
    stage_member: Option<&'a str>,
    attempt: Option<u64>,
    is_final: bool,
    resend: bool,
    outcome: Option<&'a str>,
    previous_failure: Option<&'a str>,
    status: Option<u64>,
    remaining_candidates: Option<u64>,
    candidates: Vec<Candidate<'a>>,
    buckets: Vec<Bucket<'a>>,
}

/// View decoding error or duplicate map key (which would produce ambiguous JSON).
enum Bad {
    Item(Malformed),
    Twice(&'static str),
}

impl From<Malformed> for Bad {
    fn from(e: Malformed) -> Self {
        Bad::Item(e)
    }
}

impl From<Bad> for Fail {
    fn from(bad: Bad) -> Self {
        match bad {
            Bad::Item(e) => Fail::from(e),
            Bad::Twice(what) => {
                Fail::failed_because(failed::F_PROTOCOL, cold::duplicate_view_key(what))
            }
        }
    }
}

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

impl<'a> View<'a> {
    /// Decodes `view` once; unknown items are skipped, malformed items fail even for taps.
    fn read(view: Lent<'a>, tap: bool) -> Result<Self, Bad> {
        let mut read = View {
            tap,
            projected_input_len: view.len(),
            ..View::default()
        };
        for item in view.items() {
            match item? {
                Item::Fact(signal, value) => read.fact(signal, value),
                Item::Text(signal, value) => read.fact_text(signal, value),
                Item::Field(key, value) => {
                    once(&mut read.fields, (key, text(value)?), "projection field")?
                }
                Item::Content(body) => read.content = Some(body),
                Item::Candidate(cand) => {
                    let candidate = candidate(&cand, tap)?;
                    if tap {
                        read.projected_input_len =
                            read.projected_input_len.saturating_sub(cand.size());
                    } else {
                        read.candidates.push(candidate);
                    }
                }
                Item::Budget(budget) => {
                    let bucket = bucket(&budget)?;
                    if tap {
                        read.projected_input_len =
                            read.projected_input_len.saturating_sub(budget.size());
                    } else {
                        read.buckets.push(bucket);
                    }
                }
                Item::Other(len) => {
                    read.projected_input_len = read.projected_input_len.saturating_sub(len);
                }
            }
        }
        // `items` yields the tail as `Other`, which took its length off the estimate; it is sent, so add it back.
        if let Some(tail) = view.prior_tail()?.filter(|tail| !tail.is_empty()) {
            read.projected_input_len = read.projected_input_len.saturating_add(tail.len());
            read.prior_tail = Some(tail);
        }
        Ok(read)
    }

    fn fact(&mut self, signal: Signal, value: u64) {
        match signal {
            // Wire FACT carries signed micro-units bit-packed as u64.
            Signal::BUDGET_REMAINING_MICROS if !self.tap => {
                self.budget_remaining = Some(value as i64);
            }
            Signal::ATTEMPT => self.attempt = Some(value),
            Signal::FINAL if value != 0 => self.is_final = true,
            Signal::RESEND if value != 0 => self.resend = true,
            Signal::STATUS => self.status = Some(value),
            Signal::REMAINING_CANDIDATES => self.remaining_candidates = Some(value),
            Signal::STAGE => self.stage = Some(value),
            _ => {}
        }
    }

    fn fact_text(&mut self, signal: Signal, text: &'a str) {
        match signal {
            Signal::GROUP => self.group = Some(text),
            Signal::CONTENT_TYPE => self.content_type = Some(text),
            Signal::USER_SUBJECT | Signal::KEY_ID | Signal::KEY_NAME if self.tap => {
                self.projected_input_len = self.projected_input_len.saturating_sub(text.len());
            }
            Signal::USER_SUBJECT => self.user = Some(text),
            Signal::KEY_ID => self.key_id = Some(text),
            Signal::KEY_NAME => self.key_name = Some(text),
            Signal::STAGE_MEMBER => self.stage_member = Some(text),
            Signal::OUTCOME => self.outcome = Some(text),
            Signal::PREVIOUS_FAILURE => self.previous_failure = Some(text),
            _ => {}
        }
    }
}

fn candidate<'a>(cand: &Cand<'a>, tap: bool) -> Result<Candidate<'a>, Bad> {
    let mut c = Candidate {
        index: cand.index(),
        latency_ms: cand.latency_ms(),
        budget_remaining: cand.budget_remaining(),
        rate_headroom_ppm: cand.rate_headroom_ppm(),
        weight: cand.weight(),
        available_concurrency: cand.available_concurrency(),
        member: "",
        provider: "",
        tier: None,
        tags: Vec::new(),
        labels: BTreeMap::new(),
        costs: Vec::new(),
    };
    for part in cand.parts() {
        match part? {
            Part::Member(member) => c.member = member,
            Part::Provider(provider) => c.provider = provider,
            Part::Tier(tier) => c.tier = Some(tier),
            Part::Tag(tag) => {
                if !tap {
                    c.tags.push(tag);
                }
            }
            Part::Label(key, value) => once(&mut c.labels, (key, value), "candidate label")?,
            Part::Cost(cost) => {
                if !tap {
                    c.costs.push(Cost {
                        class: cost.class,
                        price_per_unit: cost.price_per_unit,
                        expected_units: cost.expected_units,
                    });
                }
            }
            Part::Other => {}
        }
    }
    Ok(c)
}

fn bucket<'a>(
    budget: &busbar_plugin_sdk::typed::hook::Budget<'a>,
) -> Result<Bucket<'a>, Malformed> {
    let mut b = Bucket {
        remaining_micros: budget.remaining_micros(),
        spend_micros_at_current_rate: budget.spend_micros_at_current_rate(),
        window_start_s: budget.window_start_s(),
        id: "",
        period: "",
        group: None,
    };
    for part in budget.parts() {
        match part? {
            BudgetPart::Id(id) => b.id = id,
            BudgetPart::Period(period) => b.period = period,
            BudgetPart::Group(group) => b.group = Some(group),
            BudgetPart::Other => {}
        }
    }
    Ok(b)
}

/// Fast-reject bytes that cannot start a JSON value before invoking the full parser.
fn is_json_content(content: &[u8]) -> bool {
    match content.first() {
        Some(b'{' | b'[' | b'"' | b'-' | b't' | b'f' | b'n')
        | Some(b'0'..=b'9')
        | Some(b' ' | b'\t' | b'\r' | b'\n') => busbar_plugin_sdk::json::is_document(content),
        _ => false,
    }
}

pub(crate) struct Envelope {
    pub(crate) body: SecureVec,
    /// The service is asked to screen content core releases unless the verdict is a reject.
    pub(crate) screens: bool,
}

/// Serializes `view` into a guarded JSON envelope; omits candidates, budgets, and user for `Op::Notify`.
pub(crate) fn write(op: Op, view: Lent<'_>) -> Result<Envelope, Fail> {
    let view = View::read(view, op == Op::Notify)?;
    let json_content = view.content.filter(|content| is_json_content(content));
    // Verbatim JSON needs no base64 expansion headroom.
    let verbatim_len = json_content.map_or(0, <[u8]>::len);
    let room = view
        .projected_input_len
        .saturating_add(view.projected_input_len.saturating_sub(verbatim_len) / 3)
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
    // Omit `stage` when the stage constant is unknown rather than emitting a placeholder.
    if let Some(at) = view.stage.and_then(stage_word) {
        env.with("stage", |out| stage_json(out, &view, at))?;
    }
    env.str("op", op.word())?;
    env.close()?;
    Ok(Envelope {
        body: out,
        screens: matches!(view.stage, Some(stage::SEND | stage::OUTPUT)),
    })
}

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
    o.float("expected_units", c.expected_units)?;
    // Unpriced terms serialize as null, never 0.
    match c.price_per_unit {
        None => o.with("price_per_unit", |out| {
            out.write_all(b"null").map_err(|_| Full)
        })?,
        Some(price) => o.float("price_per_unit", price)?,
    }
    o.close()
}

fn candidate_json(out: &mut SecureVec, c: &Candidate<'_>) -> Result<(), Full> {
    let mut o = Obj::open(out)?;
    o.uint("available_concurrency", u64::from(c.available_concurrency))?;
    if let Some(remaining) = c.budget_remaining {
        o.int("budget_remaining", remaining)?;
    }
    if !c.costs.is_empty() {
        o.with("cost", |out| array(out, &c.costs, cost_json))?;
    }
    o.uint("idx", u64::from(c.index))?;
    if !c.labels.is_empty() {
        o.with("labels", |out| pairs_json(out, &c.labels))?;
    }
    if let Some(latency) = c.latency_ms {
        o.float("latency_ms", latency as f64)?;
    }
    o.str("member", c.member)?;
    o.str("provider", c.provider)?;
    if let Some(ppm) = c.rate_headroom_ppm {
        o.float("rate_headroom", f64::from(ppm) / 1_000_000.0)?;
    }
    if !c.tags.is_empty() {
        o.with("tags", |out| {
            array(out, c.tags.iter().copied(), json::string)
        })?;
    }
    if let Some(tier) = c.tier {
        o.str("tier", tier)?;
    }
    o.uint("weight", u64::from(c.weight))?;
    o.close()
}

fn bucket_json(out: &mut SecureVec, b: &Bucket<'_>) -> Result<(), Full> {
    let mut o = Obj::open(out)?;
    o.str("bucket_id", b.id)?;
    if let Some(group) = b.group {
        o.str("budget_group", group)?;
    }
    o.str("budget_period", b.period)?;
    o.int("remaining_micros", b.remaining_micros)?;
    if let Some(spend) = b.spend_micros_at_current_rate {
        o.int("spend_micros_at_current_rate", spend)?;
    }
    o.uint("window_start", b.window_start_s)?;
    o.close()
}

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
    if let Some(tail) = v.prior_tail {
        o.with("prior_tail_base64", |out| base64_json(out, tail))?;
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

fn stage_word(stage: u64) -> Option<&'static str> {
    match stage {
        stage::CANDIDATE => Some("candidate"),
        stage::ROUTING => Some("routing"),
        stage::RESPONSE => Some("response"),
        stage::OUTPUT => Some("output"),
        stage::SEND => Some("send"),
        _ => None,
    }
}

fn stage_json(out: &mut SecureVec, v: &View<'_>, at: &str) -> Result<(), Full> {
    let mut o = Obj::open(out)?;
    o.str("at", at)?;
    if let Some(attempt) = v.attempt {
        o.uint("attempt_number", attempt)?;
    }
    if v.is_final {
        o.bool("final", true)?;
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
    if v.resend {
        o.bool("resend", true)?;
    }
    if let Some(status) = v.status {
        o.uint("status", status)?;
    }
    o.close()
}
