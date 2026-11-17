// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The 1.5.5 projection, rebuilt from the view's records (IF §8.4 "The view keeps today's projection", C-HOOK-PROJECTION).
//!
//! The operator's service still receives the JSON it received in 1.5.5, field for field: the envelope's keys are
//! written in byte order (as the 1.5.5 `BTreeMap` wrote them) with `op` last, and an optional member is present
//! exactly when its record or presence bit is. [`View`] reads the records; [`write`] writes the JSON.

use busbar_plugin_abi::fail::{fact, failed, Fail};
use busbar_plugin_abi::hook::{self, tag as htag, BudgetRec, CandidateRec};
use busbar_plugin_abi::records::{tag, FactRec, FactTextRec, Full, Rec, RecErr, Records};
use busbar_plugin_abi::secure::SecureVec;
use sonic_rs::{JsonContainerTrait as _, JsonValueTrait as _};
use std::io::Write as _;

use crate::json::{array, Obj};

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

    /// The word the envelope's `op` member carries (1.5.5's `OP_*`).
    pub(crate) const fn word(self) -> &'static str {
        match self {
            Op::Decide => "decide",
            Op::Transform => "transform",
            Op::Notify => "notify",
        }
    }
}

/// One routing candidate: its record and its nested texts.
struct Candidate<'a> {
    rec: CandidateRec,
    model: &'a str,
    provider: &'a str,
    tier: Option<&'a str>,
    tags: Vec<&'a str>,
}

/// One budget bucket: its record and its nested texts.
struct Bucket<'a> {
    rec: BudgetRec,
    id: &'a str,
    period: &'a str,
    group: Option<&'a str>,
    pool: Option<&'a str>,
}

/// The view's records, read once. Text is borrowed from the view for the call.
#[derive(Default)]
pub(crate) struct View<'a> {
    total_chars: u64,
    message_count: u64,
    tool_count: u64,
    stream: bool,
    max_tokens: Option<u64>,
    budget_remaining: Option<i64>,
    pool: &'a str,
    ingress: &'a str,
    user: Option<&'a str>,
    key_id: Option<&'a str>,
    key_name: Option<&'a str>,
    stage: Option<u64>,
    stage_model: Option<&'a str>,
    attempt: Option<u64>,
    outcome: Option<&'a str>,
    previous_failure: Option<&'a str>,
    status: Option<u64>,
    remaining_candidates: Option<u64>,
    candidates: Vec<Candidate<'a>>,
    buckets: Vec<Bucket<'a>>,
    conversation: Option<&'a [u8]>,
}

impl<'a> View<'a> {
    /// Read `bytes`, the view core built. A record this reader does not know is skipped (a signal key of
    /// another consumer, a part the grant withheld); a malformed record is the view's fault.
    pub(crate) fn read(bytes: &'a [u8]) -> Result<Self, RecErr> {
        let mut view = View::default();
        for rec in Records::new(bytes) {
            let rec = rec?;
            match rec.tag {
                tag::FACT => view.fact(rec.pod::<FactRec>()?),
                tag::FACT_TEXT => {
                    let (head, text) = rec.pod_tail::<FactTextRec>()?;
                    let text = core::str::from_utf8(text).map_err(|_| RecErr::Utf8)?;
                    view.fact_text(head.key, text);
                }
                htag::CANDIDATE => view.candidates.push(candidate(&rec)?),
                htag::BUDGET => view.buckets.push(bucket(&rec)?),
                tag::CONVERSATION => view.conversation = Some(rec.body),
                _ => {}
            }
        }
        Ok(view)
    }

    fn fact(&mut self, f: FactRec) {
        match f.key {
            fact::PJ_TOTAL_CHARS => self.total_chars = f.value,
            fact::PJ_MESSAGE_COUNT => self.message_count = f.value,
            fact::PJ_TOOL_COUNT => self.tool_count = f.value,
            fact::PJ_STREAM => self.stream = f.value != 0,
            fact::PJ_MAX_TOKENS => self.max_tokens = Some(f.value),
            // The wire carries an i64 in the u64 a FACT holds.
            hook::S_BUDGET_REMAINING_MICROS => self.budget_remaining = Some(f.value as i64),
            hook::S_ATTEMPT => self.attempt = Some(f.value),
            hook::S_STATUS => self.status = Some(f.value),
            hook::S_REMAINING_CANDIDATES => self.remaining_candidates = Some(f.value),
            hook::S_STAGE => self.stage = Some(f.value),
            _ => {}
        }
    }

    fn fact_text(&mut self, key: u32, text: &'a str) {
        match key {
            hook::S_POOL => self.pool = text,
            hook::S_INGRESS_PROTOCOL => self.ingress = text,
            hook::S_USER_SUBJECT => self.user = Some(text),
            hook::S_KEY_ID => self.key_id = Some(text),
            hook::S_KEY_NAME => self.key_name = Some(text),
            hook::S_STAGE_MODEL => self.stage_model = Some(text),
            hook::S_OUTCOME => self.outcome = Some(text),
            hook::S_PREVIOUS_FAILURE => self.previous_failure = Some(text),
            _ => {}
        }
    }
}

fn candidate<'a>(rec: &Rec<'a>) -> Result<Candidate<'a>, RecErr> {
    let (head, tail) = rec.pod_tail::<CandidateRec>()?;
    let mut c = Candidate {
        rec: head,
        model: "",
        provider: "",
        tier: None,
        tags: Vec::new(),
    };
    for part in Records::new(tail) {
        let part = part?;
        match part.tag {
            htag::C_MODEL => c.model = part.text()?,
            htag::C_PROVIDER => c.provider = part.text()?,
            htag::C_TIER => c.tier = Some(part.text()?),
            htag::C_TAG => c.tags.push(part.text()?),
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
        pool: None,
    };
    for part in Records::new(tail) {
        let part = part?;
        match part.tag {
            htag::B_ID => b.id = part.text()?,
            htag::B_PERIOD => b.period = part.text()?,
            htag::B_GROUP => b.group = Some(part.text()?),
            htag::B_POOL => b.pool = Some(part.text()?),
            _ => {}
        }
    }
    Ok(b)
}

/// Borrow each text part in the same order the 1.5.5 prompt concatenated them.
fn content_parts(content: Option<&sonic_rs::Value>) -> impl Iterator<Item = &str> {
    content.into_iter().flat_map(|content| {
        content
            .as_str()
            .into_iter()
            .chain(content.as_array().into_iter().flat_map(|parts| {
                parts.iter().filter_map(|part| {
                    part.as_str()
                        .or_else(|| part.get("text").and_then(|text| text.as_str()))
                })
            }))
    })
}

/// The op envelope for `op` over the view `bytes`: `{"candidates":[..],"context":{..},"request":{..},
/// "stage"?:{..},"op":".."}`. A tap (`Op::Notify`) carries no candidates, no budget and no user, as 1.5.5's taps
/// had none.
///
/// # Errors
/// The view is malformed (core's fault), or its CONVERSATION is not JSON.
pub(crate) fn write(op: Op, bytes: &[u8]) -> Result<SecureVec, Fail> {
    let view = View::read(bytes).map_err(Fail::from)?;
    let prompt = view
        .conversation
        .map(sonic_rs::from_slice::<sonic_rs::Value>)
        .transpose()
        .map_err(|_| {
            Fail::failed_because(
                failed::F_PROTOCOL,
                "webrequest: the view's conversation is not JSON",
            )
        })?;
    let tap = op == Op::Notify;
    let mut out = SecureVec::with_capacity(bytes.len().saturating_mul(2).saturating_add(512))
        .map_err(|_| Full)?;
    let mut env = Obj::open(&mut out)?;
    env.with("candidates", |out| {
        let items: &[Candidate<'_>] = if tap { &[] } else { &view.candidates };
        array(out, items, candidate_json)
    })?;
    env.with("context", |out| {
        let mut ctx = Obj::open(out)?;
        if !tap {
            if !view.buckets.is_empty() {
                ctx.with("budget", |out| array(out, &view.buckets, bucket_json))?;
            }
            if let Some(remaining) = view.budget_remaining {
                ctx.int("budget_remaining", remaining)?;
            }
        }
        ctx.close()
    })?;
    env.with("request", |out| {
        request_json(out, &view, prompt.as_ref(), tap)
    })?;
    if let Some(stage) = view.stage {
        env.with("stage", |out| stage_json(out, &view, stage))?;
    }
    env.close()?;
    // `op` goes last, after the sorted members: replace the closing brace.
    out.truncate(out.len() - 1);
    out.write_all(b",\"op\":").map_err(|_| Full)?;
    crate::json::string(&mut out, op.word())?;
    out.write_all(b"}").map_err(|_| Full)?;
    Ok(out)
}

fn candidate_json(out: &mut SecureVec, c: &Candidate<'_>) -> Result<(), Full> {
    let r = &c.rec;
    let mut o = Obj::open(out)?;
    o.uint("available_concurrency", u64::from(r.available_concurrency))?;
    if r.flags & hook::C_HAS_BUDGET != 0 {
        o.int("budget_remaining", r.budget_remaining_micros)?;
    }
    if r.flags & hook::C_HAS_CONTEXT_MAX != 0 {
        o.uint("context_max", r.context_max)?;
    }
    if r.flags & hook::C_HAS_COST != 0 {
        o.float("cost_per_mtok", r.cost_per_mtok_micros as f64 / 1_000_000.0)?;
    }
    o.uint("idx", u64::from(r.index))?;
    if r.flags & hook::C_HAS_LATENCY != 0 {
        o.float("latency_ms", r.latency_ms as f64)?;
    }
    o.str("model", c.model)?;
    o.str("provider", c.provider)?;
    if r.flags & hook::C_HAS_RATE_HEADROOM != 0 {
        o.float(
            "rate_headroom",
            f64::from(r.rate_headroom_ppm) / 1_000_000.0,
        )?;
    }
    if !c.tags.is_empty() {
        o.with("tags", |out| {
            array(out, &c.tags, |out, tag| crate::json::string(out, tag))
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
        Some(group) => crate::json::string(out, group),
        None => out.write_all(b"null").map_err(|_| Full),
    })?;
    o.str("budget_period", b.period)?;
    if let Some(pool) = b.pool {
        o.str("pool", pool)?;
    }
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

fn request_json(
    out: &mut SecureVec,
    v: &View<'_>,
    prompt: Option<&sonic_rs::Value>,
    tap: bool,
) -> Result<(), Full> {
    let mut o = Obj::open(out)?;
    o.bool("has_tools", v.tool_count > 0)?;
    o.str("ingress_protocol", v.ingress)?;
    if let Some(tokens) = v.max_tokens {
        o.uint("max_tokens", tokens)?;
    }
    o.uint("message_count", v.message_count)?;
    if let Some(p) = prompt {
        o.with("messages", |out| {
            array(
                out,
                p.get("messages")
                    .and_then(|items| items.as_array())
                    .into_iter()
                    .flat_map(|items| items.iter()),
                |out, item| {
                    let mut m = Obj::open(out)?;
                    m.str(
                        "role",
                        item.get("role")
                            .and_then(|role| role.as_str())
                            .unwrap_or(""),
                    )?;
                    m.with("text", |out| {
                        crate::json::string_parts(out, content_parts(item.get("content")))
                    })?;
                    m.close()
                },
            )
        })?;
    }
    o.str("pool", v.pool)?;
    o.bool("stream", v.stream)?;
    if let Some(system) = prompt
        .and_then(|p| p.get("system"))
        .and_then(|system| system.as_str())
    {
        o.str("system", system)?;
    }
    o.uint("total_chars", v.total_chars)?;
    if !tap && (v.key_id.is_some() || v.key_name.is_some() || v.user.is_some()) {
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

fn stage_json(out: &mut SecureVec, v: &View<'_>, stage: u64) -> Result<(), Full> {
    let at = match stage {
        hook::STAGE_CANDIDATE => "candidate",
        hook::STAGE_ROUTING => "routing",
        _ => "response",
    };
    let mut o = Obj::open(out)?;
    o.str("at", at)?;
    if let Some(attempt) = v.attempt {
        o.uint("attempt_number", attempt)?;
    }
    if let Some(model) = v.stage_model {
        o.str("model", model)?;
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
