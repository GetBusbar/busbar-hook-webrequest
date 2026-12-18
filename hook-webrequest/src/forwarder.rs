// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `Hook` impl: one `on_io` over the view, one FETCH, one verdict.

use busbar_plugin_sdk::host::{level, HostExt as _};
use busbar_plugin_sdk::typed::hook::{Hook, HookDescribe, Lent, OpinionIo, Point};
use busbar_plugin_sdk::typed::{
    egress, endpoint_purpose, fact, failed, refused, CoreSection, Ctx, Describe, Endpoints, Fail,
    Fetch, FetchHead, Fetched, Full, NeedErr, Plugin, Settled, TrustHandle,
};

use crate::projection::{self, Op};
use crate::reply::{self, Failure, MAX_REPLY_BYTES};
use crate::settings::{self, Converted, Target};
use crate::{ALIAS, ERRORS, FORWARD_FAILED, NOTIFY_DROPPED, SETTINGS_REFUSED};

/// The forwarder: its target, and what `open` converted (written back by `settled`).
#[derive(Debug)]
pub struct Webrequest {
    target: Target,
    converted: Option<Converted>,
}

/// The settings schema: every shape `check` accepts, the 1.x `timeout_ms` included.
const SETTINGS_SCHEMA: &str = include_str!("../settings.schema.json");

/// A refused settings document: REFUSED R_CONFIG naming the field, under error 7153.
fn refuse(text: String) -> Fail {
    Fail::refused_because(refused::R_CONFIG, text).with_error(SETTINGS_REFUSED)
}

impl Plugin for Webrequest {
    const SCHEMA: &'static str = SETTINGS_SCHEMA;

    fn open(cx: Ctx<'static>, settings: &[u8]) -> Result<Self, Fail> {
        let loaded = settings::load(settings).map_err(refuse)?;
        let host = cx.services();
        for warning in &loaded.warnings {
            host.log_error(level::WARN, warning.error, &warning.text);
        }
        Ok(Webrequest {
            target: loaded.target,
            converted: loaded.converted,
        })
    }

    /// The canonical bag, and the core limit the 1.x `timeout_ms` became, when `open` converted an older bag.
    fn settled(&self, out: &mut Settled<'_, '_>) -> Result<(), Full> {
        if let Some(converted) = &self.converted {
            out.config(&converted.config)?;
            if let Some(limits) = &converted.limits {
                out.core(CoreSection::Limits, "", limits.as_bytes())?;
            }
        }
        Ok(())
    }

    /// DRY_RUN: every shape `open` accepts, and the one endpoint a FETCH of it will state.
    fn check(_cx: Ctx<'static>, settings: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        let loaded = settings::load(settings).map_err(refuse)?;
        let url = std::str::from_utf8(&loaded.target.url)
            .map_err(|_| refuse(format!("{ALIAS}: settings.url is not UTF-8")))?;
        ends.fetch(url, egress::LOOPBACK_ALLOWED);
        Ok(())
    }

    fn describe(d: &mut Describe<'_>) {
        // `url` may be written as a secret reference: core resolves it to the plain string before `check` and
        // `open` (a 1.5.5 config's `url: {env: VAR}` keeps booting).
        d.ref_path("/url")
            .endpoint_path(endpoint_purpose::FETCH, "/url")
            .errors(ERRORS)
            .points(&[Point::ROUTE, Point::REWRITE, Point::NOTIFY]);
    }
}

impl Hook for Webrequest {
    const IO: bool = true;
    const WANTS_CONTENT: bool = true;

    async fn on_io(
        &self,
        cx: Ctx<'static>,
        point: Point,
        view: Lent,
        out: &mut OpinionIo,
    ) -> Result<(), Fail> {
        let Some(op) = Op::of(point) else {
            return Err(Fail::refused_because(
                refused::R_UNSUPPORTED,
                format!("{ALIAS}: no such decision point ({})", point.number()),
            ));
        };
        // The POST body is wiped and released as soon as the FETCH has answered.
        let (sent, output) = {
            let envelope = view.read(|view| projection::write(op, view))?;
            (self.forward(cx, op, &envelope.body).await, envelope.output)
        };
        if op == Op::Notify {
            // Fire and forget: a tap can never delay or fail the served request.
            let dropped = match sent {
                Ok(got) => reply::delivered(got.status).err().map(|why| why.text),
                Err(e) => Some(tap_transport_text(e)),
            };
            if let Some(why) = dropped {
                cx.services().log_error(
                    level::WARN,
                    NOTIFY_DROPPED,
                    &format!("{why}; notify dropped"),
                );
            }
            return Ok(out.abstain()?);
        }
        let value = {
            let got = sent.map_err(forward_failed)?;
            reply::interpret(got.status, &got.body).map_err(reply_failed)?
        };
        let malformed = |why: &str| reply_failed(format!("{ALIAS}: {why}").into());
        if op == Op::Decide {
            let decision = if output {
                reply::lower_output_decision(&value)
            } else {
                reply::lower_decision(&value)
            };
            reply::decision_answer(out, &decision.map_err(malformed)?)?;
        } else {
            reply::rewrite_answer(out, &reply::lower_rewrite(&value).map_err(malformed)?)?;
        }
        Ok(())
    }
}

impl Webrequest {
    /// POST `body` to the target. Core serves the FETCH under the loopback-allowed egress class, applies the
    /// instance's `limits.timeout_ms` and never follows a redirect on the plugin's behalf. A `notify` reads only
    /// the status (a status-only FETCH, no body limit): its answer carries no meaning, so a large body is no drop.
    async fn forward(&self, cx: Ctx<'static>, op: Op, body: &[u8]) -> Result<Fetched, NeedErr> {
        let (headers, sent) = headers(self.target.authorization.as_deref());
        let tap = op == Op::Notify;
        let request = Fetch {
            method: "POST",
            url: std::str::from_utf8(&self.target.url).map_err(|_| NeedErr::Invalid)?,
            headers: &headers[..sent],
            body,
            max_body: if tap { 0 } else { MAX_REPLY_BYTES as u64 },
            trust: TrustHandle::NONE,
            cert: None,
            egress: egress::LOOPBACK_ALLOWED,
        };
        if tap {
            cx.need(FetchHead(&request)).await
        } else {
            cx.need(&request).await
        }
    }
}

/// The request headers and how many of them are sent: the credential is the last, sent only when the url
/// carried one.
pub(crate) fn headers(basic: Option<&[u8]>) -> ([(&'static str, &[u8]); 3], usize) {
    let all: [(&'static str, &[u8]); 3] = [
        ("content-type", b"application/json"),
        ("accept", b"*/*"),
        ("authorization", basic.unwrap_or_default()),
    ];
    (all, 2 + usize::from(basic.is_some()))
}

/// The text a transport failure is worded in: a fixed prefix, never the target.
pub(crate) fn transport_text(e: NeedErr) -> String {
    match e {
        NeedErr::Limit => reply::cap_exceeded(),
        _ => format!("{ALIAS}: request failed: error sending request"),
    }
}

/// A tap's transport failure: its status-only FETCH states no body cap, so a limit is core's, not the reply cap.
pub(crate) fn tap_transport_text(e: NeedErr) -> String {
    match e {
        NeedErr::Limit => format!("{ALIAS}: request failed: a core limit was exceeded"),
        _ => transport_text(e),
    }
}

/// A failed FETCH as the hook failing: the failure's facts (`Fail::from`) under this plugin's words and number,
/// so the hook binding's `on_error` applies.
pub(crate) fn forward_failed(e: NeedErr) -> Fail {
    let base = Fail::from(e);
    let text = transport_text(e);
    let fail = if matches!(e, NeedErr::Denied | NeedErr::Absent | NeedErr::Taken) {
        Fail::refused_because(base.code(), text)
    } else {
        Fail::failed_because(base.code(), text)
    };
    fail.with_error(FORWARD_FAILED)
}

/// A reply the plugin cannot use (an error status, no JSON, a malformed verdict) as the hook failing.
pub(crate) fn reply_failed(why: Failure) -> Fail {
    match why.status {
        Some(status) => Fail::failed_because(failed::F_UPSTREAM, why.text)
            .with_fact(fact::FACT_BACKEND_STATUS, u64::from(status)),
        None => Fail::failed_because(failed::F_PROTOCOL, why.text),
    }
    .with_error(FORWARD_FAILED)
}
