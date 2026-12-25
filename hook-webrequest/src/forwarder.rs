// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `Plugin` and `Hook` implementations forwarding hook views via FETCH.

use busbar_plugin_sdk::host::{level, HostExt as _};
use busbar_plugin_sdk::typed::hook::{Hook, HookDescribe, Lent, OpinionIo, Point};
use busbar_plugin_sdk::typed::{
    egress, endpoint_purpose, fact, failed, refused, CoreSection, Ctx, Describe, Endpoints, Fail,
    Fetch, FetchHead, Fetched, Full, NeedErr, Plugin, Settled, TrustHandle,
};

use crate::projection::{self, Op};
use crate::reply::{self, Failure, MAX_REPLY_BYTES};
use crate::settings::{self, Converted, Target};
use crate::{cold, ERRORS, FORWARD_FAILED, NOTIFY_DROPPED, SETTINGS_REFUSED};

/// Opened webrequest hook forwarder.
#[derive(Debug)]
pub struct Webrequest {
    target: Target,
    converted: Option<Converted>,
}

const SETTINGS_SCHEMA: &str = include_str!("../settings.schema.json");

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

    fn settled(&self, out: &mut Settled<'_, '_>) -> Result<(), Full> {
        if let Some(converted) = &self.converted {
            out.config(&converted.config)?;
            if let Some(limits) = &converted.limits {
                out.core(CoreSection::Limits, "", limits.as_bytes())?;
            }
        }
        Ok(())
    }

    fn check(_cx: Ctx<'static>, settings: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        let loaded = settings::load(settings).map_err(refuse)?;
        let url = std::str::from_utf8(&loaded.target.url)
            .map_err(|_| refuse(cold::invalid_url_encoding()))?;
        ends.fetch(url, egress::LOOPBACK_ALLOWED);
        Ok(())
    }

    fn describe(d: &mut Describe<'_>) {
        // Declaring `/url` as a ref path lets core resolve secret references before `check`/`open`.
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
                cold::unsupported_point(point),
            ));
        };
        // Drop the guarded POST body as soon as FETCH completes so request content is wiped early.
        let (sent, screens) = {
            let envelope = match view.read(|view| projection::write(op, view)) {
                Ok(envelope) => envelope,
                Err(fail) => {
                    if op == Op::Notify {
                        let why = cold::notify_view_dropped(fail.text());
                        cx.services().log_error(level::WARN, NOTIFY_DROPPED, &why);
                        return Ok(out.abstain()?);
                    }
                    return Err(fail.with_error(FORWARD_FAILED));
                }
            };
            (self.forward(cx, op, &envelope.body).await, envelope.screens)
        };
        if op == Op::Notify {
            // Fire-and-forget tap: never fail the served request.
            let dropped = match sent {
                Ok(got) => reply::delivered(got.status).err().map(|why| why.text),
                Err(e) => Some(cold::tap_transport_text(e)),
            };
            if let Some(mut why) = dropped {
                why.push_str("; notify dropped");
                cx.services().log_error(level::WARN, NOTIFY_DROPPED, &why);
            }
            return Ok(out.abstain()?);
        }
        let (value, mut scratch) = {
            let got = sent.map_err(forward_failed)?;
            let value = reply::interpret(got.status, &got.body).map_err(reply_failed)?;
            (value, got.body)
        };
        let malformed = |why: &str| reply_failed(cold::malformed(why).into());
        if op == Op::Decide {
            drop(scratch);
            let decision = if screens {
                reply::lower_screen_decision(&value)
            } else {
                reply::lower_decision(&value)
            };
            reply::decision_answer(out, &decision.map_err(malformed)?)?;
        } else {
            reply::rewrite_answer(
                out,
                &reply::lower_rewrite(&value, &mut scratch).map_err(malformed)?,
            )?;
        }
        Ok(())
    }
}

impl Webrequest {
    /// POSTs `body` with loopback-allowed egress; `notify` uses a status-only FETCH (no body cap).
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

/// Request headers; Authorization is included only when the URL carried credentials.
pub(crate) fn headers(basic: Option<&[u8]>) -> ([(&'static str, &[u8]); 3], usize) {
    let all: [(&'static str, &[u8]); 3] = [
        ("content-type", b"application/json"),
        ("accept", b"*/*"),
        ("authorization", basic.unwrap_or_default()),
    ];
    (all, 2 + usize::from(basic.is_some()))
}

pub(crate) fn forward_failed(e: NeedErr) -> Fail {
    let base = Fail::from(e);
    let text = cold::transport_text(e);
    let fail = if matches!(e, NeedErr::Denied | NeedErr::Absent | NeedErr::Taken) {
        Fail::refused_because(base.code(), text)
    } else {
        Fail::failed_because(base.code(), text)
    };
    fail.with_error(FORWARD_FAILED)
}

pub(crate) fn reply_failed(why: Failure) -> Fail {
    match why.status {
        Some(status) => Fail::failed_because(failed::F_UPSTREAM, why.text)
            .with_fact(fact::FACT_BACKEND_STATUS, u64::from(status)),
        None => Fail::failed_because(failed::F_PROTOCOL, why.text),
    }
    .with_error(FORWARD_FAILED)
}
