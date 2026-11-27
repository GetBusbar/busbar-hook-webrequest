// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `Hook` impl: one `on_io` over the view, one FETCH, one verdict.

use busbar_plugin_abi::fail::{fact, failed, refused, Fail};
use busbar_plugin_abi::hook::{self, Hook};
use busbar_plugin_abi::host::{level, Host, HostExt as _};
use busbar_plugin_abi::need::need::{fetch, fetch_status, Fetch, Fetched, NeedErr};
use busbar_plugin_abi::need::{egress, ChainBytes, TrustHandle};
use busbar_plugin_abi::plugin::{Describe, Endpoints, Open};
use busbar_plugin_abi::records::{core_cfg, settled, Full, Out, Reply};
use busbar_plugin_abi::types::Status;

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

/// The points this hook serves, as D_POINTS' mask (bit = 1 << point).
const POINTS: u32 =
    (1 << hook::POINT_ROUTE) | (1 << hook::POINT_REWRITE) | (1 << hook::POINT_NOTIFY);

/// A refused settings document: REFUSED R_CONFIG naming the field, under error 7153.
fn refuse(text: String) -> Fail {
    Fail::refused_because(refused::R_CONFIG, text).with_error(SETTINGS_REFUSED)
}

impl Open for Webrequest {
    async fn open(h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        let loaded = config.with(settings::load).map_err(refuse)?;
        for warning in &loaded.warnings {
            h.log_error(level::WARN, warning.error, &warning.text);
        }
        Ok(Webrequest {
            target: loaded.target,
            converted: loaded.converted,
        })
    }

    /// The canonical bag, and the core limit the 1.x `timeout_ms` became, when `open` converted an older bag.
    fn settled(&self, w: &mut Out<'_>) -> Result<(), Full> {
        if let Some(converted) = &self.converted {
            settled::config(w, &converted.config)?;
            if let Some(limits) = &converted.limits {
                settled::core_cfg(w, core_cfg::LIMITS, "", limits.as_bytes())?;
            }
        }
        Ok(())
    }

    /// DRY_RUN: every shape `open` accepts, and the one endpoint a FETCH of it will state.
    fn check(_h: &Host, config: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        let loaded = settings::load(config).map_err(refuse)?;
        let url = std::str::from_utf8(&loaded.target.url)
            .map_err(|_| refuse(format!("{ALIAS}: settings.url is not UTF-8")))?;
        ends.fetch(url, egress::LOOPBACK_ALLOWED);
        Ok(())
    }

    fn describe(d: &mut Describe<'_>) {
        // `url` may be written as a secret reference: core resolves it to the plain string before `check` and
        // `open` (a 1.5.5 config's `url: {env: VAR}` keeps booting).
        d.methods(hook::M_ON_IO)
            .facts(hook::FB_WANTS_CONTENT)
            .schema(SETTINGS_SCHEMA)
            .ref_path("/url")
            .endpoint_path(busbar_plugin_abi::records::endpoint_purpose::FETCH, "/url")
            .errors(ERRORS)
            .item(hook::tag::D_POINTS, &points());
    }
}

/// D_POINTS' body: `Points { mask, _r: 0 }`.
fn points() -> [u8; 8] {
    let mut body = [0u8; 8];
    body[..4].copy_from_slice(&POINTS.to_le_bytes());
    body
}

impl Hook for Webrequest {
    async fn on_io(&self, h: &'static Host, point: u32, view: ChainBytes) -> Result<Reply, Fail> {
        let Some(op) = Op::of(point) else {
            return Err(Fail::refused_because(
                refused::R_UNSUPPORTED,
                format!("{ALIAS}: no such decision point ({point})"),
            ));
        };
        // The POST body is wiped and released as soon as the FETCH has answered.
        let sent = {
            let body = view.with(|bytes| projection::write(op, bytes))?;
            self.forward(op, &body).await
        };
        if op == Op::Notify {
            // Fire and forget: a tap can never delay or fail the served request.
            let dropped = match sent {
                Ok(got) => reply::delivered(got.status).err().map(|why| why.text),
                Err(e) => Some(transport_text(e)),
            };
            if let Some(why) = dropped {
                h.log_error(
                    level::WARN,
                    NOTIFY_DROPPED,
                    &format!("{why}; notify dropped"),
                );
            }
            return Ok(reply::abstain()?);
        }
        let value = {
            let got = sent.map_err(forward_failed)?;
            reply::interpret(got.status, &got.body).map_err(reply_failed)?
        };
        let malformed = |why: &str| reply_failed(format!("{ALIAS}: {why}").into());
        Ok(if op == Op::Decide {
            reply::decision_answer(&reply::lower_decision(&value).map_err(malformed)?)?
        } else {
            reply::rewrite_answer(&reply::lower_rewrite(&value).map_err(malformed)?)?
        })
    }
}

impl Webrequest {
    /// POST `body` to the target. Core serves the FETCH under the loopback-allowed egress class, applies the
    /// instance's `limits.timeout_ms` and never follows a redirect on the plugin's behalf. A `notify` reads only
    /// the status (a status-only FETCH, no body limit): its answer carries no meaning, so a large body is no drop.
    async fn forward(&self, op: Op, body: &[u8]) -> Result<Fetched, NeedErr> {
        let (headers, sent) = headers(self.target.authorization.as_deref());
        let tap = op == Op::Notify;
        let request = Fetch {
            method: "POST",
            url: std::str::from_utf8(&self.target.url).map_err(|_| NeedErr::Invalid)?,
            headers: &headers[..sent],
            body,
            // A status-only FETCH states no limit (one that does is refused INVALID).
            max_body: if tap { 0 } else { MAX_REPLY_BYTES as u64 },
            trust: TrustHandle::NONE,
            cert: None,
            egress: egress::LOOPBACK_ALLOWED,
        };
        if tap {
            fetch_status(&request).await
        } else {
            fetch(&request).await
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

/// A failed FETCH as the hook failing: the failure's facts (`Fail::from`) under this plugin's words and number,
/// so the hook binding's `on_error` applies.
pub(crate) fn forward_failed(e: NeedErr) -> Fail {
    let base = Fail::from(e);
    let text = transport_text(e);
    let fail = if base.status() == Status::REFUSED {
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
