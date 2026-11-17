// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `Hook` impl: one `on_io` over the view, one FETCH, one verdict.

use busbar_plugin_abi::fail::{fact, failed, refused, Fail};
use busbar_plugin_abi::hook::{self, Hook};
use busbar_plugin_abi::host::{level, Host, HostExt as _};
use busbar_plugin_abi::need::need::{fetch, Fetch, NeedErr};
use busbar_plugin_abi::need::{egress, ChainBytes, TrustHandle};
use busbar_plugin_abi::plugin::{Describe, Endpoints, Open};
use busbar_plugin_abi::records::{core_cfg, settled, Full, Out, Reply};
use busbar_plugin_abi::types::Status;

use crate::projection::{self, Op};
use crate::reply::{self, MAX_REPLY_BYTES};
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
            settled::config(w, converted.config.as_bytes())?;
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
            .facts(hook::FB_WANTS_PROMPT)
            .schema(SETTINGS_SCHEMA)
            .ref_path("/url")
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
        let body = view.with(|bytes| projection::write(op, bytes))?;
        let sent = self.forward(&body).await;
        match op {
            Op::Decide => {
                let got = sent.map_err(forward_failed)?;
                let value = reply::interpret(got.status, &got.body).map_err(forward_failed_text)?;
                let decision = reply::lower_decision(&value)
                    .map_err(|why| forward_failed_text(format!("{ALIAS}: {why}")))?;
                Ok(reply::decision_answer(&decision)?)
            }
            Op::Transform => {
                let got = sent.map_err(forward_failed)?;
                let value = reply::interpret(got.status, &got.body).map_err(forward_failed_text)?;
                let rewrite = reply::lower_rewrite(&value)
                    .map_err(|why| forward_failed_text(format!("{ALIAS}: {why}")))?;
                Ok(reply::rewrite_answer(&rewrite)?)
            }
            Op::Notify => {
                // Fire and forget: a tap can never delay or fail the served request.
                let dropped = match sent {
                    Ok(got) => reply::delivered(got.status).err(),
                    Err(e) => Some(transport_text(e)),
                };
                if let Some(why) = dropped {
                    h.log_error(
                        level::WARN,
                        NOTIFY_DROPPED,
                        &format!("{why}; notify dropped"),
                    );
                }
                Ok(reply::abstain()?)
            }
        }
    }
}

impl Webrequest {
    /// POST `body` to the target. Core serves the FETCH under the loopback-allowed egress class, applies the
    /// instance's `limits.timeout_ms` and never follows a redirect on the plugin's behalf.
    async fn forward(
        &self,
        body: &[u8],
    ) -> Result<busbar_plugin_abi::need::need::Fetched, NeedErr> {
        let mut headers: Vec<(&str, &[u8])> =
            vec![("content-type", b"application/json"), ("accept", b"*/*")];
        if let Some(authorization) = &self.target.authorization {
            headers.push(("authorization", authorization.as_slice()));
        }
        let request = Fetch {
            method: "POST",
            url: std::str::from_utf8(&self.target.url).map_err(|_| NeedErr::Invalid)?,
            headers: &headers,
            body,
            max_body: MAX_REPLY_BYTES as u64,
            trust: TrustHandle::NONE,
            cert: None,
            egress: egress::LOOPBACK_ALLOWED,
        };
        fetch(&request).await
    }
}

/// The text a transport failure is worded in: a fixed prefix, never the target.
fn transport_text(e: NeedErr) -> String {
    match e {
        NeedErr::Limit => reply::cap_exceeded(),
        _ => format!("{ALIAS}: request failed: error sending request"),
    }
}

/// A failed FETCH as the hook failing: the failure's facts (`Fail::from`) under this plugin's words and number,
/// so the pool's `on_error` applies.
fn forward_failed(e: NeedErr) -> Fail {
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
fn forward_failed_text(text: String) -> Fail {
    let code = if text.contains("error status") {
        failed::F_UPSTREAM
    } else {
        failed::F_PROTOCOL
    };
    let fail = Fail::failed_because(code, text.clone());
    match backend_status(&text) {
        Some(status) => fail.with_fact(fact::FACT_BACKEND_STATUS, u64::from(status)),
        None => fail,
    }
    .with_error(FORWARD_FAILED)
}

/// The three-digit status an error-status text names, for the backend-status fact.
fn backend_status(text: &str) -> Option<u16> {
    let open = text.rfind('(')?;
    text[open + 1..]
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()
        .filter(|s| (400..600).contains(s))
}
