// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The FETCH the forwarder states: its headers (the url's credential rides as the last one), and a failed FETCH
//! as the hook failing under 7151 with the failure's own status and code.

use busbar_plugin_sdk::fail::{failed, refused};
use busbar_plugin_sdk::need::need::NeedErr;
use busbar_plugin_sdk::types::Status;

use crate::forwarder::{forward_failed, headers, transport_text};
use crate::reply::cap_exceeded;
use crate::settings::target;
use crate::FORWARD_FAILED;

/// A url credential goes on the wire as the Authorization header, and only then.
#[test]
fn the_url_credential_is_sent_as_the_last_header() {
    let t = target("https://user:pw@h.example/hook").unwrap();
    let (all, sent) = headers(t.authorization.as_deref());
    // base64("user:pw")
    assert_eq!(
        &all[..sent],
        &[
            ("content-type", &b"application/json"[..]),
            ("accept", &b"*/*"[..]),
            ("authorization", &b"Basic dXNlcjpwdw=="[..]),
        ]
    );
    let t = target("https://h.example/hook").unwrap();
    let (all, sent) = headers(t.authorization.as_deref());
    assert_eq!(
        &all[..sent],
        &[
            ("content-type", &b"application/json"[..]),
            ("accept", &b"*/*"[..]),
        ]
    );
}

/// A refused step stays REFUSED and every other failure is FAILED, each with the SDK's code, in this plugin's
/// words (never the target) and under 7151.
#[test]
fn a_failed_fetch_fails_the_hook_with_its_own_status_and_code() {
    for (e, status, code) in [
        (NeedErr::Denied, Status::REFUSED, refused::R_DENIED),
        (NeedErr::Timeout, Status::FAILED, failed::F_TIMEOUT),
        (NeedErr::Unavailable, Status::FAILED, failed::F_UNAVAILABLE),
        (NeedErr::Limit, Status::FAILED, failed::F_LIMIT),
    ] {
        let fail = forward_failed(e);
        assert!(fail.status() == status, "{e:?}");
        assert_eq!(fail.code(), code, "{e:?}");
        assert_eq!(fail.error(), FORWARD_FAILED, "{e:?}");
        assert_eq!(fail.text(), transport_text(e), "{e:?}");
    }
    assert_eq!(transport_text(NeedErr::Limit), cap_exceeded());
    assert_eq!(
        transport_text(NeedErr::Timeout),
        "webrequest: request failed: error sending request"
    );
}

/// C-ERRORS: `docs/diagnostics.json` states exactly the declared error numbers, each under this plugin's stamp name.
#[test]
fn diagnostics_json_matches_the_declared_error_numbers() {
    use busbar_plugin_sdk::json::{self, JsonContainerTrait as _, JsonValueTrait as _};
    let file = json::parse_typed(include_bytes!("../../../docs/diagnostics.json"))
        .expect("the file is JSON");
    let entries = file.as_array().expect("the file is an array");
    let mut numbers = Vec::new();
    for entry in entries.iter() {
        let number = entry
            .get("number")
            .and_then(|n| n.as_u64())
            .expect("a number");
        assert_eq!(
            entry.get("plugin").and_then(|p| p.as_str()),
            Some(env!("CARGO_PKG_NAME"))
        );
        assert_eq!(
            entry.get("code").and_then(|c| c.as_str()),
            Some(format!("BUSBAR-{}-{number}", env!("CARGO_PKG_NAME")).as_str())
        );
        numbers.push(u16::try_from(number).expect("a u16"));
    }
    assert_eq!(numbers, crate::ERRORS);
}
