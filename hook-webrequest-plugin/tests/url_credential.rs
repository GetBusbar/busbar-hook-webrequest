// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PLUGIN-URL-CREDENTIAL (pm/triage/PLUGIN-URL-CREDENTIAL.md): a credential written in `settings.url` is either
//! sent exactly as configured or the settings are refused.
//!
//! `url_credential_refusals_reach_check_and_open_and_nothing_is_sent` is GREEN at the pinned revision: it pins,
//! through the SDK's test host, that the refusals `settings::target` gives today stop `check` and `open` with
//! R_CONFIG, carry nothing of the credential, and leave no FETCH.
//!
//! `a_control_character_in_the_url_credential_is_refused` is EXPECTED RED: webrequest does not refuse an ASCII
//! control character in either half of the userinfo (it percent-decodes to valid UTF-8, so `basic_authorization`
//! encodes it), which RFC 7617 forbids and export-otlp refuses. The proposed single rule adds it here too.

use busbar_hook_webrequest_plugin::PLUGIN;
use busbar_plugin_abi::fail::refused::R_CONFIG;
use busbar_plugin_test::fake_needs::FakeNeeds;
use busbar_plugin_test::suites::harness::{status_code, Harness, OpenError};

const CANARY: &str = "canary";

fn bag(url: &str) -> Vec<u8> {
    format!(r#"{{"url":"{url}"}}"#).into_bytes()
}

fn refused_without_the_credential(answer: Result<(), OpenError>, url: &str, at: &str) {
    let Err(error) = answer else {
        panic!("{at} accepted {url}");
    };
    assert_eq!(
        status_code(&error),
        Some(R_CONFIG),
        "{at}, {url}: {error:?}"
    );
    let OpenError::Config { text, .. } = &error else {
        panic!("{at}, {url}: not a settings refusal: {error:?}");
    };
    assert!(
        text.starts_with("webrequest: settings.url "),
        "{at}, {url}: {text}"
    );
    assert!(!text.contains(CANARY), "{at}, {url}: {text}");
}

fn assert_all_refused(urls: &[&str]) {
    for &url in urls {
        let h = Harness::admit(&PLUGIN, FakeNeeds::new()).expect("the image is admitted");
        refused_without_the_credential(h.check("gate", &bag(url)), url, "check");
        refused_without_the_credential(h.open_hook("gate", &bag(url)).map(|_| ()), url, "open");
        let fetched: Vec<_> = h.seen().into_iter().filter(|s| s.op == "fetch").collect();
        assert!(fetched.is_empty(), "{url}: a refused hook sent {fetched:?}");
    }
}

#[test]
fn url_credential_refusals_reach_check_and_open_and_nothing_is_sent() {
    assert_all_refused(&[
        "https://canary%3Auser:canarypw@canary.example/x",
        "https://canary%FFuser:canarypw@canary.example/x",
        "https://canaryuser:canarypw%FF@canary.example/x",
        "https://canary/en@canary.example/x",
    ]);
}

#[test]
fn a_control_character_in_the_url_credential_is_refused() {
    assert_all_refused(&[
        "https://canary%0Auser:canarypw@canary.example/x",
        "https://canaryuser:canary%7Fpw@canary.example/x",
    ]);
}
