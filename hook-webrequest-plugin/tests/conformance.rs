// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The SDK's conformance suites over this plugin (ABI-MIN3-INTERFACE §14): the hook suite's generic and hook
//! cases, and `migrate`, which `open`s an older bag through the registry and compares the settled answer. The
//! suites run the linked `PLUGIN` and, in CI, the release cdylib `BUSBAR_PLUGIN_CDYLIB` names, built in its own
//! step with no dev units. The one thing this plugin asks of the host is a FETCH of the configured url, which
//! `FakeNeeds` answers; `check` states that url as the endpoint the suite holds the Need to.
//! The url is https: core no longer exempts loopback plaintext (BUSBAR-3160) and the suite config states no
//! `insecure_transport` acceptance.

use busbar_hook_webrequest_plugin::PLUGIN;
use busbar_plugin_abi::fail::refused::R_CONFIG;
use busbar_plugin_abi::records::core_cfg;
use busbar_plugin_test::fake_needs::FakeNeeds;
use busbar_plugin_test::suites::{self, MigrateExpect};

const URL: &str = "https://hooks.example/hook";
const BAG: &[u8] = br#"{"url":"https://hooks.example/hook"}"#;

/// A target that answers every post with an abstain.
fn target() -> FakeNeeds {
    let mut needs = FakeNeeds::new();
    for _ in 0..32 {
        needs.fetch(
            "POST",
            URL,
            200,
            &[("content-type", b"application/json")],
            b"{}",
        );
    }
    needs
}

#[test]
fn the_hook_suite_passes() {
    suites::hook(&PLUGIN, BAG, target());
}

/// The url as a Basic credential: the header carries it, the FETCH url does not.
#[test]
fn the_hook_suite_passes_with_a_credential_in_the_url() {
    let mut needs = FakeNeeds::new();
    for _ in 0..32 {
        needs.fetch("POST", URL, 200, &[], b"{}");
    }
    suites::hook(
        &PLUGIN,
        br#"{"url":"https://user:pw@hooks.example/hook"}"#,
        needs,
    );
}

/// A 1.x bag converts on `open`: `timeout_ms` leaves the bag and becomes `limits.timeout_ms`, clamped.
#[test]
fn a_1_x_timeout_becomes_a_core_limit() {
    suites::migrate(
        &PLUGIN,
        br#"{"url":"https://hooks.example/hook","timeout_ms":250}"#,
        target(),
        MigrateExpect::Settled {
            config: Some(BAG),
            core_cfg: &[(core_cfg::LIMITS, "", br#"{"timeout_ms":250}"#)],
        },
    );
    suites::migrate(
        &PLUGIN,
        br#"{"url":"https://hooks.example/hook","timeout_ms":60000}"#,
        target(),
        MigrateExpect::Settled {
            config: Some(BAG),
            core_cfg: &[(core_cfg::LIMITS, "", br#"{"timeout_ms":5000}"#)],
        },
    );
}

/// A current bag is canonical already: nothing is written back.
#[test]
fn a_current_bag_settles_nothing() {
    suites::migrate(
        &PLUGIN,
        BAG,
        target(),
        MigrateExpect::Settled {
            config: None,
            core_cfg: &[],
        },
    );
}

/// A bag without a usable url is refused, as 1.5.5 refused it.
#[test]
fn a_bag_without_a_url_is_refused() {
    suites::migrate(
        &PLUGIN,
        br#"{"timeout_ms":250}"#,
        FakeNeeds::new(),
        MigrateExpect::Refused(R_CONFIG),
    );
}
