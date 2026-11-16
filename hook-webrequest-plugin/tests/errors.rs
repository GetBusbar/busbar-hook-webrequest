// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-ERRORS (ABI-MIN3-INTERFACE §14 round 34; PLUGIN-ERROR-CODES): `docs/diagnostics.json` held against the
//! plugin's declared D_ERRORS, and against the numbers its Fails and log lines carry.

use busbar_hook_webrequest::ERRORS;
use busbar_plugin_test::errors::{diagnostics, same_numbers};

/// The stamp name: the logic crate's package name (`plugin!` takes it from `CARGO_PKG_NAME`).
const STAMP: &str = "busbar-hook-webrequest";

#[test]
fn diagnostics_json_matches_the_declared_error_numbers() {
    let file = diagnostics(include_bytes!("../../docs/diagnostics.json"), STAMP)
        .expect("docs/diagnostics.json is well-formed");
    // 7151 (forward failed), 7152 (notify dropped), 7153 (settings refused), 7154 (timeout clamped).
    same_numbers(&file, ERRORS, &[7151, 7152, 7153, 7154]).expect("the file and D_ERRORS agree");
}
