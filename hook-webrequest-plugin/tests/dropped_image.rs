// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The dropped-in image: the release cdylib CI builds with the `dropped-in` feature and names in
//! `BUSBAR_PLUGIN_CDYLIB`. An unset variable or a missing library FAILS here, never skips (CONTRIBUTING.md).
//!
//! The image must export `busbar_plugin`, state the former names the linked header states, and carry the stamp
//! contract the linked header carries (kind, contract numbers, wire fingerprints, kind revision, engine range), so a
//! header that diverges between the linked rlib the other tests drive and the shipped cdylib fails in this repository.
//! The image's behavior through the real loader is the conformance runner's (`testing/conformance/cases.toml`): a
//! test here may not dlopen (`unsafe_code` is forbidden and busbar-plugin-sdk is the one busbar dependency).

use std::path::PathBuf;

use busbar_plugin_sdk::ffi::header::{STAMP_SIZE, SYMBOL};
use busbar_plugin_sdk::ffi::image::Admitted;

/// The bytes of the cdylib `BUSBAR_PLUGIN_CDYLIB` names. Unset, relative or missing panics.
fn dropped_image() -> Vec<u8> {
    let path = PathBuf::from(std::env::var_os("BUSBAR_PLUGIN_CDYLIB").expect(
        "BUSBAR_PLUGIN_CDYLIB is unset: CI exports the absolute path of the release cdylib built with `dropped-in`",
    ));
    assert!(
        path.is_absolute() && path.is_file(),
        "BUSBAR_PLUGIN_CDYLIB must name the existing absolute cdylib, not {}",
        path.display()
    );
    std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn linked() -> Admitted {
    Admitted::linked(&busbar_hook_webrequest::PLUGIN).expect("a linked image")
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// The stamp words both builds must agree on: magic through `core_abi` (bytes 0..36) and `layout` through
/// `engine_max` (40..88). `flags` (local-build bit), name, version, target and build id are per-build.
fn contract(stamp: &[u8]) -> (&[u8], &[u8]) {
    (&stamp[..36], &stamp[40..88])
}

#[test]
fn the_dropped_image_exports_busbar_plugin() {
    assert!(
        contains(&dropped_image(), SYMBOL),
        "the cdylib exports no `busbar_plugin`: was it built with `--features dropped-in`?"
    );
}

#[test]
fn the_dropped_image_states_the_linked_former_names() {
    let names = linked().former_names();
    assert!(!names.is_empty(), "the linked header states former names");
    assert!(
        contains(&dropped_image(), names.as_bytes()),
        "the cdylib does not state the linked header's former names `{names}`"
    );
}

#[test]
fn the_dropped_image_carries_the_linked_stamp_contract() {
    let stamp = linked().stamp().0;
    let want = contract(&stamp);
    let image = dropped_image();
    assert!(
        image
            .windows(STAMP_SIZE)
            .any(|window| contract(window) == want),
        "the cdylib carries no stamp whose kind, contract numbers and fingerprints equal the linked header's"
    );
}
