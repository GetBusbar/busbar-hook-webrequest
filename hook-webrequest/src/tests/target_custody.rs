// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Initialized owner-byte custody observed immediately before actual System deallocation.
//!
//! The observer is the SDK boundary's `Watch` (AGREED Q24): it reads ONE named owner's initialized
//! prefix as that owner is freed, so a case that watches several owners runs once per owner.

#[cfg(target_os = "linux")]
use crate::config;
#[cfg(target_os = "linux")]
use crate::owner_custody_tests::custody::{Block, ALLOCATOR, WIPED};

#[cfg(target_os = "linux")]
#[test]
fn retired_targets_wipe_each_owned_url_serialization() {
    // Three targets, each owning two initialized serializations of its URL (the parsed url and
    // the raw spelling): six owners, each watched over the same drops.
    for owner in 0..6 {
        let target = config::open(
            br#"{"url":"https://operator:password-canary@receiver.example/private-canary?key=query-canary"}"#,
        ).unwrap();
        let clone = target.clone();
        let settings = serde_json::json!({"timeout_ms":777});
        let updated = config::configure(&target, settings.as_object().unwrap())
            .unwrap()
            .unwrap();
        // Url::as_str names the entire owned serialization, not spare capacity or object
        // representation; the actual Target also exclusively owns the raw URL spelling.
        let bytes = {
            let target = [&target, &clone, &updated][owner / 2];
            if owner % 2 == 0 {
                target.url.as_str().as_bytes()
            } else {
                target.url_text.as_bytes()
            }
        };
        let (at, len) = (bytes.as_ptr(), bytes.len());
        let freed = ALLOCATOR.armed_here(b"", || {
            ALLOCATOR.block(at, len);
            drop(updated);
            drop(clone);
            drop(target);
        });
        // Freed in the scope (`Some`) and wiped: a reallocated or unwiped owner reads non-zero.
        assert_eq!(freed.block, WIPED, "owner {owner}: {freed:?}");
    }
}

/// A `configure` that moves the url supersedes the merge's copy of the old target: both of its
/// owned serializations of the old url (the parsed url and the raw text) are wiped when replaced.
#[cfg(target_os = "linux")]
#[test]
fn a_url_replacing_configure_wipes_the_superseded_url_serializations() {
    const LEN: usize = 111;
    let prefix = "https://operator:password-canary@receiver.example/";
    let old = format!("{prefix}{}", "p".repeat(LEN - prefix.len()));
    let target = config::open(format!(r#"{{"url":"{old}"}}"#).as_bytes()).unwrap();
    assert_eq!(
        (target.url.as_str(), target.url_text.as_str()),
        (&*old, &*old)
    );
    // The short new url holds no credential, so every block the merge frees that still held the
    // old url's credential (its clone of the old url, or of its text) is an unwiped copy.
    let settings = serde_json::json!({"url": "https://next.example/"});
    let settings = settings.as_object().unwrap();
    let mut updated = None;
    let freed = ALLOCATOR.armed_here(b"password-canary", || {
        updated = Some(config::configure(&target, settings).unwrap().unwrap());
    });
    let updated = updated.expect("the merge answered");
    assert_eq!(updated.url.as_str(), "https://next.example/");
    assert_eq!(updated.url_text, "https://next.example/");
    // The merge freed its two superseded copies, and neither held the credential.
    assert!(freed.count >= 2, "{freed:?}");
    assert_eq!(freed.blocks_containing_canary, 0, "{freed:?}");
    drop(updated);
    drop(target);
}

#[cfg(target_os = "linux")]
#[test]
fn the_initialized_payload_observer_detects_an_unwiped_control() {
    let control = String::from("unwiped-control-canary");
    let freed = ALLOCATOR.armed_here(b"unwiped-control-canary", || {
        ALLOCATOR.block(control.as_ptr(), control.len());
        drop(control);
    });
    assert_eq!(
        freed.block,
        Some(Block {
            nonzero: true,
            canary: true
        }),
        "the negative control was not detected: {freed:?}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn the_forwarders_response_reader_wipes_its_initialized_echo_buffers_on_return_and_unwind() {
    use busbar_contract::abi::sdk::exchange::ExchangeResponse;
    for unwind in [false, true] {
        // Four owned response allocations, each watched through the real reader's return or
        // unwind; only each one's complete initialized prefix at its allocation base is named.
        for owner in 0..4 {
            let response = ExchangeResponse {
                status: 503,
                reason: Some(b"denied PASSWORDCANARY".to_vec()),
                fields: vec![(b"x-token".to_vec(), b"FIELDCANARY".to_vec())],
                body: b"BODYCANARY".to_vec(),
            };
            let bytes = [
                response.reason.as_ref().unwrap().as_slice(),
                response.fields[0].0.as_slice(),
                response.fields[0].1.as_slice(),
                response.body.as_slice(),
            ][owner];
            let (at, len) = (bytes.as_ptr(), bytes.len());
            let mut outcome = None;
            let freed = ALLOCATOR.armed_here(b"", || {
                ALLOCATOR.block(at, len);
                outcome = Some(std::panic::catch_unwind(|| {
                    crate::reply::read_response(response, |response| {
                        assert_eq!(response.status, 503);
                        assert!(response
                            .reason
                            .as_deref()
                            .unwrap()
                            .ends_with(b"PASSWORDCANARY"));
                        assert!(!unwind, "exercise the response owner's unwind path");
                    })
                }));
            });
            let outcome = outcome.expect("the reader ran");
            assert_eq!(outcome.is_err(), unwind);
            assert_eq!(freed.block, WIPED, "owner {owner}: {freed:?}");
        }
    }
}
