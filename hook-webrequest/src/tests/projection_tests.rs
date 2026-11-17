// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-HOOK-PROJECTION's golden, held in this plugin: the 1.5.5 projection JSON rebuilt from a view's records,
//! byte for byte (keys in byte order with `op` last; an optional member present exactly when its record or
//! presence bit is).

use busbar_plugin_abi::fail::fact;
use busbar_plugin_abi::hook::{self, tag as htag, CandidateRec};
use busbar_plugin_abi::records::{tag, Reply, Writer as _};

use crate::projection::{write, Op};

/// A view of one candidate over pool `p`, ingress `openai`, five chars in one message.
fn view(extra: impl FnOnce(&mut Reply)) -> Reply {
    let mut v = Reply::new();
    v.put_fact(fact::PJ_TOTAL_CHARS, 5).unwrap();
    v.put_fact(fact::PJ_MESSAGE_COUNT, 1).unwrap();
    v.put_fact_text(hook::S_POOL, "p").unwrap();
    v.put_fact_text(hook::S_INGRESS_PROTOCOL, "openai").unwrap();
    let mut tail = Reply::new();
    tail.put_text(htag::C_MODEL, "m").unwrap();
    tail.put_text(htag::C_PROVIDER, "prov").unwrap();
    let rec = CandidateRec {
        index: 0,
        flags: hook::C_HAS_CONTEXT_MAX,
        context_max: 8000,
        cost_per_mtok_micros: 0,
        latency_ms: 0,
        budget_remaining_micros: 0,
        error_rate_ppm: 0,
        breaker: 0,
        rate_headroom_ppm: 0,
        _r: 0,
        weight: 1,
        available_concurrency: 4,
    };
    v.put_pod_tail(htag::CANDIDATE, &rec, tail.as_bytes())
        .unwrap();
    extra(&mut v);
    v
}

fn text(op: Op, v: &Reply) -> String {
    std::str::from_utf8(&write(op, v.as_bytes()).unwrap_or_else(|e| panic!("{e:?}")))
        .unwrap()
        .to_owned()
}

#[test]
fn a_decide_projection_is_the_1_5_5_envelope() {
    assert_eq!(
        text(Op::Decide, &view(|_| {})),
        concat!(
            r#"{"candidates":[{"available_concurrency":4,"context_max":8000,"idx":0,"model":"m","#,
            r#""provider":"prov","weight":1}],"context":{},"#,
            r#""request":{"has_tools":false,"ingress_protocol":"openai","message_count":1,"pool":"p","#,
            r#""stream":false,"total_chars":5},"op":"decide"}"#
        )
    );
}

/// A tap carries no candidates and no user, as 1.5.5's taps had none; `op` says so.
#[test]
fn a_notify_projection_carries_no_candidates_and_no_user() {
    let v = view(|v| v.put_fact_text(hook::S_KEY_ID, "k1").unwrap());
    let notify = text(Op::Notify, &v);
    assert!(
        notify.starts_with(r#"{"candidates":[],"context":{},"request":{"#),
        "{notify}"
    );
    assert!(!notify.contains("\"user\""), "{notify}");
    assert!(notify.ends_with(r#","op":"notify"}"#), "{notify}");
    // The same view at a decision point does carry the user.
    assert!(text(Op::Decide, &v).contains(r#""user":{"key_id":"k1"}"#));
}

#[test]
fn a_stage_tap_writes_the_stage_object_and_only_then() {
    assert!(!text(Op::Notify, &view(|_| {})).contains("\"stage\""));
    let v = view(|v| {
        v.put_fact(hook::S_STAGE, hook::STAGE_ROUTING).unwrap();
        v.put_fact(hook::S_ATTEMPT, 2).unwrap();
        v.put_fact_text(hook::S_STAGE_MODEL, "m").unwrap();
    });
    let notify = text(Op::Notify, &v);
    assert!(
        notify.contains(r#""stage":{"at":"routing","attempt_number":2,"model":"m"}"#),
        "{notify}"
    );
}

#[test]
fn a_conversation_becomes_the_system_and_the_messages() {
    let v = view(|v| {
        v.put(
            tag::CONVERSATION,
            br#"{"system":"be brief","messages":[{"role":"user","content":[{"text":"a"},"b"]}]}"#,
        )
        .unwrap();
    });
    let decide = text(Op::Decide, &v);
    assert!(
        decide.contains(r#""messages":[{"role":"user","text":"ab"}]"#)
            && decide.contains(r#""system":"be brief""#),
        "{decide}"
    );
}

#[test]
fn a_conversation_that_is_not_json_fails_the_hook() {
    let v = view(|v| v.put(tag::CONVERSATION, b"not json").unwrap());
    assert!(write(Op::Decide, v.as_bytes()).is_err());
}

#[test]
fn an_unknown_record_is_skipped() {
    let plain = text(Op::Decide, &view(|_| {}));
    assert_eq!(
        text(Op::Decide, &view(|v| v.put_fact(0x7777, 9).unwrap())),
        plain
    );
}

#[test]
fn the_points_map_to_ops() {
    assert_eq!(Op::of(hook::POINT_ROUTE), Some(Op::Decide));
    assert_eq!(Op::of(hook::POINT_REWRITE), Some(Op::Transform));
    assert_eq!(Op::of(hook::POINT_NOTIFY), Some(Op::Notify));
    assert_eq!(Op::of(0), None);
    assert_eq!(Op::of(4), None);
}

/// The POST body remains guarded while FETCH borrows it, without changing the projection's bytes.
#[test]
fn projection_bytes_have_shared_sdk_custody() {
    let v = view(|v| {
        v.put(
            tag::CONVERSATION,
            br#"{"messages":[{"role":"user","content":["a\n",{"text":"b\""}]}]}"#,
        )
        .unwrap();
    });
    let body: busbar_plugin_abi::secure::SecureVec = write(Op::Transform, v.as_bytes()).unwrap();
    let body = std::str::from_utf8(&body).unwrap();
    assert!(body.contains(r#""messages":[{"role":"user","text":"a\nb\""}]"#));
    assert!(body.ends_with(r#","op":"transform"}"#));
}

/// A failed sink must never produce an apparently successful, truncated JSON string.
#[test]
fn json_string_propagates_partial_write_errors() {
    struct RefuseAfter(usize);
    impl std::io::Write for RefuseAfter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.0 == 0 {
                return Err(std::io::Error::other("injected write refusal"));
            }
            let written = self.0.min(bytes.len());
            self.0 -= written;
            Ok(written)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    for available in [0, 1, 3, 7] {
        assert!(crate::json::string(&mut RefuseAfter(available), "a\n\u{1}z").is_err());
    }
}
