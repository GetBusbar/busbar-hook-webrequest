// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The projection golden, held in this plugin: the generic view's records as JSON, byte for byte (keys in byte
//! order with `op` last; an optional member present exactly when its record or presence bit is).

use busbar_plugin_sdk::hook::{self, tag as htag, BudgetRec, CandidateRec};
use busbar_plugin_sdk::records::{Reply, Writer as _};

use super::write;
use crate::projection::Op;
use busbar_plugin_sdk::typed::hook::Point;

/// A view of one candidate over member group `g`, with one projection field.
fn view(extra: impl FnOnce(&mut Reply)) -> Reply {
    let mut v = Reply::new();
    v.put_pair(htag::P_FIELD, "size", b"5").unwrap();
    v.put_fact_text(hook::S_GROUP, "g").unwrap();
    let mut tail = Reply::new();
    tail.put_text(htag::C_MEMBER, "m").unwrap();
    tail.put_text(htag::C_PROVIDER, "prov").unwrap();
    let rec = CandidateRec {
        index: 0,
        flags: 0,
        latency_ms: 0,
        budget_remaining_micros: 0,
        error_rate_ppm: 0,
        breaker: 0,
        rate_headroom_ppm: 0,
        latency_p95_ms: 0,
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
fn a_decide_projection_is_the_generic_envelope() {
    assert_eq!(
        text(Op::Decide, &view(|_| {})),
        concat!(
            r#"{"candidates":[{"available_concurrency":4,"idx":0,"member":"m","#,
            r#""provider":"prov","weight":1}],"context":{},"#,
            r#""request":{"fields":{"size":"5"},"group":"g"},"op":"decide"}"#
        )
    );
}

/// A tap carries no candidates and no user; `op` says so.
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
fn omitted_identity_text_does_not_grow_the_notify_buffer() {
    let notify = |identity: &str| {
        let v = view(|v| {
            for signal in [hook::S_USER_SUBJECT, hook::S_KEY_ID, hook::S_KEY_NAME] {
                v.put_fact_text(signal, identity).unwrap();
            }
        });
        write(Op::Notify, v.as_bytes()).unwrap()
    };
    // Equal record padding isolates the bytes of the three identity strings.
    let short = notify("identity");
    let long = notify(&"identity".repeat(512));
    assert_eq!(long.as_slice(), short.as_slice());
    assert_eq!(long.capacity(), short.capacity());
}

/// A view with every optional member: a candidate with each presence bit, tags and a tier; two budget buckets;
/// the remaining budget; the user.
fn full_view() -> Reply {
    view(|v| {
        let mut tail = Reply::new();
        tail.put_text(htag::C_TAG, "fast").unwrap();
        tail.put_text(htag::C_MEMBER, "m2").unwrap();
        tail.put_text(htag::C_TIER, "gold").unwrap();
        tail.put_text(htag::C_PROVIDER, "p2").unwrap();
        tail.put_text(htag::C_TAG, "eu").unwrap();
        let rec = CandidateRec {
            index: 1,
            flags: hook::C_HAS_LATENCY | hook::C_HAS_BUDGET | hook::C_HAS_RATE_HEADROOM,
            latency_ms: 420,
            budget_remaining_micros: -5,
            error_rate_ppm: 0,
            breaker: 0,
            rate_headroom_ppm: 750_000,
            latency_p95_ms: 0,
            weight: 2,
            available_concurrency: 16,
        };
        v.put_pod_tail(htag::CANDIDATE, &rec, tail.as_bytes())
            .unwrap();
        let mut tail = Reply::new();
        tail.put_text(htag::B_ID, "b1").unwrap();
        tail.put_text(htag::B_PERIOD, "monthly").unwrap();
        tail.put_text(htag::B_GROUP, "team").unwrap();
        let rec = BudgetRec {
            remaining_micros: 9,
            spend_micros_at_current_rate: 4,
            window_start_s: 1_700_000_000,
            flags: hook::B_HAS_SPEND,
            _r: 0,
        };
        v.put_pod_tail(htag::BUDGET, &rec, tail.as_bytes()).unwrap();
        let mut tail = Reply::new();
        tail.put_text(htag::B_ID, "b2").unwrap();
        tail.put_text(htag::B_PERIOD, "daily").unwrap();
        let rec = BudgetRec {
            remaining_micros: -1,
            spend_micros_at_current_rate: 7,
            window_start_s: 0,
            flags: 0,
            _r: 0,
        };
        v.put_pod_tail(htag::BUDGET, &rec, tail.as_bytes()).unwrap();
        v.put_fact(hook::S_BUDGET_REMAINING_MICROS, (-7i64) as u64)
            .unwrap();
        v.put_fact_text(hook::S_KEY_ID, "k1").unwrap();
        v.put_fact_text(hook::S_KEY_NAME, "n1").unwrap();
        v.put_fact_text(hook::S_USER_SUBJECT, "u1").unwrap();
    })
}

/// Every optional member, byte for byte: the tags in the view's order, a bucket without a group as `null`, a
/// spend without its presence bit as 0.
#[test]
fn a_decide_projection_writes_every_optional_member() {
    assert_eq!(
        text(Op::Decide, &full_view()),
        concat!(
            r#"{"candidates":[{"available_concurrency":4,"idx":0,"member":"m","#,
            r#""provider":"prov","weight":1},{"available_concurrency":16,"budget_remaining":-5,"#,
            r#""idx":1,"latency_ms":420.0,"member":"m2","#,
            r#""provider":"p2","rate_headroom":0.75,"tags":["fast","eu"],"tier":"gold","weight":2}],"#,
            r#""context":{"budget":[{"bucket_id":"b1","budget_group":"team","budget_period":"monthly","#,
            r#""remaining_micros":9,"spend_micros_at_current_rate":4,"window_start":1700000000},"#,
            r#"{"bucket_id":"b2","budget_group":null,"budget_period":"daily","remaining_micros":-1,"#,
            r#""spend_micros_at_current_rate":0,"window_start":0}],"budget_remaining":-7},"#,
            r#""request":{"fields":{"size":"5"},"group":"g","#,
            r#""user":{"key_id":"k1","key_name":"n1","user":"u1"}},"#,
            r#""op":"decide"}"#
        )
    );
}

/// The same view at a tap: no candidates, no budget, no remaining budget, no user.
#[test]
fn a_notify_projection_of_the_same_view_carries_none_of_them() {
    assert_eq!(
        text(Op::Notify, &full_view()),
        concat!(
            r#"{"candidates":[],"context":{},"request":{"fields":{"size":"5"},"group":"g"},"#,
            r#""op":"notify"}"#
        )
    );
}

/// A malformed candidate or bucket is the view's fault at every point, a tap included.
#[test]
fn a_malformed_nested_record_fails_the_view_at_every_point() {
    let short = |tag| view(|v| v.put(tag, &[1, 2, 3]).unwrap());
    let bad_parts = view(|v| {
        let rec = BudgetRec {
            remaining_micros: 0,
            spend_micros_at_current_rate: 0,
            window_start_s: 0,
            flags: 0,
            _r: 0,
        };
        v.put_pod_tail(htag::BUDGET, &rec, &[1, 2, 3]).unwrap();
    });
    for v in [short(htag::CANDIDATE), short(htag::BUDGET), bad_parts] {
        for op in [Op::Decide, Op::Transform, Op::Notify] {
            assert!(write(op, v.as_bytes()).is_err(), "{op:?}");
        }
    }
}

#[test]
fn a_stage_tap_writes_the_stage_object_and_only_then() {
    assert!(!text(Op::Notify, &view(|_| {})).contains("\"stage\""));
    let v = view(|v| {
        v.put_fact(hook::S_STAGE, hook::STAGE_ROUTING).unwrap();
        v.put_fact(hook::S_ATTEMPT, 2).unwrap();
        v.put_fact_text(hook::S_STAGE_MEMBER, "m").unwrap();
    });
    let notify = text(Op::Notify, &v);
    assert!(
        notify.contains(r#""stage":{"at":"routing","attempt_number":2,"member":"m"}"#),
        "{notify}"
    );
}

/// The envelope marks an output gate's view, and only that one, so its reply is lowered under the output rule.
#[test]
fn only_an_output_stage_view_is_marked_as_an_output_gate() {
    use busbar_plugin_sdk::typed::hook::View;
    let output = |v: &Reply| {
        crate::projection::write(Op::Decide, View::new(v.as_bytes()))
            .unwrap()
            .output
    };
    assert!(!output(&view(|_| {})));
    for stage in [
        hook::STAGE_CANDIDATE,
        hook::STAGE_ROUTING,
        hook::STAGE_RESPONSE,
        hook::STAGE_OUTPUT,
        hook::STAGE_OUTPUT + 1,
    ] {
        let v = view(|v| v.put_fact(hook::S_STAGE, stage).unwrap());
        assert_eq!(output(&v), stage == hook::STAGE_OUTPUT, "{stage}");
    }
}

/// The tap stages project their words. An unknown stage omits the stage member.
#[test]
fn each_stage_constant_projects_its_own_word_and_an_unknown_stage_projects_none() {
    for (stage, word) in [
        (hook::STAGE_CANDIDATE, "candidate"),
        (hook::STAGE_ROUTING, "routing"),
        (hook::STAGE_RESPONSE, "response"),
    ] {
        let v = view(|v| v.put_fact(hook::S_STAGE, stage).unwrap());
        let notify = text(Op::Notify, &v);
        assert!(
            notify.contains(&format!(r#""stage":{{"at":"{word}"}}"#)),
            "{stage}: {notify}"
        );
    }
    for stage in [0, hook::STAGE_OUTPUT + 1, u64::MAX] {
        let v = view(|v| v.put_fact(hook::S_STAGE, stage).unwrap());
        assert!(!text(Op::Notify, &v).contains("\"stage\""), "{stage}");
    }
}

#[test]
fn an_output_decide_forwards_the_typed_document_in_the_request() {
    for (content_type, document, member) in [
        (
            "doc.v1+json",
            br#"{"text":"answer"}"#.as_slice(),
            r#""content":{"text":"answer"}"#,
        ),
        ("doc.v1", &[0xff, 0x00], r#""content_base64":"/wA=""#),
    ] {
        let mut v = Reply::new();
        v.put_fact(hook::S_STAGE, hook::STAGE_OUTPUT).unwrap();
        v.put_fact_text(hook::S_CONTENT_TYPE, content_type).unwrap();
        v.put(htag::CONTENT, document).unwrap();
        assert_eq!(
            text(Op::Decide, &v),
            format!(
                r#"{{"candidates":[],"context":{{}},"request":{{{member},"content_type":"{content_type}","fields":{{}}}},"stage":{{"at":"output"}},"op":"decide"}}"#
            )
        );
    }
}

/// The content document travels verbatim, whatever its members; the hook reads none of them.
#[test]
fn a_json_content_document_travels_verbatim() {
    let doc = br#"{"b":[{"text":"a"},"b"],"a":"be brief"}"#;
    let v = view(|v| v.put(htag::CONTENT, doc).unwrap());
    let decide = text(Op::Decide, &v);
    assert!(
        decide.contains(r#""content":{"b":[{"text":"a"},"b"],"a":"be brief"}"#),
        "{decide}"
    );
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
    assert_eq!(Op::of(Point::ROUTE), Some(Op::Decide));
    assert_eq!(Op::of(Point::REWRITE), Some(Op::Transform));
    assert_eq!(Op::of(Point::NOTIFY), Some(Op::Notify));
}

/// The POST body remains guarded while FETCH borrows it, without changing the projection's bytes.
#[test]
fn projection_bytes_have_shared_sdk_custody() {
    let v = view(|v| {
        v.put(htag::CONTENT, br#"{"x":["a\n",{"text":"b\""}]}"#)
            .unwrap();
    });
    let body: busbar_plugin_sdk::secure::SecureVec = write(Op::Transform, v.as_bytes()).unwrap();
    let body = std::str::from_utf8(&body).unwrap();
    assert!(body.contains(r#""content":{"x":["a\n",{"text":"b\""}]}"#));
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

/// Every escape, byte for byte: each control character, the quote, the backslash, and everything else as it is.
#[test]
fn a_json_string_escapes_each_byte_as_1_5_5_wrote_it() {
    let all: String =
        (0u8..=0x7f).map(char::from).collect::<String>() + "caf\u{e9} \u{65e5}\u{2028}\u{1f600}";
    let mut out = Vec::new();
    crate::json::string(&mut out, &all).unwrap();
    let mut expected = String::from("\"");
    for c in all.chars() {
        match c {
            '"' => expected.push_str("\\\""),
            '\\' => expected.push_str("\\\\"),
            '\u{8}' => expected.push_str("\\b"),
            '\u{c}' => expected.push_str("\\f"),
            '\n' => expected.push_str("\\n"),
            '\r' => expected.push_str("\\r"),
            '\t' => expected.push_str("\\t"),
            c if c < ' ' => expected.push_str(&format!("\\u{:04x}", c as u32)),
            c => expected.push(c),
        }
    }
    expected.push('"');
    assert_eq!(std::str::from_utf8(&out).unwrap(), expected);
    // The reader this plugin uses writes a string the same way.
    assert_eq!(expected, busbar_plugin_sdk::json::to_string(&all).unwrap());
}
