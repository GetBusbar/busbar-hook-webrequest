// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The reply rules: the status rule, the caps, and what the target's JSON means as a verdict.

use super::{said_decision, said_rewrite, Said};
use busbar_plugin_sdk::json::{self as sdk_json, Value};
use busbar_plugin_sdk::secure::SecureVec;

use crate::cold::cap_exceeded;
use crate::reply::*;

fn json(text: &str) -> Value {
    sdk_json::parse_typed(text.as_bytes()).unwrap()
}

fn ok(body: &[u8]) -> Result<Value, Failure> {
    interpret(200, body)
}

#[test]
fn a_reply_is_the_body_parsed() {
    assert!(ok(br#"{"abstain":true}"#).is_ok());
    assert!(ok(br#"{"order":[1,0]}"#).is_ok());
}

#[test]
fn error_statuses_are_failures_and_redirects_are_not_followed() {
    assert_eq!(
        interpret(404, b"{}").unwrap_err().text,
        "webrequest: target returned an error status: HTTP status client error (404 Not Found)"
    );
    assert_eq!(
        interpret(503, b"{}").unwrap_err().text,
        "webrequest: target returned an error status: HTTP status server error (503 Service Unavailable)"
    );
    for code in [300, 301, 302, 307, 399] {
        let text = interpret(code, b"{}").unwrap_err().text;
        assert!(
            text.contains("redirect")
                && text.contains("not followed")
                && text.contains(&code.to_string()),
            "{text}"
        );
    }
    assert_eq!(
        interpret(204, b"").unwrap_err().text,
        "webrequest: empty reply (HTTP status 204)"
    );
    assert_eq!(
        interpret(200, b"").unwrap_err().text,
        "webrequest: empty reply (HTTP status 200)"
    );
    assert!(interpret(200, b"not json")
        .unwrap_err()
        .text
        .contains("invalid JSON reply"));
    assert!(interpret(99, b"{}").is_err());
}

/// Every error status is worded as the `http` crate words it, which is what 1.5.5 printed: this plugin carries
/// the phrases itself and ships without that crate.
#[test]
fn every_error_status_is_worded_as_the_http_crate_words_it() {
    for code in 400..600 {
        let status = http::StatusCode::from_u16(code).unwrap();
        let class = if status.is_client_error() {
            "client"
        } else {
            "server"
        };
        assert_eq!(
            interpret(code, b"{}").unwrap_err().text,
            format!(
                "webrequest: target returned an error status: HTTP status {class} error ({status})"
            )
        );
    }
}

#[test]
fn a_tap_is_delivered_by_any_2xx_or_3xx() {
    for code in [200, 204, 301, 399] {
        assert!(delivered(code).is_ok(), "{code}");
    }
    for code in [100, 400, 404, 500, 599] {
        assert!(delivered(code).is_err(), "{code}");
    }
}

#[test]
fn the_body_cap_and_the_depth_guard_refuse_before_parsing() {
    let big = vec![b' '; MAX_REPLY_BYTES + 1];
    assert_eq!(interpret(200, &big).unwrap_err().text, cap_exceeded());
    let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
    assert!(interpret(200, deep.as_bytes())
        .unwrap_err()
        .text
        .contains("max nesting depth"));
    assert!(sdk_json::exceeds_max_depth(b"[[[1]]]", 2));
    assert!(!sdk_json::exceeds_max_depth(br#"["[[[[", "]]]]"]"#, 2));
}

#[test]
fn decisions_lower_as_1_5_5_lowered_them() {
    assert_eq!(lower_decision(&json("{}")), Ok(Decision::Abstain));
    assert_eq!(
        lower_decision(&json(r#"{"abstain":true}"#)),
        Ok(Decision::Abstain)
    );
    assert_ranking(&json(r#"{"order":[2,0]}"#), "prefer", &[2, 0]);
    assert_ranking(&json(r#"{"prioritize":[1]}"#), "prioritize", &[1]);
    let said = said_decision(
        &lower_decision(&json(r#"{"restrict":{"tags_any":[" a ","","b"]}}"#)).unwrap(),
    );
    assert_eq!(
        (said.verb, said.tags),
        ("restrict", vec!["a".to_owned(), "b".to_owned()])
    );
    // A reject takes precedence over everything, and an out-of-range status is no status.
    assert_eq!(
        lower_decision(&json(
            r#"{"reject":{"status":429,"message":"no"},"order":[0]}"#
        )),
        Ok(Decision::Reject {
            status: Some(429),
            message: "no"
        })
    );
    assert_eq!(
        lower_decision(&json(r#"{"reject":{"status":70000}}"#)),
        Ok(Decision::Reject {
            status: None,
            message: ""
        })
    );
    // Explicit false or null is no verb.
    assert_eq!(
        lower_decision(&json(r#"{"reject":false,"restrict":null}"#)),
        Ok(Decision::Abstain)
    );
    // With well-formed fields, an abstention wins over both order verbs.
    assert_eq!(
        lower_decision(&json(r#"{"abstain":true,"order":[0],"prioritize":[1]}"#)),
        Ok(Decision::Abstain)
    );
    // A valid restrict wins before order, prioritize and abstain, which then go unchecked.
    for text in [
        r#"{"restrict":{"tags_any":["eu"]},"abstain":true}"#,
        r#"{"restrict":{"tags_any":["eu"]},"order":[1,0]}"#,
        r#"{"restrict":{"tags_any":["eu"]},"order":"x","prioritize":[-1]}"#,
    ] {
        let said = said_decision(&lower_decision(&json(text)).unwrap());
        assert_eq!(
            (said.verb, said.tags),
            ("restrict", vec!["eu".to_owned()]),
            "{text}"
        );
    }
    for bad in [
        "[]",
        r#"{"order":"x"}"#,
        r#"{"order":[-1]}"#,
        r#"{"order":[0],"prioritize":[1]}"#,
        r#"{"abstain":1}"#,
        // An abstention does not excuse a malformed order or prioritize field.
        r#"{"abstain":true,"order":"x"}"#,
        r#"{"abstain":true,"prioritize":[-1]}"#,
        r#"{"abstain":true,"order":[0],"prioritize":"x"}"#,
        r#"{"restrict":{}}"#,
        r#"{"restrict":{"tags_any":[1]}}"#,
        "{\"restrict\":{\"tags_any\":[\"a\\u0000b\"]}}",
    ] {
        assert!(lower_decision(&json(bad)).is_err(), "{bad}");
    }
}

/// A reject wins over every other verb at both ops, and malformed reject details are still a reject.
#[test]
fn a_reject_wins_over_every_verb_whatever_its_details() {
    let mut scratch = SecureVec::new();
    for text in [
        r#"{"reject":{"status":451,"message":"m"},"rewrite":{"items":[]}}"#,
        r#"{"reject":{"status":451,"message":"m"},"rewrite_base64":"AA=="}"#,
        r#"{"reject":{"status":451,"message":"m"},"rewrite":3}"#,
    ] {
        assert_eq!(
            lower_rewrite(&json(text), &mut scratch),
            Ok(Rewrite::Reject {
                status: Some(451),
                message: "m"
            }),
            "{text}"
        );
    }
    assert_eq!(
        lower_decision(&json(
            r#"{"reject":{"status":451,"message":"m"},"restrict":{"tags_any":["eu"]}}"#
        )),
        Ok(Decision::Reject {
            status: Some(451),
            message: "m"
        })
    );
    for text in [
        r#"{"reject":true}"#,
        r#"{"reject":"no"}"#,
        r#"{"reject":[]}"#,
        r#"{"reject":{"status":"403","message":7}}"#,
    ] {
        assert_eq!(
            lower_decision(&json(text)),
            Ok(Decision::Reject {
                status: None,
                message: ""
            }),
            "{text}"
        );
        assert_eq!(
            lower_rewrite(&json(text), &mut scratch),
            Ok(Rewrite::Reject {
                status: None,
                message: ""
            }),
            "{text}"
        );
    }
}

/// At the output stage a rewrite cannot be relayed: unless a reject wins it fails, never an abstain (which core
/// would take as release). At other stages the routing-stage lowering (the golden's abstain) is unchanged.
#[test]
fn an_output_gate_rewrite_fails_instead_of_abstaining() {
    for text in [
        r#"{"rewrite":{"text":"[redacted]"}}"#,
        r#"{"rewrite_base64":"AA=="}"#,
        r#"{"abstain":true,"rewrite":[1]}"#,
        r#"{"rewrite":3}"#,
    ] {
        assert_eq!(lower_decision(&json(text)), Ok(Decision::Abstain), "{text}");
        assert_eq!(
            lower_output_decision(&json(text)),
            Err(REWRITE_AT_OUTPUT),
            "{text}"
        );
    }
    assert_eq!(
        lower_output_decision(&json(
            r#"{"reject":{"status":403,"message":"Output refused"},"rewrite":{"a":1}}"#
        )),
        Ok(Decision::Reject {
            status: Some(403),
            message: "Output refused"
        })
    );
    for text in [
        "{}",
        "[]",
        r#"{"abstain":true}"#,
        r#"{"rewrite":null,"rewrite_base64":false}"#,
        r#"{"order":[1,0]}"#,
        r#"{"mode":1}"#,
    ] {
        assert_eq!(
            lower_output_decision(&json(text)),
            lower_decision(&json(text)),
            "{text}"
        );
    }
}

#[test]
fn rewrites_lower_to_an_opaque_document() {
    let mut scratch = SecureVec::new();
    assert_eq!(
        lower_rewrite(&json("{}"), &mut scratch),
        Ok(Rewrite::Abstain)
    );
    assert_eq!(
        lower_rewrite(
            &json(r#"{"rewrite":null,"rewrite_base64":false}"#),
            &mut scratch
        ),
        Ok(Rewrite::Abstain)
    );
    // A 1.5.5 target's document passes through as the same JSON document it sent; the plane judges it.
    let doc = r#"{"messages":[{"role":"user","content":"hi"}]}"#;
    let reply = json(&format!(r#"{{"rewrite":{doc}}}"#));
    let Ok(Rewrite::Replace(bytes)) = lower_rewrite(&reply, &mut scratch) else {
        panic!("a document rewrite is a replacement");
    };
    assert_eq!(sdk_json::parse_typed(bytes).unwrap(), json(doc));
    assert_eq!(
        lower_rewrite(&json(r#"{"rewrite":[1]}"#), &mut scratch),
        Ok(Rewrite::Replace(b"[1]"))
    );
    assert_eq!(
        lower_rewrite(
            &json(r#"{"reject":{"status":451,"message":"m"}}"#),
            &mut scratch
        ),
        Ok(Rewrite::Reject {
            status: Some(451),
            message: "m"
        })
    );
    for bad in [
        "[]",
        r#"{"rewrite":3}"#,
        r#"{"rewrite":true}"#,
        r#"{"rewrite":"text"}"#,
        r#"{"rewrite_base64":"not base64!"}"#,
        r#"{"rewrite":[1],"rewrite_base64":"AA=="}"#,
        r#"{"abstain":"x"}"#,
    ] {
        assert!(lower_rewrite(&json(bad), &mut scratch).is_err(), "{bad}");
    }
    // A malformed transform reply is worded as a rewrite reply, never as a decision's order field.
    for bad in [
        r#"{"abstain":"yes"}"#,
        r#"{"abstain":false}"#,
        r#"{"mode":1}"#,
    ] {
        assert_eq!(
            lower_rewrite(&json(bad), &mut scratch),
            Err(INVALID_REWRITE_REPLY),
            "{bad}"
        );
    }
    assert_eq!(
        lower_decision(&json(r#"{"abstain":"yes"}"#)),
        Err(INVALID_DECISION)
    );
}

fn assert_ranking(reply: &Value, verb: &str, indices: &[u32]) {
    let said = said_decision(&lower_decision(reply).unwrap());
    assert_eq!(said.verb, verb);
    assert_eq!(said.order, indices);
}

#[test]
fn both_order_verbs_preserve_boundary_indices() {
    for (field, verb) in [("order", "prefer"), ("prioritize", "prioritize")] {
        for indices in [vec![u32::MAX], vec![0, u32::MAX, 1]] {
            let reply = ok(format!(r#"{{"{field}":{indices:?}}}"#).as_bytes()).unwrap();
            assert_ranking(&reply, verb, &indices);
        }
        let empty = json(&format!(r#"{{"{field}":[]}}"#));
        assert_ranking(&empty, "abstain", &[]);
        let invalid = json(&format!(r#"{{"{field}":[0,4294967296],"abstain":true}}"#));
        assert_eq!(lower_decision(&invalid), Err(INVALID_DECISION));
    }
}

#[test]
fn answers_carry_the_verdict_and_its_data() {
    let mut said = Said::default();
    said.abstain().unwrap();
    assert_eq!(said.verb, "abstain");

    let said = said_decision(&Decision::Reject {
        status: Some(429),
        message: "slow",
    });
    assert_eq!(
        (said.verb, said.status, said.message.as_str()),
        ("reject", Some(429), "slow")
    );

    let restricted = json(r#"{"restrict":{"tags_any":["a","b"]}}"#);
    let said = said_decision(&lower_decision(&restricted).unwrap());
    assert_eq!(
        (said.verb, said.tags),
        ("restrict", vec!["a".to_owned(), "b".to_owned()])
    );

    let said = said_rewrite(&Rewrite::Replace(b"{\"items\":[]}"));
    assert_eq!(
        (said.verb, said.body.as_slice()),
        ("rewrite", &b"{\"items\":[]}"[..])
    );
}

/// Only an error status is a backend status: a count of bytes in the failure's words is not one.
#[test]
fn only_an_error_status_states_a_backend_status() {
    use busbar_plugin_sdk::fail::fact::FACT_BACKEND_STATUS;
    let fail =
        |status, body: &[u8]| crate::forwarder::reply_failed(interpret(status, body).unwrap_err());
    assert_eq!(
        fail(404, b"{}").facts().collect::<Vec<_>>(),
        [(FACT_BACKEND_STATUS, 404)]
    );
    for len in [399, 400, 450, 599] {
        assert_eq!(
            fail(200, &vec![b'x'; len]).facts().count(),
            0,
            "{len} bytes that are no JSON"
        );
    }
}

/// Only 2xx carries a reply and only 2xx/3xx delivers a tap: 1xx, 600-999 and a number that is no status fail.
#[test]
fn the_status_rule_holds_at_its_edges() {
    for code in [200, 299] {
        assert!(interpret(code, b"{}").is_ok(), "{code}");
    }
    for code in [100, 199, 300, 399, 600, 999, 1000, u16::MAX] {
        assert!(interpret(code, b"{}").is_err(), "{code}");
    }
    for code in [100, 199, 600, 999, 1000] {
        assert!(delivered(code).is_err(), "{code}");
    }
    assert_eq!(
        interpret(999, b"{}").unwrap_err().text,
        "webrequest: target answered a non-success HTTP status (999)"
    );
    assert_eq!(
        interpret(1000, b"{}").unwrap_err().text,
        "webrequest: target answered no valid HTTP status (got 1000)"
    );
}

/// A reply of exactly the cap and exactly the depth limit is read; one byte or one level more is refused.
#[test]
fn the_body_cap_and_the_depth_guard_admit_their_limit() {
    let at_cap = format!(r#"{{"a":"{}"}}"#, "x".repeat(MAX_REPLY_BYTES - 8));
    assert_eq!(at_cap.len(), MAX_REPLY_BYTES);
    assert!(ok(at_cap.as_bytes()).is_ok());
    let past_cap = format!(r#"{{"a":"{}"}}"#, "x".repeat(MAX_REPLY_BYTES - 7));
    assert_eq!(ok(past_cap.as_bytes()).unwrap_err().text, cap_exceeded());
    let nest = |n: usize| format!("{}{}", "[".repeat(n), "]".repeat(n));
    assert!(!sdk_json::exceeds_max_depth(
        nest(sdk_json::MAX_JSON_DEPTH).as_bytes(),
        sdk_json::MAX_JSON_DEPTH
    ));
    assert!(sdk_json::exceeds_max_depth(
        nest(sdk_json::MAX_JSON_DEPTH + 1).as_bytes(),
        sdk_json::MAX_JSON_DEPTH
    ));
    assert!(ok(nest(sdk_json::MAX_JSON_DEPTH).as_bytes()).is_ok());
    assert!(ok(nest(sdk_json::MAX_JSON_DEPTH + 1).as_bytes())
        .unwrap_err()
        .text
        .contains("max nesting depth"));
    let unclosed_deep = "[".repeat(sdk_json::MAX_JSON_DEPTH + 1);
    assert!(ok(unclosed_deep.as_bytes())
        .unwrap_err()
        .text
        .contains("max nesting depth"));
    let unclosed_shallow = "[".repeat(sdk_json::MAX_JSON_DEPTH);
    assert!(ok(unclosed_shallow.as_bytes())
        .unwrap_err()
        .text
        .contains("invalid JSON reply"));
}

/// Inside a string an escaped quote does not end it and an escaped backslash does not escape the closing quote.
#[test]
fn the_depth_scan_reads_string_escapes() {
    assert!(!sdk_json::exceeds_max_depth(br#"["a\"[[[[", "\\"]"#, 2));
    assert!(sdk_json::exceeds_max_depth(br#"["\\", [[1]]]"#, 2));
}

/// `"abstain": null` is not stated, as every other optional member's null is.
#[test]
fn a_null_abstain_is_not_stated() {
    assert_eq!(
        lower_decision(&json(r#"{"abstain":null}"#)),
        Ok(Decision::Abstain)
    );
    assert_ranking(
        &json(r#"{"abstain":null,"order":[1,0]}"#),
        "prefer",
        &[1, 0],
    );
    let mut scratch = SecureVec::new();
    assert_eq!(
        lower_rewrite(&json(r#"{"abstain":null}"#), &mut scratch),
        Ok(Rewrite::Abstain)
    );
}

#[test]
fn rewrite_serialization_orders_nested_keys_without_normalizing_the_reply() {
    use busbar_plugin_sdk::json::JsonContainerTrait as _;

    let mut scratch = SecureVec::new();
    let reply = ok(br#"{"rewrite":{"z":[{"y":1,"x":2}],"a":0},"ignored":{"b":1,"a":2}}"#).unwrap();
    assert_eq!(
        lower_rewrite(&reply, &mut scratch),
        Ok(Rewrite::Replace(br#"{"a":0,"z":[{"x":2,"y":1}]}"#))
    );
    let ignored = reply["ignored"].as_object().unwrap();
    assert_eq!(ignored.iter().next().unwrap().0, "b");
}

/// An opaque rewrite preserves exact JSON numbers (above u64, high-precision decimals, `-0`, and
/// numbers beyond f64) while typed decision/reject fields still apply their typed checks.
#[test]
fn opaque_rewrite_preserves_exact_json_numbers_while_typed_fields_still_validate() {
    let mut scratch = SecureVec::new();
    let body = br#"{"rewrite":{"big":18446744073709551617,"huge":1e400,"neg_zero":-0,"precise":0.1000000000000000000001}}"#;
    let reply = ok(body).expect("exact JSON rewrite reply parses");
    assert_eq!(
        lower_rewrite(&reply, &mut scratch),
        Ok(Rewrite::Replace(
            br#"{"big":18446744073709551617,"huge":1e400,"neg_zero":-0,"precise":0.1000000000000000000001}"#
        ))
    );

    let array_body = br#"{"rewrite":[18446744073709551617,0.1000000000000000000001]}"#;
    let array_reply = ok(array_body).expect("exact JSON array rewrite reply parses");
    assert_eq!(
        lower_rewrite(&array_reply, &mut scratch),
        Ok(Rewrite::Replace(
            br#"[18446744073709551617,0.1000000000000000000001]"#
        ))
    );

    let decision_reply = ok(br#"{"order":[2,0]}"#).unwrap();
    assert_ranking(&decision_reply, "prefer", &[2, 0]);
    let reject_reply = ok(br#"{"reject":{"status":429,"message":"no"}}"#).unwrap();
    assert_eq!(
        lower_decision(&reject_reply),
        Ok(Decision::Reject {
            status: Some(429),
            message: "no"
        })
    );
    for bad_status in [
        &br#"{"reject":{"status":429.0,"message":"no"}}"#[..],
        br#"{"reject":{"status":-0,"message":"no"}}"#,
        br#"{"reject":{"status":18446744073709551617,"message":"no"}}"#,
    ] {
        let reply = ok(bad_status).unwrap();
        assert_eq!(
            lower_decision(&reply),
            Ok(Decision::Reject {
                status: None,
                message: "no"
            })
        );
    }
    for bad_order in [
        &br#"{"order":[1.0]}"#[..],
        br#"{"order":[-0]}"#,
        br#"{"order":[18446744073709551617]}"#,
    ] {
        let reply = ok(bad_order).unwrap();
        assert!(lower_decision(&reply).is_err());
    }
}

/// Duplicate keys in a reply are refused before lowering so a trailing key cannot overwrite an
/// expressed rejection or restriction into an abstention.
#[test]
fn duplicate_keys_in_reply_are_refused() {
    for dup in [
        &br#"{"reject":{"status":403,"message":"blocked"},"reject":false}"#[..],
        br#"{"restrict":{"tags_any":["safe"]},"restrict":null}"#,
        br#"{"reject":{"status":403,"status":200,"message":"blocked"}}"#,
        br#"{"order":[0],"order":[]}"#,
        br#"{"rewrite":{"a":1,"a":2}}"#,
        br#"{"abstain":true,"ignored":[{"a":1,"a":2}]}"#,
    ] {
        let err = ok(dup).unwrap_err();
        assert!(
            err.text.contains("duplicate object key"),
            "expected duplicate key refusal for {}, got {}",
            String::from_utf8_lossy(dup),
            err.text
        );
    }
}

/// Non-empty replies containing only unrecognized keys or `abstain: false` with no verdict fail
/// instead of silently becoming an abstention; `{}` and `{"abstain":true}` remain abstentions.
#[test]
fn unrecognized_or_false_abstain_replies_do_not_become_abstentions() {
    assert_eq!(lower_decision(&json("{}")), Ok(Decision::Abstain));
    assert_eq!(
        lower_decision(&json(r#"{"abstain":true}"#)),
        Ok(Decision::Abstain)
    );
    assert_ranking(
        &json(r#"{"abstain":false,"order":[1,0]}"#),
        "prefer",
        &[1, 0],
    );
    let mut scratch = SecureVec::new();
    for bad in [
        r#"{"block":true}"#,
        r#"{"deny":true,"reason":"pii"}"#,
        r#"{"verdict":"reject"}"#,
        r#"{"rejected":{"status":403}}"#,
        r#"{"abstain":false}"#,
        r#"{"abstain":false,"block":true}"#,
    ] {
        assert!(
            lower_decision(&json(bad)).is_err(),
            "decision should refuse {bad}"
        );
        assert!(
            lower_rewrite(&json(bad), &mut scratch).is_err(),
            "rewrite should refuse {bad}"
        );
    }
    // Each refusal names its own cause: an unknown field is not worded as a bad order or abstain field.
    assert_eq!(
        lower_decision(&json(r#"{"verdict":"reject"}"#)),
        Err(UNKNOWN_DECISION_FIELD)
    );
    for bad in [
        r#"{"abstain":false}"#,
        r#"{"prioritize":"x"}"#,
        r#"{"order":[0],"prioritize":[1]}"#,
    ] {
        assert_eq!(lower_decision(&json(bad)), Err(INVALID_DECISION), "{bad}");
    }
}
