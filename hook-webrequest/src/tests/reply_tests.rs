// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The reply rules: the status rule, the caps, and what the target's JSON means as a verdict.

use busbar_plugin_abi::hook::{self, tag as htag, Verdict};
use busbar_plugin_abi::records::Records;

use crate::reply::*;

fn json(text: &str) -> sonic_rs::Value {
    sonic_rs::from_str(text).unwrap()
}

fn ok(body: &[u8]) -> Result<sonic_rs::Value, Failure> {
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
        interpret(404, b"{}").unwrap_err(),
        "webrequest: target returned an error status: HTTP status client error (404 Not Found)"
    );
    assert_eq!(
        interpret(503, b"{}").unwrap_err(),
        "webrequest: target returned an error status: HTTP status server error (503 Service Unavailable)"
    );
    for code in [300, 301, 302, 307, 399] {
        let text = interpret(code, b"{}").unwrap_err();
        assert!(
            text.contains("redirect")
                && text.contains("not followed")
                && text.contains(&code.to_string()),
            "{text}"
        );
    }
    assert_eq!(
        interpret(204, b"").unwrap_err(),
        "webrequest: empty reply (HTTP status 204)"
    );
    assert_eq!(
        interpret(200, b"").unwrap_err(),
        "webrequest: empty reply (HTTP status 200)"
    );
    assert!(interpret(200, b"not json")
        .unwrap_err()
        .contains("invalid JSON reply"));
    assert!(interpret(99, b"{}").is_err());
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
    assert_eq!(interpret(200, &big).unwrap_err(), cap_exceeded());
    let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
    assert!(interpret(200, deep.as_bytes())
        .unwrap_err()
        .contains("max nesting depth"));
    assert!(exceeds_max_depth(b"[[[1]]]", 2));
    assert!(!exceeds_max_depth(br#"["[[[[", "]]]]"]"#, 2));
}

#[test]
fn decisions_lower_as_1_5_5_lowered_them() {
    assert_eq!(lower_decision(&json("{}")), Ok(Decision::Abstain));
    assert_eq!(
        lower_decision(&json(r#"{"abstain":true}"#)),
        Ok(Decision::Abstain)
    );
    assert_eq!(
        lower_decision(&json(r#"{"order":[2,0]}"#)),
        Ok(Decision::Prefer(vec![2, 0]))
    );
    assert_eq!(
        lower_decision(&json(r#"{"prioritize":[1]}"#)),
        Ok(Decision::Prioritize(vec![1]))
    );
    assert_eq!(
        lower_decision(&json(r#"{"restrict":{"tags_any":[" a ","","b"]}}"#)),
        Ok(Decision::Restrict(vec!["a".into(), "b".into()]))
    );
    // A reject takes precedence over everything, and an out-of-range status is no status.
    assert_eq!(
        lower_decision(&json(
            r#"{"reject":{"status":429,"message":"no"},"order":[0]}"#
        )),
        Ok(Decision::Reject {
            status: Some(429),
            message: "no".into()
        })
    );
    assert_eq!(
        lower_decision(&json(r#"{"reject":{"status":70000}}"#)),
        Ok(Decision::Reject {
            status: None,
            message: String::new()
        })
    );
    // Explicit false or null is no verb.
    assert_eq!(
        lower_decision(&json(r#"{"reject":false,"restrict":null}"#)),
        Ok(Decision::Abstain)
    );
    for bad in [
        "[]",
        r#"{"order":"x"}"#,
        r#"{"order":[-1]}"#,
        r#"{"order":[0],"prioritize":[1]}"#,
        r#"{"abstain":1}"#,
        r#"{"restrict":{}}"#,
        r#"{"restrict":{"tags_any":[1]}}"#,
        "{\"restrict\":{\"tags_any\":[\"a\\u0000b\"]}}",
    ] {
        assert!(lower_decision(&json(bad)).is_err(), "{bad}");
    }
}

#[test]
fn rewrites_lower_as_1_5_5_lowered_them() {
    assert_eq!(lower_rewrite(&json("{}")), Ok(Rewrite::Abstain));
    assert_eq!(
        lower_rewrite(&json(r#"{"rewrite":{"messages":[]}}"#)),
        Ok(Rewrite::Abstain)
    );
    assert!(matches!(
        lower_rewrite(&json(
            r#"{"rewrite":{"messages":[{"role":"user","content":"hi"}]}}"#
        )),
        Ok(Rewrite::Replace(_))
    ));
    assert_eq!(
        lower_rewrite(&json(r#"{"reject":{"status":451,"message":"m"}}"#)),
        Ok(Rewrite::Reject {
            status: Some(451),
            message: "m".into()
        })
    );
    for bad in [
        "[]",
        r#"{"rewrite":{}}"#,
        r#"{"rewrite":{"messages":3}}"#,
        r#"{"abstain":"x"}"#,
    ] {
        assert!(lower_rewrite(&json(bad)).is_err(), "{bad}");
    }
}

fn verdict_of(reply: &busbar_plugin_abi::records::Reply) -> Verdict {
    Records::new(reply.as_bytes())
        .map(|r| r.unwrap())
        .find(|r| r.tag == htag::VERDICT)
        .expect("a VERDICT record")
        .pod::<Verdict>()
        .unwrap()
}

#[test]
fn both_order_verbs_preserve_boundary_indices_and_odd_word_counts() {
    for indices in [vec![u32::MAX], vec![0, u32::MAX, 1]] {
        for (decision, verb) in [
            (Decision::Prefer(indices.clone()), hook::VERB_PREFER),
            (Decision::Prioritize(indices.clone()), hook::VERB_PRIORITIZE),
        ] {
            let out = decision_answer(&decision).unwrap();
            let mut records = Records::new(out.as_bytes());
            let head = records.next().unwrap().unwrap();
            assert_eq!(head.tag, htag::VERDICT);
            let verdict: Verdict = head.pod().unwrap();
            assert_eq!((verdict.verb, verdict.reject_status), (verb, 0));
            let order = records.next().unwrap().unwrap();
            assert_eq!(order.tag, htag::ORDER);
            let expected: Vec<u8> = indices.iter().flat_map(|i| i.to_le_bytes()).collect();
            assert_eq!(order.body, expected);
            assert!(records.next().is_none());
            assert_eq!(out.as_bytes().len() % 8, 0);
        }
    }
}

#[test]
fn answers_carry_the_verdict_and_its_data() {
    let v = verdict_of(&abstain().unwrap());
    assert_eq!((v.verb, v.reject_status), (hook::VERB_ABSTAIN, 0));

    let reply = decision_answer(&Decision::Prefer(vec![2, 0])).unwrap();
    assert_eq!(verdict_of(&reply).verb, hook::VERB_PREFER);
    let order = Records::new(reply.as_bytes())
        .map(|r| r.unwrap())
        .find(|r| r.tag == htag::ORDER)
        .unwrap();
    assert_eq!(order.body, [2, 0, 0, 0, 0, 0, 0, 0]);

    // An empty order is an abstain.
    assert_eq!(
        verdict_of(&decision_answer(&Decision::Prefer(vec![])).unwrap()).verb,
        hook::VERB_ABSTAIN
    );

    let reply = decision_answer(&Decision::Reject {
        status: Some(429),
        message: "slow".into(),
    })
    .unwrap();
    let v = verdict_of(&reply);
    assert_eq!((v.verb, v.reject_status), (hook::VERB_REJECT, 429));
    let message = Records::new(reply.as_bytes())
        .map(|r| r.unwrap())
        .find(|r| r.tag == htag::MESSAGE)
        .unwrap();
    assert_eq!(message.text().unwrap(), "slow");

    let reply = decision_answer(&Decision::Restrict(vec!["a".into(), "b".into()])).unwrap();
    assert_eq!(verdict_of(&reply).verb, hook::VERB_RESTRICT);
    let tags: Vec<_> = Records::new(reply.as_bytes())
        .map(|r| r.unwrap())
        .filter(|r| r.tag == htag::RESTRICT)
        .map(|r| r.text().unwrap().to_owned())
        .collect();
    assert_eq!(tags, ["a", "b"]);

    let reply = rewrite_answer(&Rewrite::Replace(b"{\"messages\":[]}".to_vec())).unwrap();
    assert_eq!(verdict_of(&reply).verb, hook::VERB_REWRITE);
    assert!(Records::new(reply.as_bytes())
        .map(|r| r.unwrap())
        .any(|r| r.tag == htag::REWRITE));
}
