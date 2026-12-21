// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_plugin_sdk::hook::{self, tag as htag, CandidateRec, CostTermRec};
use busbar_plugin_sdk::records::{Reply, Writer as _};

use super::write;
use crate::projection::Op;
use crate::reply::{lower_rewrite, Rewrite};

fn candidate(v: &mut Reply, index: u32, member: &str, tail: impl FnOnce(&mut Reply)) {
    let mut parts = Reply::new();
    parts.put_text(htag::C_MEMBER, member).unwrap();
    parts.put_text(htag::C_PROVIDER, "lib-entry").unwrap();
    tail(&mut parts);
    let rec = CandidateRec {
        index,
        flags: hook::C_HAS_LATENCY,
        latency_ms: 12,
        budget_remaining_micros: 0,
        error_rate_ppm: 0,
        breaker: 0,
        rate_headroom_ppm: 0,
        latency_p95_ms: 0,
        weight: 1,
        available_concurrency: 2,
    };
    v.put_pod_tail(htag::CANDIDATE, &rec, parts.as_bytes())
        .unwrap();
}

fn generic_view(content: &[u8]) -> Reply {
    let mut v = Reply::new();
    v.put_fact_text(hook::S_GROUP, "g").unwrap();
    v.put_fact_text(hook::S_CONTENT_TYPE, "doc.v1+json")
        .unwrap();
    // Inserted out of byte order to verify sorted serialization.
    v.put_pair(htag::P_FIELD, "stuff.size", b"27").unwrap();
    v.put_pair(htag::P_FIELD, "kind", b"bulk").unwrap();
    v.put(htag::CONTENT, content).unwrap();
    candidate(&mut v, 0, "member-a", |parts| {
        parts.put_text(htag::C_TAG, "eu").unwrap();
        parts.put_pair(htag::C_TAG_PAIR, "tier", b"gold").unwrap();
        parts
            .put_pair(htag::C_TAG_PAIR, "capacity.size", b"100")
            .unwrap();
        let priced = CostTermRec {
            price_per_unit: 2.75,
            expected_units: 27.0,
            flags: 0,
            _r: 0,
        };
        parts
            .put_pod_tail(htag::C_COST_TERM, &priced, b"stuff")
            .unwrap();
        let unpriced = CostTermRec {
            price_per_unit: 1.25,
            expected_units: 1.0,
            flags: hook::COST_UNPRICED,
            _r: 0,
        };
        parts
            .put_pod_tail(htag::C_COST_TERM, &unpriced, b"calls")
            .unwrap();
    });
    v
}

fn text(op: Op, v: &Reply) -> String {
    std::str::from_utf8(&write(op, v.as_bytes()).unwrap_or_else(|e| panic!("{e:?}")))
        .unwrap()
        .to_owned()
}

#[test]
fn generic_view_is_forwarded_as_its_records() {
    assert_eq!(
        text(Op::Decide, &generic_view(br#"{"items":[1,2]}"#)),
        concat!(
            r#"{"candidates":[{"available_concurrency":2,"cost":["#,
            r#"{"class":"stuff","expected_units":27.0,"price_per_unit":2.75},"#,
            r#"{"class":"calls","expected_units":1.0,"price_per_unit":null}],"idx":0,"#,
            r#""labels":{"capacity.size":"100","tier":"gold"},"latency_ms":12.0,"member":"member-a","#,
            r#""provider":"lib-entry","tags":["eu"],"weight":1}],"context":{},"#,
            r#""request":{"content":{"items":[1,2]},"content_type":"doc.v1+json","#,
            r#""fields":{"kind":"bulk","stuff.size":"27"},"group":"g"},"op":"decide"}"#
        )
    );
}

#[test]
fn generic_view_names_no_plane_format() {
    let v = generic_view(br#"{"items":[]}"#);
    for op in [Op::Decide, Op::Transform, Op::Notify] {
        let body = text(op, &v);
        for word in [
            "\"model\"",
            "\"pool\"",
            "\"ingress_protocol\"",
            "\"messages\"",
            "\"system\"",
            "\"stream\"",
            "\"has_tools\"",
            "\"max_tokens\"",
            "\"context_max\"",
            "\"cost_per_mtok\"",
        ] {
            assert!(!body.contains(word), "{op:?} names {word}: {body}");
        }
    }
}

#[test]
fn generic_view_content_that_is_not_json_travels_as_base64() {
    let body = text(Op::Transform, &generic_view(b"\x00not json"));
    assert!(
        body.contains(r#""content_base64":"AG5vdCBqc29u""#),
        "{body}"
    );
    assert!(!body.contains(r#""content":"#), "{body}");
}

#[test]
fn generic_view_with_a_key_stated_twice_is_refused() {
    let mut twice = generic_view(b"{}");
    twice.put_pair(htag::P_FIELD, "kind", b"other").unwrap();
    assert!(write(Op::Decide, twice.as_bytes()).is_err());
    let mut label_twice = Reply::new();
    candidate(&mut label_twice, 0, "m", |parts| {
        parts.put_pair(htag::C_TAG_PAIR, "tier", b"a").unwrap();
        parts.put_pair(htag::C_TAG_PAIR, "tier", b"b").unwrap();
    });
    assert!(write(Op::Decide, label_twice.as_bytes()).is_err());
}

#[test]
fn generic_view_stage_names_the_member() {
    let mut v = generic_view(b"{}");
    v.put_fact(hook::S_STAGE, hook::STAGE_ROUTING).unwrap();
    v.put_fact_text(hook::S_STAGE_MEMBER, "member-a").unwrap();
    let body = text(Op::Notify, &v);
    assert!(
        body.contains(r#""stage":{"at":"routing","member":"member-a"}"#),
        "{body}"
    );
}

#[test]
fn generic_view_rewrite_is_an_opaque_document() {
    let json = |s: &str| busbar_plugin_sdk::json::parse_typed(s.as_bytes()).unwrap();
    let mut scratch = busbar_plugin_sdk::secure::SecureVec::new();
    assert_eq!(
        lower_rewrite(&json(r#"{"rewrite":{"items":[3]}}"#), &mut scratch),
        Ok(Rewrite::Replace(br#"{"items":[3]}"#))
    );
    assert_eq!(
        lower_rewrite(&json(r#"{"rewrite_base64":"AG5vdCBqc29u"}"#), &mut scratch),
        Ok(Rewrite::Replace(b"\x00not json"))
    );
    for bad in [
        r#"{"rewrite":3}"#,
        r#"{"rewrite":"text"}"#,
        r#"{"rewrite_base64":"!!"}"#,
        r#"{"rewrite_base64":7}"#,
        r#"{"rewrite":{},"rewrite_base64":"AA=="}"#,
    ] {
        assert!(lower_rewrite(&json(bad), &mut scratch).is_err(), "{bad}");
    }
}

#[test]
fn generic_view_content_that_only_looks_like_json_travels_as_base64() {
    for (content, encoded) in [(&b"{\"a\":"[..], "eyJhIjo="), (&b"[1,"[..], "WzEs")] {
        let body = text(Op::Decide, &generic_view(content));
        assert!(
            body.contains(&format!(r#""content_base64":"{encoded}""#)),
            "{body}"
        );
        assert!(!body.contains(r#""content":"#), "{body}");
        assert!(
            busbar_plugin_sdk::json::parse_typed(body.as_bytes()).is_ok(),
            "{body}"
        );
    }
}
