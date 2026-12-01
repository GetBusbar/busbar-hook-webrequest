// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plugin's wire, byte for byte: the golden transcript (`wire_golden.txt`) of every crossing core makes into this
//! image (describe, check, open under valid, legacy-shaped and refused settings, every `on_io` at each point over
//! typical, empty and malformed views, and each answer the FETCH step can give) was recorded from the image before
//! its port to the typed interface, and the image must answer exactly it. A changed byte fails here with the
//! transcript.

mod golden;

use busbar_plugin_sdk::hook::{
    self as wire, tag, BudgetRec, CandidateRec, CostTermRec, B_HAS_SPEND, COST_UNPRICED,
    C_HAS_BUDGET, C_HAS_LATENCY, C_HAS_RATE_HEADROOM,
};
use busbar_plugin_sdk::need::{need_status, op};
use busbar_plugin_sdk::records::tag::{FACT, FACT_TEXT, TEXT};
use busbar_plugin_sdk::records::{Reply, Writer};

const URL: &str = r#"{"url":"http://127.0.0.1:9/hook"}"#;

fn head(index: u32, flags: u32) -> CandidateRec {
    CandidateRec {
        index,
        flags,
        latency_ms: 12,
        budget_remaining_micros: -7,
        error_rate_ppm: 0,
        breaker: 0,
        rate_headroom_ppm: 250_000,
        latency_p95_ms: 0,
        weight: 3,
        available_concurrency: 4,
    }
}

fn candidate(v: &mut Reply, index: u32, flags: u32, extra: impl FnOnce(&mut Reply)) {
    let mut parts = Reply::new();
    parts.put_text(tag::C_MEMBER, "member-a").unwrap();
    parts.put_text(tag::C_PROVIDER, "lib-entry").unwrap();
    extra(&mut parts);
    v.put_pod_tail(tag::CANDIDATE, &head(index, flags), parts.as_bytes())
        .unwrap();
}

fn cost(parts: &mut Reply, class: &[u8], price: f64, units: f64, flags: u32) {
    let term = CostTermRec {
        price_per_unit: price,
        expected_units: units,
        flags,
        _r: 0,
    };
    parts.put_pod_tail(tag::C_COST_TERM, &term, class).unwrap();
}

fn full(content: &[u8]) -> Reply {
    let mut v = Reply::new();
    v.put_fact_text(wire::S_GROUP, "g").unwrap();
    v.put_fact_text(wire::S_CONTENT_TYPE, "doc.v1+json")
        .unwrap();
    v.put_fact_text(wire::S_USER_SUBJECT, "u1").unwrap();
    v.put_fact_text(wire::S_KEY_ID, "k1").unwrap();
    v.put_fact_text(wire::S_KEY_NAME, "key").unwrap();
    v.put_fact(wire::S_BUDGET_REMAINING_MICROS, (-5_i64) as u64)
        .unwrap();
    v.put_fact(wire::S_STAGE, wire::STAGE_ROUTING).unwrap();
    v.put_fact(wire::S_ATTEMPT, 2).unwrap();
    v.put_fact(wire::S_STATUS, 503).unwrap();
    v.put_fact(wire::S_REMAINING_CANDIDATES, 1).unwrap();
    v.put_fact_text(wire::S_STAGE_MEMBER, "sm").unwrap();
    v.put_fact_text(wire::S_OUTCOME, "failed").unwrap();
    v.put_fact_text(wire::S_PREVIOUS_FAILURE, "timeout")
        .unwrap();
    v.put_fact(wire::S_SET, 9).unwrap();
    v.put_pair(tag::P_FIELD, "stuff.size", b"27").unwrap();
    v.put_pair(tag::P_FIELD, "kind", b"bulk").unwrap();
    v.put(tag::CONTENT, content).unwrap();
    candidate(
        &mut v,
        0,
        C_HAS_LATENCY | C_HAS_BUDGET | C_HAS_RATE_HEADROOM,
        |p| {
            p.put_text(tag::C_TIER, "gold").unwrap();
            p.put_text(tag::C_TAG, "eu").unwrap();
            p.put_text(tag::C_TAG, "fast").unwrap();
            p.put_pair(tag::C_TAG_PAIR, "tier", b"gold").unwrap();
            p.put_pair(tag::C_TAG_PAIR, "capacity", b"100").unwrap();
            cost(p, b"input", 2.75, 27.0, 0);
            cost(p, b"output", 0.0, 1.5, COST_UNPRICED);
            p.put(tag::CONTENT, b"unknown part").unwrap();
        },
    );
    candidate(&mut v, 5, 0, |_| {});
    let bucket = BudgetRec {
        remaining_micros: 5,
        spend_micros_at_current_rate: 1,
        window_start_s: 60,
        flags: B_HAS_SPEND,
        _r: 0,
    };
    let mut parts = Reply::new();
    parts.put_text(tag::B_ID, "b1").unwrap();
    parts.put_text(tag::B_PERIOD, "day").unwrap();
    parts.put_text(tag::B_GROUP, "team").unwrap();
    v.put_pod_tail(tag::BUDGET, &bucket, parts.as_bytes())
        .unwrap();
    let none = BudgetRec { flags: 0, ..bucket };
    let mut parts = Reply::new();
    parts.put_text(tag::B_ID, "b2").unwrap();
    parts.put_text(tag::B_PERIOD, "month").unwrap();
    v.put_pod_tail(tag::BUDGET, &none, parts.as_bytes())
        .unwrap();
    v.put(TEXT, b"another consumer's record").unwrap();
    v
}

fn views() -> Vec<(u32, Vec<u8>)> {
    let json = full(br#"{"messages":[{"role":"user","content":"hi"}]}"#);
    let binary = full(&[0, 1, 2, 0xff, 0xfe]);
    let text = full(b"plain text, not JSON");
    let empty_content = full(b"");
    let mut out = Vec::new();
    for point in [wire::POINT_ROUTE, wire::POINT_REWRITE, wire::POINT_NOTIFY] {
        for v in [&json, &binary, &text, &empty_content] {
            out.push((point, v.as_bytes().to_vec()));
        }
        out.push((point, Vec::new()));
        out.push((point, {
            let mut v = Reply::new();
            candidate(&mut v, 1, 0, |_| {});
            v.as_bytes().to_vec()
        }));
    }
    for point in [3, 9] {
        out.push((point, json.as_bytes().to_vec()));
    }
    // Stages, an unknown stage, and a stage-less view.
    for stage in [
        wire::STAGE_CANDIDATE,
        wire::STAGE_ROUTING,
        wire::STAGE_RESPONSE,
        wire::STAGE_OUTPUT,
        99,
    ] {
        let mut v = Reply::new();
        v.put_fact(wire::S_STAGE, stage).unwrap();
        v.put_fact(wire::S_ATTEMPT, 1).unwrap();
        out.push((wire::POINT_ROUTE, v.as_bytes().to_vec()));
    }
    // Duplicate keys: a field, a label.
    let mut twice = Reply::new();
    twice.put_pair(tag::P_FIELD, "k", b"1").unwrap();
    twice.put_pair(tag::P_FIELD, "k", b"2").unwrap();
    out.push((wire::POINT_ROUTE, twice.as_bytes().to_vec()));
    let mut label_twice = Reply::new();
    candidate(&mut label_twice, 0, 0, |p| {
        p.put_pair(tag::C_TAG_PAIR, "a", b"1").unwrap();
        p.put_pair(tag::C_TAG_PAIR, "a", b"2").unwrap();
    });
    out.push((wire::POINT_ROUTE, label_twice.as_bytes().to_vec()));
    out.push((wire::POINT_NOTIFY, label_twice.as_bytes().to_vec()));
    // Malformed views.
    let good = json.as_bytes();
    out.push((wire::POINT_ROUTE, good[..good.len() - 3].to_vec()));
    out.push((wire::POINT_NOTIFY, good[..good.len() - 3].to_vec()));
    out.push((wire::POINT_ROUTE, vec![1, 2, 3]));
    let mut bad_text = Reply::new();
    bad_text.put(FACT_TEXT, &[0xff; 16]).unwrap();
    out.push((wire::POINT_ROUTE, bad_text.as_bytes().to_vec()));
    let mut short_fact = Reply::new();
    short_fact.put(FACT, &[1, 2, 3]).unwrap();
    out.push((wire::POINT_ROUTE, short_fact.as_bytes().to_vec()));
    let mut bad_member = Reply::new();
    let mut parts = Reply::new();
    parts.put(tag::C_MEMBER, &[0xff]).unwrap();
    bad_member
        .put_pod_tail(tag::CANDIDATE, &head(0, 0), parts.as_bytes())
        .unwrap();
    out.push((wire::POINT_ROUTE, bad_member.as_bytes().to_vec()));
    let mut bad_class = Reply::new();
    candidate(&mut bad_class, 0, 0, |p| cost(p, &[0xff], 1.0, 1.0, 0));
    out.push((wire::POINT_NOTIFY, bad_class.as_bytes().to_vec()));
    let mut bad_budget = Reply::new();
    let mut parts = Reply::new();
    parts.put(tag::B_ID, &[0xff]).unwrap();
    bad_budget
        .put_pod_tail(
            tag::BUDGET,
            &BudgetRec {
                remaining_micros: 0,
                spend_micros_at_current_rate: 0,
                window_start_s: 0,
                flags: 0,
                _r: 0,
            },
            parts.as_bytes(),
        )
        .unwrap();
    out.push((wire::POINT_ROUTE, bad_budget.as_bytes().to_vec()));
    let mut bad_field = Reply::new();
    bad_field.put_pair(tag::P_FIELD, "k", &[0xff]).unwrap();
    out.push((wire::POINT_ROUTE, bad_field.as_bytes().to_vec()));
    out
}

fn settings() -> Vec<&'static [u8]> {
    vec![
        URL.as_bytes(),
        br#"{"url":"https://user:pw@h.example/hook"}"#,
        br#"{"timeout_ms":250,"url":"http://127.0.0.1:9/x"}"#,
        br#"{"url":"http://127.0.0.1:9/x","timeout_ms":0}"#,
        br#"{"url":"http://127.0.0.1:9/x","timeout_ms":null}"#,
        br#"{"url":"http://127.0.0.1:9/x","timeout_ms":99999}"#,
        br#"{"zeta":1,"url":"http://127.0.0.1:9/x","retries":3}"#,
        b"{}",
        b"",
        b"{ not json",
        br#"{"url":3}"#,
        br#"{"url":"ftp://h.example/"}"#,
        br#"{"url":"https://tok/en@hooks.example/x"}"#,
        br#"{"url":"http://127.0.0.1:9/x","timeout_ms":-1}"#,
        br#"{"url":"http://127.0.0.1:9/x","url":"http://127.0.0.1:9/y"}"#,
        b"[1]",
    ]
}

fn answers() -> Vec<Vec<u8>> {
    let reply = |status: u64, body: &str| {
        golden::need_res(op::FETCH, need_status::OK, status, body.as_bytes(), &[])
    };
    let mut out = vec![
        reply(200, "{}"),
        reply(200, r#"{"abstain":true}"#),
        reply(200, r#"{"order":[2,0,1]}"#),
        reply(200, r#"{"order":[]}"#),
        reply(200, r#"{"order":[4294967295]}"#),
        reply(200, r#"{"prioritize":[3,1]}"#),
        reply(200, r#"{"reject":{"status":429,"message":"slow"}}"#),
        reply(200, r#"{"reject":{"message":"no status"}}"#),
        reply(200, r#"{"reject":{"status":99,"message":"odd"}}"#),
        reply(200, r#"{"restrict":{"tags_any":["a","b"]}}"#),
        reply(200, r#"{"restrict":{"tags_any":[]}}"#),
        reply(200, r#"{"restrict":{"tags_any":[1]}}"#),
        reply(200, r#"{"rewrite":{"items":[1,2]}}"#),
        reply(200, r#"{"rewrite":[1]}"#),
        reply(200, r#"{"rewrite_base64":"AG5vdCBqc29u"}"#),
        reply(200, r#"{"rewrite":{"a":1},"rewrite_base64":"AA=="}"#),
        reply(200, r#"{"rewrite":3}"#),
        reply(200, r#"{"order":[1],"reject":{"message":"first"}}"#),
        reply(200, r#"{"order":"x"}"#),
        reply(200, r#"{"abstain":"x"}"#),
        reply(200, "[1]"),
        reply(200, "not json"),
        reply(200, ""),
        reply(204, ""),
        reply(201, "{}"),
        reply(301, "{}"),
        reply(404, "{}"),
        reply(500, r#"{"error":"x"}"#),
        reply(
            200,
            &format!(r#"{{"order":[{}]}}"#, "1,".repeat(40_000) + "1"),
        ),
        reply(200, &format!("{}1{}", "[".repeat(300), "]".repeat(300))),
    ];
    for status in [
        need_status::DENIED,
        need_status::UNAVAILABLE,
        need_status::TIMEOUT,
        need_status::LIMIT,
        need_status::TLS,
        need_status::CLOSED,
        need_status::INVALID,
    ] {
        out.push(golden::need_res(op::FETCH, status, 0, &[], &[]));
    }
    out
}

#[test]
fn the_wire_is_the_recorded_golden() {
    let views = views();
    let calls: Vec<(u32, &[u8])> = views.iter().map(|(p, v)| (*p, v.as_slice())).collect();
    // The views that reach the FETCH, one per point, under every answer.
    let few: Vec<(u32, &[u8])> = [0, 6, 12].iter().map(|&n| calls[n]).collect();
    let mut wire = String::new();
    for settings in settings() {
        wire.push_str("# settings ");
        wire.push_str(&String::from_utf8_lossy(settings));
        wire.push('\n');
        wire += &golden::hook(&busbar_hook_webrequest::PLUGIN, settings, &few[..1], |_| {
            answers()[0].clone()
        });
    }
    wire.push_str("# every view\n");
    wire += &golden::hook(
        &busbar_hook_webrequest::PLUGIN,
        URL.as_bytes(),
        &calls,
        |_| answers()[2].clone(),
    );
    for (n, answer) in answers().iter().enumerate() {
        wire.push_str("# answer ");
        wire.push_str(&n.to_string());
        wire.push('\n');
        wire += &golden::hook(
            &busbar_hook_webrequest::PLUGIN,
            URL.as_bytes(),
            &few,
            |_| answer.clone(),
        );
    }
    assert!(
        wire == std::hint::black_box(include_str!("wire_golden.txt")),
        "the wire moved; this image answers:\n<<<GOLDEN\n{wire}GOLDEN>>>"
    );
}
