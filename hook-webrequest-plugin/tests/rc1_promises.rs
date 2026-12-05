// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `webrequest` promise: "Forwards each hook op as a POST to a URL you run, and relays the reply verbatim."
//!
//! The linked image is driven through its real `on_io` entry (the crossing core makes). The one FETCH Need it states
//! is answered with the target's reply, and the test reads (a) the Need it stated (a POST of the op's envelope to the
//! configured URL) and (b) the verdict records it answered, which are the target's reply carried over unchanged.

use busbar_plugin_sdk::ffi::host::{ChainBufs, Instance, OpenAnswer, OutLease, Resumed, Started};
use busbar_plugin_sdk::ffi::image::Admitted;
use busbar_plugin_sdk::hook::{self as kind, tag as htag};
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::host_side::host_vt::{host, CryptoOut, HostCrypto, Req, StreamDigest};
use busbar_plugin_sdk::need::{need_status, op};
use busbar_plugin_sdk::records::tag;
use busbar_plugin_sdk::records::{Reply, Writer};
use busbar_plugin_sdk::types::{Call, Status};

const URL: &str = "https://hooks.example/hook";
const SETTINGS: &[u8] = br#"{"url":"https://hooks.example/hook"}"#;
const MAX_OUT: usize = 16 << 20;

struct NoCrypto;

impl HostCrypto for NoCrypto {
    fn crypto(_: &Req<'_>) -> CryptoOut {
        CryptoOut::written(0, |_| Err(1))
    }
    fn random(_: &mut [u8]) -> Result<(), u32> {
        Err(1)
    }
    fn hmac_sha256_parts(_: &[u8], _: &[&[u8]]) -> Result<[u8; 32], u32> {
        Err(1)
    }
    fn digest_stream(_: u32) -> Result<Box<dyn StreamDigest>, u32> {
        Err(1)
    }
}

static HOST: Host = host::<NoCrypto>();

/// One NEED_RES record as core's need router writes it for a FETCH answered `status` with `body`.
fn fetch_answer(status: u64, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&tag::NEED_RES.to_ne_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&((40 + body.len()) as u32).to_ne_bytes());
    for word in [op::FETCH, need_status::OK] {
        out.extend_from_slice(&word.to_ne_bytes());
    }
    for word in [status, 0] {
        out.extend_from_slice(&word.to_ne_bytes());
    }
    for len in [body.len(), 0] {
        out.extend_from_slice(&(len as u32).to_ne_bytes());
    }
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(body);
    out.resize(out.len().next_multiple_of(8), 0);
    out
}

/// The record head at `at` (tag u16, reserved u16, body length u32; native-endian).
fn record_head(bytes: &[u8], at: usize) -> Option<(u16, usize)> {
    let rec_tag = u16::from_ne_bytes(bytes.get(at..at + 2)?.try_into().ok()?);
    let len = u32::from_ne_bytes(bytes.get(at + 4..at + 8)?.try_into().ok()?);
    Some((rec_tag, usize::try_from(len).ok()?))
}

/// The opinion an answer carries.
#[derive(Debug, Default, PartialEq, Eq)]
struct Said {
    verb: Option<u32>,
    reject_status: u32,
    order: Vec<u32>,
    restrict: Vec<String>,
    message: Option<String>,
    rewrite: Option<Vec<u8>>,
}

fn decode(bytes: &[u8]) -> Said {
    let mut said = Said::default();
    let mut at = 0;
    while let Some((rec_tag, len)) = record_head(bytes, at) {
        let body = &bytes[at + 8..at + 8 + len];
        let text = || {
            String::from_utf8_lossy(body)
                .trim_end_matches('\0')
                .to_owned()
        };
        match rec_tag {
            htag::VERDICT => {
                said.verb = Some(u32::from_ne_bytes(body[0..4].try_into().unwrap()));
                said.reject_status = u32::from_ne_bytes(body[4..8].try_into().unwrap());
            }
            htag::ORDER => {
                said.order = body
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|c| u32::from_le_bytes(*c))
                    .collect();
            }
            htag::RESTRICT => said.restrict.push(text()),
            htag::MESSAGE => said.message = Some(text()),
            htag::REWRITE => said.rewrite = Some(body.to_vec()),
            _ => {}
        }
        at += 8 + len.next_multiple_of(8);
    }
    said
}

/// A view with a group and one candidate, as core lends it.
fn view() -> Vec<u8> {
    let mut v = Reply::new();
    v.put_fact_text(kind::S_GROUP, "g").unwrap();
    let mut parts = Reply::new();
    parts.put_text(htag::C_MEMBER, "member-a").unwrap();
    parts.put_text(htag::C_PROVIDER, "lib-entry").unwrap();
    let head = kind::CandidateRec {
        index: 0,
        flags: 0,
        latency_ms: 0,
        budget_remaining_micros: 0,
        error_rate_ppm: 0,
        breaker: 0,
        rate_headroom_ppm: 0,
        latency_p95_ms: 0,
        weight: 1,
        available_concurrency: 1,
    };
    v.put_pod_tail(htag::CANDIDATE, &head, parts.as_bytes())
        .unwrap();
    v.as_bytes().to_vec()
}

/// What one `on_io` call did: the Need it stated (the POST) and the verdict it answered.
struct Call1 {
    need: Vec<u8>,
    said: Said,
}

/// Drives one `on_io` at `point` against a target that answers `status` and `body`.
fn drive(point: u32, status: u64, body: &[u8]) -> Call1 {
    let image = Admitted::linked(&busbar_hook_webrequest::PLUGIN).expect("a linked image");
    let mut lease = OutLease::new(vec![0; MAX_OUT], MAX_OUT).expect("an out lease");
    let inst: Instance<kind::Marker> =
        match image.open::<kind::Marker>(&HOST, SETTINGS.to_vec(), 0, &mut lease) {
            OpenAnswer::Done(_, Some(inst)) => inst,
            _ => panic!("open must give an instance"),
        };
    let mut bufs = ChainBufs::new();
    let at = bufs.push(view());
    let pack = |b: &ChainBufs, f: &mut dyn FnMut(&Call<'_>) -> Status| {
        kind::pack::on_io(0, point, b.get(at), |c| f(c))
    };
    let mut lease = OutLease::new(vec![0; MAX_OUT], MAX_OUT).expect("an out lease");
    let mut chain = None;
    match inst.start(kind::slot::on_io, bufs, pack, &mut lease) {
        Started::Done(_) => {}
        Started::Need(c) => chain = Some(c),
    }
    let mut answer = lease.with_answer(<[u8]>::to_vec);
    let mut need = Vec::new();
    for _ in 0..16 {
        let Some(c) = chain.as_mut() else { break };
        if need.is_empty() {
            need.clone_from(&answer);
        }
        let mut lease = OutLease::new(vec![0; MAX_OUT], MAX_OUT).expect("an out lease");
        let mut done = false;
        match c.resume(fetch_answer(status, body), &mut lease) {
            Resumed::Need => {}
            Resumed::Done(_, _) => done = true,
        }
        answer = lease.with_answer(<[u8]>::to_vec);
        if done {
            chain = None;
        }
    }
    assert!(chain.is_none(), "the call finished");
    Call1 {
        need,
        said: decode(&answer),
    }
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|w| w == needle.as_bytes())
}

/// The Need is a POST of the op's envelope to the configured URL.
fn assert_posted(call: &Call1, op_word: &str) {
    assert!(contains(&call.need, "POST"), "the Need is a POST");
    assert!(
        contains(&call.need, URL),
        "the Need names the configured URL"
    );
    assert!(
        contains(&call.need, &format!(r#""op":"{op_word}""#)),
        "the POSTed envelope carries op {op_word}"
    );
}

#[test]
fn promise_webrequest_decide_is_posted_and_an_order_reply_is_relayed() {
    let call = drive(kind::POINT_ROUTE, 200, br#"{"order":[2,0,1]}"#);
    assert_posted(&call, "decide");
    assert_eq!(call.said.verb, Some(kind::VERB_PREFER));
    assert_eq!(call.said.order, vec![2, 0, 1]);
}

#[test]
fn promise_webrequest_decide_relays_each_verdict_the_reply_states() {
    let call = drive(kind::POINT_ROUTE, 200, br#"{"prioritize":[3,1]}"#);
    assert_posted(&call, "decide");
    assert_eq!(call.said.verb, Some(kind::VERB_PRIORITIZE));
    assert_eq!(call.said.order, vec![3, 1]);

    let call = drive(
        kind::POINT_ROUTE,
        200,
        br#"{"reject":{"status":429,"message":"slow"}}"#,
    );
    assert_eq!(call.said.verb, Some(kind::VERB_REJECT));
    assert_eq!(call.said.reject_status, 429);
    assert_eq!(call.said.message.as_deref(), Some("slow"));

    let call = drive(
        kind::POINT_ROUTE,
        200,
        br#"{"restrict":{"tags_any":["a","b"]}}"#,
    );
    assert_eq!(call.said.verb, Some(kind::VERB_RESTRICT));
    assert_eq!(call.said.restrict, vec!["a".to_owned(), "b".to_owned()]);

    let call = drive(kind::POINT_ROUTE, 200, b"{}");
    assert_eq!(call.said.verb, Some(kind::VERB_ABSTAIN));
}

#[test]
fn promise_webrequest_transform_is_posted_and_a_rewrite_reply_is_relayed() {
    let call = drive(kind::POINT_REWRITE, 200, br#"{"rewrite":{"items":[1,2]}}"#);
    assert_posted(&call, "transform");
    assert_eq!(call.said.verb, Some(kind::VERB_REWRITE));
    assert_eq!(
        call.said.rewrite.as_deref(),
        Some(&br#"{"items":[1,2]}"#[..])
    );

    let call = drive(
        kind::POINT_REWRITE,
        200,
        br#"{"rewrite_base64":"AG5vdCBqc29u"}"#,
    );
    assert_eq!(call.said.verb, Some(kind::VERB_REWRITE));
    assert_eq!(call.said.rewrite.as_deref(), Some(&b"\0not json"[..]));

    let call = drive(
        kind::POINT_REWRITE,
        200,
        br#"{"reject":{"status":451,"message":"m"}}"#,
    );
    assert_eq!(call.said.verb, Some(kind::VERB_REJECT));
    assert_eq!(call.said.reject_status, 451);
    assert_eq!(call.said.message.as_deref(), Some("m"));

    let call = drive(kind::POINT_REWRITE, 200, b"{}");
    assert_eq!(call.said.verb, Some(kind::VERB_ABSTAIN));
}

/// The notify op is forwarded as a POST too; a tap's answer carries no meaning, so the reply is not relayed (the
/// hook abstains whatever the target says). See findings: the promise's "relays the reply" does not hold for notify.
#[test]
fn promise_webrequest_notify_is_posted_and_never_changes_the_request() {
    let call = drive(kind::POINT_NOTIFY, 200, br#"{"reject":{"message":"no"}}"#);
    assert_posted(&call, "notify");
    assert_eq!(call.said.verb, Some(kind::VERB_ABSTAIN));
}
