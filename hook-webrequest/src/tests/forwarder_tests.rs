// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The FETCH the forwarder states: its headers (the url's credential rides as the last one), and a failed FETCH
//! as the hook failing under 7151 with the failure's own status and code.

use busbar_plugin_sdk::fail::{failed, refused};
use busbar_plugin_sdk::need::need::NeedErr;
use busbar_plugin_sdk::types::Status;

use crate::forwarder::{forward_failed, headers, tap_transport_text, transport_text};
use crate::reply::cap_exceeded;
use crate::settings::target;
use crate::FORWARD_FAILED;

/// A url credential goes on the wire as the Authorization header, and only then.
#[test]
fn the_url_credential_is_sent_as_the_last_header() {
    let t = target("https://user:pw@h.example/hook").unwrap();
    let (all, sent) = headers(t.authorization.as_deref());
    // base64("user:pw")
    assert_eq!(
        &all[..sent],
        &[
            ("content-type", &b"application/json"[..]),
            ("accept", &b"*/*"[..]),
            ("authorization", &b"Basic dXNlcjpwdw=="[..]),
        ]
    );
    let t = target("https://h.example/hook").unwrap();
    let (all, sent) = headers(t.authorization.as_deref());
    assert_eq!(
        &all[..sent],
        &[
            ("content-type", &b"application/json"[..]),
            ("accept", &b"*/*"[..]),
        ]
    );
}

/// A refused step stays REFUSED and every other failure is FAILED, each with the SDK's code, in this plugin's
/// words (never the target) and under 7151.
#[test]
fn a_failed_fetch_fails_the_hook_with_its_own_status_and_code() {
    for (e, status, code) in [
        (NeedErr::Denied, Status::REFUSED, refused::R_DENIED),
        (NeedErr::Absent, Status::REFUSED, refused::R_NOT_FOUND),
        (NeedErr::Taken, Status::REFUSED, refused::R_CONFLICT),
        (NeedErr::Timeout, Status::FAILED, failed::F_TIMEOUT),
        (NeedErr::Unavailable, Status::FAILED, failed::F_UNAVAILABLE),
        (NeedErr::Limit, Status::FAILED, failed::F_LIMIT),
    ] {
        let fail = forward_failed(e);
        assert!(fail.status() == status, "{e:?}");
        assert_eq!(fail.code(), code, "{e:?}");
        assert_eq!(fail.error(), FORWARD_FAILED, "{e:?}");
        assert_eq!(fail.text(), transport_text(e), "{e:?}");
    }
    assert_eq!(transport_text(NeedErr::Limit), cap_exceeded());
    assert_eq!(
        transport_text(NeedErr::Timeout),
        "webrequest: request failed: error sending request"
    );
    // A tap's status-only FETCH states no body cap, so its limit failure is not worded as the reply cap.
    assert_eq!(
        tap_transport_text(NeedErr::Limit),
        "webrequest: request failed: a core limit was exceeded"
    );
    assert_eq!(
        tap_transport_text(NeedErr::Timeout),
        transport_text(NeedErr::Timeout)
    );
}

/// C-ERRORS: `docs/diagnostics.json` states exactly the declared error numbers, each under this plugin's stamp name.
#[test]
fn diagnostics_json_matches_the_declared_error_numbers() {
    use busbar_plugin_sdk::json::{self, JsonContainerTrait as _, JsonValueTrait as _};
    let file = json::parse_typed(include_bytes!("../../../docs/diagnostics.json"))
        .expect("the file is JSON");
    let entries = file.as_array().expect("the file is an array");
    let mut numbers = Vec::new();
    for entry in entries.iter() {
        let number = entry
            .get("number")
            .and_then(|n| n.as_u64())
            .expect("a number");
        assert_eq!(
            entry.get("plugin").and_then(|p| p.as_str()),
            Some(env!("CARGO_PKG_NAME"))
        );
        assert_eq!(
            entry.get("code").and_then(|c| c.as_str()),
            Some(format!("BUSBAR-{}-{number}", env!("CARGO_PKG_NAME")).as_str())
        );
        numbers.push(u16::try_from(number).expect("a u16"));
    }
    assert_eq!(numbers, crate::ERRORS);
}

/// A failed or non-2xx notify call still abstains and logs `NOTIFY_DROPPED` (7152); a 2xx or 3xx logs nothing.
#[cfg(feature = "golden")]
#[test]
fn a_failed_or_non_2xx_notify_emits_notify_dropped() {
    use std::cell::RefCell;

    use busbar_plugin_sdk::ffi::host::{
        ChainBufs, Instance, OpenAnswer, OutLease, Resumed, Started,
    };
    use busbar_plugin_sdk::ffi::image::Admitted;
    use busbar_plugin_sdk::ffi::{Ctx as FfiCtx, Host, HostFns, Str};
    use busbar_plugin_sdk::hook::{self as kind, tag as htag};
    use busbar_plugin_sdk::host::level;
    use busbar_plugin_sdk::host_side::host_vt::{host, CryptoOut, HostCrypto, Req, StreamDigest};
    use busbar_plugin_sdk::need::{need_status, op};
    use busbar_plugin_sdk::records::{tag, Reply, Writer as _};
    use busbar_plugin_sdk::types::{Call, Status};

    use crate::NOTIFY_DROPPED;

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

    std::thread_local! {
        static LOGS: RefCell<Vec<(u32, u32, String)>> = const { RefCell::new(Vec::new()) };
    }

    extern "C" fn capture_log(_ctx: FfiCtx<'_>, lvl: u32, error: u32, msg: Str<'_>) {
        let text = String::from_utf8_lossy(msg.bytes().get()).into_owned();
        LOGS.with_borrow_mut(|logs| logs.push((lvl, error, text)));
    }

    extern "C" fn warn_level(_ctx: FfiCtx<'_>) -> u32 {
        level::WARN
    }

    const BASE: Host = host::<NoCrypto>();
    static LOG_HOST: Host = Host::new(
        0,
        HostFns {
            log: Some(capture_log),
            log_level: Some(warn_level),
            ..*BASE.fns()
        },
    );

    const MAX_OUT: usize = 16 << 20;
    let image = Admitted::linked(&crate::PLUGIN).expect("a linked image");
    let mut lease = OutLease::new(vec![0; MAX_OUT], MAX_OUT).expect("an out lease");
    let inst: Instance<kind::Marker> = match image.open::<kind::Marker>(
        &LOG_HOST,
        br#"{"url":"https://hooks.example/hook"}"#.to_vec(),
        0,
        &mut lease,
    ) {
        OpenAnswer::Done(_, Some(inst)) => inst,
        _ => panic!("open must give an instance"),
    };

    let fetch_res = |need_stat: u32, http_stat: u64| -> Vec<u8> {
        let a = if need_stat == need_status::OK {
            http_stat
        } else {
            0
        };
        let mut out = Vec::new();
        out.extend_from_slice(&tag::NEED_RES.to_ne_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&40u32.to_ne_bytes());
        for word in [op::FETCH, need_stat] {
            out.extend_from_slice(&word.to_ne_bytes());
        }
        for word in [a, 0] {
            out.extend_from_slice(&word.to_ne_bytes());
        }
        for len in [0u32, 0u32] {
            out.extend_from_slice(&len.to_ne_bytes());
        }
        out.extend_from_slice(&[0; 8]);
        out
    };

    let drive_notify = |need_stat: u32, http_stat: u64| -> (Option<u32>, Vec<(u32, u32, String)>) {
        LOGS.with_borrow_mut(Vec::clear);
        let mut bufs = ChainBufs::new();
        let mut v = Reply::new();
        v.put_fact_text(kind::S_GROUP, "g").unwrap();
        let at = bufs.push(v.as_bytes().to_vec());
        let pack = |b: &ChainBufs, f: &mut dyn FnMut(&Call<'_>) -> Status| {
            kind::pack::on_io(0, kind::POINT_NOTIFY, b.get(at), |c| f(c))
        };
        let mut lease = OutLease::new(vec![0; MAX_OUT], MAX_OUT).expect("an out lease");
        let mut chain = match inst.start(kind::slot::on_io, bufs, pack, &mut lease) {
            Started::Done(_) => None,
            Started::Need(c) => Some(c),
        };
        let mut answer = lease.with_answer(<[u8]>::to_vec);
        for _ in 0..16 {
            let Some(c) = chain.as_mut() else { break };
            let mut lease = OutLease::new(vec![0; MAX_OUT], MAX_OUT).expect("an out lease");
            let done = match c.resume(fetch_res(need_stat, http_stat), &mut lease) {
                Resumed::Need => false,
                Resumed::Done(_, _) => true,
            };
            answer = lease.with_answer(<[u8]>::to_vec);
            if done {
                chain = None;
            }
        }
        assert!(chain.is_none(), "notify call must finish");
        let mut verb = None;
        let mut pos = 0;
        while pos + 8 <= answer.len() {
            let rec_tag = u16::from_ne_bytes(answer[pos..pos + 2].try_into().unwrap());
            let len = u32::from_ne_bytes(answer[pos + 4..pos + 8].try_into().unwrap()) as usize;
            if rec_tag == htag::VERDICT && len >= 4 {
                verb = Some(u32::from_ne_bytes(
                    answer[pos + 8..pos + 12].try_into().unwrap(),
                ));
            }
            pos += 8 + len.next_multiple_of(8);
        }
        let logs = LOGS.with_borrow_mut(std::mem::take);
        (verb, logs)
    };

    let (verb, logs) = drive_notify(need_status::OK, 500);
    assert_eq!(verb, Some(kind::VERB_ABSTAIN));
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].0, level::WARN);
    assert_eq!(logs[0].1, u32::from(NOTIFY_DROPPED));
    assert!(
        logs[0].2.contains("500") && logs[0].2.ends_with("; notify dropped"),
        "{:?}",
        logs[0]
    );

    let (verb, logs) = drive_notify(need_status::TIMEOUT, 0);
    assert_eq!(verb, Some(kind::VERB_ABSTAIN));
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].0, level::WARN);
    assert_eq!(logs[0].1, u32::from(NOTIFY_DROPPED));
    assert_eq!(
        logs[0].2,
        "webrequest: request failed: error sending request; notify dropped"
    );

    let (verb, logs) = drive_notify(need_status::LIMIT, 0);
    assert_eq!(verb, Some(kind::VERB_ABSTAIN));
    assert_eq!(logs.len(), 1);
    assert_eq!(
        logs[0].2,
        "webrequest: request failed: a core limit was exceeded; notify dropped"
    );

    for ok_status in [200, 301] {
        let (verb, logs) = drive_notify(need_status::OK, ok_status);
        assert_eq!(verb, Some(kind::VERB_ABSTAIN));
        assert!(logs.is_empty(), "{ok_status}: {logs:?}");
    }

    // `open` forwards each settings warning to the host log as one WARN: a clamp under 7154, an unknown key by name.
    for (bag, error, word) in [
        (
            &br#"{"url":"https://h.example/","timeout_ms":60000}"#[..],
            u32::from(crate::TIMEOUT_CLAMPED),
            "timeout_ms",
        ),
        (
            &br#"{"url":"https://h.example/","retries":3}"#[..],
            0,
            "retries",
        ),
    ] {
        LOGS.with_borrow_mut(Vec::clear);
        let mut lease = OutLease::new(vec![0; MAX_OUT], MAX_OUT).expect("an out lease");
        match image.open::<kind::Marker>(&LOG_HOST, bag.to_vec(), 0, &mut lease) {
            OpenAnswer::Done(_, Some(_)) => {}
            _ => panic!("open must give an instance"),
        }
        let logs = LOGS.with_borrow_mut(std::mem::take);
        assert_eq!(logs.len(), 1, "{logs:?}");
        assert_eq!((logs[0].0, logs[0].1), (level::WARN, error), "{logs:?}");
        assert!(logs[0].2.contains(word), "{logs:?}");
    }
}
