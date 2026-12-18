// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The settings document: what `check` and `open` accept, the credential rules, and the 1.x `timeout_ms`
//! conversion (IF §7.2, WBS rule 14: the timeout is core's `limits.timeout_ms` now).

use crate::settings::{load, repeated_refused, target, MAX_TIMEOUT_MS};
use crate::TIMEOUT_CLAMPED;

fn refused(text: &str) -> String {
    load(text.as_bytes())
        .err()
        .unwrap_or_else(|| panic!("{text:?} was accepted"))
}

/// A current bag converts to nothing: one read, no write back.
#[test]
fn a_current_bag_settles_nothing() {
    let loaded = load(br#"{"url":"https://hooks.example/x"}"#).unwrap();
    assert!(loaded.converted.is_none());
    assert!(loaded.warnings.is_empty());
    assert_eq!(loaded.target.url.as_slice(), b"https://hooks.example/x");
    assert!(loaded.target.authorization.is_none());
}

/// A 1.x `timeout_ms` becomes `limits.timeout_ms`, and the canonical bag is the rest, in key order.
#[test]
fn a_timeout_ms_becomes_a_core_limit_and_leaves_the_bag() {
    let loaded = load(br#"{"timeout_ms":250,"url":"http://127.0.0.1:9/x"}"#).unwrap();
    let converted = loaded.converted.expect("an older bag is converted");
    assert_eq!(
        converted.config.as_slice(),
        br#"{"url":"http://127.0.0.1:9/x"}"#
    );
    assert_eq!(converted.limits.as_deref(), Some(r#"{"timeout_ms":250}"#));
    assert!(loaded.warnings.is_empty());
    // The canonical bag is a fixed point.
    assert!(load(&converted.config).unwrap().converted.is_none());
}

/// 1.5.5 clamped to [1, 5000]: so does the conversion, and says so under 7154.
#[test]
fn an_out_of_range_timeout_is_clamped_and_logged() {
    for (written, kept) in [(0, 1), (1, 1), (5000, 5000), (5001, 5000), (u64::MAX, 5000)] {
        let bag = format!(r#"{{"url":"https://h.example/","timeout_ms":{written}}}"#);
        let loaded = load(bag.as_bytes()).unwrap();
        let limits = loaded.converted.unwrap().limits.unwrap();
        assert_eq!(limits, format!(r#"{{"timeout_ms":{kept}}}"#), "{bag}");
        let clamped = !(1..=MAX_TIMEOUT_MS).contains(&written);
        assert_eq!(
            loaded.warnings.iter().any(|w| w.error == TIMEOUT_CLAMPED),
            clamped,
            "{bag}"
        );
    }
}

/// `timeout_ms: null` is "unset": the key leaves the bag and no limit is filed.
#[test]
fn a_null_timeout_is_dropped_without_a_limit() {
    let loaded = load(br#"{"url":"https://h.example/","timeout_ms":null}"#).unwrap();
    let converted = loaded.converted.unwrap();
    assert_eq!(
        converted.config.as_slice(),
        br#"{"url":"https://h.example/"}"#
    );
    assert!(converted.limits.is_none());
}

/// An unknown key is ignored (refusing it would break existing documents), and never silently.
#[test]
fn an_unknown_key_is_kept_and_warned_about() {
    let loaded = load(br#"{"url":"https://h.example/","retries":3}"#).unwrap();
    assert!(loaded.converted.is_none());
    assert_eq!(loaded.warnings.len(), 1);
    assert!(loaded.warnings[0].text.contains("retries"));
}

#[test]
fn bad_settings_are_refused_in_words_that_start_with_the_alias() {
    for text in [
        "",
        "  ",
        "null",
        "[]",
        "1",
        "{}",
        r#"{"url":3}"#,
        r#"{"url":""}"#,
        r#"{"url":"  "}"#,
        r#"{"url":"https://h.example/","timeout_ms":-1}"#,
        r#"{"url":"https://h.example/","timeout_ms":"5"}"#,
        r#"{"url":"https://h.example/","timeout_ms":1.5}"#,
        r#"{"url":"ftp://h.example/"}"#,
        r#"{"url":"not a url"}"#,
        r#"{"url":"https://tok/en@hooks.example/x"}"#,
    ] {
        let why = refused(text);
        assert!(why.starts_with("webrequest: "), "{text}: {why}");
    }
}

/// A refusal echoes nothing of the url but its scheme: the url can carry a credential.
#[test]
fn a_refusal_never_echoes_the_url() {
    const NOT_HTTP: &str =
        "webrequest: settings.url must be an http:// or https:// URL (got '***')";
    const AMBIGUOUS: &str = "webrequest: settings.url is ambiguous: an '@' follows the host, so a credential may be read as a host (got 'https://***'); write an '@' meant for the path as %40";
    // A schemeless `admin:hunter2@h.example` parses with scheme `admin`, the credential's user name: masked too.
    const AMBIGUOUS_MASKED: &str = "webrequest: settings.url is ambiguous: an '@' follows the host, so a credential may be read as a host (got '***'); write an '@' meant for the path as %40";
    for (raw, words, secrets) in [
        (
            "ftp://user:hunter2@h.example/",
            NOT_HTTP,
            &["user", "hunter2", "h.example"][..],
        ),
        (
            "https://tok/en@hooks.example/x",
            AMBIGUOUS,
            &["tok", "en@", "hooks.example"][..],
        ),
        (
            "admin:hunter2@h.example",
            AMBIGUOUS_MASKED,
            &["admin", "hunter2", "h.example"][..],
        ),
    ] {
        let why = target(raw).expect_err("refused");
        assert_eq!(why, words, "{raw}");
        for secret in secrets {
            assert!(!why.contains(secret), "{raw}: {secret}: {why}");
        }
    }
}

/// The userinfo becomes a Basic credential and leaves the url; the fragment never goes on the wire.
#[test]
fn userinfo_becomes_a_basic_header_and_leaves_the_url() {
    let t = target("https://user:p%40ss@h.example/hook?x=1#frag").unwrap();
    assert_eq!(t.url.as_slice(), b"https://h.example/hook?x=1");
    // base64("user:p@ss")
    assert_eq!(t.authorization.as_deref(), Some(&b"Basic dXNlcjpwQHNz"[..]));
    // A username alone is a credential too (RFC 7617: empty password).
    let t = target("https://user@h.example/").unwrap();
    assert_eq!(t.authorization.as_deref(), Some(&b"Basic dXNlcjo="[..]));
    assert!(target("https://user%3Aname:pw@h.example/").is_err());
    assert!(target("https://%ff:pw@h.example/").is_err());
}

#[test]
fn the_debug_form_of_a_target_shows_nothing() {
    let t = target("https://user:hunter2@h.example/").unwrap();
    assert_eq!(format!("{t:?}"), "Target { .. }");
}

/// The URL and its Basic value stay in the SDK's guarded owner, including long UTF-8 credentials.
#[test]
fn target_bytes_have_shared_sdk_custody() {
    fn guarded(_: &busbar_plugin_sdk::secure::SecureVec) {}
    let target = target("https://user:p%40ss@h.example/hook?x=1#frag").unwrap();
    guarded(&target.url);
    guarded(target.authorization.as_ref().unwrap());

    let password = "é:".repeat(512);
    let raw = format!("https://user:{password}@h.example/hook#discard");
    let target = crate::settings::target(&raw).unwrap();
    let header = target.authorization.unwrap();
    let expected = format!("user:{password}");
    use base64::Engine as _;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(&header[6..])
        .unwrap();
    assert_eq!(decoded, expected.as_bytes());
    assert_eq!(target.url.as_ref(), b"https://h.example/hook");
}

/// A bag that is not JSON is refused in the parser's words only: never its position and input fragment,
/// which would echo the url and any credential it carries.
#[test]
fn a_malformed_bag_is_refused_without_echoing_it() {
    for bag in [
        r#"{"url":"https://u:S3CR@h.example/"x"#,
        r#"{"url":"https://u:S3CR@h.example/",}"#,
    ] {
        let why = refused(bag);
        assert!(
            why.starts_with("webrequest: invalid plugin config: "),
            "{why}"
        );
        assert!(!why.contains("S3CR"), "the refusal echoes the bag: {why}");
        assert!(!why.contains('\n'), "the refusal is one line: {why}");
        assert!(!why.contains(" at line "), "{why}");
    }
}

/// What `open` keeps of an older bag shows nothing: the bag carries the url, and the url a credential.
#[test]
fn the_debug_form_of_a_converted_bag_shows_no_credential() {
    let loaded = load(br#"{"url":"https://user:hunter2@h.example/","timeout_ms":250}"#).unwrap();
    assert!(!format!("{:?}", loaded.converted).contains("hunter2"));
}

/// PLUGIN-URL-CREDENTIAL (pm/triage/PLUGIN-URL-CREDENTIAL.md) characterisation, GREEN at the pinned revision: the
/// refusals `target` (`settings.rs`) gives today, word for word, through `load` (what `check` and `open`
/// both call). This is the fail-closed reading export-webhook, export-otlp and secret-vault are asked to adopt;
/// none of these words carries the credential, the host or the path.
#[test]
fn url_credential_refusals_are_pinned_word_for_word() {
    const COLON: &str = "webrequest: settings.url userinfo names a user containing an encoded ':', which Basic authorization cannot carry (RFC 7617); the password goes after the first ':'";
    const NOT_UTF8: &str = "webrequest: settings.url userinfo must decode to valid UTF-8; credentials cannot be omitted or shortened";
    const AMBIGUOUS: &str = "webrequest: settings.url is ambiguous: an '@' follows the host, so a credential may be read as a host (got 'https://***'); write an '@' meant for the path as %40";
    // A url that does not parse (`canary:pa` reads as a host and a port) and holds an '@' is refused the same way.
    const AMBIGUOUS_UNPARSED: &str = "webrequest: settings.url is ambiguous: an '@' follows the host, so a credential may be read as a host (got 'https:***'); write an '@' meant for the path as %40";
    for (url, words) in [
        ("https://canary%3Auser:canarypw@canary.example/x", COLON),
        ("https://canary%3auser:canarypw@canary.example/x", COLON),
        ("https://canary%FFuser:canarypw@canary.example/x", NOT_UTF8),
        ("https://canaryuser:canarypw%FF@canary.example/x", NOT_UTF8),
        ("https://canary/en@canary.example/x", AMBIGUOUS),
        ("https://canary:pa/ss@canary.example/x", AMBIGUOUS_UNPARSED),
        ("https://canary.example/x?k=canary@b", AMBIGUOUS),
    ] {
        let why = refused(&format!(r#"{{"url":"{url}"}}"#));
        assert_eq!(why, words, "{url}");
        assert!(!why.contains("canary"), "{url}: {why}");
    }
    // A credential Basic can carry as written is accepted and becomes the header, byte for byte.
    let t =
        target("https://user:p%3Ass@h.example/").expect("a ':' in the password is the password's");
    // base64("user:p:ss")
    assert_eq!(t.authorization.as_deref(), Some(&b"Basic dXNlcjpwOnNz"[..]));
}

/// The parser drops a raw tab, CR or LF wherever it stands, and for http(s) skips any run of `/` and `\` after the
/// scheme: a control character in the userinfo is refused however the slashes are written, and one dropped with
/// the slashes or written outside the authority is not a credential's.
#[test]
fn a_raw_control_in_the_userinfo_is_refused_however_the_slashes_are_written() {
    const CONTROL: &str = "webrequest: settings.url userinfo holds a control character, which Basic authorization cannot carry (RFC 7617)";
    for url in [
        "https://user:pa\tss@h.example/x",
        "https:///user:pa\tss@h.example/x",
        "https:/user:pa\tss@h.example/x",
        "https:user:pa\tss@h.example/x",
        "https:\\\\user:pa\nss@h.example/x",
        "https://\tuser:pass@h.example/x",
        "http:////user:pa\rss@127.0.0.1/x",
    ] {
        assert_eq!(target(url).err().as_deref(), Some(CONTROL), "{url:?}");
    }
    // base64("user:pass")
    for url in [
        "https:///user:pass@h.example/x",
        "https:/\t/user:pass@h.example/x",
    ] {
        let t = target(url).unwrap_or_else(|e| panic!("{url:?}: {e}"));
        assert_eq!(
            t.authorization.as_deref(),
            Some(&b"Basic dXNlcjpwYXNz"[..]),
            "{url:?}"
        );
    }
    assert!(target("https:///h.example/a\tb").is_ok());
}

/// The canonical bag lists the kept members in key order, whatever order the operator wrote them in.
#[test]
fn the_canonical_bag_lists_its_members_in_key_order() {
    let loaded =
        load(br#"{"zeta":1,"url":"https://h.example/","timeout_ms":5,"alpha":[2]}"#).unwrap();
    let converted = loaded.converted.expect("an older bag is converted");
    assert_eq!(
        converted.config.as_slice(),
        br#"{"alpha":[2],"url":"https://h.example/","zeta":1}"#
    );
}

/// A key stated twice is refused, in any member.
#[test]
fn a_repeated_key_is_refused() {
    for bag in [
        r#"{"url":"https://h.example/","url":"https://h2.example/"}"#,
        r#"{"url":"https://h.example/","timeout_ms":1,"timeout_ms":2}"#,
        r#"{"url":"https://h.example/","extra":{"a":1,"a":2}}"#,
    ] {
        // Named as a repeated key, never as one of the known settings being malformed.
        assert_eq!(refused(bag), repeated_refused(), "{bag}");
    }
}

/// PLUGIN-URL-CREDENTIAL: a credential written in `settings.url` is sent exactly as configured or the settings
/// are refused, and a refusal carries nothing of the credential.
#[test]
fn url_credential_refusals_name_no_part_of_the_credential() {
    for url in [
        "https://canary%3Auser:canarypw@canary.example/x",
        "https://canary%FFuser:canarypw@canary.example/x",
        "https://canaryuser:canarypw%FF@canary.example/x",
        "https://canary/en@canary.example/x",
        "https://canary%0Auser:canarypw@canary.example/x",
        "https://canaryuser:canary%7Fpw@canary.example/x",
    ] {
        let Err(why) = target(url) else {
            panic!("{url} was accepted");
        };
        assert!(why.starts_with("webrequest: settings.url "), "{url}: {why}");
        assert!(!why.contains("canary"), "{url}: {why}");
        let bag = format!(r#"{{"url":"{url}"}}"#);
        assert!(!refused(&bag).contains("canary"), "{url}");
    }
}

/// The bag is read in one pass: the url lands in guarded text (an escaped url included), and the document's own
/// refusals (a repeated key at any depth, trailing bytes, nesting past the bound) come from that same pass.
#[test]
fn the_bag_is_read_once_and_the_url_is_held_guarded() {
    fn guarded(_: &busbar_plugin_sdk::secure::SecureString) {}
    let doc = crate::settings::read(br#"{"url":"https://u:p@h.example/x","zeta":1}"#).unwrap();
    let url = doc.url().expect("the url is present");
    guarded(url);
    assert_eq!(url.as_str(), "https://u:p@h.example/x");
    for bag in [
        r#"{"url":"https://h.example/","extra":{"a":1,"a":2}}"#,
        r#"{"url":"https://h.example/"} x"#,
    ] {
        assert!(crate::settings::read(bag.as_bytes()).is_err(), "{bag}");
    }
    let deep = format!(
        r#"{{"url":"https://h.example/","x":{}1{}}}"#,
        "[".repeat(300),
        "]".repeat(300)
    );
    assert!(crate::settings::read(deep.as_bytes()).is_err());
}

/// The userinfo is cut out of the text before any URL parser sees it: `bare` is the url without it, and
/// `userinfo` is where it stood in the text as written (a range, never a copy).
#[test]
fn the_userinfo_splitter_handles_every_form_of_the_authority() {
    use crate::settings::split_userinfo;
    // (as written, the url without userinfo, the userinfo as written or None)
    let cases: [(&str, &str, Option<&str>); 12] = [
        (
            "https://u:p@h.example/x",
            "https://h.example/x",
            Some("u:p"),
        ),
        (
            "https://us%40er:p%3Ass@h.example/",
            "https://h.example/",
            Some("us%40er:p%3Ass"),
        ),
        (
            "https://u:p@ss@h.example/x",
            "https://h.example/x",
            Some("u:p@ss"),
        ),
        (
            "https://u:p@h.example/a@b?c=d@e#f@g",
            "https://h.example/a@b?c=d@e#f@g",
            Some("u:p"),
        ),
        (
            "https://u:p@[::1]:8080/x",
            "https://[::1]:8080/x",
            Some("u:p"),
        ),
        ("https://[::1]:8080/x", "https://[::1]:8080/x", None),
        ("https://h.example/x", "https://h.example/x", None),
        ("https://h.example/?a=b@c", "https://h.example/?a=b@c", None),
        ("https://@h.example/", "https://h.example/", Some("")),
        ("https://:@h.example/", "https://h.example/", Some(":")),
        (
            "https:\\\\u:p@h.example\\x",
            "https:\\\\h.example\\x",
            Some("u:p"),
        ),
        ("HTTPS://u@h.example", "HTTPS://h.example", Some("u")),
    ];
    for (raw, bare, userinfo) in cases {
        let split = split_userinfo(raw).unwrap_or_else(|e| panic!("{raw:?}: {e}"));
        assert_eq!(split.bare.as_slice(), bare.as_bytes(), "{raw:?}");
        assert_eq!(split.userinfo.map(|range| &raw[range]), userinfo, "{raw:?}");
    }
}

#[test]
fn userinfo_without_host_is_refused() {
    use crate::settings::{parsed, split_userinfo};
    for raw in [
        "https://user:pass@/attacker.example/hook",
        "https://user:pass@\t/attacker.example/hook",
        "https://user:pass@\\attacker.example/hook",
        "https://user:pass@",
    ] {
        assert!(
            split_userinfo(raw).is_err(),
            "split_userinfo must refuse hostless userinfo: {raw:?}"
        );
        assert!(
            parsed(raw).is_err(),
            "parsed must refuse hostless userinfo: {raw:?}"
        );
    }
}

/// The text handed to `url::Url` carries no userinfo, so the parser keeps no copy of a credential.
#[test]
fn the_url_the_parser_sees_carries_no_userinfo() {
    use crate::settings::parsed;
    for (raw, pass) in [
        ("https://user:hunter2@h.example/hook", "hunter2"),
        ("https://user:hun%40ter2@h.example/hook", "hun%40ter2"),
        ("https://user:hun@ter2@h.example/hook", "hun@ter2"),
        ("https://user:hunter2@[::1]:8443/hook", "hunter2"),
    ] {
        let p = parsed(raw).unwrap_or_else(|e| panic!("{raw:?}: {e}"));
        assert_eq!(p.url.username(), "", "{raw:?}");
        assert_eq!(p.url.password(), None, "{raw:?}");
        assert!(!p.url.as_str().contains(pass), "{raw:?}");
        assert!(!p.url.as_str().contains("user"), "{raw:?}");
        assert_eq!(
            p.userinfo.map(|range| &raw[range]),
            Some(&raw[raw.find("user").unwrap()..raw.rfind('@').unwrap()]),
            "{raw:?}"
        );
    }
}

/// The credential reaches the header from the text as written: an '@' in the password and an IPv6 host.
#[test]
fn an_at_in_the_password_and_an_ipv6_host_keep_their_meaning() {
    let t = target("https://u:p@ss@h.example/x").unwrap();
    assert_eq!(t.url.as_slice(), b"https://h.example/x");
    // base64("u:p@ss")
    assert_eq!(t.authorization.as_deref(), Some(&b"Basic dTpwQHNz"[..]));
    let t = target("https://u:p@[::1]:8080/x").unwrap();
    assert_eq!(t.url.as_slice(), b"https://[::1]:8080/x");
    // base64("u:p")
    assert_eq!(t.authorization.as_deref(), Some(&b"Basic dTpw"[..]));
    let t = target("https://[::1]:8080/x").unwrap();
    assert_eq!(t.url.as_slice(), b"https://[::1]:8080/x");
    assert!(t.authorization.is_none());
}

/// Legacy `timeout_ms` migration preserves unknown settings as exact JSON without rounding
/// high-precision decimals or integers above u64, while keeping `timeout_ms` strictly typed.
#[test]
fn legacy_timeout_migration_preserves_exact_unknown_json_values() {
    let bag = br#"{"url":"https://h.example/","timeout_ms":250,"scale":0.1000000000000000000001,"extra":{"big":18446744073709551617,"huge":1e400,"neg_zero":-0,"precise":12345678901.1234567},"token":{"$sonic_rs::private::JsonNumber":"abc"}}"#;
    let loaded = load(bag).expect("exact unknown values migrate cleanly");
    let converted = loaded.converted.expect("timeout_ms triggers migration");
    assert_eq!(
        converted.config.as_slice(),
        br#"{"extra":{"big":18446744073709551617,"huge":1e400,"neg_zero":-0,"precise":12345678901.1234567},"scale":0.1000000000000000000001,"token":{"$sonic_rs::private::JsonNumber":"abc"},"url":"https://h.example/"}"#
    );
    assert_eq!(converted.limits.as_deref(), Some(r#"{"timeout_ms":250}"#));

    let null_bag =
        br#"{"url":"https://h.example/","timeout_ms":null,"precise":0.1000000000000000000001}"#;
    let loaded = load(null_bag).expect("null timeout_ms migration preserves exact decimals");
    let converted = loaded
        .converted
        .expect("null timeout_ms triggers migration");
    assert_eq!(
        converted.config.as_slice(),
        br#"{"precise":0.1000000000000000000001,"url":"https://h.example/"}"#
    );
    assert!(converted.limits.is_none());

    for bad_timeout in [
        r#"{"url":"https://h.example/","timeout_ms":1.0}"#,
        r#"{"url":"https://h.example/","timeout_ms":-0}"#,
        r#"{"url":"https://h.example/","timeout_ms":18446744073709551616}"#,
        r#"{"url":"https://h.example/","timeout_ms":1e400}"#,
    ] {
        let why = refused(bad_timeout);
        assert!(why.starts_with("webrequest: "), "{bad_timeout}: {why}");
    }
}
