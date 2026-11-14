use super::*;
use busbar_contract::net::{is_link_local_v6, Ipv4Addr};

fn url(s: &str) -> url::Url {
    url::Url::parse(s).unwrap()
}

#[test]
fn alternate_encoding_flags_obfuscated_forms() {
    assert!(is_alternate_ipv4_encoding("2130706433"));
    assert!(is_alternate_ipv4_encoding("0x7f000001"));
    assert!(is_alternate_ipv4_encoding("017700000001"));
    assert!(is_alternate_ipv4_encoding("127.1"));
    assert!(!is_alternate_ipv4_encoding("127.0.0.1"));
    assert!(!is_alternate_ipv4_encoding("example.com"));
    assert!(is_alternate_loopback_v4("2130706433"));
    assert!(is_alternate_loopback_v4("127.1"));
    // The full 127.0.0.0/8 range is loopback (RFC 1122), not just 127.0.0.1.
    assert!(is_alternate_loopback_v4("2130706434"));
    assert!(is_alternate_loopback_v4("0x7f000001"));
    assert!(is_alternate_loopback_v4("017700000001"));
    assert!(is_alternate_loopback_v4("0x7f000002"));
    // Outside the 127/8 range: still blocked as non-loopback alternate encodings.
    assert!(!is_alternate_loopback_v4("2852039166")); // 169.254.169.254
    assert!(!is_alternate_loopback_v4("0xa9fea9fe")); // 169.254.169.254
}

#[test]
fn host_is_blocked_blocks_internal_targets() {
    assert!(host_is_blocked(&url("http://169.254.169.254/latest")));
    assert!(host_is_blocked(&url("https://metadata.google.internal/x")));
    assert!(host_is_blocked(&url("https://100.100.100.200/meta")));
    assert!(host_is_blocked(&url("https://168.63.129.16/x")));
    assert!(host_is_blocked(&url("https://192.0.0.192/x")));

    assert!(host_is_blocked(&url("https://10.0.0.1/x")));
    assert!(host_is_blocked(&url("https://192.168.1.1/x")));
    assert!(host_is_blocked(&url("https://100.64.0.1/x")));
    assert!(host_is_blocked(&url("https://[fc00::1]/x")));
    assert!(host_is_blocked(&url("https://[fe80::1]/x")));

    assert!(!host_is_blocked(&url("http://127.0.0.1:8080/x")));
    assert!(!host_is_blocked(&url("http://localhost:8080/x")));
    assert!(!host_is_blocked(&url("https://[::1]:8080/x")));
    assert!(!host_is_blocked(&url("https://api.example.com/x")));
}

/// The classic SSRF bypass forms, driven through `host_is_blocked` itself rather than through the
/// helper predicates. Each class below is named as blocked by the module doc and by the README, and
/// each had NO test at the guard's entry point, which is the only place an operator's URL actually
/// flows through. Deleting any one of these branches left the whole suite green.
#[test]
fn host_is_blocked_covers_the_classic_bypass_forms() {
    assert!(host_is_blocked(&url(
        "http://[::ffff:169.254.169.254]/latest"
    )));
    assert!(host_is_blocked(&url("https://[::ffff:10.0.0.1]/x")));
    assert!(host_is_blocked(&url("https://[::10.0.0.1]/x")));
    assert!(host_is_blocked(&url("http://[::169.254.169.254]/latest")));
    assert!(host_is_blocked(&url("https://[::ffff:192.168.1.1]/x")));
    assert!(host_is_blocked(&url("https://[::ffff:100.100.100.200]/x")));

    assert!(!host_is_blocked(&url("http://[::ffff:127.0.0.1]:8080/x")));
    assert!(!host_is_blocked(&url("http://[::127.0.0.1]:8080/x")));

    assert!(host_is_blocked(&url("http://2852039166/latest")));
    assert!(host_is_blocked(&url("http://0xa9fea9fe/latest")));
    assert!(host_is_blocked(&url("http://0251.0376.0251.0376/x")));
    assert!(host_is_blocked(&url("http://10.1/x")));

    assert!(!host_is_blocked(&url("http://2130706433:8080/x")));
    assert!(!host_is_blocked(&url("http://127.1:8080/x")));

    assert!(host_is_blocked(&url("https://metadata.internal/x")));
    assert!(host_is_blocked(&url("https://metadata.google.internal/x")));

    assert!(host_is_blocked(&url("https://METADATA.GOOGLE.INTERNAL/x")));
    assert!(host_is_blocked(&url("https://metadata.google.internal./x")));
    assert!(host_is_blocked(&url("https://metadata.internal./x")));

    assert!(host_is_blocked(&url("http://0.0.0.0:8080/x")));
    assert!(host_is_blocked(&url("http://[::]:8080/x")));
    assert!(host_is_blocked(&url("http://255.255.255.255/x")));

    assert!(host_is_blocked(&url("https://172.16.0.1/x")));
    assert!(host_is_blocked(&url("https://172.31.255.254/x")));

    assert!(!host_is_blocked(&url("https://172.15.0.1/x")));
    assert!(!host_is_blocked(&url("https://172.32.0.1/x")));

    assert!(host_is_blocked(&url("file:///etc/passwd")));
}

/// IPv6 forms that CARRY an internal IPv4 target but that `Ipv6Addr::to_ipv4` does not unwrap.
#[test]
fn ipv6_embeddings_of_internal_ipv4_targets_are_blocked() {
    assert_eq!(
        embedded_ipv4(&"64:ff9b::a9fe:a9fe".parse().unwrap()),
        Some(Ipv4Addr::new(169, 254, 169, 254))
    );
    assert!(host_is_blocked(&url("https://[64:ff9b::a9fe:a9fe]/latest")));
    assert!(host_is_blocked(&url("https://[64:ff9b::a00:1]/x")));

    assert_eq!(
        embedded_ipv4(&"64:ff9b:1::a9fe:a9fe".parse().unwrap()),
        Some(Ipv4Addr::new(169, 254, 169, 254))
    );
    assert!(host_is_blocked(&url("https://[64:ff9b:1::a9fe:a9fe]/x")));
    assert!(host_is_blocked(&url("https://[64:ff9b:1::a00:1]/x")));

    assert_eq!(
        embedded_ipv4(&"2002:a00:1::".parse().unwrap()),
        Some(Ipv4Addr::new(10, 0, 0, 1))
    );
    assert!(host_is_blocked(&url("https://[2002:a00:1::]/x")));
    assert!(host_is_blocked(&url("https://[2002:a9fe:a9fe::]/x")));

    assert!(is_site_local_v6(&"fec0::1".parse().unwrap()));
    assert!(host_is_blocked(&url("https://[fec0::1]/x")));

    assert!(!host_is_blocked(&url("https://[2606:4700:4700::1111]/x")));
    assert_eq!(
        embedded_ipv4(&"2606:4700:4700::1111".parse().unwrap()),
        None
    );
    // ...and a NAT64/6to4/Teredo form carrying LOOPBACK is NOT the loopback sidecar (it routes to a
    // relay or gateway), so it is blocked, the same answer `host_is_loopback` gives it.
    for addr in [
        "64:ff9b::7f00:1",
        "2002:7f00:1::",
        "2001:0:0:0:0:0:80ff:fffe",
    ] {
        assert!(
            !host_is_loopback(&url(&format!("https://[{addr}]/x"))),
            "{addr}"
        );
        assert!(
            host_is_blocked(&url(&format!("http://[{addr}]:8080/x"))),
            "{addr}"
        );
    }
    // The real loopback spellings keep the carve-out.
    assert!(!host_is_blocked(&url("http://[::1]:8080/x")));
    assert!(!host_is_blocked(&url("http://[::ffff:127.0.0.1]:8080/x")));
}

/// `fe80::/10` is a /10, not a /16. The only previous fixture was `fe80::1`, whose first segment is
/// exactly `0xfe80`, so widening the mask to `0xffff` (a /16) kept it green while genuine
/// link-local addresses in the rest of the range stopped being blocked.
#[test]
fn link_local_v6_is_a_slash_10_not_a_slash_16() {
    for addr in ["fe80::1", "fe9f::1", "febf::1", "feb0::dead"] {
        assert!(
            is_link_local_v6(&addr.parse().unwrap()),
            "{addr} is inside fe80::/10 and must be link-local"
        );
        assert!(host_is_blocked(&url(&format!("https://[{addr}]/x"))));
    }

    assert!(!is_link_local_v6(&"fe7f::1".parse().unwrap()));
    assert!(!is_link_local_v6(&"fec0::1".parse().unwrap()));
}

#[test]
fn validate_rejects_scheme_and_plaintext_remote() {
    assert!(validate_target_url("ftp://example.com/x").is_err());

    assert!(validate_target_url("http://api.example.com/x").is_err());

    assert!(validate_target_url("http://127.0.0.1:9000/route").is_ok());
    assert!(validate_target_url("http://localhost:9000/route").is_ok());

    assert!(validate_target_url("https://api.example.com/route").is_ok());

    assert!(validate_target_url("https://10.0.0.1/route").is_err());
}

#[test]
fn plaintext_loopback_carve_out_covers_dot_localhost_and_mapped_v6() {
    assert!(validate_target_url("http://sidecar.localhost:8080/h").is_ok());
    assert!(validate_target_url("http://SIDECAR.LOCALHOST/h").is_ok());

    assert!(validate_target_url("http://[::ffff:127.0.0.1]:9000/h").is_ok());

    assert!(validate_target_url("http://evil.localhost.example/h").is_err());
    assert!(validate_target_url("http://localhost.example.com/h").is_err());
    assert!(validate_target_url("http://notlocalhost/h").is_err());
}

#[test]
fn errors_mask_embedded_userinfo() {
    let err = validate_target_url("https://svc:hunter2@10.0.0.1/route").unwrap_err();
    assert!(
        !err.contains("hunter2"),
        "SSRF error leaked userinfo: {err}"
    );
    assert_eq!(
        mask_userinfo(&url("https://svc:hunter2@host/p?q=1")),
        "https://***@host/p?q=1"
    );
    assert_eq!(mask_userinfo(&url("https://host/p")), "https://host/p");
}

/// The reportable URL used in diagnostics redacts query tokens and fragments as well as userinfo.
/// This helper is distinct from the raw configured spelling returned for settings drift checks.
#[test]
fn the_reportable_url_redacts_a_query_string_and_the_fragment() {
    assert_eq!(
        reportable_url(&url("https://hooks.example.com/route?token=eyJhbGciOi")),
        "https://hooks.example.com/route?<redacted>"
    );
    assert_eq!(
        reportable_url(&url(
            "https://svc:hunter2@hooks.example.com/route?token=abc"
        )),
        "https://***@hooks.example.com/route?<redacted>"
    );

    assert_eq!(
        reportable_url(&url("https://hooks.example.com/route")),
        "https://hooks.example.com/route"
    );

    assert_eq!(
        reportable_url(&url("https://hooks.example.com/route#frag")),
        "https://hooks.example.com/route"
    );
}

/// Regression for the TAB-in-scheme-separator masking bypass: WHATWG URL parsing (which
/// `url::Url::parse` uses, same as the real HTTP client) strips embedded TAB/CR/LF before the
/// scheme separator, so `"https:\t//svc:hunter2@10.0.0.1/route"` parses and resolves completely
/// normally to host `10.0.0.1` with userinfo `svc:hunter2` — even though the literal substring
/// `"://"` never appears in the raw string. A masking function keyed on `raw.find("://")` would
/// silently no-op here and leak `hunter2` verbatim into the SSRF-rejection error. Assert BOTH that the
/// credential never reaches the error string AND that the URL was actually recognized as targeting the
/// blocked host (i.e. this is exercising the real SSRF-rejection path, not an early scheme-parse bail).
#[test]
fn mask_userinfo_survives_tab_in_scheme_separator() {
    let raw = "https:\t//svc:hunter2@10.0.0.1/route";

    let parsed = url::Url::parse(raw).expect("WHATWG parsing accepts the embedded tab");
    assert_eq!(parsed.host_str(), Some("10.0.0.1"));

    let err = validate_target_url(raw).expect_err("10.0.0.1 must be SSRF-rejected");
    assert!(
        !err.contains("hunter2"),
        "mask_userinfo must mask a TAB-obfuscated scheme separator too, got: {err}"
    );
    assert_eq!(mask_userinfo(&parsed), "https://***@10.0.0.1/route");
}

/// The one internal-address predicate and the literal-text guard agree about every spelling of one
/// address (WREQ-16): dropping any arm from the shared predicate fails here.
#[test]
fn the_shared_predicate_agrees_with_the_literal_text_guard() {
    let cases: [(&str, bool); 20] = [
        ("127.0.0.1", false),
        ("::1", false),
        ("10.0.0.1", true),
        ("172.16.0.1", true),
        ("192.168.1.1", true),
        ("169.254.169.254", true),
        ("100.64.0.1", true),
        ("fd00::1", true),
        ("fe80::1", true),
        ("93.184.216.34", false),
        ("::ffff:169.254.169.254", true),
        ("::ffff:127.0.0.1", false),
        ("64:ff9b::a9fe:a9fe", true),
        ("64:ff9b:1:abcd::a9fe:a9fe", true),
        ("2002:a9fe:a9fe::", true),
        ("fec0::1", true),
        ("::", true),
        ("0.0.0.0", true),
        ("255.255.255.255", true),
        ("2606:4700:4700::1111", false),
    ];
    for (raw, want_internal) in cases {
        let ip: std::net::IpAddr = raw.parse().unwrap();
        assert_eq!(
            ip_is_internal(&ip),
            want_internal,
            "address verdict for {raw}"
        );

        let url = url::Url::parse(&if ip.is_ipv6() {
            format!("https://[{raw}]/x")
        } else {
            format!("https://{raw}/x")
        })
        .unwrap();
        assert_eq!(
            host_is_blocked(&url),
            want_internal,
            "literal-text verdict for {raw} must match the address one"
        );
    }
}

/// Refusals redact HTTP URL paths and mask unsupported schemes in full.
#[test]
fn refusal_texts_never_show_the_url_path() {
    for (raw, masked) in [
        ("ftp://hooks.example.com/v1/KEY123?t=SECRET", "got '***'"),
        ("https://10.0.0.1/v1/KEY123?t=SECRET", "/***?<redacted>"),
        (
            "http://hooks.example.com/v1/KEY123?t=SECRET",
            "/***?<redacted>",
        ),
    ] {
        let err = validate_target_url(raw).unwrap_err();
        assert!(!err.contains("/v1/"), "{raw}: {err}");
        assert!(!err.contains("KEY123"), "{raw}: {err}");
        assert!(!err.contains("SECRET"), "{raw}: {err}");
        assert!(err.contains(masked), "{raw}: {err}");
    }
    let err = validate_target_url("https://svc:pw@10.0.0.1:8443/v1/KEY123?t=SECRET").unwrap_err();
    for secret in ["svc", "pw", "/v1/", "KEY123", "SECRET"] {
        assert!(!err.contains(secret), "{err}");
    }
    assert!(
        err.contains("got 'https://***@10.0.0.1:8443/***?<redacted>'"),
        "{err}"
    );
}

#[test]
fn the_literal_host_check_refuses_every_contract_internal_ipv4() {
    for host in [
        "198.18.0.1",
        "198.19.255.255",
        "0.1.2.3",
        "0.255.255.255",
        "192.0.0.5",
        "192.0.2.1",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "239.255.255.255",
        "[::ffff:198.18.0.1]",
    ] {
        let raw = format!("https://{host}/x");
        let err = validate_target_url(&raw).expect_err(&raw);
        assert!(err.contains("SSRF guard"), "{raw}: {err}");
    }
    for host in ["127.0.0.1", "198.20.0.1", "1.2.3.4", "193.0.0.1"] {
        assert!(
            validate_target_url(&format!("https://{host}/x")).is_ok(),
            "{host}"
        );
    }
}

#[test]
fn the_literal_host_check_refuses_every_contract_internal_ipv6() {
    for host in ["ff02::1", "ff00::1", "fc00::1", "fe80::1", "::", "fec0::1"] {
        let raw = format!("https://[{host}]/x");
        let err = validate_target_url(&raw).expect_err(&raw);
        assert!(err.contains("SSRF guard"), "{raw}: {err}");
    }
    for host in ["::1", "::ffff:127.0.0.1", "2606:4700:4700::1111"] {
        assert!(
            validate_target_url(&format!("https://[{host}]/x")).is_ok(),
            "{host}"
        );
    }
    assert!(validate_target_url("http://[::1]:9000/x").is_ok());
}

/// The secrets a failure is scrubbed of include the `Authorization` value the userinfo becomes and
/// its base64 token: a far end that echoes the request's header back leaks neither.
#[test]
fn secret_parts_include_the_authorization_value_and_its_token() {
    let parts = secret_parts(&url("https://svc:hunter2@hooks.example/route"));

    assert!(parts.iter().any(|p| p == "c3ZjOmh1bnRlcjI="), "{parts:?}");
    assert!(
        parts.iter().any(|p| p == "Basic c3ZjOmh1bnRlcjI="),
        "{parts:?}"
    );
    let scrubbed = scrub("echo: authorization: Basic c3ZjOmh1bnRlcjI=", &parts);
    assert!(!scrubbed.contains("c3ZjOmh1bnRlcjI="), "{scrubbed}");
}

/// A far end or host that echoes the DECODED form of a percent-encoded credential (`pa ss` for
/// `pa%20ss`) leaks it unless the scrub list carries the decoded parts too.
#[test]
fn secret_parts_include_the_percent_decoded_credential() {
    let parts = secret_parts(&url(
        "https://svc:pa%20ss@hooks.example/k%2FEY?token=t%3Dok",
    ));
    let scrubbed = scrub("echo: password pa ss, path /k/EY, query token=t=ok", &parts);
    for decoded in ["pa ss", "/k/EY", "token=t=ok"] {
        assert!(
            !scrubbed.contains(decoded),
            "{decoded} survived: {scrubbed}"
        );
    }
}

/// D1: a url with an `@` after its host is ambiguous (`tok/en` would be dialled as the host) and is
/// refused in this plugin's words, without its credential; one that does not parse is read by hand.
#[test]
fn a_url_with_an_at_after_the_host_is_refused_without_its_credential() {
    for raw in [
        "https://tok/en@hooks.example/x",
        "https://u:123/x@hooks.example/x",
        "https://svc:pa/ss@hooks.example/x",
        "https://hooks.example/a@b",
        "https://hooks.example/x?to@ken",
    ] {
        let err = validate_target_url(raw).unwrap_err();
        assert!(
            err.starts_with("webrequest: settings.url ") && err.contains("ambiguous"),
            "{raw}: {err}"
        );
        for secret in ["tok", "en@", "pa/ss", "to@ken", "123"] {
            assert!(!err.contains(secret), "{raw} echoed {secret}: {err}");
        }
        let nack = refuse_target_url(raw).unwrap_err();
        assert!(
            nack.starts_with("settings.url ") && nack.contains("ambiguous"),
            "{nack}"
        );
    }

    let err =
        validate_target_url("https://u:p/w@hooks.example/k/KEYCANARY?token=QCANARY").unwrap_err();
    for canary in ["KEYCANARY", "QCANARY", "p/w", "hooks.example"] {
        assert!(!err.contains(canary), "{canary} echoed: {err}");
    }

    assert!(validate_target_url("https://hooks.example/a%40b").is_ok());
    assert!(validate_target_url("https://svc:hunter2@hooks.example/x").is_ok());
}

#[test]
fn separately_echoed_query_values_and_path_segments_are_scrubbed() {
    let target = url(
        "https://hooks.example/v1/PATHCANARY?token=QUERYCANARY&raw=ENC%2BCANARY&form=FORM+CANARY",
    );
    let parts = secret_parts(&target);
    let echo = "denied PATHCANARY QUERYCANARY ENC%2BCANARY ENC+CANARY FORM+CANARY FORM CANARY";
    assert_eq!(scrub(echo, &parts), "denied *** *** *** *** *** ***");
    assert_eq!(
        scrub("unrelated remote phrase", &parts),
        "unrelated remote phrase"
    );
}

/// `fec0::/10` is the whole `fec0`..`feff` range: a guard narrowed to `fec0::/16` would let
/// `fed0::`, `fef0::` and `feff::` through. Its neighbours, link-local `febf::` and multicast
/// `ff00::`, are not site-local.
#[test]
fn site_local_v6_is_a_slash_10_not_a_slash_16() {
    for addr in ["fec0::1", "fed0::1", "fef0::1", "feff:ffff::1"] {
        assert!(is_site_local_v6(&addr.parse().unwrap()), "{addr}");
        assert!(
            host_is_blocked(&url(&format!("https://[{addr}]/x"))),
            "{addr}"
        );
        assert!(
            validate_target_url(&format!("https://[{addr}]/x")).is_err(),
            "{addr}"
        );
    }
    for addr in ["febf:ffff::1", "ff00::1", "fe7f::1"] {
        assert!(!is_site_local_v6(&addr.parse().unwrap()), "{addr}");
    }
}

/// A user name holding an encoded ':' cannot be sent as Basic credentials (RFC 7617: the first ':'
/// ends the user-id), so such a url is refused at load, in words that echo none of the userinfo,
/// rather than opening and forwarding every op without (or with an ambiguous) authorization.
#[test]
fn a_user_name_with_an_encoded_colon_is_refused_without_echoing_it() {
    for raw in [
        "https://us%3Aer:S3cr3t@hooks.example/x",
        "https://us%3aer@hooks.example/x",
        "http://a%3A:pw@127.0.0.1:9/x",
    ] {
        let refused = validate_target_url(raw).unwrap_err();
        assert!(refused.contains("encoded ':'"), "{raw}: {refused}");
        assert!(
            !refused.contains("S3cr3t") && !refused.contains("%3"),
            "{refused}"
        );
    }
    assert!(validate_target_url("https://user:pa%3Ass@hooks.example/x").is_ok());
}

/// Accepted targets must never lose any configured Basic credential during request construction.
#[test]
fn invalid_decoded_userinfo_is_refused_without_echoing_credentials() {
    for raw in [
        "https://user%FF:password-canary@hooks.example/x",
        "https://user:password-canary%FF@hooks.example/x",
        "https://:%FF@hooks.example/x",
        "https://user:%C0%AF@hooks.example/x",
        "https://user:%ED%A0%80@hooks.example/x",
    ] {
        let refused = validate_target_url(raw).unwrap_err();
        assert!(refused.contains("valid UTF-8"), "{refused}");
        assert!(!refused.contains("password-canary"), "{refused}");
        assert!(!refused.contains('%'), "{refused}");
    }
    for raw in [
        "https://user:password@hooks.example/x",
        "https://us%C3%A9r:p%C3%A4ss@hooks.example/x",
        "https://user:pa%3Ass@hooks.example/x",
        "https://user:@hooks.example/x",
        "https://:password@hooks.example/x",
    ] {
        assert!(validate_target_url(raw).is_ok(), "{raw}");
    }
}

/// DEPENDENCY-LADDER S31: the alternate IPv4 spellings, judged at the guard's entry points the way
/// an operator's URL reaches them. `url` canonicalises an `http(s)` host (WHATWG host parsing:
/// hex, octal, decimal and short-dotted IPv4, IPv6 brackets, one trailing root `.`), so every
/// loopback spelling is the loopback sidecar and every other one is judged as the address it is.
#[test]
fn alternate_ipv4_spellings_are_judged_as_the_address_they_name() {
    for loopback in [
        "http://0x7f000001:8080/x",
        "http://0X7F000001/x",
        "http://017700000001/x",
        "http://2130706433/x",
        "http://2130706434/x",
        "http://127.1/x",
        "http://127.0.1/x",
        "http://0177.1/x",
        "http://0x7f.1/x",
        "http://127.0.0.1./x",
        "http://127.256/x",
        "http://localhost./x",
        "http://LOCALHOST/x",
        "http://a.localhost/x",
        "http://[::1]/x",
        "http://[::ffff:7f00:1]/x",
    ] {
        let u = url(loopback);
        assert!(host_is_loopback(&u), "{loopback} is loopback");
        assert!(!host_is_blocked(&u), "{loopback} is the sidecar carve-out");
    }
    for internal in [
        "http://2852039166/x",
        "http://0xa9fea9fe/x",
        "http://0251.0376.0251.0376/x",
        "http://0xa9.0xfe.0xa9.0xfe/x",
        "http://169.254.43518/x",
        "http://10.1/x",
        "http://012.1/x",
        "http://0/x",
        "http://169.254.169.254./x",
        "http://[::ffff:a9fe:a9fe]/x",
    ] {
        let u = url(internal);
        assert!(!host_is_loopback(&u), "{internal} is not loopback");
        assert!(host_is_blocked(&u), "{internal} is internal");
    }
    for public in [
        "https://8.8.8.8/x",
        "https://0x8080808/x",
        "https://134744072/x",
    ] {
        let u = url(public);
        assert!(!host_is_loopback(&u), "{public}");
        assert!(!host_is_blocked(&u), "{public}");
    }
}

/// DEPENDENCY-LADDER S31, the one named change: a URL whose scheme is not `http(s)` keeps its host
/// as opaque text, so a host there that spells an alternate IPv4 is never read as the loopback
/// sidecar: it is blocked, and not loopback (refuse rather than guess). `validate_target_url`
/// refuses such a scheme before the guard anyway; this pins the guard on its own. Red on the
/// hand-written alternate-loopback parser, which read `2130706433` as 127.0.0.1.
#[test]
fn red_an_opaque_host_spelling_an_alternate_ipv4_is_blocked() {
    for opaque in ["foo://2130706433/x", "foo://0x7f000001/x", "foo://127.1/x"] {
        let u = url(opaque);
        assert!(host_is_blocked(&u), "{opaque}");
        assert!(!host_is_loopback(&u), "{opaque}");
    }
}
