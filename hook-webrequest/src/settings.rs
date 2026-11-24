// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The settings document, its validation, and this plugin's `migrate` module (IF §47: the plugin's migration is
//! its `open`; this module is reachable only from `open`, `check` and `settled`).
//!
//! The current shape is `{"url": "<http(s) url>"}`. The 1.x shape also carried `timeout_ms`, which is an
//! operator limit now: `open` moves it to core's `limits.timeout_ms` (CORE_CFG LIMITS, clamped to `[1, 5000]`,
//! the 1.5.5 range) and returns the bag without it as the canonical CONFIG. A bag without the key is canonical:
//! nothing is converted and nothing is written back.

use base64::Engine as _;
use busbar_plugin_abi::records::Full;
use busbar_plugin_abi::secure::SecureVec;
use percent_encoding::percent_decode;
use sonic_rs::{JsonContainerTrait as _, JsonValueTrait as _};
use url::Position;

use crate::json;
use crate::{ALIAS, TIMEOUT_CLAMPED};

/// The upper bound the 1.x `timeout_ms` was clamped to: the engine's reference hook budget.
pub(crate) const MAX_TIMEOUT_MS: u64 = 5_000;

/// The settings keys this plugin reads. Any other key is ignored (refusing it would break existing documents),
/// and never silently: `open` logs it.
const KEYS: [&str; 2] = ["url", "timeout_ms"];

/// Where a request goes: the URL as FETCHed (userinfo and fragment removed) and the Basic credential the
/// userinfo became. Both are wiped when the target drops.
pub(crate) struct Target {
    /// The URL the FETCH names, and `check` states as its endpoint.
    pub(crate) url: SecureVec,
    /// `Basic base64(user:pass)`, present for a non-empty username or a present password.
    pub(crate) authorization: Option<SecureVec>,
}

impl std::fmt::Debug for Target {
    /// Never the url or the credential: they can carry both.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Target { .. }")
    }
}

/// What `settled` writes back after `open` converted an older bag.
#[derive(Debug)]
pub(crate) struct Converted {
    /// The canonical bag: every key but `timeout_ms`, in the operator's order. It carries the url, so it is
    /// guarded as the target is: wiped when it drops, and its debug form shows a length only.
    pub(crate) config: SecureVec,
    /// The core `limits` fragment the key became (`{"timeout_ms": n}`), `None` for a `null` timeout.
    pub(crate) limits: Option<String>,
}

/// A line `open` logs: the plugin's error number (0 = none) and its text.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Warning {
    pub(crate) error: u16,
    pub(crate) text: String,
}

/// One validated settings document.
pub(crate) struct Loaded {
    pub(crate) target: Target,
    pub(crate) converted: Option<Converted>,
    pub(crate) warnings: Vec<Warning>,
}

/// The `timeout_ms` as the operator wrote it.
enum Timeout {
    Absent,
    Null,
    Ms(u64),
}

/// Validate `bytes` (any shape this plugin accepts) and convert an older one.
///
/// # Errors
/// The refusal text, in this plugin's words, never the url.
pub(crate) fn load(bytes: &[u8]) -> Result<Loaded, String> {
    let text =
        std::str::from_utf8(bytes).map_err(|e| format!("{ALIAS}: invalid plugin config: {e}"))?;
    if text.trim().is_empty() {
        return Err(format!("{ALIAS}: settings.url is required"));
    }
    if !text.trim_start().starts_with('{') {
        return Err(format!(
            "{ALIAS}: invalid plugin config: settings must be a JSON object"
        ));
    }
    let value: sonic_rs::Value = sonic_rs::from_str(text)
        .map_err(|e| format!("{ALIAS}: invalid plugin config: {}", words(&e)))?;
    let object = value
        .as_object()
        .ok_or_else(|| format!("{ALIAS}: invalid plugin config: settings must be a JSON object"))?;

    let mut url: Option<&str> = None;
    let mut timeout = Timeout::Absent;
    let mut unknown: Vec<&str> = Vec::new();
    for (key, member) in object.iter() {
        match key {
            "url" => {
                let text = member.as_str().ok_or_else(shape_refused)?;
                if url.replace(text).is_some() {
                    return Err(shape_refused());
                }
            }
            "timeout_ms" => {
                if !matches!(timeout, Timeout::Absent) {
                    return Err(shape_refused());
                }
                timeout = if member.is_null() {
                    Timeout::Null
                } else {
                    Timeout::Ms(member.as_u64().ok_or_else(shape_refused)?)
                };
            }
            other => unknown.push(other),
        }
    }
    let url = url.ok_or_else(|| format!("{ALIAS}: settings.url is required"))?;
    let target = target(url)?;

    let mut warnings = Vec::new();
    unknown.sort_unstable();
    unknown.dedup();
    for key in unknown {
        warnings.push(Warning {
            error: 0,
            text: format!(
                "{ALIAS}: ignoring unknown setting '{}' (the settings are {KEYS:?})",
                key.escape_debug()
            ),
        });
    }
    let converted = match timeout {
        Timeout::Absent => None,
        Timeout::Null => Some(Converted {
            config: bag(object)?,
            limits: None,
        }),
        Timeout::Ms(ms) => {
            let clamped = ms.clamp(1, MAX_TIMEOUT_MS);
            if clamped != ms {
                warnings.push(Warning {
                    error: TIMEOUT_CLAMPED,
                    text: format!(
                        "{ALIAS}: settings.timeout_ms {ms} is outside [1, {MAX_TIMEOUT_MS}] and is clamped to {clamped}"
                    ),
                });
            }
            Some(Converted {
                config: bag(object)?,
                limits: Some(format!("{{\"timeout_ms\":{clamped}}}")),
            })
        }
    };
    Ok(Loaded {
        target,
        converted,
        warnings,
    })
}

fn shape_refused() -> String {
    format!(
        "{ALIAS}: invalid plugin config: settings.url must be a string; settings.timeout_ms must be a non-negative integer or null; each may be given at most once"
    )
}

fn storage_refused() -> String {
    format!("{ALIAS}: settings storage could not be allocated")
}

/// `{"k":v,..}` over the kept members, in guarded storage. A member's own text still passes through sonic-rs's
/// String until the shared guarded sink lands.
fn bag(object: &sonic_rs::Object) -> Result<SecureVec, String> {
    let mut out = SecureVec::new();
    let mut bag = json::Obj::open(&mut out).map_err(|_| storage_refused())?;
    for (key, member) in object.iter().filter(|(key, _)| *key != "timeout_ms") {
        let member = sonic_rs::to_string(member)
            .map_err(|e| format!("{ALIAS}: invalid plugin config: {e}"))?;
        bag.with(key, |out| out.extend(member.as_bytes()).map_err(|_| Full))
            .map_err(|_| storage_refused())?;
    }
    bag.close().map_err(|_| storage_refused())?;
    Ok(out)
}

/// The target for the operator's url text: syntax, scheme, credential ambiguity and the Basic credential.
/// Where the URL may point (loopback, private, metadata hosts; plaintext) is core's judgement of the endpoint
/// `check` states, never this plugin's.
///
/// # Errors
/// The refusal text, which echoes nothing of the url but its scheme.
pub(crate) fn target(raw: &str) -> Result<Target, String> {
    if raw.trim().is_empty() {
        return Err(format!("{ALIAS}: settings.url is required"));
    }
    let parsed = url::Url::parse(raw);
    if let Some(refusal) = ambiguous(raw, parsed.as_ref().ok()) {
        return Err(refusal);
    }
    let mut url = parsed.map_err(|e| format!("{ALIAS}: settings.url is not a valid URL: {e}"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(format!(
            "{ALIAS}: settings.url must be an http:// or https:// URL (got '{}')",
            scheme_echo(raw, true)
        ));
    }
    if url.host().is_none() {
        return Err(format!(
            "{ALIAS}: settings.url names no host (got '{}')",
            scheme_echo(raw, true)
        ));
    }
    if url
        .username()
        .as_bytes()
        .windows(3)
        .any(|w| w.eq_ignore_ascii_case(b"%3a"))
    {
        return Err(format!(
            "{ALIAS}: settings.url userinfo names a user containing an encoded ':', which Basic authorization cannot carry (RFC 7617); the password goes after the first ':'"
        ));
    }
    if dropped_userinfo_control(raw) {
        return Err(control_refused());
    }
    let authorization = basic_authorization(&url)?;
    // The FETCH carries the credential as a header, never in the URL, and the fragment never goes on the wire.
    let _ = url.set_username("");
    let _ = url.set_password(None);
    url.set_fragment(None);
    Ok(Target {
        url: SecureVec::from(url.as_str().as_bytes()),
        authorization,
    })
}

fn control_refused() -> String {
    format!("{ALIAS}: settings.url userinfo holds a control character, which Basic authorization cannot carry (RFC 7617)")
}

/// Whether the authority as written holds a userinfo with a raw tab, CR or LF, which the URL parser silently drops.
///
/// For `http`/`https` the parser skips any run of `/` and `\` after the scheme's `:` (`https:///`, `https:\\`,
/// `https:/` and `https:` all name the same authority), so the authority starts after the last slash of that
/// run, not after a literal `://`. A control character inside the run is dropped with it and is no userinfo.
fn dropped_userinfo_control(raw: &str) -> bool {
    let rest = raw.split_once(':').map_or(raw, |(_, rest)| rest);
    let lead = rest.len() - rest.trim_start_matches(['/', '\\', '\t', '\r', '\n']).len();
    let start = rest[..lead].rfind(['/', '\\']).map_or(0, |at| at + 1);
    let authority = rest[start..]
        .split(['/', '\\', '?', '#'])
        .next()
        .unwrap_or_default();
    authority.contains('@') && authority.contains(['\t', '\r', '\n'])
}

/// `Basic base64(user:pass)` from the percent-decoded UTF-8 userinfo; a header for a non-empty username or a
/// present password.
fn basic_authorization(url: &url::Url) -> Result<Option<SecureVec>, String> {
    let (user, pass) = (url.username(), url.password());
    if user.is_empty() && pass.is_none() {
        return Ok(None);
    }
    // Decode into the final guarded pair; no growing Vec or String receives plaintext.
    let mut pair = SecureVec::with_capacity(
        user.len()
            .saturating_add(pass.map_or(0, str::len))
            .saturating_add(1),
    )
    .map_err(|_| storage_refused())?;
    for byte in percent_decode(user.as_bytes()) {
        pair.push(byte).map_err(|_| storage_refused())?;
    }
    let user_len = pair.len();
    pair.push(b':').map_err(|_| storage_refused())?;
    for byte in percent_decode(pass.unwrap_or("").as_bytes()) {
        pair.push(byte).map_err(|_| storage_refused())?;
    }
    std::str::from_utf8(&pair[..user_len])
        .and_then(|_| std::str::from_utf8(&pair[user_len + 1..]))
        .map_err(|_| format!("{ALIAS}: settings.url userinfo must decode to valid UTF-8; credentials cannot be omitted or shortened"))?;
    if pair[..user_len].iter().any(u8::is_ascii_control)
        || pair[user_len + 1..].iter().any(u8::is_ascii_control)
    {
        return Err(control_refused());
    }
    let encoded_len = base64::encoded_len(pair.len(), true).ok_or_else(storage_refused)?;
    const BASIC_PREFIX: &[u8] = b"Basic ";
    let header_len = encoded_len
        .checked_add(BASIC_PREFIX.len())
        .ok_or_else(storage_refused)?;
    let mut header = SecureVec::with_capacity(header_len).map_err(|_| storage_refused())?;
    header.extend(BASIC_PREFIX).map_err(|_| storage_refused())?;
    // The base64 encoder borrows initialized guarded bytes and never produces an owned String.
    header
        .read_into(encoded_len, busbar_plugin_abi::secure::Tail::Wipe, |tail| {
            base64::engine::general_purpose::STANDARD
                .encode_slice(&pair, tail)
                .map_err(|_| std::io::Error::other("Basic encoding size"))
        })
        .map_err(|_| storage_refused())?
        .map_err(|_| storage_refused())?;
    Ok(Some(header))
}

/// The ambiguous-URL refusal: an `@` after the host (`https://tok/en@hooks.example/x`), a credential holding an
/// unescaped `/`, `?` or `#`, which a parser reads as host `tok` and a path, so the credential would be dialled as
/// a host. An `@` meant for the path is written `%40`. A url that does not parse and holds an `@` anywhere is
/// refused the same way. Echoes nothing of the text but its scheme.
fn ambiguous(raw: &str, parsed: Option<&url::Url>) -> Option<String> {
    let from_path = match parsed {
        Some(url) => &url[Position::BeforePath..],
        None => raw,
    };
    from_path.contains('@').then(|| {
        format!(
            "{ALIAS}: settings.url is ambiguous: an '@' follows the host, so a credential may be read as a host (got '{}'); write an '@' meant for the path as %40",
            scheme_echo(raw, parsed.is_some())
        )
    })
}

/// The scheme `raw` starts with when it is `http` or `https`, as `scheme://***` (parsed) or `scheme:***`;
/// `***` otherwise (a schemeless `admin:secret@host` parses with scheme `admin`, which is credential).
fn scheme_echo(raw: &str, parsed: bool) -> &'static str {
    let scheme = raw.split_once(':').map_or("", |(scheme, _)| scheme);
    if scheme.eq_ignore_ascii_case("http") {
        if parsed {
            "http://***"
        } else {
            "http:***"
        }
    } else if scheme.eq_ignore_ascii_case("https") {
        if parsed {
            "https://***"
        } else {
            "https:***"
        }
    } else {
        "***"
    }
}

/// sonic-rs's words for `e`, without the ` at line L column C` and input fragment it appends: the fragment
/// would echo the bag, and the url and credential it carries (busbar#448 proposes one shared helper).
fn words(e: &sonic_rs::Error) -> String {
    let text = e.to_string();
    if e.line() == 0 {
        return text;
    }
    let position = format!(" at line {} column {}", e.line(), e.column());
    text.match_indices(&position)
        .map(|(at, _)| at)
        .find(|&at| {
            let rest = &text[at + position.len()..];
            rest.is_empty() || rest.starts_with("\n\n\t")
        })
        .map_or_else(|| text.clone(), |at| text[..at].to_owned())
}
