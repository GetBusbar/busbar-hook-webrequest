// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Settings parsing, URL/credential validation, and legacy `timeout_ms` migration.
//! Legacy `timeout_ms` is moved to core `limits.timeout_ms` (clamped to `[1, MAX_TIMEOUT_MS]`).

use base64::Engine as _;
use busbar_plugin_sdk::codec;
use busbar_plugin_sdk::json::{self as sdk_json, Value};
use busbar_plugin_sdk::secure::{SecureString, SecureVec};
use busbar_plugin_sdk::typed::Full;
use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use std::cell::Cell;
use std::ops::Range;

use crate::json;
use crate::{ALIAS, TIMEOUT_CLAMPED};

pub(crate) const MAX_TIMEOUT_MS: u64 = 5_000;

/// Recognized settings keys; unknown keys are ignored with a warning for compatibility.
const KEYS: [&str; 2] = ["url", "timeout_ms"];

/// Validated target URL (userinfo and fragment stripped) and optional Basic auth header, both wiped on drop.
pub(crate) struct Target {
    pub(crate) url: SecureVec,
    pub(crate) authorization: Option<SecureVec>,
}

impl std::fmt::Debug for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never format URL or credentials.
        f.write_str("Target { .. }")
    }
}

/// Canonical config and optional core limits fragment produced when migrating a legacy bag.
#[derive(Debug)]
pub(crate) struct Converted {
    pub(crate) config: SecureVec,
    pub(crate) limits: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Warning {
    pub(crate) error: u16,
    pub(crate) text: String,
}

pub(crate) struct Loaded {
    pub(crate) target: Target,
    pub(crate) converted: Option<Converted>,
    pub(crate) warnings: Vec<Warning>,
}

enum Timeout {
    Absent,
    Null,
    Ms(u64),
}

enum Member {
    Url(SecureString),
    Other(Value),
}

pub(crate) struct Doc {
    members: Vec<(String, Member)>,
    repeated: bool,
}

impl Doc {
    #[cfg(test)]
    pub(crate) fn url(&self) -> Option<&SecureString> {
        self.members.iter().find_map(|(key, member)| match member {
            Member::Url(url) if key == "url" => Some(url),
            _ => None,
        })
    }
}

#[derive(Default)]
struct Notes {
    repeated: Cell<bool>,
}

/// Single-pass settings parser with bounded nesting; adopts `url` directly into `SecureString` without unwiped copies.
pub(crate) fn read(bytes: &[u8]) -> Result<Doc, String> {
    let invalid = |why: &str| format!("{ALIAS}: invalid plugin config: {why}");
    if sdk_json::exceeds_max_depth(bytes, sdk_json::MAX_JSON_DEPTH) {
        return Err(format!(
            "{ALIAS}: invalid plugin config: JSON nesting exceeds {}",
            sdk_json::MAX_JSON_DEPTH
        ));
    }
    // Escaped strings, a credential among them, decode into this arena, which is wiped on drop.
    let mut arena = SecureVec::zeroed(bytes.len());
    let doc: Doc =
        sdk_json::from_slice_borrowed(bytes, &mut arena).map_err(|e| invalid(e.reason()))?;
    if doc.repeated {
        return Err(repeated_refused());
    }
    Ok(doc)
}

impl<'de> serde::Deserialize<'de> for Doc {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let notes = Notes::default();
        let members = deserializer.deserialize_map(DocVisitor(&notes))?;
        Ok(Doc {
            members,
            repeated: notes.repeated.get(),
        })
    }
}

struct DocVisitor<'a>(&'a Notes);

impl<'de> Visitor<'de> for DocVisitor<'_> {
    type Value = Vec<(String, Member)>;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut members = Vec::new();
        while let Some(key) = map.next_key::<String>()? {
            let member = if key == "url" {
                map.next_value_seed(UrlSeed(self.0))?
            } else {
                Member::Other(map.next_value_seed(Node(self.0))?)
            };
            members.push((key, member));
        }
        members.sort_by(|a, b| a.0.cmp(&b.0));
        if members.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            self.0.repeated.set(true);
        }
        Ok(members)
    }
}

struct UrlSeed<'a>(&'a Notes);

impl<'de> DeserializeSeed<'de> for UrlSeed<'_> {
    type Value = Member;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Member, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for UrlSeed<'_> {
    type Value = Member;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_str<E: de::Error>(self, text: &str) -> Result<Member, E> {
        Ok(Member::Url(SecureString::from(text)))
    }

    // The borrowed reader lends every string, so it never calls this; a block handed over is adopted, not copied and
    // left unwiped.
    fn visit_string<E: de::Error>(self, text: String) -> Result<Member, E> {
        Ok(Member::Url(SecureString::from(text)))
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Member, E> {
        Node(self.0).visit_bool(v).map(Member::Other)
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Member, E> {
        Node(self.0).visit_i64(v).map(Member::Other)
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Member, E> {
        Node(self.0).visit_u64(v).map(Member::Other)
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Member, E> {
        Node(self.0).visit_f64(v).map(Member::Other)
    }

    fn visit_unit<E: de::Error>(self) -> Result<Member, E> {
        Node(self.0).visit_unit().map(Member::Other)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Member, A::Error> {
        Node(self.0).visit_seq(seq).map(Member::Other)
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Member, A::Error> {
        Node(self.0).visit_map(map).map(Member::Other)
    }
}

/// Tells the SDK borrowed reader's number token, matched by address, from an object key, even one spelled like it.
enum FirstKey {
    Number,
    Text(String),
}

struct FirstKeySeed;

impl<'de> DeserializeSeed<'de> for FirstKeySeed {
    type Value = FirstKey;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<FirstKey, D::Error> {
        d.deserialize_string(self)
    }
}

impl<'de> Visitor<'de> for FirstKeySeed {
    type Value = FirstKey;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a string key")
    }

    fn visit_borrowed_str<E: de::Error>(self, v: &'de str) -> Result<FirstKey, E> {
        if sdk_json::is_number_token(v) {
            Ok(FirstKey::Number)
        } else {
            Ok(FirstKey::Text(v.to_owned()))
        }
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<FirstKey, E> {
        Ok(FirstKey::Text(v.to_owned()))
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<FirstKey, E> {
        Ok(FirstKey::Text(v))
    }
}

struct Node<'a>(&'a Notes);

impl<'de> DeserializeSeed<'de> for Node<'_> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Node<'_> {
    type Value = Value;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Value, E> {
        Ok(Value::from(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Value, E> {
        Ok(Value::from(v))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> {
        Ok(Value::from(v))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        sdk_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("JSON number out of range"))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> {
        Ok(Value::from(v))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_none<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = sdk_json::Array::new();
        while let Some(item) = seq.next_element_seed(Node(self.0))? {
            items.push(item);
        }
        Ok(items.into())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut members = sdk_json::Map::new();
        let mut next = match map.next_key_seed(FirstKeySeed)? {
            None => return Ok(members.into()),
            Some(FirstKey::Number) => {
                let lexeme = map.next_value::<&'de str>()?;
                if map.next_key::<de::IgnoredAny>()?.is_some() {
                    return Err(de::Error::custom("a number holds exactly one entry"));
                }
                return sdk_json::parse_value(lexeme.as_bytes()).map_err(de::Error::custom);
            }
            Some(FirstKey::Text(key)) => Some(key),
        };
        while let Some(key) = next {
            let value = map.next_value_seed(Node(self.0))?;
            if members.insert(key, value).is_some() {
                self.0.repeated.set(true);
            }
            next = map.next_key::<String>()?;
        }
        Ok(members.into())
    }
}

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
    let doc = read(bytes)?;
    let mut url: Option<&SecureString> = None;
    let mut timeout = Timeout::Absent;
    let mut unknown: Vec<&str> = Vec::new();
    for (key, member) in &doc.members {
        match (key.as_str(), member) {
            ("url", Member::Url(text)) => url = Some(text),
            ("url", Member::Other(_)) => return Err(shape_refused()),
            ("timeout_ms", Member::Other(value)) => {
                timeout = if value.is_null() {
                    Timeout::Null
                } else {
                    Timeout::Ms(value.as_u64().ok_or_else(shape_refused)?)
                };
            }
            (other, _) => unknown.push(other),
        }
    }
    let url = url.ok_or_else(|| format!("{ALIAS}: settings.url is required"))?;
    let target = target(url.as_str())?;

    let mut warnings = Vec::new();
    unknown.sort();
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
            config: bag(&doc)?,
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
                config: bag(&doc)?,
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

pub(crate) fn repeated_refused() -> String {
    format!("{ALIAS}: invalid plugin config: an object states the same key more than once")
}

fn storage_refused() -> String {
    format!("{ALIAS}: settings storage could not be allocated")
}

/// Serializes kept members into guarded storage, omitting `timeout_ms`.
fn bag(doc: &Doc) -> Result<SecureVec, String> {
    let mut out = SecureVec::new();
    let mut bag = json::Obj::open(&mut out).map_err(|_| storage_refused())?;
    for (key, member) in doc.members.iter().filter(|(key, _)| key != "timeout_ms") {
        match member {
            Member::Url(url) => bag.str(key, url.as_str()),
            Member::Other(value) => {
                let text = sdk_json::to_string(value)
                    .map_err(|e| format!("{ALIAS}: invalid plugin config: {e}"))?;
                bag.with(key, |out| out.extend(text.as_bytes()).map_err(|_| Full))
            }
        }
        .map_err(|_| storage_refused())?;
    }
    bag.close().map_err(|_| storage_refused())?;
    Ok(out)
}

pub(crate) struct Split {
    pub(crate) bare: SecureVec,
    pub(crate) userinfo: Option<Range<usize>>,
    authority: Option<Range<usize>>,
}

/// Characters stripped anywhere in input by the WHATWG URL parser.
const fn removed(c: u8) -> bool {
    matches!(c, b'\t' | b'\r' | b'\n')
}

/// Extracts userinfo by WHATWG authority rules without allocating an unwiped copy of credentials.
pub(crate) fn split_userinfo(raw: &str) -> Result<Split, String> {
    let bytes = raw.as_bytes();
    let whole = |authority: Option<Range<usize>>| -> Result<Split, String> {
        Ok(Split {
            bare: SecureVec::from(bytes),
            userinfo: None,
            authority,
        })
    };
    // WHATWG trims leading C0 controls and spaces before parsing the scheme.
    let lead = bytes.iter().take_while(|c| **c <= b' ').count();
    let mut scheme = [0u8; 5];
    let mut len = 0usize;
    let mut colon = None;
    for (at, &c) in bytes.iter().enumerate().skip(lead) {
        if removed(c) {
            continue;
        }
        if c == b':' && len > 0 {
            colon = Some(at);
            break;
        }
        let valid = if len == 0 {
            c.is_ascii_alphabetic()
        } else {
            c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.')
        };
        if !valid {
            break;
        }
        if let Some(slot) = scheme.get_mut(len) {
            *slot = c.to_ascii_lowercase();
        }
        len += 1;
    }
    let Some(colon) = colon else {
        return whole(None);
    };
    let special = matches!(
        scheme.get(..len),
        Some(b"http" | b"https" | b"ws" | b"wss" | b"ftp")
    );
    let after = colon + 1;
    let start = if special {
        // Special schemes skip any run of `/` and `\` (ignoring stripped chars) before the authority.
        let run = bytes[after..]
            .iter()
            .take_while(|c| matches!(c, b'/' | b'\\') || removed(**c))
            .count();
        bytes[after..after + run]
            .iter()
            .rposition(|c| matches!(c, b'/' | b'\\'))
            .map_or(after, |last| after + last + 1)
    } else {
        let mut slashes = bytes[after..]
            .iter()
            .enumerate()
            .filter(|(_, c)| !removed(**c));
        match (slashes.next(), slashes.next()) {
            (Some((_, b'/')), Some((second, b'/'))) => after + second + 1,
            _ => return whole(None),
        }
    };
    let end = bytes[start..]
        .iter()
        .position(|c| matches!(c, b'/' | b'?' | b'#') || (special && *c == b'\\'))
        .map_or(bytes.len(), |at| start + at);
    let authority = start..end;
    let Some(at) = bytes[start..end].iter().rposition(|c| *c == b'@') else {
        return whole(Some(authority));
    };
    if bytes[start + at + 1..end].iter().all(|c| removed(*c)) {
        return Err(format!(
            "{ALIAS}: settings.url has credentials without a host"
        ));
    }
    let mut bare = SecureVec::with_capacity(bytes.len() - at - 1).map_err(|_| storage_refused())?;
    bare.extend(&bytes[..start])
        .map_err(|_| storage_refused())?;
    bare.extend(&bytes[start + at + 1..])
        .map_err(|_| storage_refused())?;
    Ok(Split {
        bare,
        userinfo: Some(start..start + at),
        authority: Some(authority),
    })
}

pub(crate) struct Parsed {
    pub(crate) url: url::Url,
    pub(crate) userinfo: Option<Range<usize>>,
}

/// Strips userinfo before invoking `url::Url::parse` so the parser never holds an unwiped credential copy.
pub(crate) fn parsed(raw: &str) -> Result<Parsed, String> {
    let split = split_userinfo(raw)?;
    let bare = std::str::from_utf8(&split.bare)
        .map_err(|_| format!("{ALIAS}: settings.url is not a valid URL"))?;
    if bare.contains('@') {
        if split.authority.is_none() {
            return Err(format!(
                "{ALIAS}: settings.url is missing an http:// or https:// scheme (got '{}')",
                scheme_echo(raw, false)
            ));
        }
        return Err(ambiguous(raw, &split));
    }
    let url = url::Url::parse(bare)
        .map_err(|e| format!("{ALIAS}: settings.url is not a valid URL: {e}"))?;
    Ok(Parsed {
        url,
        userinfo: split.userinfo,
    })
}

/// Validates syntax, scheme, and credentials; egress policy is enforced by core via `check`.
pub(crate) fn target(raw: &str) -> Result<Target, String> {
    if raw.trim().is_empty() {
        return Err(format!("{ALIAS}: settings.url is required"));
    }
    let Parsed { mut url, userinfo } = parsed(raw)?;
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
    let mut authorization = None;
    if let Some(userinfo) = userinfo {
        let info = &raw[userinfo];
        let user = info.split_once(':').map_or(info, |(user, _)| user);
        if encoded_colon(user) {
            return Err(format!(
                "{ALIAS}: settings.url userinfo names a user containing an encoded ':', which Basic authorization cannot carry (RFC 7617); the password goes after the first ':'"
            ));
        }
        // WHATWG silently strips raw tab/CR/LF, which would alter the credential; elsewhere in the URL that is
        // harmless.
        if info.contains(['\t', '\r', '\n']) {
            return Err(control_refused());
        }
        authorization = basic_authorization(info)?;
    }
    url.set_fragment(None);
    Ok(Target {
        url: SecureVec::from(url.as_str().as_bytes()),
        authorization,
    })
}

fn control_refused() -> String {
    format!("{ALIAS}: settings.url userinfo holds a control character, which Basic authorization cannot carry (RFC 7617)")
}

/// Detects percent-encoded `:` (`%3a`) in the username, ignoring WHATWG-stripped characters.
fn encoded_colon(user: &str) -> bool {
    let mut window = [0u8; 3];
    user.bytes().filter(|c| !removed(*c)).any(|c| {
        window = [window[1], window[2], c];
        window[0] == b'%' && window[1] == b'3' && window[2].eq_ignore_ascii_case(&b'a')
    })
}

/// Encodes percent-decoded UTF-8 userinfo as `Basic base64(user:pass)` in guarded storage.
fn basic_authorization(info: &str) -> Result<Option<SecureVec>, String> {
    let (user, pass) = info.split_once(':').unwrap_or((info, ""));
    if user.is_empty() && pass.is_empty() {
        return Ok(None);
    }
    let user = codec::percent_decode_lossy(user.as_bytes(), false);
    let pass = codec::percent_decode_lossy(pass.as_bytes(), false);
    std::str::from_utf8(&user)
        .and_then(|_| std::str::from_utf8(&pass))
        .map_err(|_| format!("{ALIAS}: settings.url userinfo must decode to valid UTF-8; credentials cannot be omitted or shortened"))?;
    if user.iter().any(u8::is_ascii_control) || pass.iter().any(u8::is_ascii_control) {
        return Err(control_refused());
    }
    let mut pair =
        SecureVec::with_capacity(user.len().saturating_add(pass.len()).saturating_add(1))
            .map_err(|_| storage_refused())?;
    pair.extend(&user).map_err(|_| storage_refused())?;
    pair.push(b':').map_err(|_| storage_refused())?;
    pair.extend(&pass).map_err(|_| storage_refused())?;
    let encoded_len = base64::encoded_len(pair.len(), true).ok_or_else(storage_refused)?;
    const BASIC_PREFIX: &[u8] = b"Basic ";
    let header_len = encoded_len
        .checked_add(BASIC_PREFIX.len())
        .ok_or_else(storage_refused)?;
    let mut header = SecureVec::with_capacity(header_len).map_err(|_| storage_refused())?;
    header.extend(BASIC_PREFIX).map_err(|_| storage_refused())?;
    // Encode directly into guarded storage to avoid an unwiped intermediate String.
    header
        .read_into(encoded_len, busbar_plugin_sdk::secure::Tail::Wipe, |tail| {
            base64::engine::general_purpose::STANDARD
                .encode_slice(&pair, tail)
                .map_err(|_| std::io::Error::other("Basic encoding size"))
        })
        .map_err(|_| storage_refused())?
        .map_err(|_| storage_refused())?;
    Ok(Some(header))
}

/// Refuses URLs with `@` after the host (e.g. unescaped `/`, `?`, `#` in credentials) without echoing secrets.
fn ambiguous(raw: &str, split: &Split) -> String {
    format!(
        "{ALIAS}: settings.url is ambiguous: an '@' follows the host, so a credential may be read as a host (got '{}'); write an '@' meant for the path as %40",
        scheme_echo(raw, host_port_reads(raw, split))
    )
}

/// Checks host:port syntax on raw input without passing potential credentials to a URL parser.
fn host_port_reads(raw: &str, split: &Split) -> bool {
    let Some(authority) = &split.authority else {
        return true;
    };
    let from = split
        .userinfo
        .as_ref()
        .map_or(authority.start, |u| u.end + 1);
    let host_port = &raw[from..authority.end];
    let (host, port) = if let Some(inner) = host_port.strip_prefix('[') {
        let Some((v6, tail)) = inner.split_once(']') else {
            return false;
        };
        if v6.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        match tail.strip_prefix(':') {
            Some(port) => ("h", port),
            None if tail.is_empty() => ("h", ""),
            None => return false,
        }
    } else {
        host_port.split_once(':').unwrap_or((host_port, ""))
    };
    !host.is_empty()
        && !host.chars().any(|c| {
            c.is_ascii_control()
                || matches!(
                    c,
                    ' ' | '#' | '/' | '<' | '>' | '?' | '@' | '[' | '\\' | ']' | '^' | '|'
                )
        })
        && (port.is_empty() || port.parse::<u16>().is_ok())
}

/// Echoes only `http`/`https` schemes; masks all others so schemeless `user:pass@host` never leaks `user`.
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
