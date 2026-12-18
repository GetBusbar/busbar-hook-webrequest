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
use busbar_plugin_sdk::codec;
use busbar_plugin_sdk::json::{self as sdk_json, JsonValueTrait as _, Value};
use busbar_plugin_sdk::secure::{SecureString, SecureVec};
use busbar_plugin_sdk::typed::Full;
use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use std::cell::Cell;
use std::ops::Range;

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
    /// `Basic base64(user:pass)`, present for a non-empty username or a non-empty password.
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
    /// The canonical bag: every key but `timeout_ms`, in key order. It carries the url, so it is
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

/// One settings member: the url (held in guarded text) or any other value.
enum Member {
    Url(SecureString),
    Other(Value),
}

/// One settings document, read in a single pass: the members in key order.
pub(crate) struct Doc {
    members: Vec<(String, Member)>,
}

impl Doc {
    /// The url text, when the `url` member is a string.
    #[cfg(test)]
    pub(crate) fn url(&self) -> Option<&SecureString> {
        self.members.iter().find_map(|(key, member)| match member {
            Member::Url(url) if key == "url" => Some(url),
            _ => None,
        })
    }
}

/// What the pass noticed besides the members.
#[derive(Default)]
struct Notes {
    /// A key was stated twice, at any depth.
    repeated: Cell<bool>,
}

/// Read `bytes` once into a [`Doc`]: nesting is bounded first, then one deserializer pass builds the members. The url
/// string is adopted into guarded text as it is decoded, so no unwiped copy of it is made and nothing is reparsed.
pub(crate) fn read(bytes: &[u8]) -> Result<Doc, String> {
    let invalid = |e: sdk_json::Error| format!("{ALIAS}: invalid plugin config: {}", e.message());
    if sdk_json::exceeds_max_depth(bytes, sdk_json::MAX_JSON_DEPTH) {
        return Err(format!(
            "{ALIAS}: invalid plugin config: JSON nesting exceeds {}",
            sdk_json::MAX_JSON_DEPTH
        ));
    }
    let notes = Notes::default();
    let mut de = sdk_json::Deserializer::from_slice(bytes).use_rawnumber();
    let members = (&mut de)
        .deserialize_map(DocVisitor(&notes))
        .map_err(|e| invalid(e.into()))?;
    de.end().map_err(|e| invalid(e.into()))?;
    // A key stated twice is refused: the tree keeps one member per key.
    if notes.repeated.get() {
        return Err(repeated_refused());
    }
    Ok(Doc { members })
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

/// The `url` member: a string is adopted into guarded text, any other value is kept as the tree reads it.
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

    /// A decoded (escaped) string arrives owned: its block is adopted, not copied, and wiped when it drops.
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

/// The first key of a map under `use_rawnumber`: sonic-rs's own number token, or an object key.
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

/// Any other value, preserving exact JSON numbers and noting a repeated key in any object.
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
        Value::try_from(v).map_err(|_| E::custom("JSON number out of range"))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> {
        Ok(Value::from(v))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::new())
    }

    fn visit_none<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::new())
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
        let mut seen = std::collections::BTreeSet::new();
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
            members.insert(&key, value);
            if !seen.insert(key) {
                self.0.repeated.set(true);
            }
            next = map.next_key::<String>()?;
        }
        Ok(members.into())
    }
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

/// A key stated twice, at any depth: named as such, never as one of the known settings.
pub(crate) fn repeated_refused() -> String {
    format!("{ALIAS}: invalid plugin config: an object states the same key more than once")
}

fn storage_refused() -> String {
    format!("{ALIAS}: settings storage could not be allocated")
}

/// `{"k":v,..}` over the kept members, in guarded storage. The url is written straight from its guarded text; another
/// member's own text still passes through the sdk json writer's String until the shared guarded sink lands.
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

/// The url text with its userinfo cut out, and where the userinfo stood.
pub(crate) struct Split {
    /// The url as written minus `userinfo@`, in guarded storage: the only text a URL parser is given.
    pub(crate) bare: SecureVec,
    /// The userinfo (`user:password`, as written, still percent-encoded) as a byte range of the text split.
    pub(crate) userinfo: Option<Range<usize>>,
    /// The whole authority (`userinfo@host:port`) as a byte range of the text split.
    authority: Option<Range<usize>>,
}

/// Whether `c` is a character the WHATWG parser removes from its input wherever it stands.
const fn removed(c: u8) -> bool {
    matches!(c, b'\t' | b'\r' | b'\n')
}

/// Cut the userinfo out of `raw` by the parser's own authority rules, without building a copy of it: the authority
/// is what follows the scheme's `:` (for `http`, `https`, `ws`, `wss` and `ftp` after any run of `/` and `\`, for
/// any other scheme after `//`) up to the first `/`, `\` (special schemes), `?` or `#`, and the userinfo is
/// everything before the last `@` in it, so an `@` in a password and an IPv6 host need no special case. A text with
/// no authority comes back whole.
///
/// # Errors
/// Storage for the guarded copy could not be allocated, or the authority carries userinfo without a host.
pub(crate) fn split_userinfo(raw: &str) -> Result<Split, String> {
    let bytes = raw.as_bytes();
    let whole = |authority: Option<Range<usize>>| -> Result<Split, String> {
        Ok(Split {
            bare: SecureVec::from(bytes),
            userinfo: None,
            authority,
        })
    };
    // The parser trims leading C0 controls and spaces, then reads the scheme.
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
        // Any run of `/` and `\` (with the removed characters between) is skipped; the authority starts after
        // the last slash of it.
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

/// A url the parser has read, which never held a credential, and where the credential stood in the text as written.
pub(crate) struct Parsed {
    pub(crate) url: url::Url,
    /// The userinfo as written, a byte range of the text parsed.
    pub(crate) userinfo: Option<Range<usize>>,
    authority: Option<Range<usize>>,
}

/// Parse `raw` with the userinfo removed first: the URL parser keeps its own copy of every part it reads, and that
/// copy is never wiped, so it is only ever given the url without the credential. A url that still holds an `@` after
/// the userinfo is cut is ambiguous and refused before any parser reads it.
///
/// # Errors
/// The refusal text, which echoes nothing of the url but its scheme.
pub(crate) fn parsed(raw: &str) -> Result<Parsed, String> {
    let split = split_userinfo(raw)?;
    let bare = std::str::from_utf8(&split.bare)
        .map_err(|_| format!("{ALIAS}: settings.url is not a valid URL"))?;
    if bare.contains('@') {
        return Err(ambiguous(raw, &split));
    }
    let url = url::Url::parse(bare)
        .map_err(|e| format!("{ALIAS}: settings.url is not a valid URL: {e}"))?;
    Ok(Parsed {
        url,
        userinfo: split.userinfo,
        authority: split.authority,
    })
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
    let Parsed {
        mut url,
        userinfo,
        authority,
    } = parsed(raw)?;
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
        // The parser drops a raw tab, CR or LF wherever it stands: one in the authority is no credential's.
        if authority.is_some_and(|range| raw[range].contains(['\t', '\r', '\n'])) {
            return Err(control_refused());
        }
        authorization = basic_authorization(info)?;
    }
    // The FETCH carries the credential as a header, never in the URL, and the fragment never goes on the wire.
    url.set_fragment(None);
    Ok(Target {
        url: SecureVec::from(url.as_str().as_bytes()),
        authorization,
    })
}

fn control_refused() -> String {
    format!("{ALIAS}: settings.url userinfo holds a control character, which Basic authorization cannot carry (RFC 7617)")
}

/// Whether `user` holds an encoded `:` (`%3a` in any case, the parser's removed characters aside).
fn encoded_colon(user: &str) -> bool {
    let mut window = [0u8; 3];
    user.bytes().filter(|c| !removed(*c)).any(|c| {
        window = [window[1], window[2], c];
        window[0] == b'%' && window[1] == b'3' && window[2].eq_ignore_ascii_case(&b'a')
    })
}

/// `Basic base64(user:pass)` from the percent-decoded UTF-8 userinfo as written; a header for a non-empty username
/// or a non-empty password. Every intermediate is guarded storage.
fn basic_authorization(info: &str) -> Result<Option<SecureVec>, String> {
    let (user, pass) = info.split_once(':').unwrap_or((info, ""));
    if user.is_empty() && pass.is_empty() {
        return Ok(None);
    }
    // Decode into guarded storage: the sdk's decoder returns wiped buffers, and the pair is one guarded block.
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
    // The base64 encoder borrows initialized guarded bytes and never produces an owned String.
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

/// The ambiguous-URL refusal: an `@` after the host (`https://tok/en@hooks.example/x`), a credential holding an
/// unescaped `/`, `?` or `#`, which a parser reads as host `tok` and a path, so the credential would be dialled as
/// a host. An `@` meant for the path is written `%40`. A url with no authority that holds an `@` is refused the
/// same way. Echoes nothing of the text but its scheme.
fn ambiguous(raw: &str, split: &Split) -> String {
    format!(
        "{ALIAS}: settings.url is ambiguous: an '@' follows the host, so a credential may be read as a host (got '{}'); write an '@' meant for the path as %40",
        scheme_echo(raw, host_port_reads(raw, split))
    )
}

/// Whether the host and port of the authority are well formed, so a parser would have read the url (the refusal
/// words differ by it). Judged on the text as written, so no parser holds a copy of what may be a credential.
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
