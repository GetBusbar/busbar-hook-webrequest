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
use busbar_plugin_sdk::records::Full;
use busbar_plugin_sdk::secure::{SecureString, SecureVec};
use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use std::cell::Cell;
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
    let mut de = sdk_json::Deserializer::from_slice(bytes);
    let members = (&mut de)
        .deserialize_map(DocVisitor(&notes))
        .map_err(|e| invalid(e.into()))?;
    de.end().map_err(|e| invalid(e.into()))?;
    // A key stated twice is refused: the tree keeps one member per key.
    if notes.repeated.get() {
        return Err(shape_refused());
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

/// Any other value, read as a typed field reads it (each number a `u64`, else an `i64`, else a finite `f64`), noting
/// a repeated key in any object.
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
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                self.0.repeated.set(true);
            }
            members.insert(&key, map.next_value_seed(Node(self.0))?);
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
    // Decode into guarded storage: the sdk's decoder returns wiped buffers, and the pair is one guarded block.
    let user = codec::percent_decode_lossy(user.as_bytes(), false);
    let pass = codec::percent_decode_lossy(pass.unwrap_or("").as_bytes(), false);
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
