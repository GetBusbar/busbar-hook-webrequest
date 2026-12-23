// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! JSON value tree for hook target replies, held in storage that is wiped on drop: a rewrite
//! document is request content. Object members are kept in key order, a repeated key is noted so
//! `reply::interpret` can fail closed, and numbers keep the exact text the target sent.

use std::borrow::Borrow;
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;
use std::io::Write as _;

use busbar_plugin_sdk::json as sdk_json;
use busbar_plugin_sdk::secure::{SecureString, SecureVec};
use busbar_plugin_sdk::typed::Full;
use serde::de::value::SeqAccessDeserializer;
use serde::de::{self, Deserialize, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};

use crate::json;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ReplyValue {
    Null,
    Bool(bool),
    /// The number's JSON text.
    Number(SecureString),
    String(SecureString),
    Array(Vec<ReplyValue>),
    Object(Members),
}

/// An object key, ordered by its bytes.
#[derive(Debug, PartialEq, Eq)]
struct Key(SecureString);

impl Ord for Key {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.as_bytes().cmp(other.0.as_bytes())
    }
}

impl PartialOrd for Key {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Borrow<[u8]> for Key {
    fn borrow(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

/// An object's members in key order.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Members {
    by_key: BTreeMap<Key, ReplyValue>,
    repeated: bool,
}

impl Members {
    /// Whether the object stated one key more than once.
    pub(crate) fn repeated(&self) -> bool {
        self.repeated
    }

    pub(crate) fn keys(&self) -> impl Iterator<Item = &str> {
        self.by_key.keys().map(|key| key.0.as_str())
    }

    pub(crate) fn values(&self) -> impl Iterator<Item = &ReplyValue> {
        self.by_key.values()
    }
}

impl ReplyValue {
    pub(crate) fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    pub(crate) fn is_object(&self) -> bool {
        matches!(self, Self::Object(_))
    }

    pub(crate) fn is_array(&self) -> bool {
        matches!(self, Self::Array(_))
    }

    pub(crate) fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub(crate) fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Number(text) if text.as_str() != "-0" => text.as_str().parse().ok(),
            _ => None,
        }
    }

    pub(crate) fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Number(text) => text.as_str().parse().ok(),
            _ => None,
        }
    }

    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub(crate) fn as_array(&self) -> Option<&[ReplyValue]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    pub(crate) fn as_object(&self) -> Option<&Members> {
        match self {
            Self::Object(members) => Some(members),
            _ => None,
        }
    }

    pub(crate) fn get(&self, key: &str) -> Option<&ReplyValue> {
        self.as_object()?.by_key.get(key.as_bytes())
    }

    /// Writes the value as compact JSON, object members in key order.
    pub(crate) fn write_json(&self, out: &mut SecureVec) -> Result<(), Full> {
        match self {
            Self::Null => out.write_all(b"null").map_err(|_| Full),
            Self::Bool(true) => out.write_all(b"true").map_err(|_| Full),
            Self::Bool(false) => out.write_all(b"false").map_err(|_| Full),
            Self::Number(text) => out.write_all(text.as_bytes()).map_err(|_| Full),
            Self::String(text) => json::string(out, text.as_str()),
            Self::Array(items) => json::array(out, items, |out, item| item.write_json(out)),
            Self::Object(members) => {
                let mut object = json::Obj::open(out)?;
                for (key, value) in &members.by_key {
                    object.with(key.0.as_str(), |out| value.write_json(out))?;
                }
                object.close()
            }
        }
    }
}

#[cfg(test)]
impl std::ops::Index<&str> for ReplyValue {
    type Output = ReplyValue;

    fn index(&self, key: &str) -> &Self::Output {
        self.get(key).expect("missing JSON object key")
    }
}

pub(crate) fn parse_reply(body: &[u8]) -> Result<ReplyValue, sdk_json::BorrowedError> {
    let mut arena = SecureVec::zeroed(body.len());
    sdk_json::from_slice_borrowed(body, &mut arena)
}

/// A map key as the SDK's borrowed reader yields it: its number token, matched by address, or an object key.
enum Name {
    Number,
    Key(Key),
}

struct NameSeed;

impl<'de> DeserializeSeed<'de> for NameSeed {
    type Value = Name;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Name, D::Error> {
        d.deserialize_str(self)
    }
}

impl<'de> Visitor<'de> for NameSeed {
    type Value = Name;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a string key")
    }

    fn visit_borrowed_str<E: de::Error>(self, v: &'de str) -> Result<Name, E> {
        if sdk_json::is_number_token(v) {
            Ok(Name::Number)
        } else {
            Ok(Name::Key(Key(SecureString::from(v))))
        }
    }
}

impl<'de> Deserialize<'de> for ReplyValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ReplyVisitor;

        impl<'de> Visitor<'de> for ReplyVisitor {
            type Value = ReplyValue;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON value")
            }

            fn visit_bool<E: de::Error>(self, v: bool) -> Result<ReplyValue, E> {
                Ok(ReplyValue::Bool(v))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<ReplyValue, E> {
                Ok(ReplyValue::String(SecureString::from(v)))
            }

            fn visit_unit<E: de::Error>(self) -> Result<ReplyValue, E> {
                Ok(ReplyValue::Null)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<ReplyValue, A::Error> {
                Vec::<ReplyValue>::deserialize(SeqAccessDeserializer::new(seq))
                    .map(ReplyValue::Array)
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<ReplyValue, A::Error> {
                let mut members = Members::default();
                loop {
                    match map.next_key_seed(NameSeed)? {
                        None => return Ok(ReplyValue::Object(members)),
                        Some(Name::Key(key)) => {
                            let value = map.next_value()?;
                            members.repeated |= members.by_key.insert(key, value).is_some();
                        }
                        Some(Name::Number) => {
                            let text = map.next_value::<&'de str>()?;
                            if map.next_key::<de::IgnoredAny>()?.is_some() {
                                return Err(de::Error::custom("a number holds exactly one entry"));
                            }
                            return Ok(ReplyValue::Number(SecureString::from(text)));
                        }
                    }
                }
            }
        }

        deserializer.deserialize_any(ReplyVisitor)
    }
}
