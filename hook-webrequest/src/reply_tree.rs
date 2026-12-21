// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Order-preserving JSON value tree for hook target replies.
//! Preserves duplicate keys so `reply::interpret` can fail closed, preserves insertion order on
//! unread subtrees, preserves exact numeric lexemes, and writes object members in sorted key order.

use std::fmt;

use busbar_plugin_sdk::json as sdk_json;
use busbar_plugin_sdk::secure::SecureVec;
use serde::de::{self, Deserialize, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::ser::{Serialize, SerializeMap, Serializer};

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ReplyValue {
    Null,
    Bool(bool),
    Number(sdk_json::Number),
    String(String),
    Array(Vec<ReplyValue>),
    Object(Vec<(String, ReplyValue)>),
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
            Self::Number(n) if n.as_str() != "-0" => n.as_i64(),
            _ => None,
        }
    }

    pub(crate) fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Number(n) => n.as_u64(),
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

    pub(crate) fn as_object(&self) -> Option<&[(String, ReplyValue)]> {
        match self {
            Self::Object(members) => Some(members.as_slice()),
            _ => None,
        }
    }

    pub(crate) fn get(&self, key: &str) -> Option<&ReplyValue> {
        let Self::Object(members) = self else {
            return None;
        };
        members.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v)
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

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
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

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<ReplyValue, E> {
                Ok(ReplyValue::Number(sdk_json::Number::from(v)))
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<ReplyValue, E> {
                Ok(ReplyValue::Number(sdk_json::Number::from(v)))
            }

            fn visit_f64<E: de::Error>(self, v: f64) -> Result<ReplyValue, E> {
                sdk_json::Number::from_f64(v)
                    .map(ReplyValue::Number)
                    .ok_or_else(|| E::custom("JSON number out of range"))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<ReplyValue, E> {
                Ok(ReplyValue::String(v.to_owned()))
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<ReplyValue, E> {
                Ok(ReplyValue::String(v))
            }

            fn visit_unit<E: de::Error>(self) -> Result<ReplyValue, E> {
                Ok(ReplyValue::Null)
            }

            fn visit_none<E: de::Error>(self) -> Result<ReplyValue, E> {
                Ok(ReplyValue::Null)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<ReplyValue, A::Error> {
                let mut items = Vec::new();
                while let Some(item) = seq.next_element()? {
                    items.push(item);
                }
                Ok(ReplyValue::Array(items))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<ReplyValue, A::Error> {
                let mut members = Vec::new();
                let mut next = match map.next_key_seed(FirstKeySeed)? {
                    None => return Ok(ReplyValue::Object(members)),
                    Some(FirstKey::Number) => {
                        let lexeme = map.next_value::<&'de str>()?;
                        if map.next_key::<de::IgnoredAny>()?.is_some() {
                            return Err(de::Error::custom("a number holds exactly one entry"));
                        }
                        return sdk_json::parse::<sdk_json::Number>(lexeme.as_bytes())
                            .map(ReplyValue::Number)
                            .map_err(de::Error::custom);
                    }
                    Some(FirstKey::Text(key)) => Some(key),
                };
                while let Some(key) = next {
                    let value = map.next_value()?;
                    members.push((key, value));
                    next = map.next_key::<String>()?;
                }
                Ok(ReplyValue::Object(members))
            }
        }

        deserializer.deserialize_any(ReplyVisitor)
    }
}

impl Serialize for ReplyValue {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Null => serializer.serialize_unit(),
            Self::Bool(b) => serializer.serialize_bool(*b),
            Self::Number(n) => n.serialize(serializer),
            Self::String(s) => serializer.serialize_str(s),
            Self::Array(items) => items.serialize(serializer),
            Self::Object(members) => {
                let mut ordered: Vec<(&str, &ReplyValue)> =
                    members.iter().map(|(k, v)| (k.as_str(), v)).collect();
                ordered.sort_by(|a, b| a.0.cmp(b.0));
                let mut map = serializer.serialize_map(Some(ordered.len()))?;
                for (k, v) in ordered {
                    map.serialize_entry(k, v)?;
                }
                map.end()
            }
        }
    }
}
