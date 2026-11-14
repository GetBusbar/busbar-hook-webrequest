// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The per-target request template: built once per target, at open or configure, never per op, so
//! outside the request-path marker. Each op clones it ([`crate::door::Live::envelope`]).

use busbar_contract::abi::sdk::url::{self as sdk_url, Userinfo};
use url::Position;

use crate::config::Target;
use crate::wire::Request;

/// The request for `body` to `target`; the SDK's [`Request`] owns its bytes.
#[must_use]
pub fn request(target: &Target, body: Vec<u8>) -> Request {
    let url = &target.url;
    let path = &url[Position::BeforePath..Position::AfterQuery];
    Request {
        method: b"POST".to_vec(),
        target: if path.is_empty() {
            b"/"
        } else {
            path.as_bytes()
        }
        .to_vec(),
        fields: match basic_authorization(url) {
            Some(auth) => vec![
                (b"authorization".to_vec(), auth.into_bytes()),
                (b"content-type".to_vec(), b"application/json".to_vec()),
                (b"accept".to_vec(), b"*/*".to_vec()),
            ],
            None => vec![
                (b"content-type".to_vec(), b"application/json".to_vec()),
                (b"accept".to_vec(), b"*/*".to_vec()),
            ],
        },
        body,
        timeout_ms: u64::try_from(target.timeout.as_millis()).unwrap_or(u64::MAX),
    }
}

/// `Basic base64(user:pass)` from the validated URL's percent-decoded UTF-8 userinfo. Target
/// validation refuses invalid decoded text before this function runs, so no credential is silently
/// omitted or shortened. A header is sent for a non-empty username or a present password.
pub(crate) fn basic_authorization(url: &url::Url) -> Option<String> {
    sdk_url::basic_authorization(url.username(), url.password(), Userinfo::Utf8)
}
