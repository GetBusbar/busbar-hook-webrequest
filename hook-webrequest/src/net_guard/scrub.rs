// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The per-failure scrub: a failed exchange's text with the target's secret parts cut out. It runs
//! on the request path (once per failed exchange), so it stays under the request-path marker; the
//! parts it cuts by are computed once per target, at config time, by its parent.

use busbar_contract::abi::sdk::url as sdk_url;
use busbar_contract::secure::SecureString;

/// A part the scrub cuts by: readable text it hands the SDK an owned copy of.
pub trait Part: AsRef<str> + PartialEq {
    /// An owned copy of the part, for the list the SDK scrub consumes.
    fn copied(&self) -> String;
}

impl Part for String {
    fn copied(&self) -> String {
        self.clone()
    }
}

impl Part for SecureString {
    fn copied(&self) -> String {
        self.clone().into_string()
    }
}

/// Whether `text` holds `part`. A failure's words are short, where finding `part`'s first byte
/// (`str::find` of an ASCII char is a `memchr`) and comparing there costs less than setting up
/// `str::contains`'s searcher for every part. A longer text, whose scan could take `text` times
/// `part` steps, or a part that starts outside ASCII goes to `str::contains`.
fn holds(text: &str, part: &str) -> bool {
    const SHORT: usize = 256;
    let Some(&first) = part.as_bytes().first() else {
        return true;
    };
    if part.len() > text.len() {
        return false;
    }
    if text.len() > SHORT || !first.is_ascii() {
        return text.contains(part);
    }
    let last = text.len() - part.len();
    let mut from = 0;
    // `from` is always just past an ASCII byte (or 0), so a char boundary.
    while let Some(found) = text[from..].find(char::from(first)) {
        let at = from + found;
        if at > last {
            return false;
        }
        if &text.as_bytes()[at..at + part.len()] == part.as_bytes() {
            return true;
        }
        from = at + 1;
    }
    false
}

/// `text` (the host's words, which may quote the target) with every one of `parts`
/// ([`super::secret_parts`] in [`super::cut_order`], computed once per target) replaced by `***`
/// ([`sdk_url::scrub`], unquoted).
///
/// Only the parts that can be cut are handed over (copied, so the SDK wipes them): one `text`
/// holds, or one holding a `*`, which an earlier cut's `***` may complete. Any other part matches
/// at no step of the SDK's cuts (a cut joins what was around it with `***`, so a match a cut makes
/// spans a `*`), so leaving it out leaves every cut as it was, with one exception the loop keeps:
/// the SDK drops a part equal to the one before it, so two equal parts that only a left-out part
/// kept apart (in `parts` they are not adjacent) are kept apart by that part, which is as long as
/// they are (the order is by length) and cuts nothing. A failure then copies a few parts rather
/// than all of them. That reasoning needs `parts` in [`super::cut_order`] (what a
/// [`crate::door::Live`] holds); `parts` in any other order are all handed over, as written.
#[must_use]
pub fn scrub_into<P: Part>(text: &str, parts: &[P], mut list: Vec<String>) -> String {
    list.clear();
    let in_cut_order = parts.windows(2).all(|w| {
        let (longer, next) = (w[0].as_ref(), w[1].as_ref());
        !next.is_empty() && longer.len() >= next.len() && w[0] != w[1]
    });
    if !in_cut_order || parts.first().is_some_and(|p| p.as_ref().is_empty()) {
        // The SDK scrub consumes its list: every part, copied once per failed exchange text.
        list.extend(parts.iter().map(Part::copied));
        return sdk_url::scrub(text, list, false);
    }
    // The parts this text can be cut by, gathered into the list the SDK scrub consumes.
    let mut left_out: Option<&P> = None;
    let mut last_cut: Option<&P> = None;
    list.extend(
        parts
            .iter()
            .flat_map(|part| {
                let p = part.as_ref();
                if !p.is_empty() && (p.contains('*') || holds(text, p)) {
                    let between = left_out.take().filter(|_| last_cut == Some(part));
                    last_cut = Some(part);
                    [between, Some(part)]
                } else {
                    left_out = Some(part);
                    [None, None]
                }
            })
            .flatten()
            .map(Part::copied),
    );
    sdk_url::scrub(text, list, false)
}
