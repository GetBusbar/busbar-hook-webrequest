// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Verifies plugin source files do not import internal SDK wire paths directly.

const ROOT: &str = "busbar_plugin_sdk";

const MODULES: &[&str] = &[
    "__wire", "records", "ffi", "types", "call", "wire", "bridge", "kinds",
];

const PAIRS: &[(&str, &str)] = &[
    ("need", "need"),
    ("need", "ChainBytes"),
    ("host", "Host"),
    ("host", "HostFns"),
    ("secret", "tag"),
    ("auth", "tag"),
    ("hook", "tag"),
    ("export", "tag"),
    ("store", "tag"),
    ("plane", "tag"),
    ("transport", "tag"),
];

const ITEMS: &[&str] = &["Call", "RawOut", "Status", "HostFns"];

enum Tok {
    /// An identifier, a keyword or the glob `*`.
    Word(String),
    Path,
    Open,
    Close,
    Comma,
    Bang,
}

/// The wire paths `src` names, or hides behind an import, each with its line.
fn scan(src: &str) -> Vec<(usize, String)> {
    let toks = tokens(src);
    let mut found = Vec::new();
    for (i, (line, tok)) in toks.iter().enumerate() {
        if !matches!(tok, Tok::Word(word) if word == ROOT) {
            continue;
        }
        match toks.get(i + 1).map(|t| &t.1) {
            Some(Tok::Path) => {
                walk_tree(&toks, i + 2, &mut vec![ROOT.to_owned()], &mut found);
            }
            Some(Tok::Word(word)) if word == "as" => found.push((*line, format!("{ROOT} as"))),
            _ => {}
        }
    }
    found
}

fn walk_tree(
    toks: &[(usize, Tok)],
    at: usize,
    prefix: &mut Vec<String>,
    found: &mut Vec<(usize, String)>,
) -> usize {
    match toks.get(at) {
        Some((line, Tok::Word(seg))) => {
            prefix.push(seg.clone());
            let next = toks.get(at + 1).map(|t| &t.1);
            let ends_here = !matches!(next, Some(Tok::Path | Tok::Bang));
            if banned(&prefix[1..]) || (ends_here && hides_a_wire_path(&prefix[1..])) {
                found.push((*line, prefix.join("::")));
            }
            let end = match next {
                Some(Tok::Path) => walk_tree(toks, at + 2, prefix, found),
                // The alias is a new name, not a segment of an SDK path.
                Some(Tok::Word(word)) if word == "as" => at + 3,
                _ => at + 1,
            };
            prefix.pop();
            end
        }
        Some((_, Tok::Open)) => {
            let mut i = at + 1;
            while let Some((_, t)) = toks.get(i) {
                match t {
                    Tok::Close => return i + 1,
                    Tok::Comma => i += 1,
                    _ => {
                        let next = walk_tree(toks, i, prefix, found);
                        i = next.max(i + 1);
                    }
                }
            }
            i
        }
        _ => at,
    }
}

fn banned(path: &[String]) -> bool {
    match path {
        [first] => MODULES.contains(&first.as_str()) || ITEMS.contains(&first.as_str()),
        [first, second] => PAIRS.contains(&(first.as_str(), second.as_str())),
        _ => false,
    }
}

/// Whether a complete path imports the SDK root or a module that holds a wire item, so that a later path
/// can reach the item without naming the root.
fn hides_a_wire_path(path: &[String]) -> bool {
    let holds_wire = |module: &str| PAIRS.iter().any(|(first, _)| *first == module);
    let names_parent = |last: &str| matches!(last, "self" | "*");
    match path {
        [last] => names_parent(last) || holds_wire(last),
        [module, last] => names_parent(last) && holds_wire(module),
        _ => false,
    }
}

fn tokens(src: &str) -> Vec<(usize, Tok)> {
    let mut out = Vec::new();
    let (mut line, mut chars) = (1, src.chars().peekable());
    while let Some(c) = chars.next() {
        let mut look = chars.clone();
        match (c, look.next(), look.next()) {
            ('\n', _, _) => line += 1,
            ('/', Some('/'), _) => skip_to(&mut chars, &mut line, "\n"),
            ('/', Some('*'), _) => skip_to(&mut chars, &mut line, "*/"),
            ('"', _, _) => skip_string(&mut chars, &mut line, None),
            ('\'', Some('\\'), _) => skip_to(&mut chars, &mut line, "'"),
            ('\'', Some(_), Some('\'')) => {
                chars.nth(1);
            }
            (':', Some(':'), _) => {
                chars.next();
                out.push((line, Tok::Path));
            }
            ('{', _, _) => out.push((line, Tok::Open)),
            ('}', _, _) => out.push((line, Tok::Close)),
            (',', _, _) => out.push((line, Tok::Comma)),
            ('!', _, _) => out.push((line, Tok::Bang)),
            ('*', _, _) => out.push((line, Tok::Word("*".into()))),
            (c, _, _) if c.is_alphabetic() || c == '_' => {
                let mut word = String::from(c);
                while let Some(c) = chars.next_if(|c| c.is_alphanumeric() || *c == '_') {
                    word.push(c);
                }
                if matches!(word.as_str(), "r" | "br" | "cr") {
                    let mut ahead = chars.clone();
                    let mut hashes = 0;
                    while ahead.next_if_eq(&'#').is_some() {
                        hashes += 1;
                    }
                    if ahead.next_if_eq(&'"').is_some() {
                        chars = ahead;
                        skip_string(&mut chars, &mut line, Some(hashes));
                        continue;
                    }
                    // `r#name` is the identifier `name`, which the next turn lexes.
                    if word == "r" && chars.next_if_eq(&'#').is_some() {
                        continue;
                    }
                }
                out.push((line, Tok::Word(word)));
            }
            _ => {}
        }
    }
    out
}

type Chars<'a> = std::iter::Peekable<std::str::Chars<'a>>;

fn skip_to(chars: &mut Chars<'_>, line: &mut usize, end: &str) {
    let mut tail = String::new();
    for c in chars.by_ref() {
        if c == '\n' {
            *line += 1;
        }
        tail.push(c);
        if tail.ends_with(end) {
            return;
        }
    }
}

/// Skips to the end of a string. `raw` is the number of hashes that close a raw string, where a backslash escapes
/// nothing.
fn skip_string(chars: &mut Chars<'_>, line: &mut usize, raw: Option<usize>) {
    while let Some(c) = chars.next() {
        match c {
            '\\' if raw.is_none() => {
                chars.next();
            }
            '\n' => *line += 1,
            '"' if (0..raw.unwrap_or(0)).all(|_| chars.next_if_eq(&'#').is_some()) => return,
            _ => {}
        }
    }
}

fn scan_dir(dir: &std::path::Path, found: &mut Vec<String>) {
    for entry in std::fs::read_dir(dir).expect("src is readable") {
        let path = entry.expect("an entry").path();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_owned();
        if path.is_dir() {
            if name != "tests" {
                scan_dir(&path, found);
            }
        } else if name.ends_with(".rs") && !name.ends_with("tests.rs") {
            for (line, sdk_path) in scan(&std::fs::read_to_string(&path).expect("a source file")) {
                found.push(format!("{}:{line}: names `{sdk_path}`", path.display()));
            }
        }
    }
}

#[test]
fn the_source_names_no_sdk_wire_path() {
    let mut found = Vec::new();
    for krate in [
        env!("CARGO_MANIFEST_DIR"),
        concat!(env!("CARGO_MANIFEST_DIR"), "-plugin"),
    ] {
        scan_dir(&std::path::Path::new(krate).join("src"), &mut found);
    }
    assert!(
        found.is_empty(),
        "the typed interface hides the wire:\n{}",
        found.join("\n")
    );
}

#[test]
fn an_import_that_hides_a_wire_path_is_reported() {
    let missed: Vec<&str> = [
        "use busbar_plugin_sdk::hook; const T: u32 = hook::tag::VERDICT;",
        "use busbar_plugin_sdk::hook as h;",
        "use busbar_plugin_sdk::{hook, json};",
        "use busbar_plugin_sdk::hook::{self};",
        "use busbar_plugin_sdk::hook::{self as h};",
        "use busbar_plugin_sdk::hook::*;",
        "use busbar_plugin_sdk::*;",
        "use busbar_plugin_sdk as sdk; type H = sdk::ffi::Host;",
        "use busbar_plugin_sdk::{self as sdk};",
        "extern crate busbar_plugin_sdk as sdk;",
    ]
    .into_iter()
    .filter(|src| scan(src).is_empty())
    .collect();
    assert!(missed.is_empty(), "not reported:\n{}", missed.join("\n"));

    for src in [
        "busbar_plugin_sdk::export!(x::PLUGIN);",
        "use busbar_plugin_sdk::typed::hook::Point;",
        "use busbar_plugin_sdk::typed::hook::{self, Point};",
        "use busbar_plugin_sdk::{typed::hook as hook, json};",
        "use busbar_plugin_sdk::host::{level, HostExt as _};",
        "use busbar_plugin_sdk::json::{self as sdk_json, Value};",
    ] {
        let found = scan(src);
        assert!(found.is_empty(), "`{src}` is allowed, found {found:?}");
    }
}

#[test]
fn a_raw_identifier_does_not_hide_the_source_after_it() {
    let ffi_on_line_2 = [(2usize, "busbar_plugin_sdk::ffi".to_owned())];
    assert_eq!(
        scan("fn f(r#type: u8) {}\nuse busbar_plugin_sdk::ffi::Host;"),
        ffi_on_line_2
    );
    assert_eq!(scan("\nuse busbar_plugin_sdk::r#ffi::Host;"), ffi_on_line_2);

    for literal in [
        r###"r"busbar_plugin_sdk::ffi""###,
        r###"r#"a "quoted" busbar_plugin_sdk::ffi"#"###,
        r###"br#"a "quoted" busbar_plugin_sdk::ffi"#"###,
    ] {
        let quiet = format!("const S: T = {literal};");
        let found = scan(&quiet);
        assert!(found.is_empty(), "`{quiet}` names no path, found {found:?}");
        let loud = format!("{quiet}\nuse busbar_plugin_sdk::ffi::Host;");
        assert_eq!(scan(&loud), ffi_on_line_2, "after `{literal}`");
    }
}

#[test]
fn a_backslash_escapes_nothing_in_a_raw_string() {
    for literal in [r#"r"C:\""#, r#"br"C:\""#, r#"cr"C:\""#] {
        let src = format!("const S: T = {literal};\nuse busbar_plugin_sdk::ffi::Host;");
        assert_eq!(
            scan(&src),
            [(2usize, "busbar_plugin_sdk::ffi".to_owned())],
            "after `{literal}`"
        );
    }
    let escaped = r#"const S: T = "a \" busbar_plugin_sdk::ffi";"#;
    assert!(scan(escaped).is_empty(), "`{escaped}` names no path");
}
