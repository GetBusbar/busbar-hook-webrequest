// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Policy check: the SDK row, the lock and the docs agree that the engine pin is the `engine-green` tag.

const TAG: &str = "engine-green";

fn read(rel: &str) -> String {
    let path = format!("{}/../{rel}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {path}: {e}"))
}

/// The text as one line, without comment markers and line wrapping.
fn prose(text: &str) -> String {
    text.split_whitespace()
        .filter(|word| *word != "#")
        .collect::<Vec<_>>()
        .join(" ")
}

#[test]
fn the_engine_pin_is_a_tag_and_is_documented_as_one() {
    let manifest = read("Cargo.toml");
    let row = manifest
        .lines()
        .find(|l| l.starts_with("busbar-plugin-sdk = "))
        .expect("the workspace SDK row");
    // A public export rewrites the row and the lock to a public revision, so there is no forge tag to check.
    if row.contains("://github.com/") {
        return;
    }
    assert!(row.contains(&format!(" tag = \"{TAG}\"")), "{row}");
    assert!(
        !row.contains(" rev = ") && !row.contains(" branch = "),
        "{row}"
    );

    let lock = read("Cargo.lock");
    let mut commits: Vec<&str> = lock
        .lines()
        .filter(|l| l.starts_with("source = ") && l.contains("GetBusbar/busbar.git"))
        .map(|source| {
            source
                .split_once(&format!("?tag={TAG}#"))
                .unwrap_or_else(|| panic!("not locked from the {TAG} tag: {source}"))
                .1
                .trim_end_matches('"')
        })
        .collect();
    commits.dedup();
    let [commit] = commits[..] else {
        panic!("Cargo.lock must lock one engine commit, found {commits:?}");
    };
    assert!(
        commit.len() == 40 && commit.bytes().all(|b| b.is_ascii_hexdigit()),
        "Cargo.lock names no full commit: {commit}"
    );

    // CI replaces the tag with the commit it resolved before it builds.
    let pin = read(".busbar-ref");
    assert!(
        [TAG, commit].contains(&pin.trim()),
        ".busbar-ref names neither {TAG} nor the locked commit: {pin}"
    );

    let contributing = prose(&read("CONTRIBUTING.md"));
    assert!(
        !contributing.contains("commit in `.busbar-ref`"),
        "CONTRIBUTING.md calls the {TAG} tag a commit"
    );
    for (name, text) in [
        ("CONTRIBUTING.md", contributing),
        ("Cargo.toml", prose(&manifest)),
    ] {
        assert!(
            text.contains(&format!("the `{TAG}` tag")) && text.contains("the exact commit"),
            "{name} must name the `{TAG}` tag and where the exact commit is recorded"
        );
    }
}
