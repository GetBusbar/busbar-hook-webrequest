//! Dependency policy (Aikido 66266449): no lockfile of this repository may resolve
//! `pin-project-lite` below 0.2.19.

fn meets_minimum(version: &str) -> bool {
    // Cargo supplies valid SemVer. Build metadata has no precedence, even if it contains a hyphen.
    let version = version.split_once('+').map_or(version, |(v, _)| v);
    let (core, stable) = version
        .split_once('-')
        .map_or((version, true), |(v, _)| (v, false));
    let mut parts = core
        .split('.')
        .map(|n| n.parse::<u64>().expect("numeric version component"));
    let [major, minor, patch] =
        std::array::from_fn(|_| parts.next().expect("three version components"));
    (major, minor, patch, stable) >= (0, 2, 19, true)
}

#[test]
fn prereleases_precede_the_corresponding_stable_release() {
    assert!(!meets_minimum("0.2.18"));
    assert!(!meets_minimum("0.2.19-rc.1"));
    assert!(!meets_minimum("0.2.19-rc.1+build"));
    assert!(meets_minimum("0.2.19"));
    assert!(meets_minimum("0.2.19+build-1"));
    assert!(meets_minimum("0.2.20-rc.1"));
}

#[test]
fn lockfiles_resolve_pin_project_lite_at_0_2_19_or_newer() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
    let mut checked = 0;
    for rel in ["Cargo.lock", "fuzz/Cargo.lock"] {
        let path = format!("{root}/{rel}");
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let mut lines = text.lines();
        while let Some(line) = lines.next() {
            if line.trim() != "name = \"pin-project-lite\"" {
                continue;
            }
            let version = lines
                .next()
                .unwrap_or("")
                .trim()
                .trim_start_matches("version = ")
                .trim_matches('"');
            assert!(
                meets_minimum(version),
                "{rel} resolves pin-project-lite {version}; 0.2.19 or newer is required"
            );
            checked += 1;
        }
    }
    assert!(
        checked > 0,
        "no pin-project-lite entry found in any lockfile"
    );
}
