// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The dropped-in image: the release cdylib CI builds with the `dropped-in` feature and names in
//! `BUSBAR_PLUGIN_CDYLIB`. An unset variable or a missing library FAILS here, never skips (CONTRIBUTING.md).
//!
//! The image must export `busbar_plugin`, state the former names the linked header states, and carry the stamp
//! contract the linked header carries (kind, contract numbers, wire fingerprints, kind revision, engine range), so a
//! header that diverges between the linked rlib the other tests drive and the shipped cdylib fails in this repository.
//! The export is checked against ELF dynamic symbols or Mach-O external text symbols. The stamp and names
//! are byte matches. The conformance runner (`testing/conformance/cases.toml`) uses the real loader to check
//! the header returned by `busbar_plugin` and exercise the image. A test here may not dlopen (`unsafe_code`
//! is forbidden and busbar-plugin-sdk is the one busbar dependency).

use std::path::PathBuf;

use busbar_plugin_sdk::ffi::header::{STAMP_SIZE, SYMBOL};
use busbar_plugin_sdk::ffi::image::Admitted;

/// The cdylib `BUSBAR_PLUGIN_CDYLIB` names. Unset, relative or missing panics.
fn dropped_path() -> PathBuf {
    let path = PathBuf::from(std::env::var_os("BUSBAR_PLUGIN_CDYLIB").expect(
        "BUSBAR_PLUGIN_CDYLIB is unset: CI exports the absolute path of the release cdylib built with `dropped-in`",
    ));
    assert!(
        path.is_absolute() && path.is_file(),
        "BUSBAR_PLUGIN_CDYLIB must name the existing absolute cdylib, not {}",
        path.display()
    );
    path
}

fn dropped_image() -> Vec<u8> {
    let path = dropped_path();
    std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn linked() -> Admitted {
    Admitted::linked(&busbar_hook_webrequest::PLUGIN).expect("a linked image")
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// Apple's nm lists only defined external names in the code section. Mach-O prefixes C names with `_`.
#[cfg(target_os = "macos")]
fn exports_function(symbol: &[u8]) -> bool {
    let output = std::process::Command::new("/usr/bin/nm")
        .args(["-gUj", "-s", "__TEXT", "__text"])
        .arg(dropped_path())
        .output()
        .expect("run nm on BUSBAR_PLUGIN_CDYLIB");
    assert!(
        output.status.success(),
        "nm failed ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    output
        .stdout
        .split(|&b| b == b'\n')
        .any(|name| name.strip_prefix(b"_") == Some(symbol))
}

/// Only defined, global or weak, default-visibility functions in the ELF dynamic symbol table count.
#[cfg(not(target_os = "macos"))]
fn exports_function(symbol: &[u8]) -> bool {
    let image = &dropped_image();
    assert!(
        image.starts_with(b"\x7fELF\x02\x01"),
        "BUSBAR_PLUGIN_CDYLIB is not an ELF64 little-endian image"
    );
    const SHT_DYNSYM: usize = 11;
    // ELF64 header: e_shoff, e_shentsize, e_shnum. Section header: sh_type, sh_offset, sh_size, sh_link, sh_entsize.
    let (shoff, shentsize, shnum) = (le(image, 0x28, 8), le(image, 0x3a, 2), le(image, 0x3c, 2));
    for sh in (0..shnum).map(|i| shoff + i * shentsize) {
        if le(image, sh + 4, 4) != SHT_DYNSYM {
            continue;
        }
        let (off, size, entsize) = (
            le(image, sh + 0x18, 8),
            le(image, sh + 0x20, 8),
            le(image, sh + 0x38, 8),
        );
        assert!(entsize >= 24, "a .dynsym entry is 24 bytes");
        let strtab = shoff + le(image, sh + 0x28, 4) * shentsize;
        let start = le(image, strtab + 0x18, 8);
        let strings = &image[start..start + le(image, strtab + 0x20, 8)];
        // Elf64_Sym: st_name, st_info (bind << 4 | type), st_other (visibility), st_shndx.
        for sym in (off..off + size).step_by(entsize) {
            let (info, other, shndx) = (image[sym + 4], image[sym + 5], le(image, sym + 6, 2));
            let (bind, kind) = (info >> 4, info & 0xf);
            if shndx != 0 && matches!(bind, 1 | 2) && kind == 2 && other & 3 == 0 {
                let name = &strings[le(image, sym, 4)..];
                let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
                if &name[..end] == symbol {
                    return true;
                }
            }
        }
    }
    false
}

/// The little-endian unsigned integer of `n` bytes at `at`.
#[cfg(not(target_os = "macos"))]
fn le(image: &[u8], at: usize, n: usize) -> usize {
    image[at..at + n]
        .iter()
        .rev()
        .fold(0, |value, &b| (value << 8) | usize::from(b))
}

/// The stamp words both builds must agree on: magic through `core_abi` (bytes 0..36) and `layout` through
/// `engine_max` (40..88). `flags` (local-build bit), name, version, target and build id are per-build.
fn contract(stamp: &[u8]) -> (&[u8], &[u8]) {
    (&stamp[..36], &stamp[40..88])
}

#[test]
fn the_dropped_image_exports_busbar_plugin() {
    let symbol = SYMBOL.strip_suffix(b"\0").unwrap_or(SYMBOL);
    assert!(
        exports_function(symbol),
        "the cdylib exports no `busbar_plugin` function: was it built with `--features dropped-in`?"
    );
}

#[test]
fn the_dropped_image_states_the_linked_former_names() {
    let names = linked().former_names();
    assert!(!names.is_empty(), "the linked header states former names");
    assert!(
        contains(&dropped_image(), names.as_bytes()),
        "the cdylib does not state the linked header's former names `{names}`"
    );
}

#[test]
fn the_dropped_image_carries_the_linked_stamp_contract() {
    let stamp = linked().stamp().0;
    let want = contract(&stamp);
    let image = dropped_image();
    assert!(
        image
            .windows(STAMP_SIZE)
            .any(|window| contract(window) == want),
        "the cdylib carries no stamp whose kind, contract numbers and fingerprints equal the linked header's"
    );
}
