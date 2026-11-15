// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A config naming the 1.5.5 module resolves through the loader's matcher: the linked row answers
//! to the names its door declares (its former names, then its alias), so `module: busbar-webrequest`
//! finds this plugin.

use busbar_plugin_loader::registry::{supported_abi, LinkedPlugin, PluginRegistry};
use busbar_plugin_loader::sign::{Manifest, FIRST_PARTY_PUBLISHER};

/// The 1.5.5 module name (`fixtures/manifest_1_5_5_busbar_webrequest.json`).
const FORMER_1_5_5: &str = "busbar-webrequest";

#[test]
fn a_config_naming_the_1_5_5_module_resolves_through_the_loader() {
    let manifest = Manifest {
        name: busbar_hook_webrequest::NAME.into(),
        alias: busbar_hook_webrequest::ALIAS.into(),
        kind: "hook".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        publisher: FIRST_PARTY_PUBLISHER.into(),
        abi_version: supported_abi("hook").unwrap_or_default(),
        ..Manifest::default()
    };
    let door = busbar_hook_webrequest::MACRO_DOOR;
    let registry = PluginRegistry::empty()
        .link(vec![
            LinkedPlugin::of_macro(manifest, door).with_former_names(door.former_names())
        ])
        .expect("the linked hook row links");
    let answered = registry
        .resolve(FORMER_1_5_5)
        .map(|plugin| plugin.manifest.name.clone());
    assert_eq!(answered.as_deref(), Some(busbar_hook_webrequest::NAME));
}
