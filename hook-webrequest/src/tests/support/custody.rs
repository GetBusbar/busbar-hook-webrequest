// The wipe proof (AGREED Q24; SDK-SAFE-TEST-HOST §3.4 `Watch`): the SDK boundary's one test
// allocator reads a named owner's initialized prefix as it is freed, and scans every block freed
// in an armed scope for a canary. This crate holds no allocator and no `unsafe` of its own.

pub(crate) use busbar_plugin_test::{Block, Watch};

#[global_allocator]
pub(crate) static ALLOCATOR: Watch = Watch::new();

/// What a wiped owner held as it was freed: no non-zero byte and no canary.
pub(crate) const WIPED: Option<Block> = Some(Block {
    nonzero: false,
    canary: false,
});
