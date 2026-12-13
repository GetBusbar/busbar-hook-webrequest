# Ordinary actual-product assertion migration

> **Historical record.** This table was written for the forwarder before its MIN-3 port (`07eb507`). Several
> owners it names (`forwarder.rs`, `target_custody.rs`, the `the_actual_*` / `actual_hook_*` tests,
> `Target::drop`) are not in this tree any more; the tests that exist are listed in the README's Tests section.

Historical framework source: core a35493a5e74cc935ff7dcc15c1af869290da91cb. All local framework macros, helper imports and kit dependency edges are removed. Actual linked and independently built dropped images are mandatory; BUSBAR_PLUGIN_CDYLIB names the fresh absolute image, with no stale scan or absent-image skip.

| Old assertion | Ordinary owner |
|---|---|
| Behavior parity, absolute request bytes, actionable diagnostics, refusal/error/URL canaries | Existing `forwarder.rs` both-origin script and named failure/configuration/canary tests, retained |
| Physical image distinction and identical actual Statements | `conformance.rs` image-address and declared-needs tests |
| ABI ±1 pack/linked/dropped-manifest errors and rebuild reason | `the_actual_kind_abi_is_checked_by_pack_linked_and_dropped_origins` |
| Layout ^1/0 pack and linked honest/own-row refusals | `the_actual_kind_layout_is_checked_under_honest_and_own_rows` |
| Valid-but-different Statement, both origins and restated version | `the_actual_statement_matches_each_row_manifest_and_restated_version` |
| Every other kind refused with honest actual product twins | `the_actual_image_is_refused_as_every_other_kind_through_both_origins` |
| Short order answer, same-ticket regrow/re-call and second-short fault | `actual_hook_short_order_answer_is_recalled_once_on_its_same_ticket`; exact two first entries, separate resumes, one network request, host buffers and zero leases |
| Facts/validate/refused opens/ready/duplicate open/refused refresh retaining state/valid refresh/tick/release/close/closed refusal | `actual_hook_lifecycle_refusals_ready_refresh_tick_and_close_keep_the_original_contract`, actual physical counters plus existing pending-refresh/configure tests |
| Configure, notify, status/describe and leased reply release | Existing ordinary script, configure/checkpoint/notification tests; management physical counters in the ordinary lifecycle test |
| Exact operation crossings and pending wake discipline | Actual public Instance.crossings/resumes snapshots in submit and sequential lifecycle calls; deadline_without_wake=0 |
| Declared needs and requested release profile | `declared_needs_and_requested_profile_match_the_actual_images` |
| Trusted local TLS, withheld anchors, actual HTTP framer route/body | `actual_hook_http_need_uses_trusted_tls_and_refuses_withheld_anchors`, both actual origins and real TCP/HTTP transport doors |
| Production destination guard refusal and operator-loopback positive control | `the_production_guard_refuses_private_and_metadata_dials_and_admits_operator_loopback` |
| Initialized URL/response/error byte wiping, unwind and unwiped control | Four existing `target_custody.rs` tests retained with local pre-System-deallocation initialized-owner observations; actual URL serialization coverage expands from three to six prefixes |

Generic loader source transfer: core 8227f0138ef2e44d4cefd25ce8fd3d51a9604b6a ordinary_load_negatives owns generic failed-ready/metadata safety; ef00f652 source ACK and actual GitHub image abd7663 own undeclared-need, cross-instance-connection and absent-table custody arms. Local per-product pack/origin/version/layout checks remain above. These are source ownership ACKs, not claims of root native qualification.

The synthetic Watched/OpenWatched positive hook adapter and its raw FakeHost/Far/TestIn helpers are deleted. The two Weak-context retirement predicates transfer to CURRENT core 10f75e9ee9826da02231d88da28806d2cd6f77f0 `crates/busbar-contract/src/abi/sdk/tests/hook_tests.rs::operation_context_follows_pending_custody_and_retires_without_slot_reuse`: DECIDE/TRANSFORM/NOTIFY at high slots40..63, original snapshot retention through resume, cancellation/terminal/close retirement and stale-generation cancellation isolation. Root explicitly ACKed this SDK boundary. Actual Forwarder target/wire/configuration/cancellation tests remain in this repository and still run through both real origins.

Retired framework-only checks: perturbing the retired recorder's counts; plane-only billable classes/layout; transport-only frame-piece; outbound-auth-only plants; newer-store-schema branch. The old hook inputs supplied no credentials and the framework canary returned early for this non-Secret kind; direct real URL/field canary tests remain substantive here. The old observer's reentry/syscall-error flags retire because the local fixed Cell state and volatile pre-free reads allocate nothing and perform no syscall; freed/reallocated/full-byte-read/wipe/control assertions remain.

Monday audit histories are both preserved. The actual applied mutex and full checkpoints retain serial configuration composition; the donor repeated-race test is adapted to the current typed API. Status preserves desired URL spelling and timeout values, while Target::drop and early-return Text/ParsedUrl guards wipe both raw and parsed URL owners. Checkpoints replay that spelling while deriving the same clamped effective timeout. The object-only guard retains original typed Config/Text parsing so partially parsed credentials remain guarded on syntax/type errors. The donor SSRF embedded-loopback fix, per-part and decoded canaries, clamp/refusal assertions and shared contract depth scanner remain.

Native source qualification follows on the frozen SHA and reconciled authored lock. Final SDK/CI composition remains separately qualified; no pin or oracle registry was retargeted here. Raw status Value/lease custody in the current SDK was reported to its production owner for final SDK closure.

## Webrequest application scenarios

The eight hook administration scenario files (18 tests, 257 assertions) are
core's admin-API tests, not this plugin's: they live in core at
`crates/busbar/src/tests/admin_application/`, mounted by core's own
`distribution.rs` (OP-H4). This repository keeps no copy and declares no test
context. The former-name assertion of `tests/root/migration_table.rs` is
carried by the plugin header itself (`former_names: "webrequest,busbar-webrequest"`
in `hook-webrequest/src/lib.rs`).
