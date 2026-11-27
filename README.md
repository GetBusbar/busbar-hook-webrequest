<!-- fleet:header:begin (rendered by `busbar-release plugin heal` from example-private/busbar-release template/ and busbar's plugins.yaml; edit it there) -->
# busbar-hook-webrequest

A transparent HTTP forwarder that POSTs each decide/transform/notify op envelope to an operator-configured URL and returns the capped JSON reply (configure, status and describe are answered by the plugin itself): a busbar first-party kind:hook plugin (dlopen cdylib).

| kind | alias | crate | busbar | license |
|---|---|---|---|---|
| `hook` | `webrequest` | `busbar-hook-webrequest-plugin` | 1.6.0 (pinned in `.busbar-ref`) | Apache-2.0 |

<!-- fleet:header:end -->

## What it is for

[![Coverage](https://codecov.io/gh/GetBusbar/busbar-hook-webrequest/branch/dev/graph/badge.svg)](https://codecov.io/gh/GetBusbar/busbar-hook-webrequest)

**v1.6.0.** The first-party, signed `kind: hook` plugin for
[busbar](https://getbusbar.com): a transparent HTTP forwarder that POSTs
each per-request hook op envelope (`decide` / `transform` / `notify`) to an
operator-configured URL and turns the capped JSON reply into the hook's
verdict (`hook-webrequest/src/reply.rs`: the status rule, the caps, and
what the target's JSON means). The settings document is the plugin's own
(`describe`, `check`, `open`); it is never POSTed.

It implements the hook kind's `Hook` trait (`on_io`, via
[`busbar-plugin-abi`](https://github.com/GetBusbar/busbar/tree/main/crates/busbar-plugin-abi)'s
`plugin!`) and has both doors: built as a `cdylib` with the `dropped-in` feature it is a signed tarball
busbar `dlopen`s in-process (never spawned as a separate process), and as
an `rlib` a busbar build can link it — the same boundary
either way. `hook-webrequest-plugin/tests/conformance.rs` runs the SDK's hook and migrate suites over the image and checks both images'
kind ABI, layout, statement and declared needs.


- **Migration** off the retired socket/webhook hook transport: point
  `settings.url` at the same service the 1.5.5 `route: webhook` setting named. The
  exchange is the same (`{op, ...projection}` POST → a
  `{order|abstain|reject|restrict|rewrite}` reply); the projection is now the generic
  hook view (see "Differences from 1.5.5").
- **Output screening.** A POST with `"op":"decide"` and `"stage":{"at":"output"}` asks the
  operator service to screen the plane's output before delivery. Read the declared type from
  `request.content_type` and the document from `request.content` (JSON) or
  `request.content_base64` (base64-encoded bytes). Screen the whole document, including reasoning
  text. Return `{"abstain":true}` to allow it or a rejection such as
  `{"reject":{"status":403,"message":"Output refused"}}` if screening fails or the service
  cannot screen the document. Core refuses other verdicts at this stage.
- **Failures are failures.** A `decide` or `transform` whose forward fails (transport, timeout,
  a non-2xx status (including a redirect or 600–999), an empty reply (a `204` included),
  or an oversize, over-deep or not-JSON reply) FAILS the hook, so the hook binding's `on_error` applies. A reply
  the target sends deliberately (`{}`, `{"abstain":true}`) is an abstain. A malformed verdict (a bad
  `order`, `restrict` or `rewrite`) fails the hook the same way. A `notify` is fire-and-forget.
- **Isolation** of untrusted hook logic: the untrusted brain runs
  *remotely* behind this trusted, signed, `dlopen`'d forwarder. The
  forwarder decides what is POSTed and where; core carries it over the
  forwarder's one declared FETCH need.

### The security stance

- **The endpoint is core's to judge.** The plugin opens no socket, does no
  TLS and enforces no timeout: `check` states the configured URL as the one
  endpoint its FETCH need will use, under the loopback-allowed egress class,
  and core judges it (scheme, loopback, private and metadata hosts, plaintext)
  and resolves and pins a host name, so an answer that turns internal later
  (DNS rebinding) is refused before anything is dialed. The plugin itself
  refuses only what it can judge from the text: a URL that does not parse, a
  scheme other than `http`/`https`, no host, an ambiguous `@` after the host,
  and a credential Basic authorization cannot carry.
- **Redirects are never followed.** The plugin has no HTTP client of its own.
  For `decide` and `transform`, a 3xx reply fails with "redirect not
  followed". A `notify` keeps the 1.5.5 fire-and-forget behavior: it is a
  status-only FETCH, so a 2xx or 3xx acknowledges delivery without reading the
  response body; any other final status logs a dropped notification. None of
  these operations follows a redirect, so a target cannot redirect the plugin
  to an internal host.
- **Timeouts and caps**: core applies the instance's `limits.timeout_ms` to
  the FETCH. `decide`/`transform` state a 64 KiB `max_body`, so a larger
  reply fails. Decision replies are depth-guarded before parse (past 128
  levels, `MAX_REPLY_DEPTH`, scanned by `reply::exceeds_max_depth`) — a
  hostile or buggy target cannot blow the stack or get an oversized reply
  relayed.
- **Userinfo stripped** from every error string, so a `user:pass@`
  embedded in the operator's URL never reaches a logged error.
- **Grants are core-enforced, never plugin-driven**: this forwarder only
  relays whatever `payload` busbar core chose to project. Its signed
  manifest declares `needs` (the intent it must relay); core still sends
  content only if the operator also grants it.

See the doc comments at the top of [`hook-webrequest/src/lib.rs`](hook-webrequest/src/lib.rs) and
[`hook-webrequest/src/settings.rs`](hook-webrequest/src/settings.rs) for the full design rationale.

## Config

| Setting | Required | Default | Notes |
|---|---|---|---|
| `url` | yes | — | The `http://` or `https://` URL each hook op envelope is POSTed to. A `user:pass@` in it becomes the Basic `authorization` header and leaves the URL; the fragment is never sent. Where it may point is core's egress policy (see above). |
| `timeout_ms` | no | — | The 1.x per-op timeout. `open` moves it to core's `limits.timeout_ms`, clamped to `[1, 5000]` (`MAX_TIMEOUT_MS` in `hook-webrequest/src/settings.rs`, logged under 7154 when clamped), and settles the bag without it; `null` is dropped and sets no limit. Absent, the plugin sets no limit and core's own applies; the settings schema states 1.5.5's `5000` as its default, so a config form that fills defaults writes a 5000 ms limit. |

Any other key is ignored, as 1.5.5 ignored it (so a 1.5.5 document still opens), and logged by name as a warning in the plugin's own log at `open`.

## Build

Needs a Rust toolchain ([rustup](https://rustup.rs); `rust-toolchain.toml`
pins the version CI uses).

```sh
cargo build --release -p busbar-hook-webrequest-plugin --features dropped-in      # cdylib: target/release/libbusbar_hook_webrequest_plugin.{so,dylib}
cargo test                 # unit tests and the linked/dropped-in conformance suites
cargo clippy --all-targets -- -D warnings
cargo fmt --all -- --check
```

### Dependencies

The one busbar crate this plugin names is `busbar-plugin-abi` (plus
`busbar-plugin-test`, dev-only, for the conformance suites and the test
host) — a `git` dependency on [GetBusbar/busbar](https://github.com/GetBusbar/busbar)
pinned to a core revision in the workspace `Cargo.toml`. CI checks that
every manifest rev and the lockfile agree with that pin.

### Pack and sign

Once built, the cdylib is packed and signed like any other busbar plugin
— see
[`docs/plugins.md`](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md#signing-and-packaging)
in busbar for the full reference (`busbar-plugin-pack` is built with
`cargo build --release -p busbar-plugin-loader --features pack --bin busbar-plugin-pack`). In short:

```sh
BUSBAR_SIGN_KEY=<signing key> busbar-plugin-pack pack \
    --lib target/release/libbusbar_hook_webrequest_plugin.so \
    --name busbar-hook-webrequest --alias webrequest --kind hook \
    --version 1.6.0 --publisher busbar \
    --license Apache-2.0 \
    --needs-prompt rw --needs-user ro \
    --out busbar-hook-webrequest-1.6.0-x86_64-linux.tar.gz
```

`--needs-prompt` / `--needs-user` declare this plugin's grant intent in
the signed manifest — set them to whatever the deployment's hook
`prompt:`/`user:` grant requires; core enforces the actual projection, so
the plugin can never receive more than it declares. For local
development without a signing key, `busbar-plugin-pack pack
--allow-unsigned` produces a tarball busbar loads only under
`plugins.trust.allow_unsigned: true`.

Drop the resulting tarball into busbar's configured `plugins.dir` and
reference it as a hook module — see
[`docs/plugins.md`](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md#hook-plugins-kind-hook)
for the `hooks:` wiring (`kind: hook`, `settings: { url: ... }`).

## Tests

`cargo test` runs the pure unit tests (`hook-webrequest/src/tests/*`: `settings_tests.rs` the
settings document, the credential rules and the 1.x `timeout_ms` conversion, `projection_tests.rs`
and `generic_view.rs` the op envelope built from the hook view, `reply_tests.rs` the status rule,
the caps and the reply's meaning as a verdict, and `forwarder_tests.rs` the FETCH headers and how a
failed FETCH fails the hook) and the plugin crate's integration tests
(`hook-webrequest-plugin/tests/`):

- `conformance.rs`: the SDK's hook suite and `migrate` suite over the image, with and without a
  credential in the url, against a scripted `FakeNeeds` target;
- `url_credential.rs`: a credential refusal stops `check` and `open` with R_CONFIG, echoes none of
  the credential and sends nothing;
- `errors.rs`: `docs/diagnostics.json` against the declared error numbers;
- `abi_scan.rs`: no test-reachable file holds `unsafe` or a raw back door the safe test host replaces.

## Differences from 1.5.5

Valid, well-formed settings and replies behave as in 1.5.5 except where an entry below says
otherwise. The historical baseline here is `webrequest-hook` tag `v1.0.6`, whose `.busbar-ref`
pins busbar 1.5.5; core 1.5.5 registers that external plugin in `plugins.yaml`.

- **The projection is the generic hook view.** The hook forwards the view's records as they are and
  names no plane's request format. `request` carries `group` (the
  member group the request walks), `fields` (the plane's declared projection fields, text values,
  keys in byte order), `content_type` and the plane's content document as `content` (when it is
  JSON) or `content_base64` (otherwise), and `user`. Each candidate carries `member`, `provider`
  (the providers-library entry), `tags`, `labels` (the member's key/value attributes, e.g. each capacity it states as `capacity.<name>`), `cost` (one
  `{class, expected_units, price_per_unit}` per cost term, `null` for an unpriced term) and the live
  signals; `stage.member` names the attempt's member. The 1.5.5 members `model`, `pool`,
  `ingress_protocol`, `has_tools`, `message_count`, `total_chars`, `max_tokens`, `stream`,
  `messages`, `system`, `context_max` and `cost_per_mtok` are no longer invented by the hook: the
  plane states what it projects. Core names only the kind-level fields (`ingress_protocol`,
  `total_chars`, `stream`, and behind the grants `end_user` and `request_text_complete`); a count
  of the plane's own parts is a field only that plane states. The models plane states
  `message_count`, `system_chars`, `tool_count` and `max_tokens`; the tools, agents and decisions
  planes state no turn count or system chars. A view stating one field or label key twice fails the hook.
- **A rewrite is the plane's document, opaque.** `rewrite` is the replacement content document (any
  JSON object or array, passed on as the same JSON document; a 1.5.5 `{"messages": [..]}` document included) or
  `rewrite_base64` its bytes; the plane that declared the content type judges it. An empty
  `messages` array is no longer read as an abstain: send `{}` or `{"abstain": true}`.
- **Only 2xx replies carry decisions or rewrites.** The 1.5.5 client's treatment of 600–999 as
  successful responses is no longer preserved. These statuses fail the hook so `on_error` applies.
  A notify still acknowledges 2xx/3xx delivery without reading a reply; other final statuses log a
  dropped notification.
- **Invalid percent-decoded UTF-8 userinfo is refused at check and open.** The 1.5.5 client
  silently omitted a non-UTF-8 username or replaced a non-UTF-8 password with an absent password.
  The new refusal echoes no credential.
  Valid UTF-8 credentials, including percent-encoded Unicode and password colons, are unchanged.
- **A user name holding an encoded `:` is refused.** A `settings.url` such as
  `https://us%3Aer:pw@host/` is refused at `check` and `open` (BUSBAR-7153), in words
  that echo none of the userinfo. The 1.5.5 client sent it as `Basic base64(us:er:pw)`, which a
  receiver reads as user `us` (RFC 7617: the first `:` ends the user-id), so the target saw the
  wrong credential. Write a `:` meant for the password after the first `:`.
- **A failed `decide` or `transform` is a failure.** A transport failure, timeout, error status,
  redirect or invalid reply fails the hook, so the hook binding's `on_error` applies. The historical
  `v1.0.6` forwarder answered `{}` for either operation instead. Later external-plugin source
  introduced a fallible `decide_result`; the released tag itself did not expose that failure.
- **A 3xx reply fails `decide` and `transform`** ("redirect not followed"). The 1.5.5 forwarder did
  not follow it either but read the redirect's body as the reply; busbar 1.5.5's sidecar contract
  already called any non-2xx status an error and required a reply to ride a 2xx. A `notify` still
  counts a 3xx as delivered.
- **`timeout_ms` is a core limit now.** `open` moves a 1.x `timeout_ms` to the instance's
  `limits.timeout_ms` (clamped to `[1, 5000]` as 1.5.5 clamped it) and settles the bag without it;
  `null` is dropped and sets no limit.
- **A control character in the userinfo is refused.** A raw or percent-encoded tab, CR, LF or other
  ASCII control character in the user or password of `settings.url` is refused at `check` and `open`
  (RFC 7617), however the slashes after the scheme are written; the URL parser would otherwise drop
  or send it and the target would see a different credential.

## License

Apache-2.0. See [LICENSE](LICENSE).
