# busbar-hook-webrequest

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Busbar](https://img.shields.io/badge/busbar-1.6.0-0A66C2)](https://getbusbar.com)
[![Plugin kind](https://img.shields.io/badge/kind-hook-2ea043)](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md)

A transparent HTTP forwarder for [Busbar](https://getbusbar.com). It POSTs each per-request hook op
envelope (`decide`, `transform`, `notify`) to an operator-configured URL and turns the capped JSON
reply into the hook's verdict. It is a first-party `kind: hook` plugin, canonical name
`busbar-hook-webrequest`, config alias `webrequest` (former names `webrequest` and
`busbar-webrequest` also resolve). It is **not linked into the default Busbar 1.6.0 binary**: it is
installed as a signed plugin tarball.

| kind | alias | crate | busbar | license |
|---|---|---|---|---|
| `hook` | `webrequest` | `busbar-hook-webrequest-plugin` | 1.6.0 | Apache-2.0 |

Use it to run untrusted or fast-changing hook logic remotely. The untrusted logic stays in your
service, behind this signed, in-process forwarder, and core carries the exchange over the
forwarder's single declared FETCH need.

## Installation and enabling (Busbar 1.6.0)

Put the signed `busbar-hook-webrequest-<version>-<target>.tar.gz` in Busbar's plugin directory and
enable dynamic plugins:

```yaml
plugins:
  enabled: true
  dir: plugins
```

Busbar verifies first-party signed tarballs when it loads them, with no extra trust configuration:
the ECDSA P-256 root keys compiled into the binary verify the plugin's keys document, and the
release signer that document authorizes verifies the release manifest that lists the plugin's
SHA-256. A plugin that fails the chain is refused at load. `busbar --list-plugins` only inventories
the manifests in the plugin directory; it does not verify signatures or prove admission. Check a
config with `busbar --validate`. See
[`docs/plugins.md`](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md) for plugin
directories and fetching, and
[`docs/verify.md`](https://github.com/GetBusbar/busbar/blob/main/docs/verify.md) for verifying
release signatures.

Busbar `dlopen`s the plugin in-process; it never runs as a separate process. The same logic crate
(`busbar-hook-webrequest`) is also an `rlib` that a custom Busbar build can link, with the same
boundary either way.

## Configuration

Declare a named instance under `hooks:` and attach it by bare name to a pool:

```yaml
plugins:
  enabled: true
  dir: plugins

hooks:
  remote-policy:
    kind: gate
    module: webrequest
    settings:
      url: https://policy.example.com/busbar/hook

pools:
  chat:
    # `my-model` stands for a model already declared under `pools.models`. The models plane
    # refuses an empty pool and any member that `pools.models` does not declare.
    members: [my-model]
    hooks: [remote-policy]
```

Setting `kind: gate` is required to enforce routing or screening decisions. A hook definition with
no `kind:` defaults to `kind: tap` (an audit-only observer that receives `notify` calls and never
reads or enforces replies).

The hook serves the route (`decide`), rewrite (`transform`) and notify (`notify`) points. Core
applies the following, not the plugin:

- the binding's `on_error` policy when a `decide` or `transform` fails;
- the hook's `hooks.<name>.timeout_ms` for the FETCH;
- the `prompt:` / `user:` grants that decide which content and identity reach the envelope.

`url` may be written as a secret reference. Core resolves it to a plain string before `check` and
`open`.

### Settings

| Key | Type | Required | Default | Constraints |
|---|---|---|---|---|
| `url` | string | yes | — | Must parse as an `http://` or `https://` URL with a host. Any `user:pass@` userinfo is removed from the URL and sent as a `Basic` `authorization` header. The fragment is never sent. See [URL and credential rules](#url-and-credential-rules). |
| `timeout_ms` | unsigned integer that fits `u64`, or `null` | no | none (schema states `5000`) | Legacy key. `open` moves it to core's `hooks.<name>.timeout_ms` limit, clamped to `[1, 5000]` (a clamp is logged under 7154), and removes it from the settled settings. A float (`1.0`), `-0` or a value past `u64` is refused. `null` is dropped and sets no limit. When absent, the plugin sets no limit and core's own applies. Because the settings schema states `5000` as the default, a config form that fills in defaults writes a 5000 ms limit. |

Other rules:

- The settings must be a JSON object. Stating a key twice, at any depth, is refused.
- Any other key is ignored so that older documents still open. `open` logs each ignored key by
  name as a warning.
- Every refusal is raised at `check` and at `open` as `R_CONFIG` under error 7153. On a reload,
  the previous instance keeps serving.
- A settings document without `timeout_ms` is already canonical, so nothing is written back.

### URL and credential rules

The plugin judges only what it can read from the text of the URL. It refuses:

- a URL that does not parse, uses a scheme other than `http`/`https`, or names no host;
- userinfo without a host (`https://user:pw@/x`);
- an ambiguous `@` after the host (`https://tok/en@hooks.example/x`), where a credential could be
  dialed as a host. Write an `@` meant for the path as `%40`;
- a user name that contains an encoded `:` (`%3A`). Basic authorization cannot carry it (RFC 7617:
  the first `:` ends the user-id), so put a `:` meant for the password after the first `:`;
- userinfo that is not valid UTF-8 after percent-decoding;
- a raw or percent-encoded ASCII control character (tab, CR, LF, DEL, …) in the user or password.

Refusal text echoes at most the scheme (`https://***`) and never the userinfo. Valid UTF-8
credentials, including percent-encoded Unicode and colons in the password, are accepted.

## Behavior

### The exchange

Each op is one `POST` to `url` with these headers:

- `content-type: application/json`;
- `accept: */*`;
- `authorization: Basic …`, only when the URL carried a credential.

The body is the op envelope: `{"candidates":[..],"context":{..},"request":{..},"stage"?:{..},"op":".."}`.
Keys are in byte order, with `op` last.

- **`request`**:
  - `group`: the member group the request walks;
  - `fields`: the plane's declared projection fields, as text values with keys in byte order;
  - `content_type`;
  - the plane's content document, as `content` when it is JSON and `content_base64` otherwise;
  - `prior_tail_base64`: on a later window of a streamed output, the end of what was already
    released just before this content (see [Output screening](#output-screening));
  - `user`: `key_id`, `key_name` and `user`, when granted.
- **`candidates[]`**:
  - `idx`, `member` and `provider` (the providers-library entry), plus `tier` when present;
  - `tags` and `labels` (the member's key/value attributes);
  - `cost`: one `{class, expected_units, price_per_unit}` per cost term, with `price_per_unit: null`
    for an unpriced term;
  - live signals: `weight`, `available_concurrency` (`4294967295` means uncapped), `latency_ms`,
    `rate_headroom` and `budget_remaining` (request count for a candidate, whereas
    `context.budget_remaining` is in micro-units).
- **`context`**: `budget` buckets (with `budget_group` and `spend_micros_at_current_rate` omitted
  when absent) and `budget_remaining` (in micro-units).
- **`stage`**:
  - `at` is one of `candidate`, `routing`, `response`, `output` or `send`;
  - `attempt_number`, `final` (`true` on the final window of a streamed unit), `member`, `outcome`,
    `previous_failure`, `remaining_candidates`, `resend` (`true` when content was already screened on
    an earlier attempt) and `status`, when present.
- **`notify`** envelopes carry no candidates, no budget and no user.

The hook forwards the recognized view records listed above and names no plane's request format;
other signals in the view are ignored. The plane states what it projects. A view that states one
field or label key twice fails the hook.

### Replies (`decide`)

| Reply | Meaning |
|---|---|
| `{"reject": {"status": 403, "message": ".."}}` | Refuse the request. A `status` that is not an integer fitting `u16` is dropped; core turns any reject status outside 400-499 into 403. Takes precedence over everything else. |
| `{"restrict": {"tags_any": ["..", ..]}}` | Narrow to candidates carrying any of the tags. Tags are trimmed and empty ones dropped. A missing `tags_any`, a non-string tag or one containing NUL is invalid. Takes precedence over `order`, `prioritize` and `abstain`. |
| `{"order": [i, ..]}` | Prefer this order of candidate indices (`u32`). An empty order is an abstain. |
| `{"prioritize": [i, ..]}` | Prefer an unordered set of candidate indices. An empty set is an abstain. |
| `{}`, `{"abstain": true}` or `{"abstain": null}` | No opinion. |

A `reject` or `restrict` whose value is `null` or `false` counts as absent, as does an `order`,
`prioritize` or `abstain` whose value is `null`. An active `reject`, or a valid active `restrict`,
is returned before `order`, `prioritize` and `abstain` are read, so those fields are not checked.
Otherwise `order` and `prioritize` must each be absent, `null` or an array of `u32` indices, and
`abstain` must be absent, `null` or a boolean, even when the reply also says `"abstain": true`.
With well-formed fields, `"abstain": true` wins over `order` and `prioritize`; otherwise a reply
whose `order` and `prioritize` are both arrays is invalid. `{"order":[0],"prioritize":null}` is a
valid order.

### Replies (`transform`)

| Reply | Meaning |
|---|---|
| `{"reject": {..}}` | Refuse the request. Takes precedence. |
| `{"rewrite": <object or array>}` | The replacement content document, passed on as the same JSON. |
| `{"rewrite_base64": "<base64>"}` | The replacement document's bytes. |
| `{}`, `{"abstain": true}` or `{"abstain": null}` | No change. |

The rewrite is opaque to the hook; the plane that declared the content type judges it. A `reject`,
`rewrite` or `rewrite_base64` whose value is `null` or `false` counts as absent, and an active
rejection takes precedence over both rewrite fields. Otherwise the reply is invalid when both
`rewrite` and `rewrite_base64` are active (neither `null` nor `false`), when `rewrite` is not an
object or array, or when `rewrite_base64` is not a valid base64 string.
`{"rewrite":{},"rewrite_base64":false}` is a valid rewrite.

### Output screening

A `decide` envelope with `"stage":{"at":"output"}` asks the service to screen the plane's output
before delivery. One with `"stage":{"at":"send"}` asks it to screen the request bytes bound for the
upstream; core calls a `kind: gate` hook there when it has `prompt: rw` and no `phase:`, or
`phase: send`. At either stage:

1. Read the declared type from `request.content_type`.
2. Read the document from `request.content` (JSON) or `request.content_base64` (other bytes).
3. Screen the document, including reasoning text. A streamed answer arrives as successive bounded
   windows, and core releases each window once its gates pass, so one envelope may hold only part of
   the output. When the envelope has `request.prior_tail_base64`, decode it and screen it joined in
   front of the document: it holds the already released bytes that directly precede it, so a match
   split across two windows is seen.
4. Return `{"abstain":true}` to allow it. Return a rejection such as
   `{"reject":{"status":403,"message":"Output refused"}}` if screening fails or the service cannot
   screen the document.

The hook refuses other verdicts at these stages, because core would release the content on them. An
active `restrict`, a non-empty `order` or `prioritize`, or a `rewrite` or `rewrite_base64`, without
a `reject`, fails the hook (`BUSBAR-…-7151`) instead of being read as an abstain, so a redaction
attempt is never taken for approval of the unredacted content. Core always refuses the output when
the hook fails; at `send` the binding's `on_error` decides. A service that also orders candidates
must therefore check `stage.at` before it answers; `"abstain": true` still wins over `order` and
`prioritize`.

### Failures are failures

For `decide` and `transform`, any of the following fails the hook (`BUSBAR-…-7151`), and the
binding's `on_error` applies:

- **Transport:** a transport failure, a timeout, or a request over core's size limit. Core does not
  tell that last one from an oversized reply, so the message names both.
- **Status:** a status outside 2xx, including a 3xx ("redirect not followed") and any status
  outside `100–999`.
- **Body:** an empty body (a `204` included), a body over 65536 bytes, one nested past
  `sdk_json::MAX_JSON_DEPTH`, invalid JSON, or a duplicate object key.
- **Malformed verdict:** a non-object reply, or a malformed field that is read before a verdict
  is reached (see the reply tables: a `reject` wins before any other field is read, a `restrict`
  wins before `order`, `prioritize` and `abstain`, and `transform` ignores the decision fields). A
  reply with no verdict fails when it says `"abstain": false` or holds an unrecognized top-level
  key; one that says `"abstain": true` abstains without the unknown-key check. At the `send` and
  `output` stages, every verdict but a `reject` or an abstain fails (see
  [Output screening](#output-screening)).

An error status is reported with the backend status fact. An abstain is only ever deliberate. It
happens in three cases:

- every verdict field read by the current operation is absent or counts as absent (including an
  empty `order` or `prioritize` for `decide`), with no unrecognized key and no `"abstain": false`,
  for example `{}`, `{"abstain":null}`, `{"report":{}}`, `{"reject":false}`, `{"order":null}` or
  `{"order":[]}` (`decide`), or `{"rewrite":false}` / `{"order":[0]}` (`transform`, which recognizes
  `order` and `report` but ignores decision fields);
- the reply says `"abstain": true` with no active `reject`, and no active `restrict` (`decide`,
  which still validates `order` and `prioritize` first) or rewrite field (`transform`).

`notify` is fire-and-forget. It is a status-only FETCH, so the response body is never read. A 2xx
or 3xx counts as delivered. Any other final status, or a transport failure, logs a dropped
notification (7152) and never delays or fails the request.

### Diagnostics

Error numbers are declared in [`docs/diagnostics.json`](docs/diagnostics.json):

| Code | Meaning |
|---|---|
| `BUSBAR-busbar-hook-webrequest-7151` | A `decide`/`transform` could not get a usable reply. |
| `BUSBAR-busbar-hook-webrequest-7152` | A `notify` was dropped. |
| `BUSBAR-busbar-hook-webrequest-7153` | Settings refused at `check` or `open`. |
| `BUSBAR-busbar-hook-webrequest-7154` | A legacy `timeout_ms` was clamped into `[1, 5000]`. |

## Security

- **Core judges the endpoint.** The plugin opens no socket, does no TLS and enforces no timeout.
  `check` states `url` as the one endpoint of its FETCH need, under the loopback-allowed egress
  class. Core then judges scheme, loopback, private and metadata hosts, and plaintext (its
  `insecure_transport` rule). It also resolves and pins host names, so an answer that later turns
  internal (DNS rebinding) is refused before anything is dialed.
- **Redirects are never followed.** The plugin has no HTTP client of its own, and a target cannot
  redirect it to an internal host.
- **Bounded replies.** `decide`/`transform` FETCHes state a 64 KiB `max_body`. Replies are
  depth-checked before parsing, so a hostile target cannot exhaust the stack or have an oversized
  reply relayed.
- **Credentials stay protected.**
  - The URL and its Basic credential are held in storage that is wiped on drop, from the settings
    read to instance close.
  - The URL parser is only ever given the URL with the userinfo removed. The parser keeps its own
    copy of that URL, which is not wiped but never holds the credential.
  - Debug output never shows the target, and no error text echoes the userinfo.
- **Grants are core-enforced.** The forwarder relays only what core chose to project. Its signed
  manifest declares its needs, and core sends content only if the operator also grants it.
- **Signed and verified.** First-party tarballs are verified at load through Busbar's chain: the
  embedded ECDSA P-256 roots verify the keys document, and the release signer it authorizes
  verifies the release manifest that binds the plugin's SHA-256. See [`docs/verify.md`](https://github.com/GetBusbar/busbar/blob/main/docs/verify.md) and
  [`docs/plugins.md`](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md).
- **No unsafe code.** Both crates are `#![forbid(unsafe_code)]`.

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Migrating from the webhook hook transport

Point `settings.url` at the service the earlier `route: webhook` setting named. The wire stays
compatible: a `{op, ...projection}` POST and an `{order|abstain|reject|restrict|rewrite}` reply.
`prioritize` and `rewrite_base64` are new reply forms. Earlier configs that write `url` as a secret reference keep working. Behavior changes:

- **Projection.** The projection is the generic hook view. The hook no longer synthesizes
  plane-specific members such as `model`, `messages`, `system`, `max_tokens`, `stream` or
  `cost_per_mtok`; each plane states its own fields.
- **Rewrites.** A rewrite is the plane's opaque document. An empty `messages` array is no longer
  read as an abstain, so send `{}` or `{"abstain":true}`.
- **Failures.** A failed `decide`/`transform` (transport, timeout, non-2xx status including 3xx and
  600–999, or an invalid reply) fails the hook and `on_error` applies; it was previously answered
  as `{}`.
- **`timeout_ms`.** `timeout_ms` is now core's `hooks.<name>.timeout_ms`, converted on `open`.
- **Credentials.** Userinfo with an encoded `:` in the user name, invalid UTF-8, or control
  characters is refused instead of being sent altered.

See the [Busbar 1.6 migration guide](https://getbusbar.com/docs/migration-1-6/).

## Building and testing

`rust-toolchain.toml` pins the Rust toolchain. The only Busbar dependency is
`busbar-plugin-sdk` (features `json`, `codec`, `http1`), a git dependency on
Busbar's internal Git remote at the tag named in the workspace `Cargo.toml`. `Cargo.lock` records
the resolved commit.

```sh
cargo build --release --locked -p busbar-hook-webrequest-plugin --lib --features dropped-in   # cdylib exporting busbar_plugin
BUSBAR_PLUGIN_CDYLIB="$PWD/target/release/libbusbar_hook_webrequest_plugin.so" cargo test --release --workspace --locked
```

The plugin crate builds both a `cdylib` and an `rlib`, and the `dropped-in` feature alone gates the
`busbar_plugin` export. A build that links the crate carries no symbol only while that feature stays
off (the default). Package and sign the cdylib like any Busbar plugin (`--kind hook --alias
webrequest`). See [`docs/plugins.md`](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md).

Unit tests:

| Test | Covers |
|---|---|
| `hook-webrequest/src/tests/settings_tests.rs` | The settings document, the credential rules, and the `timeout_ms` conversion. |
| `projection_tests.rs`, `generic_view.rs` | The op envelope. |
| `reply_tests.rs` | The status rule, the caps, and reply lowering. |
| `forwarder_tests.rs` | The FETCH headers and the failure mapping. |

The plugin crate's `tests/rc1_promises.rs` and `tests/wire_golden.rs` drive the linked image through
its real entries. `tests/dropped_image.rs` reads the release cdylib that `BUSBAR_PLUGIN_CDYLIB`
names (unset or missing fails) and checks that it exports `busbar_plugin` and carries the linked
header's former names and stamp contract. The conformance runner below drives that cdylib through
the real loader.

[`testing/conformance/cases.toml`](testing/conformance/cases.toml) runs the conformance suites
against the release image through the real loader, which also checks the kind ABI, layout and
declared needs:

- the hook suite, with and without a credential in the URL;
- the migration cases (a legacy `timeout_ms` becomes `limits.timeout_ms`, clamped; a current
  settings document settles nothing; a missing URL is refused);
- the credential refusals for an encoded `:` in the user name, invalid UTF-8, an ambiguous `@` and
  control characters (`R_CONFIG` at `check` and `open`); hostless userinfo is covered by the unit
  tests;
- a wipe check on a URL password at close.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Licensed under Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
