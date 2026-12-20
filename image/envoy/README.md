# Miner Envoy config

The miner's data plane is one Envoy process. Its config is assembled at
container start from this directory:

- `base.yaml`: the parts every miner shares. That is the listeners, the
  node-key and slot-selection Lua filter, the rate limit, the attestation
  route, the 501 catch-all and the loopback clusters.
- `upstreams/*.yaml`: one file per upstream, holding its routes, its cluster
  and its key-slot settings.

`start.sh` validates the environment, then runs the hidden
`gmcli render-envoy` (`cli/src/envoy_render.rs`), which writes
`/tmp/envoy.rendered.yaml` for Envoy to load. The directory is copied into the
image, so every file here is covered by the image digest and so by the
attested `compose_hash`.

CI loads every rendered variant into the pinned Envoy image with
`envoy --mode validate` (`scripts/validate-envoy.sh`). Run it locally with
Docker after changing anything here.

## Rendering

1. **Tokens.** Every `__GM_<NAME>__` in a file's text is replaced by the
   `GM_<NAME>` environment variable in one pass. Inserted values are never
   rescanned, so a node secret that looks like a token stays literal. An unset
   variable fails the render.
2. **Splicing.** Each selected upstream's routes replace the
   `- gm:upstream-routes` item in `base.yaml`, and its clusters replace
   `- gm:upstream-clusters`. Files load in file-name order. That order does
   not matter because every upstream route matches a different
   `x-gm-provider` value.
3. **Header strip.** Every upstream route gets the gm-internal headers
   (`x-gm-request-id`, `x-gm-gateway-sig`, `x-gm-product`, `x-gm-node-key`,
   `x-gm-provider`, `x-gm-upstream-slot`, `x-gm-session-id`) and
   `x-forwarded-proto` appended to its `request_headers_to_remove`. The exact KubeTEE chat route keeps
   `x-gm-session-id` for the loopback verifier; every other route removes it.
   Lua also strips `x-gm-session-id` except on the KubeTEE chat path. The
   verifier maps one chat value of exactly 64 lowercase hexadecimal characters
   (`[0-9a-f]{64}`) to `x-litellm-session-id` after stripping all caller-supplied
   `x-litellm-*` headers. Upstream files list only the extra headers a route
   removes.

   Before routing, the Lua filter drops every caller header except
   `content-type`, `content-length`, `transfer-encoding`, `accept`,
   `accept-encoding`, `user-agent`, `anthropic-version`, `anthropic-beta`,
   `traceparent`, `x-forwarded-proto` and the `x-gm-*` set above. Route
   matching needs `x-forwarded-proto`, so the route removes it. The router
   sets `suppress_envoy_headers`, so no `x-envoy-*` header goes upstream. A
   header a provider newly needs from the gateway must be added to
   `forwarded_headers` in `base.yaml`; `scripts/check-envoy-upstream-headers.sh`
   records what an upstream receives through the pinned Envoy.

   The Lua filter refuses, with 400, a path that does not start with `/` or
   that holds a `.` or `..` segment, an empty segment, a backslash, or an
   encoded `.`, `/` or `\`.
4. **Slot config.** The Lua filter's `slot_config` table is generated from
   each upstream's `slots` block plus the `GM_<PROVIDER>_SLOT_IDS` variable
   that `gmcli slot-env` exported.

## Upstream files

A file is named for the `x-gm-provider` value it serves. A provider with more
than one way to reach its model ships variant files, `<provider>.<variant>.yaml`,
and `start.sh` picks exactly one with `--select <provider>=<variant>`
(`anthropic.direct` / `.foundry` / `.bedrock` / `.bedrock-runtime`, `openai.direct` / `.azure`,
`amazon.bedrock` / `.none`). A `.none` variant carries `routes: []`, so that
provider falls through to the 501 "provider not configured" reply.

```yaml
slots:                        # omit for an upstream without keys (benchmark)
  direct_env: CHUTES_API_KEY  # used when the key is not split into slots
  auth_header: authorization  # header Lua sets from the selected key
  auth_prefix: "Bearer "      # prepended to the key; default ""
  cloud: false                # true: a route adds the key, Lua only checks the slot
  disabled: false             # true: every request is refused
  no_retry: false             # true: disable retries on the configured exact path/method
routes: [ ... ]               # Envoy route objects, in match order
clusters: [ ... ]             # Envoy cluster objects
```

A direct upstream (not `cloud`, not `disabled`) must name an `auth_header`.
Mapping keys must be strings; quote numeric or boolean-looking keys in Envoy
metadata (for example, `"true"` or `"012"`).

### Adding a supplier

Add `upstreams/<provider>.yaml`, then complete the rest of the checklist in
`CLAUDE.md` (the `Provider` enum, the key flag, `start.sh`'s key guard and
`fan_out_slots` call, the compose env passthrough, and so on).

## Route conventions

These apply to every provider route unless its file says otherwise.

- **`timeout: 1800s`**, the same as the HCM's `stream_idle_timeout`. The route
  timeout caps a request that streams continuously, such as a 10–20 minute
  reasoning stream. The idle timeout caps a silent one: a `stream: false`
  request, or an upstream that buffers the whole completion and sends it in
  one burst. Envoy cannot tell a silently reasoning upstream from a hung one,
  so a hung connection is held for up to 30 minutes.
- **One retry, before response headers only:**
  `retry_on: reset,connect-failure,refused-stream,5xx`. Envoy retries only
  before headers reach the caller, so a retry never duplicates a stream the
  gateway has started billing.
  - 429 is not retried. The gateway's cooldown logic reads the 429, and
    retrying would hide quota exhaustion while hammering the upstream.
  - There is no `per_try_timeout`, because it would cut long generations.
  - A body larger than the connection buffer cannot be replayed, so Envoy
    skips that retry.
- **No retry** on Bedrock `POST /v1/messages` (Mantle or Runtime) or
  `POST /v1/chat/completions` (Runtime). Inference
  requests can be billable even when no response reaches the buyer. The route
  also strips caller-supplied retry headers, and the adapters disable their HTTP
  transport retry policy.
- **No retry** on non-idempotent paths (DeepInfra `/v1/inference/` and its
  `/v1/videos` routes, KubeTEE `/v1/images/generations` and `/v1/videos`, and
  Engy `/v2/video_generation`),
  on the loopback NEAR, Chutes-verifier, KubeTEE-verifier
  and attestation routes (a retry would mask a local failure), or on
  benchmark (it would distort the measurement). Caller-supplied `x-envoy-retry-*`
  headers never reach the router (see the header list above).
- **Gemini POSTs retry only on `connect-failure,refused-stream`.** Generation,
  including image generation, can be billed once it reaches Google, so a POST
  is retried only when the request was never processed. Gemini GETs keep the
  default policy. Engy video
  admission requires the `engy-video-v2` approved image feature.
- **Direct Chutes inference retries only on `connect-failure,refused-stream`.**
  Chutes may bill inference even after a reset or 5xx. This policy covers
  ordinary `-TEE` and non-TEE models. The registry's read-only
  `GET /v1/models` probe without a selector keeps the default retry policy.
  The `-TEE` routes take precedence over the model-list route.
- **HTTP/2 upstream clusters cap each connection at 32 streams and send a
  keepalive PING about every 30s** (10s timeout). A dropped connection then
  fails at most 32 in-flight streams, and a silently dead one is closed within
  about 40s instead of sitting idle for up to 30 minutes. The cap limits
  streams per connection, not per cluster: Envoy opens another connection when
  one is full.
- **The direct Anthropic cluster uses a local Go forwarder.** Envoy sends the
  request over a unix socket, and the forwarder uses the Go `net/http`
  default transport plus an HTTP/2 PING health check (30s interval, 15s
  timeout). It detects a dead HTTP/2 connection instead of waiting for the
  route timeout. The forwarder connects over IPv4. The Go toolchain is pinned
  in `image/Dockerfile`; the upstream connection uses HTTP/2 when negotiated
  and HTTP/1.1 otherwise.
  The forwarder removes hop-by-hop headers, `x-envoy-*`, `x-forwarded-*` and
  `x-request-id`. It preserves non-empty values in order, including
  `traceparent` and repeated `anthropic-beta` values. Go sends only the first
  `User-Agent` and handles empty values and `Content-Length` formatting.
- **Engy opens a new connection for every request.** Its edge closes HTTP/2
  connections with streams in flight, so the `engy` cluster sets
  `max_requests_per_connection: 1`: a close fails only the request it carried.
  The cost is a TCP and TLS handshake per request.
- **Keyless probes.** Direct routes stay in place when their keys are unset.
  Without `ANTHROPIC_API_KEY`, the direct Anthropic forwarder stays off and
  Envoy returns 503 for a probe without a slot. Other direct routes can
  send an empty key upstream and receive 401. A request naming an
  unavailable slot still receives 421 from Lua.

## Data plane design

- **RA-TLS.** The `:8080` listener terminates TLS with a certificate that
  `gm-miner-ratls` mints from the dstack guest agent (`GetTlsKey` with
  `usage_ra_tls`). The certificate carries a TDX quote whose `report_data`
  commits to the key. Callers use the dstack gateway's TLS-passthrough URL
  (`<app-id>-8080s`), so the certificate they receive is this one, not the
  gateway's. The certificate is self-signed: trust comes from the quote, and
  a plain `curl` needs `-k`.
- **Node key.** The Lua filter rejects any request without the right
  `x-gm-node-key`, before routing, except `/attestation/info`, which is
  public by contract. With `GM_NODE_SECRET` unset the check is skipped, which
  is the legacy open data plane.
- **Load shedding.** An empty process-wide token bucket (500 requests per
  second) and a full upstream request pool both return a JSON 429 containing
  `miner saturated`. The gateway reduces worker capacity without setting a
  cooldown. Envoy also sets `UO` during cluster maintenance and when the
  retry pool is full, so the mapper checks the reset reason too.
  `/attestation/info` has its own bucket (5 per second, burst 20).
  Data-plane requests do not consume probe capacity, and probes do not consume
  buyer capacity. Every attestation request needs a fresh quote bound to its own
  nonce, so attestd also caps concurrent quotes at four and answers 503
  `attestation_busy` past that. The overload manager's 8192-connection cap
  guards against file-descriptor exhaustion and is sized to fire only in a
  flood. Past it, connections are refused at accept time with no status
  code. The metrics listener has its own 64-connection limit. There is no
  per-client limit, because all buyer traffic arrives from a few gm gateway
  addresses.
- **Connection timeouts.** On the `:8080` listener, a TLS handshake must
  finish within 10s. A request's headers must arrive within 10s of its first
  byte. A connection with no request in flight is closed after 600s, which
  is longer than the gm gateway's 300s pool idle timeout, so the gateway
  closes its idle connections first. Request bodies and responses have no
  overall limit, so long streams and large uploads are not cut; only the
  1800s idle and route timeouts apply.
- **Error bodies.** Local replies are JSON: 401 for the node key, 421 for an
  unavailable key slot, 429 when rate limited or the upstream pool is full,
  501 for an unknown provider, 503 when the direct Anthropic socket is
  unavailable, and 502 for general upstream failures before a response.
  Provider error responses pass through byte for byte. Keep
  provider account, quota, credit, billing and API key errors out of the
  local 502 body so it cannot signal an exhausted account.
- **Bedrock Mantle errors.** The adapter keeps AWS's status but replaces the
  body with a fixed one, since AWS errors can name the account behind the key.
  429 stays 429 and relays a numeric `Retry-After` when AWS sent one. 401 and
  403 keep their status, and their body carries `invalid_api_key` so the
  gateway treats the key as unusable rather than blaming the buyer. 400 and
  413 stay buyer errors; a 400 says "prompt is too long" only when AWS said so.
  Every other status, 404 included, becomes 502.
- **Chutes account errors.** The Chutes verifier never relays Chutes' error
  body; a drained account's body carries a payment address. A 401, 402 or 403
  keeps its status, as does the 401 for a key Envoy did not inject, and the
  gm-authored body carries `invalid_api_key` (401, 403) or `insufficient_quota`
  (402) so the gateway treats the worker's account as unusable rather than
  blaming the buyer. Other statuses pass through with a body that names only
  the status.
- **Metrics.** `:9902` exposes only `/stats/prometheus`, gated on the node
  key. The full admin interface stays on loopback `:9901`.
