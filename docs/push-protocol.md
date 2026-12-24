# Push relay: `POST /v1/push/send`

A Pill hub wakes a paired phone by asking its relay to hand an end-to-end
encrypted envelope to Apple (APNs) or Google (FCM). The relay is
**stateless and zero-knowledge**:

- **Outbound only.** The hub posts over HTTPS. Nothing calls the hub back: no
  webhook, no inbound port, no tunnel.
- **Opaque.** The relay sees an envelope the hub sealed for the device. Apple
  and Google see the same envelope. Only the app on the device can open it:
  the iOS Notification Service Extension, or Android's
  `FirebaseMessagingService`.
- **Nothing kept.** No device token, ciphertext or hub id is written to
  storage (Durable Objects, KV, D1) or to a log. Workers Logs and invocation
  logs stay off (`cf/wrangler.toml`). The only trace is the optional
  zero-knowledge `push_wake` metrics point. It holds the event name, a
  peppered 64-bit cohort hash of the hub id, the edge's country and the hub's
  release channel (`stable`, `redpill` or empty, from its `User-Agent`). It
  never holds the token, the provider, the envelope's size, or the
  `User-Agent` and version themselves (`cf/src/metrics.ts`). Pill's own
  development, CI and sandbox hubs (`pill-hub/0.1.0`, `pill-ci`,
  `pill-sandbox` and the like) are never recorded: their pushes are delivered
  and write no point.
- **Signed.** Every request carries the hub's Ed25519 signature over
  everything that decides where the push goes and what it says.
- **Bounded.** A hub's key costs nothing to make, so a signature alone earns
  little: only a hub connected to the relay as it pushes has an allowance of
  its own ([Limits](#limits)).

Implementations: `cf/src/push.ts` (pill.link, Cloudflare Workers),
`crates/protocol/src/push.rs` (types, signing, checks),
`crates/server/src/push.rs` (self-hosted relay) and
`crates/client/src/push.rs` (the hub's `send_push`). Both relays check the
same things in the same order and answer with the same codes.
`crates/protocol/src/push_vectors.json` holds byte-for-byte vectors that the
Rust and TypeScript tests both check.

## Request

`POST /v1/push/send` with `Content-Type: application/json`. The body is at
most 8,192 bytes. Unknown fields are refused.

```json
{
  "v": 1,
  "origin": "https://pill.link",
  "hub_key": "<43-char base64url Ed25519 public key>",
  "ts": 1797282000000,
  "nonce": "<22-char base64url, 16 random bytes>",
  "provider": "apns",
  "environment": "production",
  "device_token": "<provider token>",
  "ciphertext": "<unpadded base64url envelope>",
  "collapse_id": "thread-01",
  "priority": "high",
  "ttl_secs": 3600,
  "topic": "dev.pill.app",
  "sig": "<86-char base64url, 64-byte Ed25519 signature>"
}
```

| Field | Rule |
| --- | --- |
| `v` | `1`. |
| `origin` | The relay's canonical origin (`docs/protocol.md`). It must equal the relay's own. |
| `hub_key` | The hub's Ed25519 key. It must be canonical, on the curve and not of small order. |
| `ts` | The hub's clock in Unix milliseconds. It must be within **30 s** of the relay's clock. |
| `nonce` | 16 random bytes, fresh for each push. |
| `provider` | `apns` or `fcm`. |
| `environment` | `production` or `sandbox`. Only APNs uses it, to pick its host. |
| `device_token` | 32 to 512 characters. APNs: 64 to 256 hex digits, checked before the token goes into Apple's URL path. FCM: `A-Za-z0-9_:.-`. |
| `ciphertext` | Unpadded base64url (strict). 45 to 3,072 bytes once decoded. |
| `collapse_id` | Optional. 1 to 64 of `A-Za-z0-9_.:-`. Replaces an earlier push with the same id still waiting on the device. |
| `priority` | `high`, `normal` or `silent`. |
| `ttl_secs` | 0 to 2,419,200 (28 days). How long the provider may hold the push for an offline device. `0`: now or never. |
| `topic` | Optional APNs bundle id, from the relay's allowlist (`APNS_ALLOWED_TOPICS` / `PILL_LINK_PUSH_TOPICS`). The default is the allowlist's first entry, `dev.pill.app`. |
| `sig` | Ed25519 over the message below. Checked strictly (`verify_strict`): canonical `S`, and an `R` that is not of small order. |

**The envelope's practical ceiling.** APNs and FCM refuse a payload over
4 KiB. The relay wraps the envelope in that payload as base64url, so keep it
under about **2,900 bytes** decoded. The relay answers 413
`payload_too_large` for a push that would not fit, before calling the
provider.

### What is signed

```text
message = "pill.link push v1\0"
       || u16be(len(origin)) || origin        (only the first 255 bytes count, as in hub auth)
       || u64be(ts)
       || nonce                               (16 bytes)
       || hub_key                             (32 bytes)
       || provider                            (1 byte: 0x01 apns, 0x02 fcm)
       || environment                         (1 byte: 0x01 production, 0x02 sandbox)
       || priority                            (1 byte: 0x01 high, 0x02 normal, 0x03 silent)
       || u32be(ttl_secs)
       || sha256(device_token as UTF-8)
       || sha256(ciphertext, decoded bytes)
       || sha256(collapse_id as UTF-8, or "" when absent)
       || sha256(topic as UTF-8, or "" when absent)
```

The relay builds the message with **its own** origin, never the one in the
request. Only `v` and `sig` are left out: `v` is fixed by the context string.

### Replays

The relay keeps no state, so it remembers no nonces. Someone who captures a
request can replay it to the same relay within the 30-second window. The
replay sends the **same** envelope to the **same** device again. The worst
case is a duplicate wake: the device drops an envelope it has already
decrypted, and a `collapse_id` makes the duplicate replace the first push
anyway. A replay cannot change the target, the text or the provider. All of
them are signed. Hubs post over TLS, so a capture needs a compromised hub or
relay host in the first place.

## Answers

Every answer is JSON with `Cache-Control: no-store`.

| Status | Body | Meaning |
| --- | --- | --- |
| 200 | `{"ok":true}` | The provider took the push. |
| 400 | `malformed`, `unsupported_version`, `bad_ttl`, `bad_token`, `bad_ciphertext`, `bad_collapse_id`, `bad_topic` | The request is wrong. Do not retry it as it is. |
| 401 | `wrong_origin`, `stale_timestamp`, `bad_key`, `bad_signature` | The hub's proof failed. Check the hub's clock and the relay address it signs for. |
| 403 | `topic_not_allowed` | The topic is not in the relay's allowlist. |
| 405 | `method_not_allowed` | The method is not `POST`. The answer has `Allow: POST`. |
| 408 | `timeout` | The body did not arrive in time: the self-hosted relay gives it as long as the headers (`PILL_LINK_HEADER_TIMEOUT_SECS`, 10 s by default). |
| 410 | `{"ok":false,"error":"invalid_token","drop_token":true}` | The provider says the token is dead (uninstalled app, expired token, another app's token). **Forget it.** Only answers that are about the token itself give this (below); a credentials or configuration problem on the relay never does. |
| 413 | `too_large`, `payload_too_large` | The body is over 8 KiB, or the envelope does not fit the provider's 4 KiB. |
| 415 | `unsupported_media_type` | The body is not `application/json`. |
| 429 | `rate_limited`, `provider_throttled` | One of the relay's [limits](#limits) or the provider's. Honour `Retry-After` when it is present. |
| 502 | `provider_unavailable`, `provider_rejected`, `provider_auth` | The provider failed or refused. `reason` holds its reason word when it gave one, never free text. |
| 503 | `push_not_configured` | This relay has no credentials for that provider. |
| 503 | `limiter_unavailable` | The Cloudflare relay could not ask one of its limiters. Honour `Retry-After`. |

Errors have the shape `{"ok":false,"error":"<code>"}`, with
`"drop_token":true` and `"reason":"<word>"` added when they apply. The
relay checks in this order: version, origin, clock, key, nonce, signature
encoding, TTL, token, ciphertext, collapse id, topic format, signature, topic
allowlist, per-hub limit, unconnected limit, provider. The per-address limit
runs before the body is read. A forged push never spends a hub's allowance.

### Limits

| | Default, a minute | Counted by |
| --- | --- | --- |
| Per address | 120 | the caller's IPv4 address or IPv6 /64 |
| Per hub | 120 | the hub id, once the signature checks out |
| Unconnected | 30 | the caller's address, over **every** hub not connected to this relay |

Anyone can make a new hub key for every push, so the limit per hub alone
bounds nobody. A hub that holds an authenticated connection to the relay
(`docs/protocol.md`) proved its key within the connection limits, and is held
to the first two rows alone. Every other hub at an address shares the third.
Such a push is not refused outright: a hub between connections (its network
changed, the relay was just deployed) still has notifications to send. The
relay asks only whether the hub is connected now, and keeps nothing.

On Cloudflare these limits **fail closed**, unlike the relay's others: when a
limiter the push must pass is unbound, or a call to it fails, the push is 503
`limiter_unavailable`, as nothing else bounds what is spent of the relay's
Apple and Google credentials. A hub whose connection cannot be looked up
counts as unconnected.

## What the providers get

The hub id `h` tells the device which hub's keys open the envelope.

**APNs** (`https://api.push.apple.com/3/device/<token>`, or
`api.sandbox.push.apple.com` for `sandbox`), with an ES256 provider token:

- `apns-topic`: the topic. `apns-push-type`: `alert`, or `background` for
  `silent`.
- `apns-priority`: `10` for `high`, `5` otherwise. `apns-expiration`: now
  plus `ttl_secs`, or `0`.
- `apns-collapse-id`: set when the request has a `collapse_id`.
- Body for `high` and `normal`:
  `{"aps":{"mutable-content":1,"alert":{"title":"Pill","body":"New notification"},"sound":"default"},"pill":{"v":1,"ct":"<ciphertext>","h":"<hub_id>"}}`.
  The Notification Service Extension decrypts the envelope and replaces the
  generic text before it is shown.
- Body for `silent`: `{"aps":{"content-available":1},"pill":{"v":1,"ct":"<ciphertext>","h":"<hub_id>"}}`.
- Answers:
  - `410`, or `400` with `BadDeviceToken` or `Unregistered`, become relay
    `410 invalid_token`.
  - `400 DeviceTokenNotForTopic` does too, but only when the hub named the
    topic. When the relay used its default topic, it is relay `502
    provider_rejected`: a misordered `APNS_ALLOWED_TOPICS` must not make
    hubs forget every iOS token.
  - A `403` with `ExpiredProviderToken` or `InvalidProviderToken` makes the
    relay sign a new provider token, unless another push has already
    replaced the one Apple refused.

**FCM HTTP v1** (`https://fcm.googleapis.com/v1/projects/<project>/messages:send`),
with an OAuth2 access token from an RS256 JWT bearer grant (scope
`firebase.messaging`). The message is data-only, so the app's
`onMessageReceived` always runs and decrypts on the device:

```json
{"message":{"token":"<device_token>",
  "data":{"v":"1","ct":"<ciphertext>","h":"<hub_id>","c":"<collapse_id or empty>","p":"<priority>"},
  "android":{"priority":"HIGH","ttl":"3600s","collapse_key":"<collapse_id>"}}}
```

`priority` is `HIGH` for `high` and `NORMAL` otherwise. `collapse_key` is
left out without a `collapse_id`.

Only the answers Firebase says to delete a token for become relay `410
invalid_token`: an `UNREGISTERED` error code, or a `400 INVALID_ARGUMENT`
about the registration token. A bare `404` (the project or API) and
`SENDER_ID_MISMATCH` (a service account or project from another Firebase
project) are relay `502 provider_rejected` with the `reason`: one bad
secret rotation must not make hubs forget every Android token. A `401`
makes the relay fetch a new access token, unless another push has already
replaced the one Google refused.

## Running it

**pill.link / Cloudflare (`cf/`).** The Worker signs provider tokens with
WebCrypto alone (no npm runtime dependency). It caches them in the isolate:
an APNs JWT for 50 minutes, an FCM access token until 120 s before it
expires. Only settled tokens are cached, never a grant in progress: a
Worker request's subrequests are cancelled when its client goes away, so
a grant shared across requests could wedge every later push in the
isolate. Two cold pushes at once may each make a token; the first kept
wins. Workers Logs, invocation logs and traces are off in both
deployments (a push's APNs subrequest URL holds the device token). Credentials are secrets. They are never committed and never
written as `[vars]`:

```sh
npx wrangler secret put APNS_KEY_P8 --env production        # the .p8 auth key (PEM)
npx wrangler secret put APNS_KEY_ID --env production
npx wrangler secret put APNS_TEAM_ID --env production
npx wrangler secret put FCM_CLIENT_EMAIL --env production   # a Firebase service account
npx wrangler secret put FCM_PRIVATE_KEY --env production    # its private_key (PEM; \n escapes are fine)
npx wrangler secret put FCM_PROJECT_ID --env production
```

`APNS_ALLOWED_TOPICS` (a var) is a comma-separated list of bundle ids. The
default is `dev.pill.app`. `PUSH_LIMITER` (namespace `7105`) allows 120 a
minute, counted per address and, separately, per hub;
`PUSH_UNCONNECTED_LIMITER` (`7108`) 30 a minute per address
([Limits](#limits)). Every push needs `PUSH_LIMITER` bound; one from a hub
not connected to the relay needs `PUSH_UNCONNECTED_LIMITER` too. Without a
provider's secrets, that provider answers 503 `push_not_configured`.

> **APNs needs HTTP/2.** Reports from workerd maintainers and users say
> deployed Workers reach `api.push.apple.com` over HTTP/2. Local
> `wrangler dev` (workerd) does not. Cloudflare does not document this as a
> guarantee. Confirm a real APNs send from the deployed Worker before
> relying on it.

**Self-hosted Rust relay (`pill-link-server`).** It checks every push the
same way (`PILL_LINK_RATE_PUSH`, `PILL_LINK_RATE_PUSH_UNCONNECTED`,
`PILL_LINK_PUSH_TOPICS`). It has no APNs or
FCM sender of its own: it hands checked pushes to a `PushDispatcher` set by
an embedder (`Config::push`). Without one, it answers 503
`push_not_configured` once the signature checks out. `DiscardPushes`
accepts and drops pushes for local development. The body gets the same
deadline as the headers (`header_read_timeout`), so a client that sends
headers and then stalls is cut off with 408 instead of holding a
connection slot.

The `Debug` output of `PushSendRequest`, `PushParams`, `VerifiedPush` and
`PushDelivery` shows `<redacted>` for the device token and the envelope,
so a stray `{:?}` in a hub or a dispatcher cannot leak them.

**Hub (`pill-link-client`).**

```rust
use pill_link_client::{HubIdentity, PushEnvironment, PushParams, PushPriority, PushProvider, send_push};

let reply = send_push("https://pill.link", &identity, &PushParams {
    provider: PushProvider::Apns,
    environment: PushEnvironment::Production,
    priority: PushPriority::High,
    ttl_secs: 3600,
    device_token: apns_token_hex,
    ciphertext: sealed_envelope,        // sealed for the device; never plaintext
    collapse_id: Some("thread-42".into()),
    topic: None,
}).await?;
if reply.drop_token() { /* forget this device token */ }
```
