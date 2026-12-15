# gate0 HTTP API: every request, header and payload

This is the inbound HTTP surface of one gate0 server, taken from the route table in `core/src/app.rs`
and the handlers. It covers the action API, the human/admin API, the admin MCP and the Enterprise routes; the
executors (`gate0-hook`, `gate0 proxy`) open no port (section 6). Static files are listed at the end.

**Route map**

| Method | Path | Credential | Purpose |
|---|---|---|---|
| `POST` | `/v1/action` | executor signature | submit an action; waits for the decision by default |
| `POST` | `/v1/action/{sha256}/{nonce}` | executor signature | signed poll for an async submission |
| `GET` | `/.well-known/gate0-keys` | none | gate0's decision-signing public keys |
| `GET` | `/v1/config` | human bearer | the signed policy file's exact bytes |
| `GET` | `/health` | none | liveness |
| `POST` | `/v1/admin/{operation}` | human bearer | every admin operation |
| `GET` | `/v1/admin/events` | human bearer | live events, SSE |
| `POST` | `/mcp` | human bearer | admin MCP, JSON-RPC |
| `GET` | `/login/options` | none | whether company login is offered |
| `GET` | `/login/oidc` | none | start company login (Enterprise) |
| `GET` | `/login/oidc/callback` | none | finish company login (Enterprise) |
| `GET` | `/`, `/panel`, `/llms.txt`, `/sw.js`, `/manifest.webmanifest`, `/icon.svg` | none | static files |

**Two different credentials:**

| Path group | Credential |
|---|---|
| `POST /v1/action`, `POST /v1/action/...` | the **executor's key**: SLH-DSA-SHA2-128s (`slh-dsa-sha2-128s`) by default, the hybrid `nistp384+mldsa87`, or a type the account names in `allowed_key_types_without_post_quantum`. The key id is in `x-gate0-kid`; the proof is the first line of the body. There is no bearer token. |
| `POST /v1/admin/...`, `GET /v1/admin/events`, `GET /v1/config`, `POST /mcp` | a **human token**, `Authorization: Bearer <token>`. Reviewer or admin scope as the operation requires. |
| `GET /.well-known/gate0-keys`, `/health`, the static files, the login start | unauthenticated. |

**Every error** is JSON in this shape (the `retry_ms` field is present only when retrying helps):

```json
{ "error": "what is wrong, with the values", "fix": "exactly what to change", "retry_ms": 2000 }
```

**Custom headers used by gate0:**

| Header | Where | Meaning |
|---|---|---|
| `x-gate0-kid` | action POST, poll POST | The executor key id. It is derived from the key material; read it from the signed policy file or `list_executor_keys`. The executor's signature is not a header: it is the body's first line (section 1.1), because a post-quantum signature is longer than the 8 KB header line common proxies accept. |
| `Prefer` | action POST | Omitted or `wait`: hold the request until the decision. `respond-async`: answer a pending action at once with `202` and poll. |
| `Authorization` | admin/config/MCP | `Bearer <human token>`; `reviewer` or `admin` scope. |
| `Content-Type` | every JSON POST | `application/json`. The action and poll POSTs send `text/plain; charset=utf-8`; gate0 does not read it. |
| `Accept` | admin MCP clients | `application/json, text/event-stream` (the bridge sends it; `/mcp` answers JSON). |
| `Mcp-Session-Id` | **outbound** proxy to an upstream HTTP MCP server | The upstream's session id, echoed by the proxy. Not part of gate0's inbound contract. |

**The standard JSON response headers:** `Content-Type: application/json`, `Cache-Control: no-store`,
`X-Content-Type-Options: nosniff`.

---

## 1. The action API (executor-signed)

### 1.1 `POST /v1/action`

The executor submits one action. By default the request **stays open until the decision**; the
proxy and the harness hook use this form. `Prefer: respond-async` is the explicit opt-out for a
caller that cannot hold a connection.

**Request headers**

| Header | Required | Value |
|---|---|---|
| `Content-Type` | no | `text/plain; charset=utf-8`; not read |
| `x-gate0-kid` | yes | the key id, e.g. `k-0123456789abcdef` |
| `Prefer` | no | `wait` (default) or `respond-async` |

**Request body** — two parts: the executor's signature, a newline (`\n`, one byte), then the
action's JSON as the exact bytes that are hashed and signed:

```
<signature>
{"tool":"db.query","args":{"sql":"select 1"},"timestamp":1764099990,"nonce":"00112233445566778899aabbccddeeff"}
```

The signature line is the key type's own form: base64url with no padding for SLH-DSA (10,475
characters for `slh-dsa-sha2-128s`), the hybrid's `<192 hex>.<base64url>`, or 128 lowercase hex for an
opt-in Ed25519 key; at most 39,723 characters of base64url, hex and `.`. A body without it is a `400`.
Everything after the first newline is the action. Only these six JSON fields are accepted; an
`actor`, `executor` or `target` field is a `400`.

```json
{
  "tool": "db.query",
  "args": { "sql": "select id, status from tickets where id = 101" },
  "context": "the user asked for ticket 101",
  "timestamp": 1764099990,
  "nonce": "00112233445566778899aabbccddeeff",
  "previous": [
    {
      "action": "60b35093aa96b9387c3157f515f5f2db30034d78401814f6b205ea59357589d1/00112233445566778899aabbccddeeff",
      "is_error": false
    }
  ]
}
```

| Field | Type | Required | Notes |
|---|---|---|---|
| `tool` | string | yes | 1–64 ASCII letters, digits, `.` or `_`: it enters the signed decision. A client turns any other character into `_`. |
| `args` | any JSON | no | The tool arguments. |
| `context` | string | no | What led to the call; scored. |
| `timestamp` | integer | yes | Unix seconds; within ±30 s of gate0's clock. |
| `nonce` | string | yes | 32–128 hex/base64url characters from a secure random source, new for every action; accepted once per account. Inside the body, so the body's SHA-256 names one submission. |
| `previous` | array | no | At most 8 earlier calls this one follows, each `{action, is_error}` where `action` is `"<sha256>/<nonce>"` and `is_error` says whether the call failed. Both parts must name an action this same executor key submitted. **Never a tool's output:** gate0 refuses a `result` (`400`), stores no output and shows none to a model; the model sees the calls of the session instead. |

**The signature message** (UTF-8, `|` separators; the account name first, the other fields decimal or lowercase hex):

```
gate0-v1|<account>|action|<actor>|<executor>|<kid>|<sha256>|<nonce>|<timestamp>
```

- `sha256` is the lowercase hex SHA-256 of the exact JSON bytes after the signature line.
- `account` is the account's name; `actor` and `executor` are the values registered for the key. The
  client does not send them; the server looks them up from `kid` and checks the signature over them.
  All three are handles: an ASCII letter, then up to seven ASCII letters, digits or `_` (1 to 8 characters). gate0 refuses
  any other name at `gate0 create-account` and in the signed policy file, so no value can shift the
  fields after it. No account is named `action` or `poll`. An executor's id is `k` plus its kid's
  first seven hex digits.
- The body's `timestamp` and `nonce` are the same values in the message.
- **The kid is inside this message even though it travels as a header, and the nonce is inside the
  body.** Changing either changes the signed message and gets `401`. This is checked before the
  nonce is claimed; a captured signed request cannot be replayed under a different nonce or key id,
  and a failed attempt does not burn the real nonce.

**Response `200` — a final decision.** Only an allow is signed; a block carries no `exp`, `kid` or `sig`:

```json
{
  "allow": true,
  "retry_ms": 0,
  "sha256": "60b35093aa96b9387c3157f515f5f2db30034d78401814f6b205ea59357589d1",
  "nonce": "00112233445566778899aabbccddeeff",
  "exp": 1764100060,
  "kid": "k-test",
  "sig": "2fc9f6ed…c3c708",
  "account": "acme"
}
```

| Field | Meaning |
|---|---|
| `allow` | `true`: run the action once, before `exp`. `false` with `retry_ms: 0`: final block. |
| `retry_ms` | `0` for a final decision. |
| `sha256`, `nonce`, `account` | Echo the submitted action; verify all three. |
| `exp` | An allow only: Unix seconds, the last moment to run. |
| `kid`, `sig` | gate0's own allow: the machine key (not signed) and its signature over `gate0 APPROVE <tool> (0x<sha256>) until <exp in UTC> [<account>]` (section 6): base64url for the default SLH-DSA machine key, the hybrid's `.`-joined form, or the opt-in key's encoding. |
| `approvals` | An operators' allow, in place of `kid` and `sig`: `[{kid, sig}, …]`, one per approving operator, each over the action's approval line. The executor verifies each and counts the distinct operators against the actor's `approvals_required`. Every answer for one action carries the same signatures. |

**Response `202` — not decided yet** (unsigned): `{"allow": false, "retry_ms": …, "sha256": …, "nonce": …, "exp": …, "account": …}`, plus `delayed_until` on a delayed action. Do not run it; ask again after `retry_ms`. `exp` is the review deadline, or `delayed_until` for a delayed action. A forged `202` or block can only stop or hold a call; run only on a verified signed allow.

**Delayed actions.** When gate0 would allow an action whose risk is medium (`delay_when_risk_at_or_above` and above, below `ask_a_human_when_risk_at_or_above`), it delays it for `delayed_actions_run_after_seconds` (600 in the example; 0 lets it run at once). The answer comes back at once, with or without `Prefer: respond-async`: `202`, `retry_ms` until the delay ends, and `delayed_until`. The action waits in the samples lane, where a person can block it or the actor's operators can release it early. Poll at `delayed_until`, or sooner to pick up an early release: if nobody blocked it, the answer is an allow whose `exp` is `machine_approval_lasts_seconds` from that poll. A delayed action not picked up within an hour of its release gets `410`; submit it again.

**Async mode (`Prefer: respond-async`)**

A pending action comes back immediately as `202` with `retry_ms > 0` (default 2000 ms).
Poll with the signed POST below. Do not run the action on a `202`.

**Errors**

| Status | Cause | `fix` names |
|---|---|---|
| `400` | no signature line, bad JSON, unknown body field, bad tool/nonce/kid/signature shape, timestamp outside ±30 s, bad `previous` | the field and the correction |
| `401` | unknown/retired key, or the action signature does not verify | register/enroll the key; sign the exact message |
| `409` | the nonce was already used by another action | a fresh nonce |
| `413` | the JSON after the signature line is over `max_body_bytes` (64 KiB default) | a smaller body |
| `429` | this executor's human queue is full (`waiting_actions_limit`) | wait for the queue, submit later |
| `503` | Postgres unavailable | retry; the operator checks Postgres |
| `504` | the wait ended before a final decision | do not run it; submit later |

---

### 1.2 `POST /v1/action/{sha256}/{nonce}` (signed poll)

Only for callers that used `Prefer: respond-async`. The poll is signed with the same executor key;
an executor cannot read another executor's decision.

**Request headers**

| Header | Required | Value |
|---|---|---|
| `x-gate0-kid` | yes | the same key id |

The body is the signature over the poll message and one newline, nothing after it. `sha256` is the
action's JSON hash; `nonce` is the action nonce.

**The poll message**:

```
gate0-v1|<account>|poll|<actor>|<executor>|<kid>|<sha256>|<nonce>
```

**Response** — the same answers as `POST /v1/action`: `200` with a signed allow or an unsigned block, or
`202` while it waits:

```json
{
  "allow": false,
  "retry_ms": 2000,
  "sha256": "…",
  "nonce": "…",
  "exp": 1764100600,
  "account": "acme"
}
```

A pending action's `202` has its review deadline in `exp`; a delayed one's has `retry_ms` until
`delayed_until`, which is also its `exp`. The poll message names only the action, so its signature can be made once
and sent with every poll of it. Polling faster than half the interval gets `429` with `retry_ms`. Another account or another
executor key gets `404` (the action is not visible to it).

---

## 2. Public endpoints

### 2.1 `GET /.well-known/gate0-keys`

No headers. Every active signing key, plus retired keys for 24 hours:

```json
{
  "keys": [
    { "kid": "k-0123456789abcdef", "account": "acme", "alg": "slh-dsa-sha2-128s", "public_key": "<base64url SLH-DSA public key>", "status": "active" },
    { "kid": "k-fedcba9876543210", "account": "acme", "alg": "slh-dsa-sha2-128s", "public_key": "<base64url SLH-DSA public key>", "status": "retired" }
  ],
  "signed_message": "gate0 APPROVE <tool> (0x<sha256>) until <exp as YYYY-MM-DD HH:MM:SS> UTC [<account>]"
}
```

### 2.2 `GET /v1/config` (human token)

**Headers:** `Authorization: Bearer <reviewer or admin token>`. The token resolves the account; a
file that belongs to another account is `404`.

**Response `200`:**

```json
{
  "account_id": 1,
  "account_name": "acme",
  "owner": "slh-dsa-sha2-256s:<base64url public key>",
  "sha256": "<the exact file's SHA-256>",
  "signature": { "scheme": "slh-dsa-sha2-256s", "public_key": "<base64url public key>", "signature": "<base64url>" },
  "manifest": "<the exact verified TOML text>",
  "actors": [
    {
      "id": "support",
      "config": {
        "operators": ["alice", "bob"],
        "approvals_required": 2,
        "blocks_required": 1,
        "waiting_actions_limit": 50,
        "tools_go_to": { "*": "gate", "db.*": "gate", "db.drop_table": "block" },
        "executor_keys": ["slh-dsa-sha2-128s:<base64url public key>"]
      }
    }
  ]
}
```

`config` may be `null` if the actor cannot be resolved; the file's `manifest` bytes are the signed
bytes. The server refuses to start without a `policy_file`; a reload that fails keeps the last-known-good file. The signed file names
the account, the owner and the version. The owner signs one line built from the file:
`gate0 CREATE ACCOUNT (<account>): [*CHECK* 0x<SHA-256 of the file>] policy.toml v1` for version 1, and
`gate0 UPDATE ACCOUNT (<account>): [*CHECK* 0x<…>] policy.toml v<version>` after it, with
`[*NEW OWNER* k-<16 hex>] ` before `[*CHECK*` when the file names an owner other than the signer. `[account]` carries `owner_kid`, the kid the owner key derives; a mismatch is refused. The `.sig` envelope carries the new owner's `accept` signature over the same line beside the current owner's; a handover without it is refused. The first verified
file binds `accounts.owner_public_key`; a file signed by that key that names another owner hands the
account to it, and the next file must be signed by the new key. Every accepted file is recorded in
`accepted_policy_files`: a lower version, or the same version with another hash, is refused.

### 2.4 `POST /v1/keys/claim` (pending token)

No `Authorization` header: the pending token is the credential. The operator's client signs
`gate0 CLAIM KEY (<account>): <key_type> <token>` with the key it is enrolling. The token is at
most 256 letters, digits, `-` or `_`; anything else is `400`. No time is signed: the token is made with its
slot, a resolved slot refuses every claim, a replayed claim with the same key is ignored, and a second key
is quarantined for the owner, so a wallet or a security key may take its time.

```json
{"token":"pnd_…","key_type":"ssh-ed25519","public_key":"ssh-ed25519:<64 hex>","signature":"<hex>"}
```

`key_type` is required and must be `nistp384`, `slh-dsa-sha2-128s`, `slh-dsa-sha2-256s`, `nistp384+mldsa87`, `ssh-ed25519`, `bip322`, `eip191`, `webauthn` or `sk-ssh-ed25519@openssh.com`; nothing defaults. A type the NSA advisory of 2026-12-02 asks to replace is refused unless the account names it in `allowed_key_types_without_post_quantum`. The signature is the key type's own form over the claim line, as for an approval below.
- **A wallet (`bip322`):** `public_key` is the Bitcoin address as the wallet shows it, the signature is the base64
  BIP-322 proof, and the server stores only the domain-separated hash of the address.
- **An Ethereum wallet (`eip191`):** `public_key` is the `0x` address (lowercase, or with a valid EIP-55 checksum), the
  signature is the wallet's `personal_sign` result (65 bytes `r‖s‖v`, hex with `0x`, `v` 27 or 28, low `s`), and the
  server stores only the domain-separated hash of the address (`gate0-v1|eip191-address|<lowercase address>`).
- **A passkey (`webauthn`):** `public_key` is `webauthn:<site>:<key>`, where `<site>` is the relying-party id (the
  panel's host name) and `<key>` the base64url SubjectPublicKeyInfo from `getPublicKey()` (or the 130-hex P-256 point).
  The signature is an assertion whose challenge is the SHA-256 of the enrollment message; no attestation is parsed.
- **A FIDO security key (`sk-ssh-ed25519@openssh.com`):** `public_key` is the line from `id_ed25519_sk.pub`, and the
  signature is the armored output of `ssh-keygen -Y sign -n gate0` over the enrollment message. A claimed key is registered as an enrolled key at
once, but it approves nothing until the owner names it in the signed policy file. A key that was retired cannot claim.

**Response `200`** — `{"kid","key_type","fingerprint","state":"claimed"}`. A second claim with a different
key gets the same answer; the owner's `list_pending_keys` shows it as `conflict: true` and quarantines it.
An unknown, expired or resolved token is `401` with the same message, so the route is not an oracle.

### 2.5 `GET /health`

No headers. `{"ok": true}` with `200`. This is the liveness endpoint; it does not query Postgres.

---

## 3. The human/admin API

### 3.1 `POST /v1/admin/{operation}`

**Headers**

| Header | Required | Value |
|---|---|---|
| `Authorization` | yes | `Bearer <reviewer or admin token>` |
| `Content-Type` | yes | `application/json` |

**Request body:** the operation's arguments as one JSON object (empty `{}` when it has none).

**Response `200`:** the operation's result object. **Errors** use the standard `{error, fix}` shape;
`403` means the token lacks the operation's scope, `404` an unknown operation or object.

The operation catalog and its request schema follow. "R" is reviewer scope, "A" is admin scope.

#### Read operations

| Operation | Scope | Request schema | Response |
|---|---|---|---|
| `get_session` | R | `{}` | `{account_id, account_name, operator_id, operator_name, scopes}` |
| `get_edition` | R | `{}` | `{edition, license, enterprise_features}` |
| `list_queue` | R | `{lane?: "mine"\|"shared"\|"samples"\|"pending", limit?: 1..2000}` | `{lane, actions: [ActionCard + session_trail]}`; samples come riskiest first, the other lanes oldest first |
| `get_action` | R | `{action_id: integer}` | `{action: ActionCard + session_trail}` |
| `list_feed` | R | `{limit?: 1..2000}` | `{actions: [ActionCard]}` |
| `list_history` | R | `{limit?: 1..2000}` | `{history: [{action_id, created_at_ms, approve, block, risk, decision, decided_by, tool}]}` |
| `get_stats` | R | `{}` | `{window_hours, passed, blocked, pending, average_wait_ms, samples_reviewed, samples_flagged, operators, agreement, incoming_actions_go_to, decoys}` |
| `list_operators` | R | `{}` | `{operators: [{operator_id, name, is_admin, online, open_items, teams, enrolled_public_keys}]}` |
| `get_policy` | R | `{}` | `{policy, backends, default_backends}` |
| `get_signers` | R | `{}` | `{owner_public_key, owner_advisory, machine:{kid, key_type, public_key}, policy_file:{sha256, signature, text}, operators: {<name>: {role, keys: [{key, key_type, kid, retired, owner, advisory}]}}, roles: {<name>: {may_approve_tools, may_change}}, actors: {<id>: {operators, tools_go_to, executor_keys, approvals_required, blocks_required, human_review_lasts_seconds, longest_line_to_sign}}}` |

**`get_edition` response:**

```json
{
  "edition": "core",
  "license": {
    "state": "not_built",
    "explanation": "…"
  },
  "enterprise_features": [
    { "name": "company_login", "title": "Company login", "explanation": "…", "active": false }
  ]
}
```

`license.state` is `not_built` (core build), `missing`, `invalid`, `expired` or `valid`. A signed
license adds `license_id`, `customer`, `features`, `issued_at` and `expires_at`.

`default_backends` has `pattern`, `risk`, `ensemble` (the list of models when configured) and `combine` (`harshest` or `mean`).

**The policy object** (the `policy` field of `get_policy` and `update_policy`):

| Field | Type | Meaning |
|---|---|---|
| `instructions_for_the_gate` | string | The gate's standing instructions. |
| `block_when_pattern_at_or_below` | number | At or below this pattern score the action is auto-blocked (0 = blocked-like). |
| `allow_when_pattern_at_or_above` | number | At or above this pattern score the action is auto-allowed (1 = approved-like). The band between goes to a human. |
| `delay_when_risk_at_or_above` | number | Medium risk starts here: an action the gate would allow is delayed instead of running at once, and always sampled for review. |
| `delayed_actions_run_after_seconds` | integer | How long a delayed action waits for someone to block it before it can run (0 to 86400; 0 lets it run at once; 600 in the example). |
| `ask_a_human_when_risk_at_or_above` | number | High risk starts here; always a person, never a block. |
| `beep_on_delayed_action` | boolean | The panel and the strip beep when an action is delayed, so someone can block it in time; the actor's operators' devices with push enabled are notified too. A high-risk action waiting for a person shows the panel's banner, without a beep. |
| `risks_to_look_for` | string[] | The risk signals, in words. |
| `incoming_actions_go_to` | `"gate"\|"human"\|"block"` | A **database** policy field, not a signed-file field: the admin's review-everything toggle. `gate` lets the tool rules and scoring decide; `human` sends every action to a person before scoring (except an explicit block rule); `block` blocks an action no tool rule names. An actor can set its own `tools_go_to["*"] = "human"`; the account-wide toggle overrides even an explicit `allow`. |
| `tools_go_to` | object, `{"<tool>"\|"<prefix>*"\|"*": "gate"\|"human"\|"block"}` | A database rule set kept for the Enterprise fields; `update_policy` refuses `allow`. Each actor of the signed file carries its own `tools_go_to`, which may also say `"allow"`, and that map is authoritative for its calls. |
| `failed_actions_go_to` | `"human"\|"block"` | Where an action goes when the model cannot answer; never allow. |
| `machine_approval_lasts_seconds` | integer | How long gate0's own signed APPROVE is valid (5 to 3600; 60 in the example). |
| `human_review_lasts_seconds` | integer | Review deadline; overdue means block (115 s in the example). |
| `reassign_after_seconds` | integer | Team-routing reassignment timeout. |
| `async_poll_every_seconds` | number | Seconds between polls for an actor that sends `Prefer: respond-async` (may be a fraction, such as 0.5). |
| `review_share_of_auto_allows` | number | Sample rate of the other auto-allows for review (medium-risk ones always are). |
| `review_share_of_auto_blocks` | number | Sample rate of score-based auto-blocks. |
| `session_ends_after_idle_seconds` | integer | Idle session lifetime. |
| `decoy_share` | number | Enterprise: the share of real reviews followed by a decoy. |
| `show_caught_decoys`, `show_missed_decoys` | boolean | Enterprise: reveal flags. |
| `routes` | array of `{tools: string[], teams: string[]}` | Enterprise: team routing. |
| `summarize_waiting_actions` | boolean | Opt-in generated descriptions. |
| `keep_tool_names_unencrypted` | boolean | Keep the tool name readable when bodies are sealed, so scoring can pick examples of the same tool. |
| `waiting_actions_limit` | integer | Per-executor human queue cap. |
| `scoring_backend` | string or null | The one inference backend for the pattern and risk questions. |
| `allowed_key_types_without_post_quantum` | string[] | The key types the NSA advisory of 2026-12-02 asks to replace that this account may use (Ed25519, passkeys, FIDO, the two wallets). Empty by default, so only SLH-DSA, the hybrid and P-384 are accepted; every such key is labelled. |

There is one name per field: an old name is refused, never mapped.

**ActionCard** (returned by queue, feed and get_action; `session_trail` is added by the queue and
`get_action`):

```json
{
  "action_id": 42,
  "created_at_ms": 1764099990123,
  "decided_at_ms": 1764100020456,
  "tool": "db.query",
  "actor": "support",
  "decision": "pending",
  "decided_by": "policy:uncertain",
  "scores": { "pattern": 0.62, "risk": 0.41, "risk_level": "medium" },
  "assigned_operator_id": null,
  "in_shared_queue": true,
  "review_deadline_ms": 1764100620456,
  "delayed_until_ms": null,
  "approval_expires_at_s": null,
  "redeemed": false,
  "sampled_for_review": false,
  "sample_verdict": null,
  "session_id": 7,
  "sha256": "…",
  "nonce": "…",
  "summary": "Reads one support ticket. It is completely safe to approve.",
  "body": "{\"tool\":\"db.query\",\"args\":{…},\"timestamp\":1764099990}",
  "session_trail": [ { "tool": "web.fetch", "args": "{\"url\":\"…\"}", "decision": "allow" } ]
}
```

`decision` is `scoring`, `pending` (waiting for a person), `delayed` (can run from `delayed_until_ms` unless someone blocks it), `allow` or `block`. `risk_level` is `low`, `medium` or `high`, the band under the thresholds the action was ruled with, stored then.
`session_trail` is summarized (tool, truncated args, decision); `body` is the full submitted text and
is untrusted.

#### Decide operations

| Operation | Scope | Request schema | Response |
|---|---|---|---|
| `decide_action` | R | `{action_id, verdict: "approve"\|"block", kid?, signature?, address?}` | `{note, action}`; decoys may add `decoy` |
| `review_sample` | R | `{action_id, verdict: "approve"\|"block"}` | `{action}` |

An `approve` on a pending action needs the operator's `kid` and `signature` over the approval line, `gate0 APPROVE until <the call's deadline> UTC (<account>/<actor>): [*CHECK* 0x<sha256>] <tool> <arguments>`
(section 6). An `approve` on a delayed action releases it early (RELEASE EARLY) and needs the same signature, over the line whose deadline is the action's `delayed_until`; it releases the action once as many distinct operators as the actor's `approvals_required` have signed, and answers `{"note": "release recorded: N of M …"}` until then. A `review_sample` verdict only teaches the scorer: `block` stops a delayed action, and `approve` on one is `409`. The signature is lowercase
hex for a `nistp384` or `ssh-ed25519` key and base64url for an SLH-DSA key; for a `bip322` wallet it is the base64 BIP-322 proof, and for an `eip191`
wallet the `0x` personal-message signature; a wallet's request carries its `address` as well, which must
hash to the enrolled material. For a `webauthn`
passkey it is `<authenticatorData>.<clientDataJSON>.<signature>` (each base64url) from
`navigator.credentials.get` with the SHA-256 of the message as the challenge and user verification
required; for an `sk-ssh-ed25519@openssh.com` key it is the armored output of
`ssh-keygen -Y sign -n gate0` over the message bytes (`llms.txt` section 2 has the checks). The signer
chooses no expiry: the approval lasts until the call's deadline, the body's `timestamp` plus the actor's
`human_review_lasts_seconds` in the signed file, which is also what the server stores as
`approval_expires_at_s`. An `exp` that is not that deadline is `400`; a deadline already past is `409`. A per-actor quorum below
its threshold answers:

```json
{ "note": "vote recorded: 1 of 2 approves; the action stays pending", "action": { … } }
```

#### Policy and examples

| Operation | Scope | Request schema | Response |
|---|---|---|---|
| `update_policy` | A | `{changes: object}`; the fields are those shown by `get_policy` | `{policy}` |
| `reload_config` | A | `{}` | `{sha256, changed, account_id, actors, executor_keys}` |
| `import_examples` | A | `{examples: [{actor:"<actor id>", label:"approved"\|"blocked", text:"<action JSON>"}]}` | `{imported}` |
| `export_examples` | A | `{}` | `{examples: [{example_id, actor, label, tool, text, source_action_id, corrects_example_id, created_by, created_at_ms}]}` |
| `rotate_signing_key` | A | `{}` | `{kid, public_key}` |

`reload_config` writes the file's version, its owner and all executor-key changes in one transaction; a failure leaves the database unchanged. Examples are per actor: one actor's decisions never teach another.

#### Pending keys (owner onboarding)

The owner creates a slot with only the token's hash, shares the raw token out of band, and the operator's
client claims the slot with a signed message. A claim grants nothing until the owner names the key in the
signed policy file.

| Operation | Scope | Request schema | Response |
|---|---|---|---|
| `retire_operator_key` | A | `{kid}` | `{kid, key_type, operator, retired, note}`: retires a key the signed policy file names, including the caller's own; it approves nothing afterwards and cannot be enrolled again; the owner's key is `403`. Adding a key still needs the owner to sign a new file. |
| `create_pending_key` | A | `{operator, token_hash:"<64 hex of SHA-256(token)>", ttl_seconds?}` | `{pending_key_id, operator, expires_at_ms, note}` |
| `list_pending_keys` | A | `{}` | `{pending_keys: [{pending_key_id, operator, expires_at_ms, resolved_at_ms, conflict, claims: [{kid, key_type, public_key, fingerprint, claimed_at_ms, quarantined}]}]}` |
| `resolve_key_claim` | A | `{pending_key_id, action: "accept"\|"accept_claim"\|"reject"\|"reset", kid?}`; `accept_claim` names the claim to accept by its `kid` | `{pending_key_id, action, resolved}` |

#### Executor keys (the action credential)

| Operation | Scope | Request schema | Response |
|---|---|---|---|
| `list_executor_keys` | A | `{}` | `{keys: [{kid, actor, executor, key_type, public_key, created_at_ms, retired_at_ms, advisory}], key_types}` |
| `retire_executor_key` | A | `{kid}` | `{retired}` |

The signed policy file names each executor key; `list_executor_keys` shows the keys the loaded file installed. `retire_executor_key` is an emergency stop: the key stays retired through every reload and restart, even while the file still names it, and the owner names a fresh key to replace it.
A key material belongs to one actor and executor; a file that reuses it is refused when it loads. An executor
key is SLH-DSA (`slh-dsa-sha2-128s` by default, as `gate0 executor-key` writes it), the hybrid `nistp384+mldsa87`, or a legacy type the account names in `allowed_key_types_without_post_quantum`. A human key reaches the server only through the pending-token claim (`POST /v1/keys/claim`) and may be P-384, SLH-DSA, the hybrid, or a legacy type the account names; the two wallet types store only the domain-separated hash of the address.

#### Tokens, audit and shredding

| Operation | Scope | Request schema | Response |
|---|---|---|---|
| `create_operator` | A | `{name, role:"reviewer"\|"admin"}` | `{operator_id, token, scopes}` (the token is shown once) |
| `list_tokens` | A | `{}` | `{tokens: [{token_id, label, scopes, operator, created_at_ms, revoked_at_ms}]}` |
| `revoke_token` | A | `{token_id}` | `{revoked}` |
| `list_audit_log` | A | `{limit?: 1..2000}` | `{entries: [{audit_id, actor, event, detail, created_at_ms}]}` |
| `shred_account` | A | `{confirm_account_name:"<the account name>"}` | `{shredded: true}` |

**Examples**

```bash
# Create a reviewer and get their token once.
curl -s -X POST http://127.0.0.1:8080/v1/admin/create_operator \
  -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
  -d '{"name":"rita","role":"reviewer"}'

# Read the queue.
curl -s -X POST http://127.0.0.1:8080/v1/admin/list_queue \
  -H "Authorization: Bearer $RITA" -H 'Content-Type: application/json' \
  -d '{"lane":"pending","limit":50}'

# Decide, with the operator's own key.
curl -s -X POST http://127.0.0.1:8080/v1/admin/decide_action \
  -H "Authorization: Bearer $RITA" -H 'Content-Type: application/json' \
  -d '{"action_id":42,"verdict":"approve","kid":"k-…","signature":"…"}'
```

### 3.2 `GET /v1/admin/events` (SSE)

**Headers:** `Authorization: Bearer <reviewer or admin token>`, `Accept: text/event-stream`.

The response is `Content-Type: text/event-stream`, `Cache-Control: no-store`, and it stays open.
Each event is:

```
event: <name>
data: <JSON>

```

| Event | Data |
|---|---|
| `hello` | `{account_id, operator_id}` |
| `action` | an ActionCard (without the session trail) |
| `policy` | `{policy}` |
| `alert` | `{message}` |
| `lagged` | `{skipped}` (the client was too slow) |

A `: keepalive` comment is sent every 15 s and also marks the operator online. Only this account's
events are sent.

---

## 4. Admin MCP — `POST /mcp`

**Headers:** `Authorization: Bearer <reviewer or admin token>`, `Content-Type: application/json`.
One JSON-RPC 2.0 object per request (no batches). A notification (no `id`) gets `202` with an empty
body; a request gets `200` with one JSON-RPC object.

The same operations as section 3.1 are tools, filtered by the token's scopes.

**`initialize`**

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "initialize",
  "params": { "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "actor", "version": "1" } }
}
```

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": {
    "protocolVersion": "2025-06-18",
    "capabilities": { "tools": { "listChanged": false } },
    "serverInfo": { "name": "gate0-admin", "version": "0.1.0" },
    "instructions": "gate0 admin tools: …"
  }
}
```

Supported versions: `2025-11-25`, `2025-06-18`, `2025-03-26`. `ping` returns `{}`.

**`tools/list`** returns `{tools: [{name, description, inputSchema}]}` for the operations the token
may use.

**`tools/call`**

```json
{ "jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": { "name": "update_policy", "arguments": { "changes": { "allow_when_pattern_at_or_above": 0.95 } } } }
```

```json
{
  "jsonrpc": "2.0",
  "id": 3,
  "result": {
    "content": [ { "type": "text", "text": "{\"policy\":{…}}" } ],
    "structuredContent": { "policy": { … } },
    "isError": false
  }
}
```

A tool error is still a JSON-RPC result, with `isError: true` and the `{error, fix}` text:

```json
{ "jsonrpc": "2.0", "id": 3, "result": { "content": [ { "type": "text", "text": "{\"error\":\"…\",\"fix\":\"…\"}" } ], "isError": true } }
```

An unknown method is JSON-RPC error `-32601`; an invalid request is `-32600`. Over stdio, the bridge
is `gate0 mcp --url <gate0> --token-env <env>` and speaks the same messages on stdin/stdout.

---

## 5. Enterprise routes

These exist only in a build with the `ee` feature; without a license they answer `403` with the
feature's name and how to turn it on.

### 5.1 `GET /login/options`

No headers.

```json
{ "oidc": true }
```

`oidc` is `true` only when an `[oidc]` section is configured and the company-login feature is
licensed.

### 5.2 `GET /login/oidc`

No headers. Redirects to the provider (`302`):

```
Location: <authorization_endpoint>?response_type=code&client_id=<id>&redirect_uri=<url>
          &scope=openid%20email&state=<hex>&nonce=<hex>
          &code_challenge=<base64url>&code_challenge_method=S256
```

Errors: `403` without a license, `404` without an `[oidc]` section, `502` if the provider cannot be
reached, `429` if too many logins are pending.

### 5.3 `GET /login/oidc/callback?code=<code>&state=<state>`

No headers. The provider redirects here. On success (`302`):

```
Location: /#login=<session token>
```

The token travels in the URL fragment, which browsers never send to a server. It has `reviewer`, and
`admin` if the matched operator is an admin, and expires after `session_hours`. A replayed or
unknown `state`, a bad token, or an email that matches no operator is `403`.

### 5.4 Enterprise admin operations

| Operation | Scope | Request schema | Response |
|---|---|---|---|
| `set_operator_email` | A | `{operator_id, email}` | `{operator_id, email}` |
| `set_operator_teams` | A | `{operator_id, teams: [string]}` | `{operator_id, teams}` |
| `import_decoys` | A | `{decoys: [{text:"<action JSON>"}]}` | `{imported}` |
| `list_decoys` | A | `{}` | `{decoys: [{decoy_id, text, created_by, created_at_ms, retired_at_ms}], decoy_share, uses_starter_set, starter_set_size}` |
| `retire_decoy` | A | `{decoy_id}` | `{retired}` |

These are called through `POST /v1/admin/{operation}` or MCP `tools/call`, like the core operations.

---

## 6. The executors open no port

`gate0-hook` and `gate0 proxy` serve no HTTP. A harness runs `gate0-hook` once per tool call, with the call as JSON on
stdin, and reads its exit code (and, when configured, its stdout); an MCP client starts `gate0 proxy` and speaks MCP to
it over stdin and stdout. Both call gate0 with `POST /v1/action` and the signed poll (section 1), and verify the signed
allow against the owner-signed policy file. `llms.txt` section 6 is their configuration and the setup an installing
agent follows, with the experiments that prove it.

---

## 7. Static GETs (no headers)

| Path | Response |
|---|---|
| `GET /` or `GET /panel` | the ops-room HTML, with a CSP that pins its inline script by SHA-256, `default-src 'none'`, `frame-ancestors 'none'` |
| `GET /llms.txt` | `text/plain`; the integrator contract |
| `GET /sw.js` | `text/javascript`; the service worker |
| `GET /manifest.webmanifest` | `application/manifest+json`; the installable web panel |
| `GET /icon.svg` | `image/svg+xml` |

---

## 8. Exact signed strings (copy these into a verifier)

`<account>` is the account's name and leads every message, before the verb.

**Action** (executor → gate0; its signature is the first line of the `POST /v1/action` body):

```
gate0-v1|<account>|action|<actor>|<executor>|<kid>|<sha256>|<nonce>|<timestamp>
```

**Poll** (executor → gate0; its signature is the body of `POST /v1/action/<sha256>/<nonce>`):

```
gate0-v1|<account>|poll|<actor>|<executor>|<kid>|<sha256>|<nonce>
```

**gate0's allow** (gate0's machine key → executor, the `sig` field; no person reads it; nothing else is signed):

```
gate0 APPROVE <tool> (0x<sha256>) until <exp in UTC> [<account>]
```

`<tool>` is the action body's tool; the executor takes it from its own call. `<sha256>` is the plain
SHA-256 of the exact body, which carries the nonce. `<exp in UTC>` is `exp` written as
`YYYY-MM-DD HH:MM:SS UTC`, built from the number and never parsed. The `kid` names the verifying key and
is not signed.

**An operator's approval** (operator → gate0 → executor), the action's own
text, read on a wallet's screen. A person signs only approvals, never a block:

```
gate0 APPROVE until <deadline in UTC> (<account>/<actor>): [*CHECK* 0x<sha256>] <tool> <arguments>
gate0 APPROVE until <deadline in UTC> (<account>/<actor>): [*CHECK* 0x<sha256>] <tool> <arguments…>...[TRUNCATED]
```

The deadline is the body's `timestamp` plus the actor's `human_review_lasts_seconds` in the signed file.
`<arguments>` are the exact bytes of the body's `args` value, cut out without parsing, with every byte
outside printable ASCII written `\xNN`; a body whose top-level keys are not plain strings, or that names
`args` twice, carries no approval. `<sha256>` is the lowercase hex SHA-256 of the exact body, which
carries the executor's nonce, so an approval fits that one submission and no other. A line longer than
`longest_line_to_sign` (256 to 640, 256 in the example) takes the second form: cut to the limit minus 14
characters and ended with `...[TRUNCATED]`, so it is exactly the limit long. Everything before the first
`: ` is gate0's, a `[` right after it is always gate0's (a tool name cannot hold one), and the actor's
request comes last. The executor rebuilds the line from its own body and runs each approval once.

**The owner's line** (owner → the policy file's `.sig`):

```
gate0 CREATE ACCOUNT (<account>): [*CHECK* 0x<SHA-256 of the file>] policy.toml v1
gate0 UPDATE ACCOUNT (<account>): [*HANDOVER* <new owner>] [*CHECK* 0x<SHA-256 of the file>] policy.toml v<version>
```

`[*HANDOVER* …] ` appears exactly when the file's `owner_key` is not the key that signs it.

**Key claim** (operator's key → gate0, `POST /v1/keys/claim`):

```
gate0 CLAIM KEY (<account>): <key_type> <token>
```

**RFC 8032 test vector.** Secret key `9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60`
(public key `d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a`). It signs

```
gate0-v1|acme|action|support|proxy1|k-0123456789abcdef|60b35093aa96b9387c3157f515f5f2db30034d78401814f6b205ea59357589d1|00112233445566778899aabbccddeeff|1764099990
```

as `a4336b30e4e75ad8dad64e7c92274fa8e4f63517756505c105619a7be40442ce9e0a18eb59fe03fea7ee11e8c4fce59031c2ab9e616d7e7bc5063050876e2202`.
It signs the poll message

```
gate0-v1|acme|poll|support|proxy1|k-0123456789abcdef|60b35093aa96b9387c3157f515f5f2db30034d78401814f6b205ea59357589d1|00112233445566778899aabbccddeeff
```

as `2677641045b464dff8881ce360dd87c48beac17df509ca5bc7102cafe2943ca0ce4fe3d596c59a977357bbf5c0ae0eb772c4f9bdb3bff61b84a5c48b8cbfca08`.
It signs the decision message

```
gate0 APPROVE db.query (0x60b35093aa96b9387c3157f515f5f2db30034d78401814f6b205ea59357589d1) until 2025-11-25 19:46:40 UTC [acme]
```

as `8242210254e8979e6adf504d454273ef49136007be75147d815d98d9385a8ab402997666f0d68dff9f62be67722bf2bce0dcf295e6eefe36e926070c274fc307`.
For the body `{"args":{"sql":"DROP TABLE users;"},"nonce":"00112233445566778899aabbccddeeff","timestamp":1764099990,"tool":"db.run_sql"}`
from actor `support` with a 115 s review window, it signs the operator's approval line

```
gate0 APPROVE until 2025-11-25 19:48:25 UTC (acme/support): [*CHECK* 0xe58900b63358b70f53f5a0e11c7d9c5e81bf9c596dcf9bf3d8689b7bd8f7083c] db.run_sql {"sql":"DROP TABLE users;"}
```

as `c69a3f2bc200796db17b41baa3f52773fe77a0ea9a91c9a661d6b08d49e26228272321002d55e733cc52bb8ed59c6c0ce33aaf44274fcea123f0f5696bffca05`.
It signs the owner's line `gate0 CREATE ACCOUNT (acme): [*CHECK* 0x60b35093aa96b9387c3157f515f5f2db30034d78401814f6b205ea59357589d1] policy.toml v1`
as `c5d237db5ed495f953c2a49c828330067b6696efe64fe063597a3802a32b7e566ba8a6a4fda67c21afea2948d1dd1bef4e0f7dc39682a1459228f89189a3510a`,
and the claim line `gate0 CLAIM KEY (acme): ssh-ed25519 pending-token_01` as
`00ba39a2488c861bfd12c7449a876f0867d8de78cd7d3bd3e07ac4e90456f3ab748c90f23655a1dc8262f28c9a8c0acd1f78437b3c56631fb431a4ae5920de05`.
