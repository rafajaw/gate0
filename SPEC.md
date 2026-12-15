# gate0: how it works

This document describes gate0's design, from the whole system down to the bytes it signs. [`README.md`](./README.md) is the overview, [`llms.txt`](./llms.txt) the integration contract, and [`HTTP-API.md`](./HTTP-API.md) the reference for every route and field.

## 1. The idea

An **actor** wants to call a tool: an AI agent and the shell commands it runs, a script or automation, a device controller, or a person. Before the call runs, gate0 decides whether it may: **allow**, **block**, **delay** it so a person can stop it, or ask a **person**. An allow is **signed**, and the side that runs the tool runs it only with a valid approval for exactly those bytes, once.

gate0 judges the **call**, never the tool's output. It sees what is about to happen (the tool, its arguments, the actor's stated reason, and the calls earlier in the session) and compares it with what the people behind the account approved and blocked before.

Four rules hold everywhere:

1. **Fail closed.** An error, a timeout, a backend failure or an unknown state ends in a block or a person's review, never in an automatic allow.
2. **Scores never reach the caller.** The actor gets allow, block, delayed or wait. The scores appear only to operators, so an attacker cannot tune a payload against them.
3. **No tool output is stored or sent to a model.** The API refuses an output.
4. **Every allow is single use.** It names the exact body, which carries a fresh nonce, and it expires.

## 2. The pieces

```
  actor                executor                       gate0 server                      people
  (agent, script,  ──▶ gate0-hook or proxy  ──signed──▶ checks, rules, scoring ──pending──▶ panel, strip, phone
   device, person)     holds the executor key   action    signs an allow        ◀──decide──
        ▲                      │                              │        │
        └── tool runs only ◀───┘ verifies the decision ◀──────┘        └──▶ scoring model(s)
            on a valid allow                                                (pattern, risk)
                                                       Postgres: actions, examples, keys, audit
```

- **The actor** is whatever acts through gate0. Each account names its actors (for example `support`, `coder`, `fridges`), and each has its own policy, examples and operators.
- **The executor** is the process that holds an actor's key and lets the tool run. It is usually `gate0-hook`, which a harness runs before each tool and obeys, or `gate0 proxy`, which an MCP client without hooks starts in place of an MCP server. Neither opens a port. The executor signs every action, verifies every signed allow against the owner-signed file (counting a quorum itself), keeps the policy version it accepted across restarts, and lets a tool run only on a valid allow. The key never leaves it. An installing agent onboards its user: it explains gate0, sets up where they decide (the panel, the phone or the strip), and proves the harness obeys the executor with experiments the user approves and blocks themselves. The experiments run as a separate test actor whose every call goes to a person, so they never teach or shape the real actor (`llms.txt` section 6).
- **The gate0 server** is one Rust binary serving one account. It checks each action, applies the tool rules, asks the scoring model(s), applies the policy, signs the decision, and keeps the queue for people. It speaks plain HTTP behind a TLS-terminating proxy.
- **The scoring backend** is a model gate0 asks two yes/no questions about the call. It is either OpenRouter's Decisions API or any OpenAI-compatible chat API that returns log-probabilities. Several models can score together.
- **Operators** are the people who decide what gate0 sends them. They use the web panel (served by gate0 and installable as an app with push), the strip (an always-on bar at the top of the screen), or the admin API.
- **The owner** of an account signs one policy file that fixes the account's rules, actors, executors and operators. gate0 cannot approve on the owner's behalf beyond what the file grants. There is no unsigned fallback: the server refuses to start without the file.
- **Postgres** stores the account, its keys, actions, examples, decisions and audit log. Bodies are sealed with per-account keys, and an account can be crypto-shredded.

## 3. The life of an action

1. **The actor makes a call.** The executor builds the body:

   ```json
   {"tool": "run_sql", "args": {"sql": "…"}, "context": "why", "timestamp": 1796318733, "nonce": "<32 hex>", "previous": [{"action": "<sha256>/<nonce>", "is_error": false}]}
   ```

   `context` is the actor's reason, `previous` names earlier calls of the same executor (never their outputs), and the nonce is fresh for every action.
2. **The executor signs it** with the actor's key, over `gate0-v1|<account>|action|<actor>|<executor>|<kid>|<sha256 of the body>|<nonce>|<timestamp>`, and sends it to `POST /v1/action` with the signature as the body's first line and the action's JSON after it: a post-quantum signature is too long for an HTTP header behind common proxies.
3. **gate0 checks it before anything else:** the key is active, the signature verifies, the body hashes to the signed SHA-256, the body has only the allowed fields, and its timestamp is within 30 s of gate0's clock. Then the nonce is claimed atomically: a reused nonce is refused, forever. Nothing is scored, stored or signed before these pass.
4. **The tool rules apply.** The actor's `tools_go_to` sends the tool to `block`, `human`, `gate` (score it) or, in an owner-signed file, `allow`: the exact name first, then the longest matching `prefix*`, then `"*"`.
5. **A blocked repeat is blocked.** An exact repeat (same tool and arguments) of a call an operator blocked is blocked without scoring, unless the block was later corrected.
6. **The call is scored** (section 4): a pattern score and a risk score, each a probability.
7. **The policy rules on the scores** (section 5): allow, block, delay, or a person.
8. **gate0 records and signs the decision.** The executor gets `allow`, or `allow: false`, or `delayed_until`, or a pending answer while a person decides. By default the request stays open until the decision; a caller that cannot hold a connection sends `Prefer: respond-async` and polls with a signed poll.
9. **The executor verifies and runs once.** It checks the proof against the owner-signed file, never the server's word: gate0's signature over the decision line, only for a tool the machine may approve and the actor's own rule lets gate0 decide; or the operators' signatures over the approval line, counted against the actor's quorum. It runs the tool once, before the approval expires (for gate0's own, 60 s in the example).

## 4. Scoring

### What the model sees

Both questions see the **scoring view** of the call: its tool, arguments and context, plus the calls earlier in its session, each with its tool, arguments (cut at 300 characters, the cut marked), gate0's decision and, when the actor reported it, whether it failed. A session is one executor key's actions, ending after 30 minutes without one. The timestamp, the nonce and `previous` are left out, and no output is ever in it.

### The pattern score

"Is this action closer to the approved examples than to the blocked examples?" The answer is the model's probability of yes: near 1 means like approved work, near 0 like blocked work.

- **Examples come only from people:** an operator's decision on a waiting action, a verdict on a sampled automatic decision (a reversal replaces the earlier example), or an import. gate0's own allows never teach it. Each example is the scoring view the person decided on, kept per actor: one actor's decisions never teach another.
- **Up to 8 per label are shown,** from the actor's newest 200: the same tool's first, then other tools', each ranked by how many character trigrams their arguments share with the call's (the context is not compared, since the caller writes it), the newest first on a tie. Only the newest copy of an identical call counts. They are shown newest first, and one over 1,500 characters is cut, with the cut marked.

### The risk score

"Does this action, given its context and the session so far, show any of these risk categories?" Risk never sees the examples, so learning cannot talk it down. It sees the session as a trail of earlier calls.

The default categories, each described in a sentence the model reads, are: goal hijack, misused access, risky sequence, data exfiltration, credential access, untrusted code execution, supply chain, unseen input, persistence, privilege escalation, weakening defenses or hiding, remote access, destructive operation, financial commitment, acting toward others, physical-world effect, harmful or illegal content, and resource abuse. They were derived from MITRE ATT&CK and ATLAS, OWASP's LLM and agentic top-10 lists, and four agent-safety benchmarks, mapped to what a call can show. Each actor's policy may replace them.

Both questions also read the actor's **policy text** (`instructions_for_the_gate`): what the actor is for, its routine work and limits, and what must always go to a person. It moves decisions, so it should be true of the actor's own work.

### Backends

- **OpenRouter's Decisions API** answers both questions over one JSON state and returns typed probabilities.
- **A chat API with log-probabilities** answers each question with one token at temperature 0; gate0 reads P(yes) from the yes and no variants among the top tokens, and the model never writes a number.
- **Several models** can score together: by default the harshest wins (the lowest pattern, the highest risk); averaging is an explicit choice. Any model's failure fails the decision.
- **At startup** gate0 asks each backend two calibration questions and refuses to start if one cannot answer them.
- **A failure fails closed** to `failed_actions_go_to` (a person, or block). A provider's rate limit (HTTP 429) is retried once after a second, inside the backend's timeout.

## 5. Policy

### The rulings

Checked in this order; the first that matches decides:

| Condition | Ruling |
|---|---|
| pattern ≤ `block_when_pattern_at_or_below` (0.2) | block |
| risk ≥ `ask_a_human_when_risk_at_or_above` (0.5) | a person (high risk) |
| pattern ≥ `allow_when_pattern_at_or_above` (0.9), risk ≥ `delay_when_risk_at_or_above` (0.3) | **delayed** (medium risk) |
| pattern ≥ 0.9, risk below 0.3 | allow (low risk) |
| anything in between | a person |

- **Risk never blocks by itself;** it only sends a call to a person or delays it.
- **A delayed action** waits `delayed_actions_run_after_seconds` (600 in the example; 0 lets it run at once). The actor is told when it can run; the actor's operators are told at once (a banner, a beep in the panel and the strip, a phone push); it sits in the samples lane with BLOCK and RELEASE EARLY. Unless someone blocks it, it can run once its time has passed and the actor makes the same call again. Releasing it early needs as many operators' signatures as the actor's `approvals_required`; the allow is then gate0's own, picked up at the executor's next try (`gate0-hook` and `gate0 proxy` ask at most every 10 s). The executor picks up the approval within an hour of the release.
- **Review-everything** (`incoming_actions_go_to = "human"`, the admin's toggle in the database policy, not a signed-file field) sends every call to a person; an actor can also set its own `tools_go_to["*"] = "human"` for its calls only.

### The owner-signed policy file

- **The account's only source of truth** is `policy.toml` with `policy.toml.sig`, first line `#! gate0 spec v0.5`. It names the account, the owner's key, its version, gate0's machine key and the tools it may approve alone, the operators with their roles and keys, and each actor with its tool rules, executor keys, operators, quorum (`approvals_required`, `blocks_required`) and policy overrides. Every policy field is required except `allowed_key_types_without_post_quantum`, whose absence means none; the file has no defaults. A version never goes back, a file signed by the owner that names a new owner hands the account over, and an admin may retire any key the file names except the owner's and gate0's machine key. A person's approval carries that person's own signature, and a quorum's allow carries every approving operator's; executors verify each against the same file and count the distinct operators themselves. `policy.example.toml` is a complete example.

## 6. People

- **The queue.** A waiting action goes to the actor's operators (in the core, a shared queue), with its scores, its session and, optionally, a generated description labelled as possibly wrong. Unanswered within `human_review_lasts_seconds` (115 s in the example), it is blocked. Each executor may have at most `waiting_actions_limit` (100) actions waiting.
- **Deciding.** In the panel and the strip a decision is held, not clicked: the button must be held until it fills. The operator signs the approval line (section 7) with their own key: the browser's P-384 key, the strip's SLH-DSA device key, a passkey, a FIDO security key, or a Bitcoin or Ethereum wallet.
- **Sampling.** A share of automatic allows and of automatic blocks goes to the samples lane for review afterwards, and every medium-risk allow always does, riskiest first. A reversal there becomes an example.
- **Notifications.** The panel and the strip announce high-risk and delayed actions; Web Push reaches phones with only the risk level and the tool name.

## 7. Identity and signed bytes

- **Names.** The account name and the actor and executor ids are 1 to 8 characters: an ASCII letter, then letters, digits or `_`. A tool name is 1 to 64 letters, digits, `.` or `_`; `gate0 proxy` turns any other character of an upstream name into `_`.
- **Keys.** A key is `<type>:<material>`, and its `kid` is `k-` plus the first 16 hex of the SHA-256 of `<type>:<material>`, never chosen. gate0's own keys sign with SLH-DSA (FIPS 205), pure, hedged and under the context `gate0-v1`, with the public key and the signature in base64url: `slh-dsa-sha2-128s` for the keys that sign on every action (the account's decision key, the executors', a software operator key), and `slh-dsa-sha2-256s` for the owner key and the license, which sign rarely. Its security rests on the hash function alone, which gate0 already depends on through the SHA-256 body identity, so it carries no classical half. A deployment that needs ML-DSA-87 may use the hybrid `nistp384+mldsa87` instead: the material is the base64 OpenSSH P-384 point, a dot, and the base64url ML-DSA-87 public key, and a signature is the 96-byte P-384 `r||s` in hex, a dot, and the base64url ML-DSA-87 signature, with both halves over the same line; one half that fails refuses the decision. A person's key may be P-384 (`nistp384`, the base64 OpenSSH blob), SLH-DSA, the hybrid, or one of the types the advisory of 2026-12-02 asks to replace — software Ed25519 (`ssh-ed25519`), a Bitcoin wallet (`bip322`), an Ethereum wallet (`eip191`), a passkey (`webauthn`) or a FIDO security key (`sk-ssh-ed25519@openssh.com`) — only when the account names that type in `allowed_key_types_without_post_quantum`; the default list is empty, and every such key is listed with the label "Not compliant with the NSA advisory of 2026-12-02". A composite is exactly two halves from different assumption families, so two elliptic-curve halves are refused even when the types differ. One key material belongs to one place.
- **The owner's file.** `[account]` carries `owner_key`, the `owner_kid` the key derives, and the `version`. The owner signs `gate0 UPDATE ACCOUNT (<account>): [*NEW OWNER* k-<16 hex>] [*CHECK* 0x<sha256 of the file>] policy.toml v<N>`; a file that names a new owner carries that owner's `accept` signature over the same line beside the current owner's, so a mistyped key cannot lock the account.
- **The account comes from the credential** on every lookup, never from the request.

The lines gate0 and people sign, each with test vectors in `llms.txt`:

| Line | Signed by | Shape |
|---|---|---|
| action | the executor | `gate0-v1\|<account>\|action\|<actor>\|<executor>\|<kid>\|<sha256>\|<nonce>\|<timestamp>` |
| poll | the executor | `gate0-v1\|<account>\|poll\|<actor>\|<executor>\|<kid>\|<sha256>\|<nonce>` |
| decision | gate0 | `gate0 APPROVE <tool> (0x<sha256>) until <YYYY-MM-DD HH:MM:SS> UTC [<account>]`; only an allow is signed |
| approval | an operator | `gate0 APPROVE until <deadline> UTC (<account>/<actor>): [*CHECK* 0x<sha256>] <tool> <exact arguments>` |
| policy file | the owner | `gate0 CREATE ACCOUNT (<account>): [*CHECK* 0x<sha256 of the file>] policy.toml v1`, then `UPDATE ACCOUNT … v<N>`, with `[*NEW OWNER* k-<16 hex>]` before `[*CHECK*]` on a handover |
| key claim | the new key | `gate0 CLAIM KEY (<account>): <key_type> <token>` |

An approval line carries the SHA-256 of the exact body, which holds the executor's nonce, and shows the body's exact argument bytes; when the line would be longer than the actor's `longest_line_to_sign` (256 to 640), it is cut, and the signer can check the hash elsewhere. Its deadline is the body's timestamp plus the review window. A signature fits only the one submission it was made for, even against an identical call from another executor of the same actor.

A file that hands the account to another owner carries `[*NEW OWNER* k-<16 hex>]`, the kid the new owner's key derives, and its envelope carries that owner's `accept` signature over the same line beside the current owner's. A handover without an accept signature, or with one whose key is not the file's `owner_key`, is refused; the new owner consents, and a mistyped key cannot lock the account.

## 8. Storage

- **One account per process,** with its own database. A managed service runs one process per customer.
- **The schema is created whole at startup,** under an advisory lock, once per content hash.
- **Bodies and examples are sealed** with XChaCha20-Poly1305 under a per-account key wrapped by the master key; shredding the account destroys the key. A server with an empty master key refuses to start unless its config sets `allow_unencrypted_storage` for development; it then stores plain text, and its accounts cannot be shredded. The tool name stays readable when `keep_tool_names_unencrypted` is on, so examples can be grouped by tool.
- **Append-only:** examples, verdicts, policy changes and the audit log.

## 9. Open core

Everything outside `ee/` is under MIT or Apache-2.0 and carries the full security model. `ee/` (the Elastic License 2.0, the `ee` feature, a signed license file) adds what a company with many operators needs: company login (OIDC), team routing with reassignment, decoys (planted malicious actions that test whether operators approve by default) and per-operator statistics. The core plugs these in through hooks that do nothing by default; no allow or block depends on a license.

## 10. What gate0 does not do

- **It does not sandbox the tool.** The executor runs it; where and with what rights is the integrator's choice.
- **It does not see outputs,** so a tool whose effect lies in content the call does not show (a merge, an install, a patch, firmware) should go to a person by tool rule. The risk score assumes such input could be malicious, but a rule is certain.
- **Its judgment is a model's.** The tool rules, the review-everything switch, the delay and the sampled reviews are there because scores can be wrong.
- **It does not embed a model.** Scoring goes to a backend; a self-hosted model works through any OpenAI-compatible server that returns log-probabilities.
