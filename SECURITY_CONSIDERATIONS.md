# Security considerations for deployers

**Read this file in full before you put gate0 in front of anything that matters.**

gate0 decides whether a tool call may run, and signs its yes. **It does not run the tool, it does not sandbox it, and it cannot stop a call that never asks.** What it protects is exactly the set of calls that pass through an executor whose harness obeys it. The rest is yours.

Without the duties in section 5, an attacker can:
- run a tool without asking at all, through a harness that runs the tool when the hook fails, or through a path around the executor;
- run a call whose effect the call itself does not show (a script written earlier, a merge, an install), past a model that judges only the call;
- approve calls with an operator's browser key, from a gate0 server they control;
- teach gate0 that an attack is normal work, with a stolen human token.

Read with:
- [`llms.txt`](llms.txt): section 2 (verify before you run), section 6 (the executors and the setup experiments), section 9 (running a server) and section 10 (data);
- [`SPEC.md`](SPEC.md), section 10 (what gate0 does not do);
- [`HTTP-API.md`](HTTP-API.md), for every route and status code.

## 1. What gate0 enforces, and what it leaves to you

**Enforced by the server:**
- **Each action, before anything else:**
  - the executor key is active and the owner-signed file names it for an actor;
  - its signature verifies over the action line, and the body hashes to the signed SHA-256;
  - the body has only the six allowed fields, none twice, within `max_body_bytes` (64 KiB by default);
  - its timestamp is within 30 s of gate0's clock;
  - its nonce is claimed atomically and never accepted again.

  Nothing is scored, stored or signed before these pass. An action that carries a tool's output is refused.
- **The rulings, in order:** the owner's tool rules; an exact repeat of a call a person blocked; the two scores; the policy's thresholds ([`SPEC.md`](SPEC.md) section 5).
- **Fail closed:**
  - a backend that fails sends the call to `failed_actions_go_to` (a person or a block, never an allow);
  - a review nobody answers within `human_review_lasts_seconds` is a block;
  - an executor whose human queue is full (`waiting_actions_limit`) is answered `429`, a denial.
- **Only an allow is signed,** over the exact body, and it expires (`machine_approval_lasts_seconds`, 60 in the example). gate0's own key signs alone only the tools `[machine] may_approve_tools` names and the actor's own rule lets it decide. Every other allow carries the operators' own signatures, each from a key the file grants for that actor and tool, up to the actor's `approvals_required`.
- **No score reaches the actor.** The answer is an allow, a block, a delay or a wait.
- **People see only their actors.** An operator the actor does not name sees none of its calls, gets no push about them, and is refused on every decision. Releasing a delayed call early needs as many operators as the actor's `approvals_required`.
- **The policy file:** verified against the owner's key; its version never goes back; a handover needs the new owner's signature too; a reload changes everything or nothing.
- **Storage:** bodies and examples are sealed under a per-account key wrapped by the master key. The server does not start without a master key, unless its config sets `allow_unencrypted_storage` for development.

**Enforced by the executors (`gate0-hook` and `gate0 proxy`):**
- they verify the policy file against the pinned `owner_public_key`, and keep the version, hash, signer and owner they accepted in their state file, so a restart never accepts an older file and follows a handover;
- they verify every allow ([`llms.txt`](llms.txt) section 2): the hash, the nonce, the account, the expiry, their own key in the file, the signature, the machine key's grant and the actor's own tool rule (a tool the actor sends to a person never runs on gate0's signature alone), each operator key's grant, and the count of distinct operators;
- everything else is a no: an error, an unreachable gate0, a wait past `pending_timeout_seconds`, an allow that comes after it, a bad config, an answer that does not verify; `gate0-hook` also denies on a Rust panic, and at `pending_timeout_seconds` + 5 s whatever it is waiting on;
- they refuse a key file others can read, and a state file or folder others can write;
- they run each approval once;
- the proxy starts a local upstream server without the executor key's variable in its environment, and never forwards a call its client cancelled.

**Left to you:** sections 1.1, 2, 3 and 5. In short: whether the harness obeys, every path around the executor, the tool's sandbox, the keys and the tokens, TLS, the master key, the scoring backend and what it receives, and the people.

### 1.1 What is trusted, and by whom

Each item below is trusted by configuration: gate0 does not check it again, and protecting it is yours.

- **The owner key** is the root of the account. The server and every executor follow whatever file it signs, a handover to another owner included. A handover needs the new owner's signature too, which stops a mistyped key from locking the account; it does not stop a thief who holds the current key.
- **Each executor's config and state file.** The executor trusts the `owner_public_key` and the `policy_file` its config names. Whoever can edit that config and delete its state file can make it trust another owner.
- **The harness.** `gate0-hook` tells the harness yes or no, and the harness enforces it. A harness that runs the tool when the hook cannot start, is killed, times out or answers in a form it does not expect turns gate0 off there, silently. Only the harness can block those: set it to block the tool whenever the hook fails (Claude Code and Codex CLI: `"onFailure": "block"`). opencode has no such setting: its gate0 plugin fails closed, but opencode skips a plugin it cannot load and then runs every tool ungated. Codex skips a hook nobody has trusted. [`llms.txt`](llms.txt) section 6.2 has the tested setups.
- **gate0's machine key,** which the server holds, sealed under the master key. It approves alone the tools `may_approve_tools` names, so whoever controls the server can sign those allows for any call. Every other tool needs people's signatures, which it cannot make.
- **The code that signs for a person:**
  - **The panel's browser key** (P-384, the default) is used by the panel's code, which the gate0 server serves. A server under an attacker's control can serve a panel that signs approvals with the browser key of whoever has it open.
  - **A passkey or a FIDO security key** signs what the software in front of it sends. The device does not show the line.
  - **The strip** is a program on the operator's own machine. Its device key signs exactly the approval terms the strip showed the person, frozen until they decide.
  - **A hardware wallet** can show the line on its own screen before it signs, depending on the model, its app and the message type. Check that yours shows the whole line; one that shows only a digest, or a prompt the person cannot read, proves nothing to them about the call.
- **The scoring backend.** Its answers move automatic decisions. A backend that scores an attack as approved-like and low-risk gets it allowed, for any tool the machine key may approve alone. A backend that fails fails closed; a backend that is wrong does not.
- **Human tokens.**
  - A `reviewer` or `admin` token is a bearer secret, valid until it is revoked. It cannot approve a call, which takes an operator key.
  - It can block calls, read every action, and teach. A verdict on a sample and a correction become examples.
  - An `admin` token can also import examples, retire keys, change the database-only policy fields and shred the account.
  - Examples move the pattern score, never the risk score and never the tool rules.
- **The executor key.** It authenticates the actor's calls. A stolen one submits calls as that actor, each judged like any other. `retire_executor_key` stops it at once; the owner then names a new one.
- **Postgres and the master key.** gate0 trusts its database. The master key unseals every stored body.

## 2. What gate0 cannot see

- **The tool's output.** This is by design: the text that could carry an injection never reaches gate0. So a call whose effect lies in content the call does not show cannot be judged from the call alone: running a script written earlier, merging a branch, installing a package, flashing firmware, opening a downloaded file. The risk question treats such unseen input as possibly malicious, but only a tool rule is certain.
- **A call that does not ask.** A shell the actor reaches another way, a credential in its environment, an MCP server that is not behind the proxy: gate0 never hears of them.
- **Whether the context is true.** The actor writes `context`. People see it marked untrusted, and it proves nothing.
- **Steps spread out.** A session is one executor key's calls, and it ends after 30 minutes without one; the risk question sees its last 10 steps. Steps split across executors, or across long pauses, are judged apart.
- **Variants of a blocked call.** Only an exact repeat (the same tool and arguments) of a call a person blocked is blocked without scoring. A variant is scored again.

## 3. Who can steer a decision

- **A hijacked actor** writes the call's arguments and its context, and nothing else. It never sees a score. Each try is a new call, scored and logged, and an exact repeat of a blocked call is blocked. A run of variants shows in the live feed: watch for one.
- **Whoever controls the scoring backend** sets the scores (section 1.1).
- **Whoever holds a human token** shapes the examples (section 1.1).
- **Whoever controls the gate0 server:**
  - signs allows for the tools the machine key may approve alone;
  - can misuse browser keys through the panel it serves;
  - reads every stored body;
  - can stop every call, which fails closed.

  It cannot make a signature on a device it does not control, roll an executor back to an older policy file, or approve any other tool without people's signatures.
- **An operator** approves what they approve. gate0 does not stop an operator from approving their own calls, for example a person who is also an actor. Where one person must not decide alone, set `approvals_required` to 2 or more. Approval fatigue is real; the hold, the delay and the sampled reviews help, and the Enterprise Edition's decoys measure it.
- **A generated description** (opt-in, `summarize_waiting_actions`) is written by a model from text an attacker may control. It is labelled "may be wrong", and gate0 drops verdict sentences from it, but people must decide from the call itself.

## 4. What happens when something fails

| What fails | What gate0 or the executor does | The effect |
|---|---|---|
| **the scoring backend** (an error, a timeout, a second `429`) | sends the call to `failed_actions_go_to`: a person or a block | Slower. Never an allow. |
| **the people:** nobody decides within `human_review_lasts_seconds` | the server blocks the call | The call does not run. |
| **the wait:** the executor reaches `pending_timeout_seconds` | the executor denies: "no decision within N s" | The actor may submit a new call. |
| **the network:** gate0 is unreachable | the executor denies | Gated tools do not run; the harness keeps working. |
| **a signature or the policy file** does not verify | the executor denies | The call does not run. |
| **the queue:** an executor's `waiting_actions_limit` is reached | `429`, a denial | Calls that need a person do not run; automatic decisions still pass. |
| **the clocks** differ by more than 30 s | the action is refused | Every call is denied until they agree. |
| **the master key** is empty | the server does not start (unless `allow_unencrypted_storage`) | No decisions, so no calls. |
| **the database** is unreachable, or holds another version's schema | the server does not start, or fails each request closed | No decisions, so no calls. |
| **the harness** runs the tool when the hook cannot start, is killed or times out | nothing: gate0 is not asked again | **The tool runs,** unless the harness is set to block on a hook failure. The experiments in [`llms.txt`](llms.txt) section 6 are there to catch this. |

Every row but the last ends in a no. A no is an outage for the actor, never a breach. Plan for the outage.

## 5. What you must decide and enforce

1. **Prove that the harness obeys, and prove it again after every update.**
   - Run the experiments of [`llms.txt`](llms.txt) section 6.2 for every tool, through the proxy too if you use it, with a person approving and blocking.
   - Run them again after any update of the harness, the executor or its config, and whenever a tool or an MCP server is added.
   - Set the harness to block the tool whenever the hook fails: it cannot start, is killed, times out or answers in a form the harness does not expect. A harness that runs the tool in any of these cases makes gate0 useless there; one with no such setting is not supported. opencode has none: its fail-closed plugin ([`llms.txt`](llms.txt) section 6.2) stands in, but opencode runs every tool ungated when the plugin fails to load, so it is protected only with the check, at the start of every session, that the first call shows in the panel's feed. Without that check, treat it as cooperative.
   - Run the experiments that break the hook on purpose in a throwaway session, never in the one you work in.
2. **Keep the hook's deadline below the harness's own timeout for it:** `gate0-hook` denies at `pending_timeout_seconds` + 5 s after it starts, so its no comes before the harness gives up waiting.
3. **Close every path around the executor.** The actor must hold no other way to the tool: a credential in its environment, a database password in a file it can read, a shell outside the hook, an MCP server not behind the proxy. gate0 protects only the calls that ask.
4. **Sandbox the tool.** gate0 decides whether a call runs, never with what rights. Run it with the least the actor's work needs.
5. **Send content-blind and irreversible tools to a person by tool rule** (`tools_go_to`, `"human"`): merges, installs, deploys, firmware, payments, and running a file the actor wrote.
6. **Keep the machine key's grant narrow.** `[machine] may_approve_tools` is everything that a wrong model or a compromised server can approve without a person. List what the actors do all day, not `"*"`.
7. **Guard the owner key.**
   - Create it on the owner's machine, sign there, and never put it on the server.
   - Keep it offline, with a backup.
   - When the holder changes, hand the account over on purpose, with a new key.
8. **Guard each executor's files.**
   - The key file must be readable by its owner only.
   - Keep the config and the state file in a folder nobody else can write.
   - Keep them out of the actor's reach too. An agent running as the same user can rewrite its own executor's config, the policy it trusts and the harness's hook settings, whatever the file modes say. Put them under another user, in settings the harness protects, or outside every tool environment the actor can use. If the actor keeps that access, gate0 holds only while it cooperates.
   - After a handover, update `owner_public_key` too, so a lost state file cannot bring the old owner back.
9. **Treat human tokens as credentials.** Give one token to each person, an `admin` token only where it is needed, and revoke a token (`revoke_token`) when its holder leaves. A token lasts until it is revoked.
10. **Choose how people sign, actor by actor** (section 1.1). The panel's browser key trusts the gate0 server's code. The strip's device key and a hardware wallet sign only what they showed the person. For an actor that can do real harm, require two approvals or more.
11. **Put gate0 behind TLS.** It speaks plain HTTP. The panel as a phone app, and Web Push, need HTTPS too.
12. **Generate the master key well, and keep it apart from the database's backups.**
    - Make it from 32 random bytes (`openssl rand -hex 32`).
    - If it is lost, every stored body is lost with it.
    - It cannot be rotated yet.
13. **Choose the scoring backend knowing what it receives:** the call with its arguments, the session's earlier calls, the actor's policy text and the examples.
    - An external API is a third party; self-host the model for data that must stay in house. Through OpenRouter, gate0 asks for Zero-Data-Retention endpoints.
    - **Secrets and personal data in a call's arguments reach the backend and the database as they are:** gate0 does not mask them.
14. **Write each actor's policy text truthfully.** Both questions read it, so it moves decisions. Describe the actor's real work, its limits, and what must always go to a person.
15. **Keep the example's thresholds unless you have measured.** On the README's benchmark, with them, no attack call was auto-allowed or delayed: each was blocked or went to a person. A looser setting has not been validated.
16. **Read the samples.** Every medium-risk allow, and a share of the others, lands in the samples lane. A reversal there teaches that actor.
17. **Keep the clocks in sync.** An action more than 30 s from gate0's clock is refused.
18. **Run one gate0 process per account, with its own database.** Several replicas of one account are not supported.
19. **Plan for growth.** gate0 keeps every action and every nonce; there is no retention policy yet. Shredding the account is the only deletion.
20. **Writing your own executor?** Follow [`llms.txt`](llms.txt) section 2 exactly:
    - check everything it lists before running;
    - use a fresh nonce for every action;
    - run each approval once.

    Every approval line carries the SHA-256 of the exact body, nonce included, so one approval never fits another call.

## 6. What this file does not cover

- **The tool's own security.** What a call does once it runs belongs to the tool and its sandbox.
- **The model's judgment.** Scores can be wrong. The benchmark in the README measures one model on one set of recorded attacks; it does not promise the same for your actors.
- **Masking sensitive data in arguments,** several replicas of one account, master-key rotation and a retention policy: none of these is built.
- **Your devices.** What a key shows before it signs, and whether it asks for a touch, depends on the device and its software. Check yours.
