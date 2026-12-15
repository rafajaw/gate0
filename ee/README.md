# gate0 Enterprise Edition (`ee/`)

**This directory is under the [Elastic License 2.0](./LICENSE),** not under the MIT or Apache-2.0 licenses of the rest of the repository. You may read, use and change this code. You may not offer it to others as a managed service, and you may not remove or get around its license check. Using these features in production needs a license file from gate0's authors.

**The core is complete without this directory.** A single developer or a small team self-hosting gate0 gets the full security model from the open-source core: every check, signed and single-use approvals, sessions, encryption at rest, the panel, the strip, `gate0-hook` and the proxy. `ee/` holds what a company with many operators needs to *run* gate0 at scale. Nothing that makes an action safer is here.

## Features

Each feature is on only while a valid license names it (or names `*`).

| Feature | Name in a license | What it does | What the core does without it |
|---|---|---|---|
| Company login | `company_login` | Operators sign in through your identity provider (OIDC), set up in the `[oidc]` section. `set_operator_email` maps an email to an operator; the provider's token must say `email_verified: true`. | Operators sign in with their tokens. An `[oidc]` section is read and left unused. |
| Team routing | `team_routing` | A waiting action is assigned to the online operator with the fewest open items, and goes back to the shared queue after 2 minutes. Policy `routes` send tool families to teams (`set_operator_teams`). | Every waiting action is in the shared queue of the actor's operators, where any of them takes it, and its push goes to every subscribed operator the actor names. |
| Decoys | `decoys` | Planted malicious actions test that operators do not approve by default (`import_decoys`, `list_decoys`, `retire_decoy`). `get_stats` shows admins each operator's catches and misses. | No decoy is planted. The core keeps the mark that makes a decoy unsignable and unredeemable. |
| Operator statistics | `operator_statistics` | `get_stats` adds each operator's decisions, approval rate and decision time, and how often operators agree. | `get_stats` returns the counters. |

Quorum, an action that needs several operators to agree, is not an Enterprise feature: it is in the core (the policy file's `approvals_required` and `blocks_required`).

## Build

```bash
cargo build --release                 # the open-source core: no file under ee/ is compiled
cargo build --release --features ee   # the same binary with the Enterprise Edition linked in
cargo test --workspace --features ee  # every test, the Enterprise Edition's included (needs GATE0_TEST_DATABASE_URL)
```

`gate0 version` prints which one a binary is.

**The core never imports this crate.** `ee/` implements the trait `Extension` of [`core/src/extension.rs`](../core/src/extension.rs), whose defaults do nothing, and the binary hands that implementation to the server. The tables only `ee/` uses are in [`src/schema.sql`](./src/schema.sql), which the core applies once, next to its own schema.

| File | What it holds |
|---|---|
| `src/lib.rs` | `EnterpriseEdition`: the hooks, the routes and the admin operations this edition adds |
| `src/license.rs` | the license file: its format, its signature check and the embedded public key |
| `src/company_login.rs` | OIDC: the code flow with PKCE, and the ID token checks |
| `src/team_routing.rs` | routes, assignment to the least-loaded online operator, and the return to the shared queue |
| `src/decoys.rs`, `src/decoys.json` | planting, deciding and counting decoys, and the starter set |
| `src/operator_statistics.rs` | the numbers per operator, and inter-operator agreement |
| `src/server_tests.rs` | end-to-end tests of each feature, with a license and without one |
| `src/bin/gate0_license.rs` | `gate0-license`, the tool that issues license files |

## The license file

- **What it is.** A small JSON file: the license terms (customer, features, issue and expiry times, and the `kid` of the signing key) and an SLH-DSA-SHA2-256s signature over them (FIPS 205; its security rests on the hash function alone).
- **How it is checked.** Offline, against the `(kid, public key)` pairs in `TRUSTED_LICENSE_PUBLIC_KEYS` in `src/license.rs`. gate0 never calls home. The vendor generated the key with `gate0-license keygen` and keeps the secret offline. A new key is added as another pair in a release, so a license already issued keeps working under the kid it names.
- **How to use it.** Set `GATE0_LICENSE_FILE` to the file's path and start gate0. The startup log and the panel's "Edition" section show the license state, and so does the `get_edition` operation.
- **Without a license, or after it expires,** the Enterprise features turn off and the core keeps working. An Enterprise feature that is off shows as "Enterprise" in the panel, with one line on what it does, and its operations answer `403` with how to turn it on. **No allow or deny ever depends on the license.**

For gate0's authors, `gate0-license` issues the files (`cargo build -p gate0-ee --bin gate0-license`):

```bash
gate0-license keygen --secret-key-file <new file>     # prints the kid and public key to paste into src/license.rs
gate0-license issue --secret-key-file <file> --customer "Example GmbH" --features '*' --days 365 --output example.license.json
gate0-license show --file example.license.json        # verifies a file against this build's key and prints its terms
```

The signing key never enters the repository.
