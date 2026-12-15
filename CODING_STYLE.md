# Coding style

gate0 is a security gate, and a reviewer should be able to read the whole core in one sitting. So readability is a security property here. The layout and the lints are the Rust ecosystem's own, with nothing overridden: `cargo fmt` with rustfmt's defaults (there is no `rustfmt.toml`) and clippy's default lints. This guide covers what those tools cannot check: names, clarity, errors, comments and tests.

## Names

- **Name so anyone can understand.** An operator should know what a setting does without reading the code. Use plain words, not jargon, acronyms or internal shorthand: `approvals_required`, `incoming_actions_go_to`, `failed_actions_go_to`, not `auth`, `catch_all` or `on_backend_failure`. If a name needs a comment to explain it, rename it.
- **Prefer long, descriptive names to short ones.** `verify_operator_signature(line: &str, key: &TypedKey, signature: &str)` reads; `verify(l, k, s)` does not.
- **A function's name starts with a verb** that says what it does or what it computes: `compute_action_fingerprint`, `select_examples`, `validate_tool_name`, not `action_fingerprint` or `tool_name_valid`.
- **Follow Rust's casing:** snake_case for functions, variables and modules, UpperCamelCase for types and traits, SCREAMING_SNAKE_CASE for constants.
- **No magic values.** A number or string with meaning gets a named constant: `const MAXIMUM_EXAMPLE_CHARACTERS: usize = 1500;`.
- **Booleans read as questions:** `is_final`, `is_sampled_for_review`, `has_less_review_after_learning`.
- **Private by default.** Mark `pub` only what another module uses. Never prefix a name with `_` unless it is deliberately unused, which is what the prefix means in Rust.
- **Name fields where order would be ambiguous.** Rust has no named arguments, so a function that would take several values of the same type takes a struct with named fields instead.

## Clarity

- **Blank lines separate steps.** Group the lines that do one thing, and leave one empty line before the next.
- **No complex comparisons inline.** Name the value first: `if now > approval_expiry`, not `if now > issued_at + validity`.
- **No implicit defaults for anything that carries security meaning.** Never derive `Default` for a decision, a score, a threshold or a flag, and never `unwrap_or_default()` one. Assign it explicitly.
- **No `unwrap()` on outside data.** A value from a request, the database, a backend or the config is a real condition: return its error. Use `expect("reason")` or `assert!` only for invariants that only a programming mistake can break, such as a value that is always one of our own constants.
- **Explicit imports,** never globs (`use crate::store::read_stored_text;`, not `use crate::store::*;`). Test modules may `use super::*;`.
- **No `unsafe`.** The workspace forbids it.

## Errors

- **Every error that reaches a caller says how to fix the request.** It is an `ApiError`, rendered as `{"error": "…", "fix": "…"}`, built where the condition is found, with the values in both texts:

  ```rust
  ApiError::bad_request(
      format!("the body hashes to {computed_sha256}, not to the {received_sha256} in the signed message"),
      format!("hash the exact bytes you send, sign the action message with sha256 {computed_sha256} and submit it again"),
  )
  ```

- **Only conditions a real request can trigger get an API error:** input validation, authentication, a backend failure. Everything else is an `assert!` or `expect`, so the request fails, nothing is signed, and the contract carries no error that can never fire.
- **Fail closed.** An error, a timeout or an unknown state never ends in an allow.

## Comments

- **Comment what the code cannot say:** why, not what. Code should be self-documenting; a comment that restates it is noise.
- **Full sentences, ending with a period.**
- **Mark security-critical, non-obvious code** with a warning in this form:

  ```rust
  // *SECURITY*  -  The nonce is claimed before scoring, so a replay cannot spend inference.
  ```

## The network surface

- **Every network entry point is named `handle_<…>`,** and the route table in `core/src/app.rs` lists them in one place, so the whole surface reads at once.
- **A handler authenticates before it reads anything else.** The account always comes from the credential, never from the request.

## Tests

- **Tests read like specifications.** A test's name says the rule (`a_medium_risk_allow_is_delayed_and_runs_unless_a_person_blocks_it`), and every assertion says what must hold:

  ```rust
  assert_eq!(response.status, 409, "a nonce reused inside the validity window must be refused");
  ```

- **Security rules get a test that fails if the rule breaks,** not only one that passes when it holds.

## Formatting and lints

`cargo fmt --check` and `cargo clippy --all-targets -- -D warnings` must pass, with their defaults: no `rustfmt.toml` and no lint allowed in `Cargo.toml`. `ops/container.sh fmt` formats the sources in podman, the strip's included, and `ops/container.sh clippy` runs both checks.

These are guidelines. A justified exception is fine; say why in a comment.
