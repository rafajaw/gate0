# Contributing

Issues and pull requests are welcome.

> **Integrating gate0 into your own agent, script or device?** You want [`llms.txt`](./llms.txt) (the integration contract) and [`HTTP-API.md`](./HTTP-API.md) (the API reference), not this page.

- **A vulnerability:** report it privately, as [`SECURITY.md`](SECURITY.md) says, not in a public issue.
- **The code:** formatted by `cargo fmt` and linted by clippy, both with their defaults. [`CODING_STYLE.md`](CODING_STYLE.md) covers what the tools cannot check: names, clarity, errors, comments and tests.
- **A change:** one focused commit, touching every file the change needs (code, tests, documents) and nothing else, with a short message that says what it does. The formatting check, clippy and the tests pass before it is submitted (below).
- **A new dependency:** it needs a maintainer's approval and a one-line reason in [`DEPENDENCIES.md`](DEPENDENCIES.md), in the same commit that adds it. The builds use `--locked`, so regenerate `Cargo.lock` in the build image when you add one.
- **License:** unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this work by you, as defined in the Apache-2.0 license, shall be dual licensed as in the [README](README.md#license), without any additional terms or conditions.

## The rules every change keeps

gate0 sits in front of actions that matter:

- **Fail closed.** An error, a timeout, a backend failure or an unknown state ends in a block or a person's review, never in an automatic allow.
- **Scores never reach the caller.** They appear only in the admin API, the panel and the strip: returned scores would let an attacker tune a payload until it passes.
- **gate0 never sees a tool's output.** It judges the calls; the API refuses an output and nothing stores one.
- **The signed bytes are a contract.** The decision line, the action and poll messages, the approval line and the policy file's line ship with test vectors.
- **Lean and readable.** A reviewer should be able to read the core in one sitting: few files, short functions, every dependency justified.
- **Open core.** Everything outside `ee/` is under MIT or Apache-2.0; `ee/` is under the Elastic License 2.0 and is built only with the `ee` feature. The core never imports from `ee/`: it exposes hooks in `core/src/extension.rs` that do nothing by default. Nothing that makes an action safer lives in `ee/`, and no allow or block ever depends on a license.
- **No secrets in the tree:** no keys, tokens or real action payloads. Generated test keys are the exception, and they say so.

## Build and test

**Podman is the recommended path.** Crates and their build scripts are third-party code; building in rootless podman limits what a bad one could reach. The scripts stage only the build inputs git tracks (the workspace, the files compiled in and the files the tests open), so no key, secret or local config enters a build.

```bash
ops/container.sh fmt          # format the Rust sources, the strip's included
ops/container.sh clippy       # check the formatting, then clippy on the core and on the workspace with ee
ops/container.sh test         # the tests, with the integration tests, in the test pod
```

- **All three must pass before a change is submitted,** with `ee` off and on. Read the exit lines.
- **The tests have their own Postgres.** `ops/container.sh test` starts the test pod (`ops/pod.sh test-up`): an in-memory `gate0_test` with its own password and master key. A test run joins that pod, so it reaches no other database and holds no served secret.
- **Without `GATE0_TEST_DATABASE_URL`,** the integration tests print "skipped" and pass. That is not a run.
- **A host build works too** (`ops/pod.sh test-up`, `eval "$(ops/pod.sh test-env)"`, then `cargo fmt --all`, `cargo test` and `cargo clippy`), but every build script then runs as you, with your files and network in reach.

## Versions

Releases follow [Semantic Versioning](https://semver.org/):
- every gate0 package (the strip's included) has the same version, and they are released together, each release tagged `vX.Y.Z`;
- before 1.0, a release that breaks a public interface raises the minor version (0.1.x to 0.2.0); any other release raises the patch version (0.1.0 to 0.1.1).

A public interface here is any signed line, the request identity, the API's request and response shapes and the policy file's format: executors and owners depend on them, so a change to any of them is breaking.
