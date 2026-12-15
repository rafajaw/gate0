# Dependencies

Every direct crate has a one-line reason here, added in the same commit as the crate. There are 21 direct crates and about 180 in the whole tree (`cargo tree --prefix none -e normal | sort -u | wc -l`).

The crates and their versions are declared once, in `[workspace.dependencies]` of the root `Cargo.toml`. The core library (`core/`) uses all 21. The binary package (the root) and the Enterprise Edition (`ee/`) use some of the same 21 and add none; the root's tests also sign with `secp256k1`.

| Crate | Why gate0 needs it |
|---|---|
| `bip322` | BIP-322 generic signed messages, for the hardware-wallet key type: the wallet signs, gate0 verifies. Its published API takes strings, so no Bitcoin type appears in gate0's code. CC0-1.0, pinned exactly (`=0.0.12`), pre-1.0. |
| `bitcoin` | Only for its types: parsing and canonicalizing the enrolled Bitcoin address. It arrives transitively with `bip322` anyway; declared because `wallet.rs` names `Address`. Through `secp256k1` it builds C code with `cc`, which the build image already has. CC0-1.0. |
| `tokio` | Async runtime for the server, timers, the stdio MCP bridge and proxy, and child processes. |
| `hyper` | HTTP/1.1 server for the action API, the admin API, SSE and the MCP endpoint. |
| `hyper-util` | Connects hyper to tokio's sockets (`TokioIo`). |
| `http-body-util` | Response bodies and size-limited request bodies. |
| `tokio-postgres` | Postgres driver (with the `with-serde_json-1` feature, for JSONB policies and audit details). |
| `ed25519-dalek` | Ed25519 signatures, for keys that opt in to that type. |
| `libcrux-ml-dsa` | ML-DSA-87 (FIPS 204), the post-quantum half of gate0's hybrid keys: field arithmetic, NTT and serialization formally verified with hax/F*. Pinned exactly (`=0.0.12`), pre-1.0; its optional hax/bindgen dependencies stay in the lock but are not built. Apache-2.0 OR MIT. |
| `slh-dsa` | SLH-DSA (FIPS 205), the default signature of gate0's own keys: SHA2-256s for the owner key and the license, SHA2-128s for the decision, executor and software operator keys. Its security rests on the hash alone. RustCrypto, pure Rust; `core/src/slhdsa.rs` checks it against NIST's ACVP key-generation and hedged-signing vectors. With it come `pkcs8`, `der`, `spki`, `shake`, `sponge-cursor`, `zerocopy` and `zerocopy-derive`; `zeroize` is on, so a secret key is wiped when dropped. Pinned exactly (`=0.2.0`), pre-1.0. Apache-2.0 OR MIT. |
| `sha2` | SHA-256 of the body (the request identity) and of API tokens, and the hash inside SLH-DSA. `ed25519-dalek` already depends on it. |
| `chacha20poly1305` | XChaCha20-Poly1305 for envelope encryption at rest. |
| `getrandom` | Operating-system randomness for keys, tokens, nonces and sampling. |
| `serde` | Typed config and policy (with `derive`). |
| `serde_json` | JSON for every API, MCP and the backend protocol. |
| `toml` | Reads `gate0.toml`, the owner-signed policy file, and the hook and proxy configs. |
| `rustls` | TLS for **outbound** calls only, to HTTPS inference backends and webhooks. It uses the `ring` provider, with no default features. gate0's own server is plain HTTP behind a TLS-terminating proxy. |
| `secp256k1` | Recovers the key behind an Ethereum wallet's EIP-191 signature (the `recovery` feature), for the `eip191` key type. Already in the tree through `bitcoin`, at the same pinned version, so it adds no download; declared to turn recovery on. CC0-1.0. |
| `sha3` | Keccak-256, for an Ethereum wallet's personal-message hash, its address and the EIP-55 checksum. RustCrypto; with it comes `keccak`, its permutation. The only two crates the `eip191` key type adds. MIT OR Apache-2.0. |
| `ring` | Web Push (P-256 ECDH and ES256 for VAPID, HKDF, AES-128-GCM; RFC 8291/8292), company-login token checks, the ES256 signatures of passkey (WebAuthn) approvals, and the P-384 half of the hybrid keys (ECDSA P-384 with SHA-384). Already in the tree as rustls's crypto provider, so it adds no new download. |
| `webpki-roots` | Mozilla's root certificates for `rustls`, so outbound TLS does not depend on the host's certificate store. |

There is no other runtime dependency: no web framework, no ORM, no frontend build. The panel is one HTML file embedded with `include_str!`, plus the Ledger module below, which it runs only when an operator picks the Ledger.

## The Ledger signer (`ops/ledger/`)

It lets a Ledger sign a gate0 line as a BIP-322 message from a browser, in two forms built from the same code: the one-page signer `ops/ledger/dist/ledger-sign.html` (not part of the binary), and the panel's module `core/src/ledger-signer.js`, which gate0 embeds and serves at `/ledger-signer.js`. The panel fetches and runs that module only when an operator picks the Ledger, and its CSP lets only those bytes run, by their hash.
- **Pinned and vendored:** the packages are pinned in `ops/ledger/package-lock.json`. Every tarball the bundle and its linux-x64 build need is committed in `ops/ledger/vendor/`, 37 tarballs and about 8.7 MB, of which 4.6 MB is esbuild's native binary and 2.8 MB is `@bitcoinerlab/secp256k1`'s test fixtures.
- **Checked:** `ops/ledger/build.sh vendor` fetches each tarball and keeps it only if its SHA-512 equals the lock's integrity and the registry's. It then prints each package's publisher and repository, and runs `npm audit signatures`. On 2026-12-02 all 43 installed packages had verified registry signatures and 11 had verified provenance attestations; `@ledgerhq/ledger-bitcoin` 0.3.2 was attested as built from `LedgerHQ/app-bitcoin` at tag `jsclient-0.3.2`.
- **Built offline:** `ops/ledger/build.sh build` installs from `vendor/` alone (`npm ci --offline`, no install scripts) and bundles with no network, in the pinned image `node@sha256:e0e989b9…1eda1` (Node 24.22.3). Nothing is installed on the host. Two builds give the same bytes. The page is one self-contained file whose CSP allows no network access.

| Package | Why the page needs it |
|---|---|
| `@ledgerhq/ledger-bitcoin` | Ledger's official client for the Bitcoin app: the wallet policy, the PSBTv2 the app signs, and the signing round trip. |
| `@ledgerhq/hw-transport-webhid` | Talks to the Ledger from the browser over WebHID. |
| `bitcoinjs-lib` | Builds the BIP-322 to_spend and to_sign transactions and their BIP-143 signature hash; already a dependency of the Ledger client, declared at the same version. |
| `@bitcoinerlab/secp256k1` | Checks the device's signature in the page before the proof is shown; already a dependency of the Ledger client, declared at the same version. |
| `buffer` | Node's `Buffer` for the browser, which the Ledger client and its transport call. |
| `esbuild` | Bundles the page (build time only); vendored with its linux-x64 binary so the build needs no network. |
