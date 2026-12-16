# The verifier's post-quantum verdict key (`scaas-pqz-verifier`) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** build [VS-0014](../specs/2026-11-30-pqz-verifier-service.md#VS-0014): the verifier service signs verdicts
with an `mldsa65` key through `ua-rs`, takes that key from its keystore or from a BIP-39 seed in a secret file,
refuses a key that is not post-quantum in normal mode, and an `OFFCHAIN` token accepts the verdict on a chain with
and without the ML-DSA precompile, within the transaction gas cap.

**Architecture:** one signing seam in the service. Behind it, `ua-rs` derives the key, computes the UA and signs
the `UASig` under `PURPOSE_PQZ_VERDICT`; the service adds no signing code for a post-quantum kind. Today's native
`secp256k1` key (`src/key.rs`) stays behind the same seam for local tests and as the control. The digest signed, the
checks before it and the routes do not change. No contract change: `PqzCore` already accepts an `mldsa65` verifier.

**Tech Stack:** Rust 1.100.1; `clients/ua-rs` (crate `scaas-ua`) as a new path dependency of the service; the
crate's existing test stack (anvil and forge for the opt-in chain tests); Python 3 standard library for the mutant
runner; the Nethermind copy of the [Docker plan](2026-12-16-node-verifier-docker.md) for the gas rows.

**Spec:** [VS-0014](../specs/2026-11-30-pqz-verifier-service.md#VS-0014) and
[CTR-PQZ-0081](../../decisions/CTR-PQZ-0081.md)'s Change of 2026-12-16 (the authority);
[CTR-UA-0023](../../contracts/accounts.md#CTR-UA-0023) (the PQ message, the expanded-key cache, the caps);
[signers](../../clients/signers-clientkeys.md) (the UA PQ rule); [CTR-PQZ-0028](../../decisions/CTR-PQZ-0028.md)
(the keystore rules at start); [ARCH-POS-0018](../../decisions/ARCH-POS-0018.md),
[ARCH-POS-0013](../../decisions/ARCH-POS-0013.md).

**Status:** PLAN, not started (2026-12-16), not reviewed. VS-0014 is **SPECIFIED**. Everything this plan builds is
**UNAUDITED** ([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)).

**Branch:** its own worktree from `dev`, or `docker-bundle` if the owner runs the two plans as one round. Commits
local, by explicit path, `git commit --only -- <paths>`; no push and no merge without the owner's word.

**Order with the Docker plan.** Task 1a of the [Docker plan](2026-12-16-node-verifier-docker.md) (the password from
a file) comes first: this plan's mnemonic file reuses its file reader and its refusals. Tasks 1 to 4 here come
before the Docker plan's Part C, whose bundle run then uses an `mldsa65` verifier in normal mode; Task 5 here uses
that run's chain for its gas rows.

## Facts this plan rests on (read on `dev` 5d5c4d1ab; Task 0 confirms each)

- **F1.** `PqzCore.verifierShape` accepts, as a verifier: a native EOA; a derived `secp256k1`, `p256`,
  `webauthn-p256`, `mldsa44` or `mldsa65` key; an `msig` of these. `mldsa87` and the Falcon kinds are refused
  (`PqzVerifierKind`).
- **F2.** The token checks a verdict by `IUARegistry.requireAuthorized(verifier, PURPOSE_PQZ_VERDICT, digest, sig)`
  inside a `try`: any refusal is `PqzVerdictRejected()`, a starved check `UAVerifyGas`. For an ML-DSA record on a
  verifier without a precompile and without the cached expanded key the registry's refusal is `UAKeyNotCached`,
  which the token reports as `PqzVerdictRejected()`.
- **F3.** Without a precompile the registry's generation-1 cap for `mldsa65` is 5,950,000 gas on the cached key
  (measured 5.80 M). The uncached check does not fit a transaction.
- **F4.** The service does not depend on `ua-rs` today; it signs with k256 in `src/key.rs` from a v3 keystore whose
  plaintext is 32 bytes.
- **F5.** `ua-rs` derives the PQ seeds by `HKDF-SHA256(BIP-39 seed, "scaas.ua.pq.v1", kind tag ‖ u32 account ‖ u32
  index)` and signs a UA authorization for a purpose and a digest (`wallet/derive.rs`, `wallet/sign.rs`).
- **F6.** The service's CI job keeps two graph checks (no `aws-lc-rs`, no `alloy-signer-local` in the normal graph)
  and a `deny.toml`; `ua-rs` needs `vendor/`'s `falcon-rs` packages to build.

## Properties and their tests

| Id | Property | Test | Task |
|---|---|---|---|
| Q1 | **Signed through `ua-rs`**: an `mldsa65` verdict's `UASig` (empty `keyData`, the signature, no `members`) verifies with `ua-rs`'s own verifier and with the registry on a local chain, over the digest the service builds today, unchanged; the service's crate holds no ML-DSA signing or key-generation call of its own (a source test over `src/`) | crate, chain | 1, 5 |
| Q2 | **Same seed, same key**: for a fixed test mnemonic, account and index, the service's public key, UA id and address form equal those `ua-rs`'s wallet gives for that seed, and the row of the committed UA vectors for it | crate | 2 |
| Q3 | **A seed is checked**: a bad checksum, a word outside the list, a count other than 24, an empty file, a file above the bound, a missing file: each a named refusal at start. The positive control first; one change each | crate | 2 |
| Q4 | **One source per run**: the keystore and the mnemonic file both named, or neither, is a named refusal; a seed in a plain variable is refused unless the local-test setting is on, and then the start line says so | crate | 2, 3 |
| Q5 | **Nothing leaks**: no error, log line, panic text or debug form carries a word of the seed, a byte of the password or a byte of the secret key; the buffers are zeroed after the key is built. Tested by searching every captured output of Q3 and Q4's cases for each word of the test seed and for the password | crate | 1, 2 |
| Q6 | **`docker inspect` shows neither**: with the file forms, the verifier container's inspected state holds no word sequence of the seed and no byte string of the password (the Docker plan's Task 6, P19's search extended; its positive control) | run | Docker plan 6 |
| Q7 | **Normal mode refuses a non-post-quantum key**: a `secp256k1` key without the allowing setting stops the service at start with a named refusal, before the listener binds; with the setting it starts and its start line names the kind and the setting; an `mldsa65` key starts without any setting | crate | 3 |
| Q8 | **The control still signs**: under the setting, the `secp256k1` path gives byte for byte today's verdict for a fixed request and clock (the built suites, unchanged in what they assert) | crate | 1, 3 |
| Q9 | **An `mldsa65` verdict is accepted by an `OFFCHAIN` token**: on a local chain without the precompile (the cached key) the token accepts the service's verdict; the same verdict with one signature byte changed is refused `PqzVerdictRejected()`; a verifier UA registered without its cached key is refused the same way | chain | 5 |
| Q10 | **It fits the cap**: on the stock Nethermind copy the gas of a debit with an `mldsa65` verdict is recorded per shape, regular and state gas apart, and each recorded shape is included in a block under the 2^24 regular cap; a shape that is not is reported with its numbers, not worked around | run | 5 |
| Q11 | **The verifier is usable before it serves** (controller call 3): at start the service reads its own UA's record at the pinned registry; a derived UA that is not registered with this key, or, on a chain whose verifier for the kind has no precompile, has no cached key, stops the service with a named refusal | crate, chain | 4 |
| Q12 | **Bounds hold for a long signature**: the service's result, the node's answer bound and the built callers take an `mldsa65` `UASig` (3,309 bytes) without a refusal; a signature above the kind's length is never produced | crate, inventory | 0, 1 |

## Global Constraints

- **The service only.** Edits under `scaas-pqz-verifier/` and its docs. No edit under `clients/ua-rs/`,
  `smartcontracts/evm/src/`, `pqz-core/` or `scaas-node/`: a need found there (an API `ua-rs` does not expose, a
  bound the node holds too low) stops the task and is reported.
- **No signing code of its own.** Key derivation, key generation and the ML-DSA signature are `ua-rs` calls.
- **What is signed does not change:** the verdict's digest, its sources and the steps before the signature stay as
  built. No new route, no new check of a request, no pre-check of what the token enforces.
- **Never a decryption oracle** (ARCH-POS-0013): the process still loads one secret, its verdict key, and calls
  only verify functions of the PQZ library.
- **Fail closed.** Every new refusal is a named error at start, before the listener binds; nothing is signed by a
  key the mode refuses.
- **Secrets in tests** are fixed public test vectors or made at run time in a temp directory; no seed, key or
  password of any real role in a committed file.
- **Interfaces are stated as properties and their tests.** The names of the configuration keys, the variables' full
  names and the setting's name are the implementer's, under VS-0014's forms (`…_FILE`, `…_MNEMONIC_FILE`).
- Heavy commands through `scripts/capped`, foreground. No timing run: Q10 records gas from receipts, nothing else.
- **Mutants** ([ARCH-POS-0023](../../decisions/ARCH-POS-0023.md)): one runner
  `scaas-pqz-verifier/runs/2026-12-16-verifier-pq-sign-mutants.py` on `runs/mutants_lib.py`, one list per task; one
  mutant per refusal, each naming the test that must kill it.
- **The pqz gate is not run:** no file of its paths is edited.
- A new dependency follows [ARCH-POS-0030](../../decisions/ARCH-POS-0030.md) and the crate's `deny.toml`; the two
  graph checks of the service's CI job stay green.

### Gate recipes

- **G-svc:** from `scaas-pqz-verifier`, `../scripts/capped cargo test --offline --locked -j2`, then
  `../scripts/capped cargo clippy --offline --locked --all-targets -- -D warnings`.
- **G-deny** (Task 1): `cargo deny --locked check -D index-failure`, `cargo audit`, the two `cargo tree` checks of
  the CI job, in `systemd-run --user --scope -p MemoryMax=1G`.
- **G-anvil** (Tasks 4, 5; local): `../scripts/capped cargo test --offline --locked -j2 --test anvil -- --ignored
  --nocapture`.
- **G-fmt:** `scripts/format.sh --check`. **G-docs:** `python3 scripts/docs_check.py check`, `… paths`,
  `python3 scripts/decisions_split.py --check`.

## Controller calls (the owner may override each)

1. **The keystore of an `mldsa65` key holds its 32-byte seed** (FIPS 204's ξ) as the plaintext of the same v3 file
   under the same bounds; the configuration names the kind, because 32 bytes do not. Owner question 1.
2. **The mnemonic's path is `account` 0, `index` 0 by default**, both configurable, and the BIP-39 passphrase is
   empty. Owner question 2.
3. **Q11's start check is kept**, although the lean rule drops pre-checks of what the token enforces: it runs once
   at start, not per request, and without it a service can only sign verdicts every token refuses. Owner
   question 3.
4. **Two settings, not one:** "a seed in a plain variable" and "a key that is not post-quantum" are allowed by
   separate explicit settings, so an operator who keeps a `secp256k1` verifier does not also unlock the variable
   form.
5. **`mldsa44` is accepted as post-quantum** (the contract takes it, VS-0014); the default and every test here is
   `mldsa65`.
6. **Other sets are not rerun per task:** the signature does not depend on the PQZ parameter set; the round's end
   runs the crate's suite once at each of the other three sets.

## Tasks

### Task 0: Entry and inventory

Output: `scaas-pqz-verifier/runs/2026-12-16-verifier-pq-sign-entry.txt`.

- [ ] **Step 1:** confirm F1 … F6 with file and line.
- [ ] **Step 2:** list the `ua-rs` calls the seam needs (the key from a BIP-39 seed by kind, account, index; the key
  from a 32-byte seed; the UA id; the UA authorization for a purpose and a digest; a verify for the tests) and its
  features the service would enable. A missing call stops the plan here.
- [ ] **Step 3:** Q12's inventory: every bound a 3,309-byte signature meets (the service's result size, the node's
  `max_response_bytes` and its `UASig` decode bound, `scaas-rpc`'s and the SDK's reader), with the figure of each.
- [ ] **Step 4:** the dependency graph with `ua-rs` added, against the two graph checks and `deny.toml` (a dry
  `cargo tree`, no build).
- [ ] **Step 5:** commit the record.

### Task 1: The signing seam and `mldsa65` from the keystore (Q1, Q5, Q8, Q12)

- [ ] **Step 1 (red):** tests: the control (today's `secp256k1` verdict for a fixed request and clock, byte for
  byte); an `mldsa65` key from a test keystore signs the same verdict, and `ua-rs`'s verifier accepts the `UASig`
  over the service's digest; one byte of the signature changed is refused by that verifier; the source test of Q1;
  Q5's search over the keystore refusals' outputs. Run: the `mldsa65` tests fail.
- [ ] **Step 2:** build the seam and the `mldsa65` signer on `ua-rs`; the kind named in the configuration
  (controller call 1); `Cargo.toml`, `Cargo.lock`, `deny.toml` as Task 0 found.
- [ ] **Step 3:** G-svc, G-deny, G-fmt.
- [ ] **Step 4:** mutants: the PQ message's kind tag dropped before signing (the registry's form no longer
  verifies); the `secp256k1` key used when the configuration says `mldsa65`; `keyData` filled; the zeroing of the
  seed removed (killed by a test that reads the buffer after the build, if the crate's key tests do so today, else
  listed as not testable and said so).
- [ ] **Step 5:** commit the code and the list; mutants on that commit; commit the record.

### Task 2: The seed from a secret file (Q2, Q3, Q4, Q5)

- [ ] **Step 1 (red):** tests: Q2 on a fixed public test mnemonic at the default path and at one other account and
  index, against `ua-rs`'s wallet and the committed UA vectors; Q3's six negatives after the positive control;
  Q4's "both named" and "neither"; the plain-variable form refused; Q5's search over every output of these cases
  for each of the 24 words. Run: they fail.
- [ ] **Step 2:** build it on the file reader of the Docker plan's Task 1a (one reader, one bound rule, one set of
  file refusals); the mnemonic parsed and checked by `ua-rs`; the buffers zeroed.
- [ ] **Step 3:** G-svc, G-fmt.
- [ ] **Step 4:** mutants: the checksum check skipped; the word-count check removed; "both sources" resolved by
  preference instead of refused; the plain-variable form accepted without the setting; a word of the seed put into
  a refusal's text; the account or the index ignored (the default path always used).
- [ ] **Step 5:** commit, mutants, record.

### Task 3: Normal mode (Q4, Q7, Q8)

- [ ] **Step 1 (red):** tests: an `mldsa65` configuration starts with no setting; a `secp256k1` one is refused
  before the listener binds; with its setting it starts and the start line names the kind and the setting; the
  plain-variable seed likewise under its own setting; each setting alone does not allow the other's case.
- [ ] **Step 2:** build it; the built suites (`tests/service.rs`, `bounds.rs`, `keystore.rs`, `verdict_key.rs`,
  `anvil.rs`) set the control's setting and assert what they asserted.
- [ ] **Step 3:** G-svc, G-fmt.
- [ ] **Step 4:** mutants: the refusal of a `secp256k1` key removed; the two settings merged into one; the refusal
  moved after the listener binds; the start line silent about the setting.
- [ ] **Step 5:** commit, mutants, record.

### Task 4: Usable before it serves (Q11)

- [ ] **Step 1 (red):** tests on the crate's chain stub and on anvil: a registered `mldsa65` UA with its cached key
  starts; not registered, registered with another key, and registered without the cached key on a chain whose
  verifier has no precompile, each stop the start with its own named refusal; a native `secp256k1` control needs no
  record and starts (under its setting).
- [ ] **Step 2:** build it with the reads the service's node list already gives (one node, one block, the built
  failover and majority policies); no write.
- [ ] **Step 3:** G-svc, G-anvil, G-fmt.
- [ ] **Step 4:** mutants: each of the three refusals removed; the cached-key check asked on a chain with a
  precompile too (a refusal where the chain needs no cache).
- [ ] **Step 5:** commit, mutants, record.

### Task 5: Accepted on chain; the gas (Q1, Q9, Q10); group end

- [ ] **Step 1 (red):** extend `tests/anvil.rs` (opt-in): the deploy script, an `mldsa65` verifier UA registered
  and its expanded key stored by a `ua-rs` signer from the test seed (not by the service), an `OFFCHAIN` token
  naming it; the service in normal mode signs; the token accepts. Then Q9's two negatives, one change each.
- [ ] **Step 2:** make it pass. G-anvil.
- [ ] **Step 3:** Q10 on the stock Nethermind copy, through the Docker plan's Part C run with the `mldsa65`
  verifier: for each shape the run sends (a direct debit by an ECDSA holder; a relayed one through the node; and,
  if the scripts have it, a debit whose holder is itself a cached `mldsa65` UA), record regular and state gas from
  the receipt and whether it was included. Record `scaas-pqz-verifier/runs/2026-12-16-verifier-pq-sign-gas.txt`
  (`shape | regular | state | cap 16,777,216 | included`). A shape that is refused for gas is reported to the owner
  with these numbers; no cap, pin or test is edited to pass.
- [ ] **Step 4:** the group's end: G-svc at the default set and once at each other set (controller call 6);
  G-deny; every deferred mutant; the whole mutant list once on the final tree.
- [ ] **Step 5:** commit the records.

### Task 6: Docs; the review

- [ ] **Step 1:** `scaas-pqz-verifier/README.md` (the key's kind, the two sources, the two settings, the operator's
  steps before a token names the verifier: register the UA, store the cached key where the chain needs it; the
  seed is the verifier's own) and `pqz-verifier.example.toml` (names and paths only); VS-0014, CTR-PQZ-0081's
  Change and `docs/node/ops.md` to **BUILT**, **UNAUDITED**, naming the tests; a Change on
  [CTR-PQZ-0028](../../decisions/CTR-PQZ-0028.md) for the keystore's content by kind; the gas rows quoted where
  [CTR-UA-0023](../../contracts/accounts.md#CTR-UA-0023) lists per-verdict costs.
- [ ] **Step 2:** G-fmt, G-docs.
- [ ] **Step 3:** the review (skill `scaas-review`): a fresh Fable agent that wrote none of it, then Codex for the
  cryptography; areas: the service, cross-layer (the service, `ua-rs`, the registry, the token), cryptography (the
  derivation equals the wallet's; the PQ message; the buffers), adversarial (a seed or password reaching an error,
  a log or an inspected container; a downgrade to `secp256k1` without the setting). Findings verified before they
  are fixed ([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)).
- [ ] **Step 4:** the full CI run on the branch, on the owner's word.

## Not built here

- **The lean service's fixtures with an `mldsa65` signer** (`verdict_wire.json`, the size pins of VS-0080): the
  [lean service plan](2026-12-09-pqz-verifier-service.md)'s, whose signer seam (its controller call 5) is this one.
- **An `msig` of `mldsa65` members:** a member's part follows VS-0014 by the same seam; the assembly and its gas
  (two cached `mldsa65` checks are 11.6 M before the debit) are the `msig` tasks' of that plan, measured there.
- **`mldsa87` or a Falcon kind as a verifier:** a contract change, not asked (owner question 4).
- **An HSM or a remote signer.**

## Owner questions

1. **What the keystore holds for a post-quantum key.** This plan: the 32-byte ML-DSA seed as the plaintext of
   today's v3 keystore file, with the kind named in the configuration. The other reading: the keystore holds the
   BIP-39 seed's entropy and the key is derived as from the mnemonic file. Which?
2. **The derivation path of the verifier's key under its seed:** account 0, index 0 by default and configurable,
   with an empty BIP-39 passphrase. Confirm, or name the path.
3. **The start check of the verifier's own registration and cached key** (Q11): kept here as a one-time check; the
   lean rule would allow dropping it and letting tokens refuse. Keep?
4. **The contract refuses `mldsa87` and the Falcon kinds as a verifier.** VS-0014 is met by `mldsa65`. Is a wider
   list wanted (a contract change in a later release), or does it stay?
