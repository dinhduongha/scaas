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
Three prerequisites outside the service, each its own task: a per-key ML-DSA signer in `ua-rs` (Task 0a), the SDK's
verdict reader for a stored-key verifier (Task 4a), and the strict-majority probe compare in `scaas-rpc` (Task 4b).

**Tech Stack:** Rust 1.100.1; `clients/ua-rs` (crate `scaas-ua`) as a new path dependency of the service; the
crate's existing test stack (anvil and forge for the opt-in chain tests); Python 3 standard library for the mutant
runner; the Nethermind copy of the [Docker plan](2026-12-16-node-verifier-docker.md) for the gas rows.

**Spec:** [VS-0014](../specs/2026-11-30-pqz-verifier-service.md#VS-0014) and
[CTR-PQZ-0081](../../decisions/CTR-PQZ-0081.md)'s Change of 2026-12-16 (the authority);
[CTR-UA-0023](../../contracts/accounts.md#CTR-UA-0023) (the PQ message, the expanded-key cache, the caps);
[signers](../../clients/signers-clientkeys.md) (the UA PQ rule); [CTR-PQZ-0028](../../decisions/CTR-PQZ-0028.md)
(the keystore rules at start); [ARCH-POS-0018](../../decisions/ARCH-POS-0018.md),
[ARCH-POS-0013](../../decisions/ARCH-POS-0013.md).

**Status:** PLAN, not started (2026-12-16); reviewed 2026-12-16 (areas A, B, D, E, F), its findings fixed; its
one owner question ruled the same day (owner ruling 7: a relayed debit's signers); re-reviewed the same day, its
findings fixed; re-reviewed a second time, its findings fixed. Built on branch `verifier-pq-sign` 2026-12-16, Tasks 0
to 6 Step 2 (Task 5 Step 3 deferred, controller call 7); VS-0014 is **BUILT**, its gas rows measured (Q10, by the Docker plan's Part C, 2026-12-17); the review
(Task 6 Step 3) next. Everything this plan builds is **UNAUDITED** ([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)).

**Branch:** its own worktree from `dev`, or `docker-bundle` if the owner runs the two plans as one round. Commits
local, by explicit path, `git commit --only -- <paths>`; no push and no merge without the owner's word.

**Order with the Docker plan.** This plan waits for nothing of the [Docker plan](2026-12-16-node-verifier-docker.md):
the password from a file is Task 1b here (moved from that plan's Task 1a 2026-12-16, content unchanged), and the
mnemonic file reuses its reader and its refusals; the Docker plan waits for Task 1b, and its Task 6 checks the
run-time half (`docker inspect` holds no byte of the password). Tasks 0a to 4 here come
before the Docker plan's Part C, whose bundle run then uses an `mldsa65` verifier in normal mode: that plan's Task 6
Step 0 rebuilds the verifier image on this binary (its Dockerfile and ignore file follow the dependency graph Task 0
Step 4 lists here; this plan edits nothing under `docker/`), and its Task 8 reruns the image checks of its group A
before the final run; Task 5 here uses
that run's chain for its gas rows.

## Facts this plan rests on (read on `dev` 5d5c4d1ab; Task 0 confirms each)

- **F1.** `PqzCore.verifierShape` accepts as a verifier the kinds of
  [CTR-PQZ-0028](../../contracts/pq-zero-knowledge.md#CTR-PQZ-0028) (`_verifierKind`); `mldsa65` is one of them,
  any other kind is `PqzVerifierKind`. This plan does not copy that list. The widening the owner ruled on 2026-12-16
  (`fndsa512`, `fndsa1024`, `slhdsa128s`, a cached `mldsa87` within a 2^24 bound) is a separate contract Change on
  `pqz-pool-l2`; `mldsa65` stays the default here. **What the service signs with** is set by its signers, not by
  the contract's list: this round `mldsa44` and `mldsa65` (Task 0a's per-key signer), and `secp256k1` only under its
  setting; any other kind, in the contract's list or not, is a named refusal at start until a signer for it exists
  ("Not built here").
- **F2.** The token checks a verdict by `IUARegistry.requireAuthorized(verifier, PURPOSE_PQZ_VERDICT, digest, sig)`
  inside a `try`: any refusal is `PqzVerdictRejected()`, a starved check `UAVerifyGas`. Without a precompile a
  record exists only after `register`, which needs every part of the expanded key cached first (`cacheExpandedKey`,
  then `register`; `UARegistryCoreLib.sol`, CTR-UA-0023 MD-3), and a record's id is `uaOf(kind, pk)`: a registered
  ML-DSA record without its cached key, or a record under this key's id holding another key, does not arise on a
  chain.
- **F3.** Without a precompile the registry's generation-1 cap for `mldsa65` is 5,950,000 gas on the cached key
  (measured 5.80 M). The uncached check does not fit a transaction.
- **F4.** The service does not depend on `ua-rs` today; it signs with k256 in `src/key.rs` from a v3 keystore whose
  plaintext is 32 bytes.
- **F5.** `ua-rs` derives the PQ seeds by `HKDF-SHA256(BIP-39 seed, "scaas.ua.pq.v1", kind tag ‖ u32 account ‖ u32
  index)` and signs a UA authorization for a purpose and a digest (`wallet/derive.rs`, `wallet/sign.rs`).
- **F6.** The service's CI job keeps two graph checks (no `aws-lc-rs`, no `alloy-signer-local` in the normal graph)
  and a `deny.toml`; `ua-rs` needs `vendor/`'s `falcon-rs` packages to build.
- **F7.** `ua-rs` has no public ML-DSA signer built from a 32-byte seed: `derive` and `pqsign` are crate-private
  without the `vectors` feature, and an import takes a native scheme only (`wallet/mod.rs`, `wallet/manifest.rs`).
  A `UaKey` from `Wallet::ua_key` is revoked when its wallet drops, and a kept wallet keeps the entropy, the BIP-39
  seed and the mini-secret (`wallet/store.rs`).
- **F8.** The SDK's verdict reader requires a derived verifier's `keyData` to equal the stored key and attaches it
  (`clients/scaas-sdk/src/confidential/verdict.rs`); the registry refuses a non-empty `keyData` for an ML-DSA kind
  (`UARegistry.sol`). An `mldsa65` verdict is therefore `VerdictRefused` on the SDK's direct transport today.
- **F9.** `scaas-rpc`'s strict-majority probe compares whole answers, signature included (`clients/scaas-rpc/src/node.rs`
  `probe`); an ML-DSA signature is randomized, so honest replicas with one key differ.

## Properties and their tests

| Id | Property | Test | Task |
|---|---|---|---|
| Q1 | **Signed through `ua-rs`**: an `mldsa65` verdict's `UASig` (empty `keyData`, the signature, no `members`) verifies with `ua-rs`'s own verifier and with the registry on a local chain, as `uaMessage(kind, PURPOSE_PQZ_VERDICT, digest)` over the `PqzVerdict` digest (`verdict_digest`) the service builds today, unchanged (the `UAAuth` wrapper, `verdict_auth_digest`, stays the native key's only); the service's crate holds no ML-DSA signing or key-generation call of its own (a source test over `src/`) | crate, chain | 1, 5 |
| Q2 | **Same seed, same key**: for a fixed test mnemonic, account and index, the service's public key, UA id and address form equal those `ua-rs`'s wallet gives for that seed, and the row of the committed UA vectors for it; at account 1, index 0 and at account 0, index 1 (each moves one of the two, so an implementation that ignores either fails one row) they equal `clientkeys`'s, the reference, through the committed rows that `clientkeys`'s generator already wrote there (`smartcontracts/vectors/ua/keys.json` holds `mldsa65` rows at 0/0, 0/1, 1/0 and 1/1), read by the Rust test; the test mnemonic is that file's | crate | 2 |
| Q3 | **A seed is checked**: a bad checksum, a word outside the list, a count other than 24 (the service's own check: `ua-rs` takes up to 24), an empty file, a file above the bound (at most 1 KiB, `ua-rs`'s), a file that is not UTF-8, a missing file, a path that is not a regular file, a file with any group or other permission bit (the Docker plan's P20, by Task 1b's reader): each a named refusal at start; a trailing newline is accepted for the seed (it is never trimmed from a password). The positive control first; one change each | crate | 2 |
| Q4 | **One source per run**: the keystore and the mnemonic file both named, or neither, is a named refusal; a seed in a plain variable is refused unless the local-test setting is on, and then the start line says so; that setting is a key of the configuration file, never an environment variable | crate | 2, 3 |
| Q5 | **Nothing leaks**: no error, log line, panic text or debug form carries a word of the seed, a byte of the password or a byte of the secret key; the buffers are zeroed after the key is built. Tested by searching every captured output of Q3 and Q4's cases, as whole words, for each word of a test seed of 24 distinct words and for the password; the positive control first: a refusal text with one word planted is found | crate | 1, 2 |
| Q6 | **`docker inspect` shows neither**: with the file forms, the verifier container's inspected state holds no word sequence of the seed and no byte string of the password (the Docker plan's Task 6, P19's search extended; its positive control) | run | Docker plan 6 |
| Q7 | **Normal mode refuses a non-post-quantum key**: a `secp256k1` key without the allowing setting stops the service at start with a named refusal, before the listener binds; with the setting it starts and its start line names the kind and the setting; the setting is a key of the configuration file, never an environment variable; an `mldsa65` key and an `mldsa44` key start without any setting; any other kind is a named refusal at start, whether the contract accepts it as a verifier or not (F1; the test names `p256`, which the contract accepts as a verifier today and the service has no signer for, refused with and without the non-post-quantum setting; `mldsa87`, which the contract refuses today; and `fndsa512`, which the `pqz-pool-l2` Change adds; each stays refused until a signer exists) | crate | 3 |
| Q8 | **The control still signs**: under the setting, the `secp256k1` path gives byte for byte today's verdict for a fixed request and clock (the built suites, unchanged in what they assert) | crate | 1, 3 |
| Q9 | **An `mldsa65` verdict is accepted by an `OFFCHAIN` token**: on a local chain without the precompile (the cached key) the token accepts the service's verdict; the same verdict with one signature byte changed is refused `PqzVerdictRejected()` (a registered record without its cached key does not arise on a chain, F2; where a test wants it, it is a controlled state change after the positive control, as `UARegistryPq.t.sol` does, never this chain test) | chain | 5 |
| Q10 | **It fits the cap**: on the stock Nethermind copy the gas of a debit with an `mldsa65` verdict is recorded per shape, named by its signer kinds (direct: holder, verifier; relayed: envelope signer, holder, verifier), regular and state gas apart; before the run each shape says whether it is expected to fit (the checks at their caps, each with its hold, against 2^24): `mldsa65` holder + `mldsa65` verifier and classical envelope + `mldsa65` holder + `mldsa65` verifier are expected to fit; three `mldsa65` signers cannot (17,850,000 at the caps; a known limit, owner ruling 7): that limit stands by arithmetic, the shape is not sent and its row says so, and it is not worked around; the shapes with an `fndsa512` or an `slhdsa128s` verifier are measured when the `pqz-pool-l2` verifier-kinds Change lands (owner ruling 7) | run | 5 |
| Q11 | **The verifier is usable before it serves** (controller call 3): at start the service reads its own UA's record at the pinned registry; a derived UA that is not registered with this key, or, on a chain whose verifier for the kind has no precompile, has no cached key, stops the service with a named refusal that prints the UA id and the kind (both public). The check guards an RPC answer, not a chain state: on a chain only "not registered" arises, and a configured kind other than the key's is that same case (the UA is computed from the key and the configured kind, and the id is `uaOf(kind, pk)`, so another kind gives another id with no record); "another key", "no cached key" and "a record of another kind under this id" are a lying node's answers, tested on the chain stub; on a chain whose verifier uses a precompile no cache is asked and the service starts. The `secp256k1` control under its setting reads no record: a keystore of another kind read as `secp256k1` starts under a native UA of its own; it answers `NOT_THIS_VERIFIER` for every token that names another verifier (the token meant for the post-quantum UA included) and signs verdicts and ordinary probes for a token that names that native UA, whose verdicts that token accepts (a proposal probe signs the fixed probe statement whatever verifier the token names, as for every kind); its start line prints its UA for the operator's compare against the token's verifier | crate, chain | 4 |
| Q12 | **Bounds hold for a long signature**: the service's result, the node's answer bound and the built callers take an `mldsa65` `UASig` (3,309 bytes) without a refusal, and each caller that checks the signature checks it against the stored key with empty `keyData`; a signature above the kind's length is never produced | crate, inventory | 0, 1 |
| Q13 | **A signing failure fails closed**: a failure of the `ua-rs` signature at request time (its randomness, `Error::Rng`) answers `VERIFIER_FAULT` with no signature and no fall back to another key or kind | crate | 1 |
| Q14 | **Replicas agree on content** (owner ruling 6): `scaas-rpc`'s strict-majority probe compares the answers' content only, never the signature bytes, and the content is what a verdict's compare takes: the `pqzVerdict` fields without `validUntil`, which each verifier sets from its own clock; of the group, the answer with the median `validUntil` is returned, as for a verdict; an answer counts only if it is well-formed, its `pqzVerdict` an object with every field of the `PqzVerdict` type (the verifier-service spec, §2: `token`, `chainId`, `proofSystemId`, `statementHash`, `proofHash`, `pqzVerifierEpoch`, `validUntil`) present and readable as its type: any other 2xx answer is a malformed answer, listed among the failures and never a vote, on both routes (the shared compare; without it two answers lacking `pqzVerdict` compare equal as JSON null, and two holding only `validUntil` compare equal as an empty object once it is removed, and form a false majority, review rows cx-RR2-1, RR3-1); three honest replicas with one `mldsa65` key and three clocks, whose signatures and `validUntil` differ, reach a majority and the middle `validUntil` is returned; a replica whose other content differs does not count; two malformed answers beside one good one are no majority, each listed `AnswerMalformed` and the largest group one: two without `pqzVerdict` (different bodies), and two whose `pqzVerdict` holds only `validUntil` (different expiries) | crate (`scaas-rpc`) | 4b |
| Q15 | **The SDK takes a stored-key verdict**: for a verifier whose kind has a stored key, the SDK's verdict reader takes the key from the registry record, requires the answer's `keyData` empty, verifies `uaMessage` with the stored key and attaches empty `keyData`; an `mldsa65` verdict from a committed fixture the service's signer made passes; the same with `keyData` filled, and with one signature byte changed, are `VerdictRefused`; the built native and `secp256k1` cases are unchanged | crate (`scaas-sdk`) | 4a |
| Q16 | **A per-key signer in `ua-rs`**: a signer of one ML-DSA key, built from its 32-byte seed with a named kind, or derived from a BIP-39 seed at a kind, account and index into a store of its own; it signs `sign_ua` (a UA authorization for a purpose and a digest) only, for the purposes named when it is built and no other (the service names `PURPOSE_PQZ_VERDICT` alone); its public key and UA equal `Wallet::ua_key`'s for the same seed; it keeps signing after the source wallet is dropped, and the source's entropy, BIP-39 seed and mini-secret are wiped by then; its secret is zeroed on drop; the `vectors` feature stays off in the service's graph | crate (`ua-rs`) | 0a |

## Global Constraints

- **The service, plus three named prerequisites.** Edits under `scaas-pqz-verifier/` and its docs, and only Task
  0a's in `clients/ua-rs/`, Task 4a's in `clients/scaas-sdk/` and Task 4b's in `clients/scaas-rpc/`. No edit under
  `smartcontracts/evm/src/`, `pqz-core/` or `scaas-node/`: a need found there (a bound the node holds too low) stops
  the task and is reported. A `ua-rs` change runs `ua-rs`'s own suites and those of the crates over it that the
  change reaches.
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
  names and the settings' names are the implementer's, under VS-0014's forms (`…_FILE`, `…_MNEMONIC_FILE`); the two
  weakening settings are keys of the configuration file, never environment variables.
- Heavy commands through `scripts/capped`, foreground. No timing run: Q10 records gas from receipts, nothing else.
- **Mutants** ([ARCH-POS-0023](../../decisions/ARCH-POS-0023.md)): one runner
  `runs/2026-12-16-verifier-pq-sign-mutants.py` on `runs/mutants_lib.py`, one list per task; one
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

## Controller calls (1, 2 and 3 ruled by the owner 2026-12-16; the owner may override the others)

1. **The keystore of an `mldsa65` key holds its 32-byte seed** (FIPS 204's ξ) as the plaintext of the same v3 file
   under the same bounds; the configuration names the kind, because 32 bytes do not. Owner ruling 1.
2. **The mnemonic's path is `account` 0, `index` 0 by default**, both configurable, and the BIP-39 passphrase is
   empty. Owner ruling 2.
3. **Q11's start check is kept**, although the lean rule drops pre-checks of what the token enforces: it runs once
   at start, not per request, and without it a service can only sign verdicts every token refuses. Owner
   ruling 3.
4. **Two settings, not one:** "a seed in a plain variable" and "a key that is not post-quantum" are allowed by
   separate explicit settings, so an operator who keeps a `secp256k1` verifier does not also unlock the variable
   form.
5. **`mldsa44` is accepted as post-quantum** (the contract takes it, VS-0014); the default and every test here is
   `mldsa65`, except Q7's start of an `mldsa44` key.
6. **Other sets are not rerun per task:** the signature does not depend on the PQZ parameter set; the round's end
   runs the crate's suite once at each of the other three sets.
7. **Q10 deferred to the Docker build round** (controller 2026-12-16, owner away): the Nethermind-copy measurement runs
   with the Docker plan's Part C, built after this branch. Until then the CTR-UA-0023 gas rows and
   `runs/2026-12-16-verifier-pq-sign-gas.txt` are **PENDING (Q10, Docker plan Part C)**, never a guessed figure.
   Measured 2026-12-17 by that run (branch `docker-bundle`): the rows now hold the receipts' figures.
8. **The verdict vectors at the other sets** (controller 2026-12-16): no vectors are generated. `tests/pq_key.rs` and
   the base's `tests/verdict_key.rs` read the default set's `pqz/n2304-kmax4096/verdict.json` at every set: they
   sign its rows' digests as given and assert nothing set-derived (no proof-system id, statement digest or per-set
   constant is recomputed). A test that asserts a set-derived value would run at the default set only, under a
   compile-time gate with a comment naming the reason.

## Tasks

### Task 0: Entry and inventory

Output: `scaas-pqz-verifier/runs/2026-12-16-verifier-pq-sign-entry.txt`.

- [ ] **Step 1:** confirm F1 … F9 with file and line.
- [ ] **Step 2:** list the `ua-rs` calls the seam needs (the key from a BIP-39 seed by kind, account, index; the key
  from a 32-byte seed; the UA id; the UA authorization for a purpose and a digest; a verify for the tests) and its
  features the service would enable; those Task 0a adds are named as such (F7). Any other missing call stops the
  plan here. Then the operator's path per key source: make the key, read its public key and UA, cache its expanded
  key, register; each step with the tool that does it (for the seed file, a `ua-rs` wallet from the same 24 words).
  A step with no tool for the keystore source makes that source PLANNED in the README, with the seed file the path
  until a tool exists.
- [ ] **Step 3:** Q12's inventory: every bound a 3,309-byte signature meets (the service's result size, the node's
  `max_response_bytes` and its `UASig` decode bound, `scaas-rpc`'s and the SDK's reader), with the figure of each,
  and for each reader whether it checks the signature and against which key (F8).
- [ ] **Step 4:** the dependency graph with `ua-rs` added, against the two graph checks and `deny.toml` (a dry
  `cargo tree`, no build).
- [ ] **Step 5:** commit the record.

### Task 0a: A per-key ML-DSA signer in `ua-rs` (Q16)

- [ ] **Step 1 (red):** tests in `ua-rs`: the positive control (a wallet's `ua_key` for `mldsa65` at 0/0 of a test
  seed signs a UA authorization the crate's verifier accepts); the per-key signer from the same key's 32-byte seed
  and the one derived from the same BIP-39 seed (at 0/0, 1/0 and 0/1) give the same public key and UA and signatures the verifier
  accepts; after the source wallet drops the derived signer still signs, and the source's slots are wiped; a seed of
  the wrong length, a kind that is not ML-DSA, a purpose other than those the signer was built for: each a named
  error. Run: they fail.
- [ ] **Step 2:** build it in `ua-rs`'s protected store (no secret outside it); no `vectors` feature needed by a
  caller; the C ABI and the bindings untouched unless the inventory of Task 0 asks for them.
- [ ] **Step 3:** `ua-rs`'s suites, clippy and the crates over it that the change reaches, through `scripts/capped`;
  G-fmt.
- [ ] **Step 4:** mutants: the source wallet's wipe removed; the per-key store sharing the wallet's (the signer
  revoked at the wallet's drop); the kind ignored (the seed read as another kind); the derived path ignoring the
  account (killed at 1/0); the derived path ignoring the index (killed at 0/1); the purpose check removed (killed
  by the other-purpose test).
- [ ] **Step 5:** commit, mutants, record.

### Task 1: The signing seam and `mldsa65` from the keystore (Q1, Q5, Q8, Q12, Q13)

- [ ] **Step 1 (red):** tests: the control (today's `secp256k1` verdict for a fixed request and clock, byte for
  byte); an `mldsa65` key from a test keystore signs the same verdict, and `ua-rs`'s verifier accepts the `UASig`
  over the service's digest; one byte of the signature changed is refused by that verifier; the source test of Q1;
  Q5's search over the keystore refusals' outputs; Q13 (a signer whose randomness fails answers `VERIFIER_FAULT`, no
  signature). Run: the `mldsa65` tests fail.
- [ ] **Step 2:** build the seam and the `mldsa65` signer on `ua-rs`'s per-key signer (Task 0a); the kind named in
  the configuration (controller call 1); `Cargo.toml`, `Cargo.lock`, `deny.toml` as Task 0 found.
- [ ] **Step 3:** G-svc, G-deny, G-fmt.
- [ ] **Step 4:** mutants: the PQ message's kind tag dropped before signing (the registry's form no longer
  verifies); the `secp256k1` key used when the configuration says `mldsa65`; `keyData` filled; the zeroing of the
  seed removed (killed by a test that reads the buffer after the build, if the crate's key tests do so today, else
  listed as not testable and said so); a signing failure answered with the `secp256k1` key (Q13).
- [ ] **Step 5:** commit the code and the list; mutants on that commit; commit the record.

### Task 1b: The keystore password from a secret file (P19, P20; owner ruling 3)

Moved 2026-12-16 from the [Docker plan](2026-12-16-node-verifier-docker.md)'s Task 1a, content unchanged (owner
remark: a `scaas-pqz-verifier` start-up feature, not a Docker one); P19, P20 and owner ruling 3 are that plan's. In
`scaas-pqz-verifier/` only. The form is the owner's: a `…_FILE` variable names a file; the variable that holds the
password itself stays. How the configuration names it is the implementer's,
under P19 and the crate's rule that the configuration holds names and paths, never a secret.

- [ ] **Step 1 (red):** tests in the crate, beside `tests/keystore.rs`: the positive control (the env form opens a
  test keystore); the file form opens the same keystore with the same password bytes, including a password with a
  trailing newline byte and one that is not UTF-8; then one change each: both forms set, the file missing, a
  directory in its place, an empty file, a file one byte above the bound: each a named refusal whose text holds
  neither the password nor any byte of the file; a path that is not a regular file (a FIFO, a device) is a named
  refusal checked before the read; a file with any group or other permission bit (0440, 0404, 0444) is a named
  refusal checked before the read (P20), and the same file at 0400 opens. Run: the file-form tests fail.
- [ ] **Step 2:** build it: the password buffer zeroed after the key is built, as the env form's is; nothing of the
  file logged; no other start-up step moved.
- [ ] **Step 3:** `pqz-verifier.example.toml` and the crate's `README.md` (the keystore rules at start: the two
  forms, the bound, "exactly the file's bytes", no group or other permission bit); a Change on
  [CTR-PQZ-0028](../../decisions/CTR-PQZ-0028.md), where the keystore rules at start are recorded.
- [ ] **Step 4:** G-svc (the built suites stay green), G-fmt, G-docs.
- [ ] **Step 5:** mutants: the "both forms set" refusal removed (the env value silently wins); the bound removed;
  the empty-file refusal removed; the file's content put into the error text; the permission-bit refusal removed
  (P20). Each killed by its own test.
- [ ] **Step 6:** commit the code and the list; run the mutants on that commit; commit the record. P19's run-time
  half (`docker inspect` holds no byte string equal to the password) is the Docker plan's Task 6.

### Task 2: The seed from a secret file (Q2, Q3, Q4, Q5)

- [ ] **Step 1 (red):** tests: Q2 on a fixed public test mnemonic of 24 distinct words at the default path (against
  `ua-rs`'s wallet and the committed UA vectors) and at 1/0 and 0/1 (against the committed rows `clientkeys`
  wrote, Q2); Q3's
  negatives after the positive control; Q4's "both named" and "neither"; the plain-variable form refused; Q5's
  whole-word search over every output of these cases for each of the 24 words, its planted-word control first. Run:
  they fail.
- [ ] **Step 2:** build it on Task 1b's file reader (one reader, one bound rule, one set of
  file refusals; the seed keeps a trailing newline acceptable, the password reads its bytes exactly); the mnemonic
  parsed and checked by `ua-rs`, the count of 24 by the service; the key derived into Task 0a's per-key signer and
  the source wallet dropped; the buffers zeroed.
- [ ] **Step 3:** G-svc, G-fmt.
- [ ] **Step 4:** mutants: the checksum check skipped; the word-count check removed; "both sources" resolved by
  preference instead of refused; the plain-variable form accepted without the setting; a word of the seed put into
  a refusal's text; the account ignored (killed by the 1/0 row); the index ignored (killed by the 0/1 row).
- [ ] **Step 5:** commit, mutants, record.

### Task 3: Normal mode (Q4, Q7, Q8)

- [ ] **Step 1 (red):** tests: an `mldsa65` configuration starts with no setting; a `secp256k1` one is refused
  before the listener binds; with its setting it starts and the start line names the kind and the setting; the
  plain-variable seed likewise under its own setting; each setting alone does not allow the other's case; Q7's
  kinds without a signer (`p256` with and without the non-post-quantum setting, `mldsa87`, `fndsa512`) each a
  named refusal.
- [ ] **Step 2:** build it; the built suites (`tests/service.rs`, `bounds.rs`, `keystore.rs`, `verdict_key.rs`,
  `anvil.rs`) set the control's setting and assert what they asserted.
- [ ] **Step 3:** G-svc, G-fmt.
- [ ] **Step 4:** mutants: the refusal of a `secp256k1` key removed; the two settings merged into one; the refusal
  moved after the listener binds; the start line silent about the setting; the refusal of a kind without a signer
  removed (killed by `p256` under the setting).
- [ ] **Step 5:** commit, mutants, record.

### Task 4: Usable before it serves (Q11)

- [ ] **Step 1 (red):** tests. On anvil: an `mldsa65` UA whose expanded key is cached and which is then registered
  starts; a UA not registered stops the start with the named refusal that prints the UA id and the kind, and a
  configuration naming `mldsa44` for that registered key's seed is the same case (another id, no record) and gets
  the same refusal, tested as such. On the crate's chain stub (a lying node's answers, which a chain cannot give,
  F2): a record under this id with another key, a record without the cached key on a chain whose verifier has no
  precompile, and a record under this id whose kind differs from the configured one, each its own named refusal; a
  chain whose verifier uses a precompile asks no cache and starts. A native `secp256k1` control needs no record and
  starts (under its setting), and its start line prints its UA.
- [ ] **Step 2:** build it with the reads the service's node list already gives (one node, one block, the built
  failover and majority policies); no write.
- [ ] **Step 3:** G-svc, G-anvil, G-fmt.
- [ ] **Step 4:** mutants: each of the four refusals removed (not registered, killed on anvil; another key, no
  cached key and another kind, killed on the stub); the cached-key check asked on a chain with a
  precompile too (a refusal where the chain needs no cache); the UA id left out of the refusal's text.
- [ ] **Step 5:** commit, mutants, record.

### Task 4a: The SDK takes a stored-key verdict (Q15)

- [ ] **Step 1 (red):** tests in `clients/scaas-sdk`: the built native and `secp256k1` cases unchanged (the
  control); an `mldsa65` verdict from a fixture the service's signer made (committed with its generator in the
  service's tests, read by both crates; an ML-DSA signature is randomized, so the generator's check verifies the
  committed signature and compares every other field, never the signature's bytes; the fixture becomes a row of the
  verdict wire fixture, `verdict_wire.json`, when the lean service plan builds that file) passes and is attached
  with empty `keyData`; the same answer with `keyData`
  filled, and with one signature byte changed, each `VerdictRefused`. Run: the `mldsa65` case fails.
- [ ] **Step 2:** build it: the key from the registry record the reader already reads, `uaMessage` verified with
  it, empty `keyData` required and attached.
- [ ] **Step 3:** the SDK's suites and clippy through `scripts/capped`; G-fmt.
- [ ] **Step 4:** mutants: the answer's `keyData` attached; the empty-`keyData` check removed; the stored key
  replaced by the answer's.
- [ ] **Step 5:** commit, mutants, record.

### Task 4b: Strict-majority probes compare content (Q14; owner ruling 6)

- [ ] **Step 1 (red):** tests in `clients/scaas-rpc`, the built probe fixtures (`{serves, epoch}`, not the
  verifier's answer) and the built verdict-route controls (epoch and expiry only, `tests/node.rs`; re-review 4,
  RR4-1) replaced by the verifier's signed-answer shape (`pqzVerdict` with every field of its type, `pqzVerdictSig`),
  their median and signature assertions kept: the control
  (three equal answers reach a majority); three honest replicas with one `mldsa65` key and three clocks answer with
  different signatures and different `validUntil` and reach a majority, the answer returned carrying the middle
  `validUntil`; a replica whose other verdict fields differ does not count; on each route, two 2xx answers without
  `pqzVerdict` (different bodies) beside one good answer, and two whose `pqzVerdict` holds only `validUntil`
  (different expiries) beside one good answer, are `EndpointNoMajority` with both failures `AnswerMalformed` and
  `largest` one (the different bodies kept: today's whole-answer compare already gives no majority for them, so the
  failure kinds and `largest` are what show the check); an answer missing any one verdict field, or with one
  unreadable as its type, is not counted. Run: the second and the malformed cases fail.
- [ ] **Step 2:** build it: the probe compared as the verdict route is (its `pqzVerdict` without `validUntil`, never
  the signature bytes, the median answer returned); in the shared compare, an answer without a well-formed
  `pqzVerdict` (every field of the `PqzVerdict` type present and readable as its type, Q14) is a malformed answer
  (`AnswerMalformed`), never a vote, on both routes; the client's doc comment
  that says "a probe's whole answer" follows.
- [ ] **Step 3:** `scaas-rpc`'s suites and clippy through `scripts/capped`; G-fmt.
- [ ] **Step 4:** mutants: the signature put back into the compare; `validUntil` put back into the compare; the
  content left out of it; the well-formedness check removed (killed by the malformed-majority case); the check cut to `validUntil` alone
  (killed by the expiry-only case); the first
  answer of the group returned instead of the median (killed by the three-clock case).
- [ ] **Step 5:** commit, mutants, record.

### Task 5: Accepted on chain; the gas (Q1, Q9, Q10); group end

- [ ] **Step 1 (red):** extend `tests/anvil.rs` (opt-in): the deploy script, an `mldsa65` verifier UA whose
  expanded key is cached part by part and which is then registered, by a `ua-rs` signer from the test seed (not by
  the service), an `OFFCHAIN` token naming it; the service in normal mode signs; the token accepts. Then Q9's
  negative, one change.
- [ ] **Step 2:** make it pass. G-anvil.
- [x] **Step 3** (**deferred**, controller call 7; done 2026-12-17 by the Docker plan's Part C, branch `docker-bundle`: PENDING until the Docker plan's Part C; no figure is written
  before that run): Q10 on the stock Nethermind copy, through the Docker plan's Part C run with the `mldsa65`
  verifier: for each shape, named by its signer kinds, with its expected fit written before the run (a PQZ holder
  is always a PQ kind, [CTR-UA-0016](../../contracts/accounts.md#CTR-UA-0016); the direct debit: an `mldsa65` holder, the `mldsa65` verifier; the relayed one
  through the node: a classical envelope signer, an `mldsa65` holder, the `mldsa65` verifier; three `mldsa65`
  signers, expected refused: a known limit, owner ruling 7, by arithmetic and not sent), record regular and state gas
  from the receipt, and whether it was included. Record `scaas-pqz-verifier/runs/2026-12-16-verifier-pq-sign-gas.txt` (`shape | expected | regular |
  state | cap 16,777,216 | included`). A shape that is refused for gas is reported to the owner with these numbers;
  no cap, pin or test is edited to pass.
- [ ] **Step 4:** the group's end: G-svc at the default set and once at each other set (controller call 6);
  G-deny; every deferred mutant; the whole mutant list once on the final tree.
- [ ] **Step 5:** commit the records.

### Task 6: Docs; the review

- [ ] **Step 1:** `scaas-pqz-verifier/README.md` (the key's kind, the two sources, the two settings, the operator's
  steps before a token names the verifier, per source with its tool (Task 0's inventory): cache the expanded key
  where the chain needs it, then register the UA; the seed is the verifier's own; a keystore's 32 bytes do not say
  their kind: under a post-quantum kind a wrong one derives another UA and is refused at start as not registered,
  under the `secp256k1` setting it is not detected at start: it signs as a native UA of its own; its verdicts and
  ordinary probes only for a token that names that UA (a proposal probe signs the fixed probe statement whatever
  verifier the token names, as for every kind), and refuses the token meant for the post-quantum UA (`NOT_THIS_VERIFIER`), the start line's UA
  being the operator's check; the kinds it signs with, Q7) and `pqz-verifier.example.toml` (names and
  paths only); VS-0014, CTR-PQZ-0081's Change and `docs/node/ops.md` to **BUILT**, **UNAUDITED**, naming the tests;
  one line and a link per prerequisite in its component doc: the per-key signer in
  [ua-libraries](../../clients/ua-libraries.md), the stored-key verdict reader in
  [scaas-sdk](../../clients/scaas-sdk.md), the probe's compare in [scaas-rpc](../../clients/scaas-rpc.md); a Change on
  [CTR-PQZ-0028](../../decisions/CTR-PQZ-0028.md) for the keystore's content by kind; the gas rows quoted where
  [CTR-UA-0023](../../contracts/accounts.md#CTR-UA-0023) lists per-verdict costs.
- [ ] **Step 2:** G-fmt, G-docs.
- [ ] **Step 3:** the review (skill `scaas-review`): a fresh Fable agent that wrote none of it, then Codex for the
  cryptography; areas: the service, `ua-rs`'s per-key signer, the SDK's verdict reader, `scaas-rpc`'s probe compare,
  cross-layer (the service, `ua-rs`, the SDK, `scaas-rpc`, the registry, the token), cryptography (the
  derivation equals the wallet's; the PQ message; the buffers), adversarial (a seed or password reaching an error,
  a log or an inspected container; a downgrade to `secp256k1` without the setting). Findings verified before they
  are fixed ([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)).
- [ ] **Step 4:** the full CI run on the branch, on the owner's word.

## Not built here

- **The lean service's fixtures with an `mldsa65` signer** (`verdict_wire.json`, the size pins of VS-0080): the
  [lean service plan](2026-12-09-pqz-verifier-service.md)'s, whose signer seam (its controller call 5) is this one.
- **An `msig` of `mldsa65` members:** a member's part follows VS-0014 by the same seam; the assembly and its gas
  (two cached `mldsa65` checks are 11.6 M before the debit) are the `msig` tasks' of that plan, measured there.
- **Another verifier kind** (`fndsa512`, `fndsa1024`, `slhdsa128s`, a cached `mldsa87` within a 2^24 bound): the
  separate contract Change on `pqz-pool-l2` the owner ruled on 2026-12-16, and a signer for each kind in the
  service; until a kind has a signer the service refuses it at start (F1, Q7), and `mldsa65` stays the default here.
- **An HSM or a remote signer.**

## Owner rulings (2026-12-16, on this plan's four questions)

1. **The keystore holds the 32-byte ML-DSA seed of this key only**, never the BIP-39 entropy; the configuration
   names the kind.
2. **The derivation path** from a seed file is account 0, index 0 by default, both configurable; the BIP-39
   passphrase is empty.
3. **The one-time start check stays:** the service starts only if its verifier UA is registered with this key and,
   where the chain needs it, its expanded key is stored (Q11).
4. **The verifier kinds stay as the contract has them:** `mldsa65`, `mldsa44`, the classical kinds, and an `msig`
   of these. `mldsa87` and the Falcon kinds come only with a later contract release, if needed; nothing changes
   now. *Widened by the owner's later ruling the same day:* the contract's list gains `fndsa512`, `fndsa1024`,
   `slhdsa128s` and a cached `mldsa87` with a 2^24 bound by a separate contract Change on `pqz-pool-l2`; this plan
   keeps `mldsa65` as the default and refers to the contract's list (F1).

## Owner rulings (2026-12-16, from the review)

The numbers follow [CTR-PQZ-0081](../../decisions/CTR-PQZ-0081.md)'s Change of the seven rulings.

5. **The verifier kinds widen in the contract** (ruling 4's note): a separate contract Change on `pqz-pool-l2`.
   The service signs with the kinds it has a signer for (F1, Q7).
6. **The strict-majority probe compares the answer's content only, not the signature bytes** (randomized ML-DSA
   signatures differ across honest replicas); the content is the verdict fields without `validUntil`, as a
   verdict's compare takes them: Q14, Task 4b.

7. **A relayed debit's signers without the ML-DSA precompile** (Q10; review row D-2). Each check holds its cap
   plus cap / 63. A relayed debit checks three signatures (the envelope's signer, the holder, the verifier); at the
   cached caps ([CTR-UA-0023](../../contracts/accounts.md#CTR-UA-0023)'s per-kind rows: `mldsa44` 4,250,000,
   `mldsa65` 5,950,000, `fndsa512` 2,500,000, `slhdsa128s` 1,400,000; a classical check about 6 k) three `mldsa65`
   are 17,850,000 (17.4 M measured), above 2^24 = 16,777,216, and an `mldsa44` verifier beside two `mldsa65` is
   16,150,000 (about 16.41 M with the holds), with no room for the debit. Ruled: **(a)** this is a known limit,
   recorded now: a post-quantum holder relays through a classical envelope signer, as the cached `mldsa87`
   rollover row of [CTR-UA-0016](../../contracts/accounts.md#CTR-UA-0016) already says (a classical envelope signer
   with an `mldsa65` holder and verifier is about 11.9 M, 12.09 M with the holds, as is the direct debit); **(b)**
   the shapes with a cheaper verifier, an `fndsa512` verifier beside two `mldsa65` (14,400,000 at the caps, about
   2.15 M left) and an `slhdsa128s` one (13,300,000, about 3.27 M left), are measured when the contract Change on
   `pqz-pool-l2` that widens the verifier kinds lands.
