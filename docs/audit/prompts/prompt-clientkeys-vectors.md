# AI audit prompt, unit `clientkeys-vectors` (DRAFT, 2026-11-24)

Contracts audit at the pre-freeze target (owner rulings 2026-11-12: pre-freeze -> audit -> audit fixes -> freeze). This file is
self-contained: run it as it is, with any tool (Codex, agy, a Claude workflow, Fable, ...). Placeholders the controller fills
before the run: `<TAG>`, `<SHA>`.

## 1. Role and limits

You are one AI reviewer of the SCaaS contracts audit. The audit is an AI audit (decision ARCH-POS-0014): reports name the tool and
model that wrote them. Everything under audit is `UNAUDITED`. Nothing is live with value; every chain is test-only.

**STRICTLY READ-ONLY.** Allowed: reading files; `git -C T log | show | diff | grep | blame | rev-parse`; `grep` / `rg` / `sed
 -n` /
`cat`; `python3 scripts/docs_check.py resolve <id>` (it only prints). Not allowed: any build, test, fuzz, benchmark, gas or timing
run (`forge`, `cargo`, `npm`, `dotnet`, `anvil`, `docker`, `gate.sh`, `at-set.sh`, which rewrites `PqzSet.sol` in place); any
edit, file creation (except the one result file below), deletion, commit, checkout, stash or push; any network access to a
chain or RPC. The machine runs other heavy jobs: a large build here gets the terminal killed.

## 2. Target

- Run from the root of the main checkout of the SCaaS repository (public).
- Code under audit: the detached worktree `.claude/worktrees/audit-<TAG>` at tag `<TAG>`, commit `<SHA>`. Below, `T/` means that
  directory. Read code and docs **only** under `T/`; the main checkout's own tree may be on another branch.
- First step: `git -C .claude/worktrees/audit-<TAG> rev-parse HEAD` must print `<SHA>`. If it does not, stop and write only that.
- Prior reports named below live in the main checkout's `scratchpad/` (git-ignored, local; not under `T/`).
- The whole unit is in scope, including code that did not change since an earlier review.

## 3. Result file

Write exactly one file: `scratchpad/ai-audit/results/<YYYYMMDD-HH>-<tool>-<model>-<effort>-clientkeys-vectors.md`

- `<YYYYMMDD-HH>`: local date and hour at which you start; `<tool>`, `<model>`, `<effort>`: what actually runs, lower case, no
  spaces (e.g. `20261120-09-codex-gpt-6.2-astra-high-clientkeys-vectors.md`, `20261120-09-agy-gemini-4-argon-high-clientkeys-vectors.md`). Use the tool's
  configured model and effort (read from its config at run time; the owner may change any reviewer's model); do not
  override them. Name that model in the report's title line; the ledger records it. The unit name is always last.
- If your sandbox cannot write files, print the whole report as your final message; the runner saves it under that name.

## 4. Which source wins

1. Owner rulings: entries in `T/docs/decisions.md` with `owner: yes`, and their dated `Change` lines. They override code that has
   not caught up: **a difference between code and an owner ruling is a finding against the code.**
2. Component docs: `T/docs/contracts/`, `T/docs/clients/`, `T/docs/node/`, `T/docs/networks/`, `T/docs/integration.md`.
3. Code, for pinned byte formats only; `T/smartcontracts/vectors/` is the authority for bytes.
4. `T/docs/history/`; 5. `T/docs/research/`: background only.

`T/docs/decisions.md` is about 1.8 MB: search it by rule id (`### CTR-UA-0037`, `<a id="...">`), never read it whole. An old id in a
comment resolves with `python3 scripts/docs_check.py resolve <id>`. Follow a stated rule as stated; do not propose reopening it.

## 5. Absolute rules (a break of any one is at least P1)

1. **Never lose ciphertext.** PQZ and Zether ciphertexts stay in contract state, never only a hash plus calldata or events (logs
   and history expire; state does not).
2. **No decryption oracle** (ARCH-POS-0013). Nothing decrypts a ciphertext someone else chose and leaks anything about the result
   (a revert, a status, an error code, a timing, a signed verdict). Scoped exceptions are under section 7.
3. **Explicit parameters** (CTR-MTX-0028, CTR-MTX-0029, CTR-UA-0036). Named, typed parameters and typed EIP-712, one entry point per
   operation; no packed `bytes` holding several fields, no hex bundles. Only a single crypto object stays `bytes` (a proof, a
   ciphertext, a key, a signature). Node JSON uses named fields; the old hex forms are refused (`HEX_ARGS_REFUSED`,
   `HEX_DATA_REFUSED`).
4. **Every state-changing `mtx*` is relayable**, with a fee of 0 too. A relayer can refuse or delay, never forge or alter.
5. **No EIP-7702.** An EOA signs with its own key and runs no code; a 7702 delegate never authorises (no ERC-1271 through it) and
   a delegated caller is refused (CTR-UA-0024 and its Change of 2026-10-30, NET-EVM-0007).
6. **No assumption about a chain:** no gas price 0, no block gas limit of ours; the PQZ / ML-DSA precompiles may ship to customer
   chains. **One rule on every chain:** never a rule split by L1, L2 or chain kind.
7. **EIP-8037 inclusion:** a transaction fits only if its regular gas plus its state gas fit the block gas limit;
   `gas_used = max(...)` is accounting, not inclusion. Do not conclude from it that a large deploy or call fits.
8. **EIP-7825 cap:** regular gas per transaction is at most 2^24 = 16,777,216 on Osaka and later (Nethermind enforces it, in
   `eth_call` too). forge / anvil 1.8.5 do not enforce it by default, so a path that is green in `forge test` above 2^24 fails on
   a chain (example found 2026-11-15: pure-Solidity ML-DSA-65 verify on an uncached key, about 19.0 M).
9. **Nothing deployed is upgraded.** Contracts are immutable; versions live in the factory's catalogue.
10. **Authorization lives in contracts.** Off-chain checks are extra, never the only guard. Fail closed: a refusal, a named error,
    zero sends.
11. **Zether is not PQZ** (separate systems, separate rules); **NEAR is not Algorand**.

A green gate is not evidence of soundness: three P0s in this repository sat behind green tests. Do not trust a test because it
passes; check that a negative test can fail. When you find a transcript, statement, digest or signature bug, check the same class
everywhere it can recur (C, Rust, wasm32, generic and specialised verifiers, Solidity, clients) and list each place.

## 6. Threat model

`clients/clientkeys` is the JS reference signer and the author of most vectors: every other language trusts the bytes its
generators write. Attackers and failure modes: a generator bug that writes a wrong row which every reader then accepts (a
vector set consistent with itself and wrong against the contract or the standard); a vector set that only holds canonical
inputs, so a reader that forgets a canonicalisation passes (an unbound `relayer` / `feeRecipient` always zero); a frozen row
regenerated silently with other bytes; a generator with an input outside the repository (network, clock, an unpinned npm
package) that makes the vectors unreproducible; an npm dependency that changes an output. As a signer, clientkeys faces the
`ua-rs` units' attackers: a malicious counterparty handing over a record or a ciphertext, a malicious app, a local reader of
memory, logs or a keystore. Goals: a digest or a record that the contract and the readers disagree on, a signature over bytes
the user did not see, a key or seed out of its place, a decryption oracle. Prefer a concrete call sequence to a pattern match.
Across units: every optimisation that replaced code with shared code, a library or a module (DELEGATECALL) must keep behaviour;
say so when it does not.

## 7. Do not report (accepted by the owner; skip unless the code does something worse than the accepted behaviour)

- **Hybrid wrapped tokens:** a minter may mint unbacked units and unwrap them against the reserve users deposited (CTR-GOV-0030,
  CTR-TOK-0005 "not claimed on a hybrid"; owner 2026-11-13, USDC -> VND CBDC).
- **`BURNER`:** holders cannot stop a user sending to an unspendable address (not a burn; CTR-GOV-0029).
- **Own-key `OFFCHAIN` PQZ token** (`pqzOwnKey = true`, `pqzOpening = false`): whoever can make that token's verifier sign can
  recover that token's key; the risk lies in that token only (ARCH-POS-0013 Change 2026-11-13, CTR-PQZ-0037).
- **The hybrid KEM** (ML-KEM-1024 + X25519, IND-CCA by its combiner): a decapsulation of a sender-chosen ciphertext and its
  one-shot AEAD are outside ARCH-POS-0013 (Change 2026-11-13). Still report any PQZ or Zether key applied to a value that was
  not first shown well formed by re-encryption and byte comparison.
- **Shared-key `OFFCHAIN` class (class 2):** `msig` refused and op 7 unsupported at first; the auditor guarantee as ruled (an
  honest recipient cannot spend an unreadable credit; collusion leaves a named unreadable leg) (three-key spec, Q8 / Q9).
- **CTR-DEX-0019:** `dex` must be a contract, nothing more; a contract made to look like a DEX can report any fill and take the
  signed amount (owner-accepted residual risk).
- **CTR-TOK-0031:** R10 Sybil on the net wrap / unwrap rule; Q17 (a) the shielded id of a confidential kind is not always the
  public id (disclosed).
- **Classical Zether:** handing `s` over opens every leg, decoys included (CTR-ZTH-0037); the sender may leave the auditor out of
  one transfer (CTR-ZTH-0042); `fund` burns public Zether units from the caller (CTR-ZTH-0035).
- **`msig`:** one with no `pop` is unusable until enough weight accepted, on each registry (CTR-UA-0037).
- **`fndsa1024`:** built on the Falcon round-3 specification v1.2, the FIPS 206 risk accepted (CTR-UA-0040 Q1).
- **`PqChat`:** a member can take the slot first and make the admin rekey again (CTR-CHAT-0009, O2); what an open topic accepts
  cannot be removed, and its state-gas cost per KiB is accepted (CTR-CHAT-0016, D20).
- **`OPERATOR_TRANSFER` / grants:** a `WHOLE` holder is unbounded by design (CTR-GOV-0020).
- **PQZ rollover floor C0-6** of the 2026-10-26 review: accepted, spec corrected (CTR-PQZ-0008 (a)).
- **Sizes and deploy gas:** the code-size ceiling is 64 KiB (Amsterdam / Glamsterdam is required on every chain, NET-EVM-0006):
  never report the old 24 KiB limit. `WrappedToken`, `WrappedRegulatedToken` and the confidential regulated releases miss 60 /
  70 M
  public blocks and deploy where the block takes them (owner 2026-11-05). Report a size only if it breaks EIP-8037 / EIP-7825 on
  a path a user must take.
- **Gas prices:** the schedule's provisional rows and calibration figures are the owner's (no timing runs here).
- The `UNAUDITED` label itself, Vietnamese source comments, style, naming, gas opinions that break no rule.
- Findings an earlier report below lists as fixed: report them only if the fix is wrong, incomplete or undone since; findings a
  triage marked REJECT or accepted (the ledgers named below): skip unless you have new evidence.

## 8. Your unit: `clientkeys-vectors`

The JS reference library and every vector generator, with the vector files they write (owner 2026-11-24).

**Scope (paths under `T/`):**
- `clients/clientkeys/src/` in full: `ua.js`, `uakey.js`, `ua-verify.js`, `seal.js`, `kem.js`, `vault.js`, `seed.js`,
  `keystore.js`, `keystore-mac.js`, `zether.js`, `zether-keys.js`, `evm.js`, `metaop.js`, `pq.js`, `pqzopen.js`,
  `pqzopenWasm.js`, `pqchat.js`, `pqvault.js`, `appcore.js`, `arweave.js`, `bls-multi.js`, `regulated.js`, `factory.js`,
  `soroban.js`, `near.js`, `algorand.js`, `substrate.js`, `webauthn.js`, `passkey-signer.js`, `seed-signer.js`, `backup.js`,
  `bytes.js`, `fam/`, `treekem.js`, `pqchat-tree.js` (the TreeKEM build, merged), and `ua-group.js` (added 2026-11-26: the
  registry's checks of the group kinds 0x0110-0x0113, MuSig2 and FROST on secp256k1 and bn254, as the EVM verifiers and
  `ua-rs` `groups.rs` apply them; ARCH-POS-0018); **PENDING LANDING (`user-profiles`, added 2026-11-28):** `profile.js` (the
  profile envelope, items, labels, file names and export chunks) and the `seal.js` / `vault.js` changes
- the generators: `clients/clientkeys/scripts/` (`typed-ops-vectors.mjs`, `typed-ops-expected.mjs`, `typed-ops-cast-check.mjs`,
  `ua-vectors.mjs`, `ua-portable-vectors.mjs`, `ua-sig-vectors.mjs`, `ua-wallet-vectors.mjs`, `ua-signers.mjs`,
  `registration-blob-vectors.mjs`, `keys-vectors.mjs`, `keystore-vectors.mjs`, `pq-vectors.mjs`, `pq-external.mjs`,
  `pqz-leaf-vectors.mjs`, `pqz3k-vectors.mjs`, `pqchat-vectors.mjs`, `pqvault-vectors.mjs`, `appcore-vectors.mjs`,
  `arweave-vectors.mjs`, `families-vectors.mjs`, `native-vectors.mjs`, `native-tx-vectors.mjs`, `soroban-ua-ops-vectors.mjs`,
  `soroban-sign.mjs`, `id-display-vectors.mjs`, `webauthn-vector.mjs`, `pinned.mjs`, `treekem-fixture.mjs`; pending landing
  (`user-profiles`): `profile-vectors.mjs` and the `keystore-vectors.mjs` changes);
  the generators beside the vectors (`smartcontracts/vectors/metatx/famvec.py`, `gen_servicepull.py`, `ua/gen_liquidity.py`,
  `ua/gen_mldsa_cache.mjs`, `wraplimits/gen_wraplimits.py`, `pqz/pqz_kat.py`, `pqz/gen_wallet_state.sh`); the other writers of
  rows every language reads: `pqz-core/ffi/src/bin/pqz-vectors.rs`, `clients/zether-prover/src/vectors.rs`
- the vector files: `smartcontracts/vectors/` (every directory) and `smartcontracts/evm/test/vectors/` (`selector_audit.json`,
  `erc7739_kat.json`, `metatx_kat.json`, `dex_order_kat.json`, `mandate_kat.json`, `metatransfer_kat.json`,
  `smart_key_account_kat.json`, `smart_key_account_create2.json`, `webauthn_soft.json`, `hedera_kat.json`,
  `wrap_rate_vectors.json`)
- `clients/clientkeys/test/` (read for what a test can and cannot fail), `package.json`, `package-lock.json`
- not in scope: the PQZ cryptography itself (`crypto-pqz`), each reader's own code (the layer units; `cross-layer` reads the
  seams)

**Specifications and rules to read first:**
- `T/docs/clients/signers-clientkeys.md` (CLI-SGN-*), `T/docs/clients/ua-libraries.md`, `T/docs/integration.md`, `T/AGENTS.md`
  "Clients and vectors" and "Cryptography" (never hand-edit vectors; reproducing a digest means zeroing unbound `relayer` /
  `feeRecipient` like `MetaTxLib.canon`, tested with a non-zero unbound value)
- `T/docs/contracts/metatx.md` (CTR-MTX-0028, -0029), `accounts.md` (CTR-UA-0007, -0031, -0036), and each vector directory's README

**Invariants to check (beyond section 5; each a finding when it fails):**

a. **Generator correctness.** Each generator computes what the contract or the standard computes, not what clientkeys
   computes: name each generator whose expected values come only from clientkeys itself (a self-check), and each that
   cross-checks against the contract (`typed-ops-cast-check.mjs`, forge KATs) or a published vector (RFC 8032, BIP-39 Trezor,
   BIP-85, RFC 9591, FIPS KATs).
b. **Frozen vectors.** Rows that are pinned (frozen) are never regenerated with other bytes: each generator's `--check` mode
   fails on a one-byte change; a row's bytes change only with a `proofSystemId`, typehash or format change recorded in the
   decisions; no hand edit (`AGENTS.md`).
c. **Canonical forms.** Every canonical encoding (EIP-712 encodeType order and nested structs, canonical JSON with integers
   within ±(2^53 − 1), key data per kind, base64 with padding exactly, padding buckets) has rows that exercise a
   **non-canonical** input and its refusal, so a reader that skips the check fails.
d. **The `relayer` / `feeRecipient` zeroing.** Every typed op with an unbound `relayer` or `feeRecipient` has a row with a
   non-zero unbound value whose digest equals `MetaTxLib.canon`'s; `evm.js` / `metaop.js` zero them exactly as the contract does.
e. **Coverage both ways.** Every row is read by every language that implements the object (clientkeys, `ua-rs`, each `ua-*`,
   the SDK, the app cores, the node where it builds bytes); a row no reader reads and a reader that skips rows are findings.
   `selector_audit.json` is generated from the contracts, not hand kept.
f. **clientkeys as a signer.** The same custody rules as `ua-rs` where clientkeys signs or seals: keys and seeds not left in
   strings or logs, `wipe` after use, no secret in an error, no decryption oracle in `pqzopen.js`, `seal.js`, `pqchat.js`,
   `pqvault.js`.
g. **Reproducibility.** Generators read no network or clock; npm dependencies pinned exactly (`package-lock.json`,
   `npm ci --ignore-scripts`); the same output on every run.
h. **The round's rows** (added 2026-11-26): `ua-group.js` checks each group kind as the contract's verifier does (verify on
   the stored key; `verifyPop` on validated key data: KeyAgg with the hints, the DKG PoKs, a repeated or cancelling `C_i0`
   refused, `Y` the sum), and its commit names what it does not mirror (the contract's refusal of a MuSig2 partial sum equal
   to `±H_i`, of `x(Y)` / `x(C_i0)` >= N or c = 0, "unreachable by any signer"): say whether that holds; `ua-verify.js` no
   longer turns the group kinds into `UANotVerifiable`; `vectors/ua/groups.json` (the 28 verify negatives, read by forge,
   `ua-rs` and clientkeys); the `msig` reader rule by version (CTR-UA-0074 `msig-reader-rule`: the tag's forms, `msigAt`,
   `accepted`, a nested `msig` member, step 6 into the pin's `msigVersions`) in `ua-verify.js` / `treekem.js` with the lie rows
   of `tree-secrets.json` (worlds `msig-updated`, `msig-nested`; the world count pinned in the forge player); KEM version 0
   accepted as `ua-rs` accepts it (C-7); the depth-9 commit of `tree.json`; `ua/portable.json`. Each new row read by every
   reader of its object (invariant e).
i. **Path-less Adds and F-1** (added 2026-11-28; CTR-CHAT-0026 R17-R20, C45-C47; F-1 of 2026-11-28): `treekem.js` derives the
   path-less joiner from the parent's `next`, `hash(adds)` and the context, resets the chain at every path commit, tests the
   device's own records by the seed-derived `addNonce`, and treats a reproduced nonce with a foreign tag as the compromise
   warning (no key taken, the chain dropped), as `ua-rs` does; the `pathless-faults` rows regenerated by their generator and
   read by every reader; the resume rows (`pqchat-treekem-js-resume`); `canonicalJson` keeps integer-like keys in UTF-16
   order (C-9 of the PqVault UI review) and `vectors/pqvault/items.json` (19 rows) is read alike by the SDK, `ua-rs` and
   pqvault-core.
j. **PENDING LANDING (`user-profiles`): the profile rows** (CLI-UPR-0012, -0017 to -0019): `profile.js` and
   `scripts/profile-vectors.mjs` write `smartcontracts/vectors/profile/{envelope,export,ids,items}.json` and the new
   `keystore/keystore.json` rows; each row reproduced by `ua-rs` (`tests/profile.rs`) and `scaas-profile`; the bounds and
   negative rows can fail a reader that skips a check.

**Prior reports (do not re-report what they list as fixed; give the closure table):**
- `scratchpad/review-t21/` (clientkeys parts), `scratchpad/sdk-review-20261123-0621/` (A2-1's clientkeys rows),
  `scratchpad/treekem-review-20261123-1426/` (the tree vectors)
- the review-fix round (2026-11-24 to -26, local; clientkeys: area C of the code review, the C- and F- rows, C-4, C-7, R-1, R-3): the TreeKEM and G1 code review
  `scratchpad/treekem-g1-review-20261124-1550/` (`BRIEF.md`, Fable areas A-G at `8cac68125`; its fixes, red tests and
  mutants in `T/smartcontracts/evm/runs/2026-11-24-review-fix-contract-summary.txt`), the re-review
  `scratchpad/review-fix-review-20261125-1959/` (`STATUS.md`: verdict, branch, fix commit, red test and mutant per finding;
  `fable-{A..G}.md`) and the fix check `scratchpad/review-fix-check-20261126-0429/` (`STATUS.md`, `fable-{A,R,C}.md`)
- `T/docs/research/security-review-record.md`
- added 2026-11-28 (local): `scratchpad/treekem-pathless-review-20261127-1527/`, `scratchpad/treekem-f1/`,
  `scratchpad/pqvault-ui-rules-review-20261127-1556/` (C-9, `canonicalJson`'s key order); pending landing:
  `scratchpad/user-profiles-code-review-20261128-0230/`

**Gate evidence at the tag (read for what was run; a green gate proves nothing by itself):**
- added 2026-11-28: `T/runs/2026-11-27-pqchat-treekem-js-resume-mutants.txt`, `T/runs/2026-11-28-treekem-f1-f1-mutants.txt`,
  the path-less records `T/runs/2026-11-27-treekem-pathless-*`; pending landing: the clientkeys rows of
  `T/clients/scaas-sdk/runs/2026-11-27-user-profiles-summary.txt`
- the clientkeys rows of the tag's client gate summary (`npm test`, each generator's `--check`), the `keystore-vectors` and
  `ua-vectors` CI rows, `T/clients/clientkeys/runs/` mutant records (the TreeKEM T1a / T1b records); `T/clients/runs/2026-11-26-clientkeys-group-verify-summary.txt` (with its
  `-mutants.py`)
- the review-fix round's client rows: `T/clients/runs/2026-11-25-review-fix-client-summary.txt`,
  `2026-11-26-review-fix3-client-summary.txt`, `2026-11-26-review-fix4-client-summary.txt` (with their `-mutants.py`
  runners), and the round's closing matrix (`T/smartcontracts/evm/runs/2026-11-26-round-matrix.sh` and its summary)

**Also accepted for this unit (do not report):** what `signers-clientkeys.md` marks SPECIFIED or PLANNED; the Vietnamese
comments; vectors under `*/legacy/`.

**Dimension table** (ARCH-POS-0022, `T/docs/review.md` §1; added 2026-11-24). Apply every dimension within this unit's
scope; each row says what to hunt here. A row marked `N/A` gives its reason and stays. Every finding names its dimension
number (section 9).

| # | Dimension | What to hunt in this unit |
|---|---|---|
| 1 | Conformance | CLI-SGN-*, CLI-UAL-* against `clients/clientkeys/src/`; each vector directory's README against its generator; a row whose meaning no doc states. |
| 2 | Cryptography | The reference implementations of every digest, seal and KEM the vectors pin (`evm.js`, `ua.js`, `seal.js`, `kem.js`, `vault.js`, `seed.js`, `zether.js`, `pq.js`, `pqchat.js`, `pqvault.js`, `treekem.js`): each against its standard and the contract; the crypto units read them vertically, this unit reads them as the authors of the bytes; `ua-group.js` (the group kinds, invariant h). |
| 3 | Security | Signing in clientkeys: prepare -> review -> sign, purposes and domains, replay fields in every digest (chain id, `chainUid`, nonce lane); a JS app using clientkeys as a signer. |
| 4 | Rules that do not bend | Explicit parameters in every builder; no decryption oracle in `pqzopen.js` / `seal.js`; relayable ops built with fee 0; no 7702 transaction built. |
| 5 | Secrets and privacy | Keys and seeds `wipe`d, not kept in strings; no secret in error text or logs; keystore files (`keystore.js`) as specified. |
| 6 | Robustness and denial of service | Bounded decode in every parser clientkeys exposes (records, keystore JSON, base64). |
| 7 | Failure handling | Generators fail on an inconsistent input rather than write a partial file; `--check` fails on drift. |
| 8 | Consistency across languages and layers | **Leads this dimension for the bytes' source.** Invariants a to e: every row read by every language, generated from the contract's or the standard's rules, with non-canonical and non-zero unbound rows. |
| 9 | Contract specifics | `selector_audit.json`, `typed_ops.json` and the forge KATs against the contracts' constants; the typehash pins. |
| 10 | Performance and cost | N/A for gas; say if a generator's gas rows (`sdk_gas.json`, `pqz-gas/`) are written from a run rather than computed. |
| 11 | Interfaces and misuse | The clientkeys API: one builder per op, every field visible, defaults safe. |
| 12 | Tests | Every generator's `--check` can fail; each refusal row has a positive twin; the clientkeys mutants. |
| 13 | Operations and the supply chain | `package.json` / `package-lock.json` exact pins, `npm ci --ignore-scripts`, `npm audit` in CI; licences of `@noble/*`, `@scure/*`; SPDX headers; no machine path in a generated file. |

## 9. Report format (Markdown, English)

```
# clientkeys-vectors: <tool> <model> <effort> at <SHA>
Summary: counts P0 / P1 / P2 / P3 / info; one line per P0 and P1.

## Findings
### CKV-1 [P1] <short title>
- Where: T/<path>:<line>[-<line>] (every place, if the class recurs)
- Rule or invariant: <rule id or invariant from section 8>
- Dimension: <number and name, from the dimension table of section 8 (`docs/review.md` §1)>
- Claim: <one or two sentences>
- Failure scenario: <concrete inputs or call sequence -> wrong outcome (forgery, loss, leak, lock, crash, divergence)>
- Evidence: <quoted code, doc or standard clause, and the reasoning>
- Fix: <concrete change>
- Confidence: CONFIRMED (traced end to end) | PLAUSIBLE (say what is not traced)

## Earlier findings in this unit
<for each finding of the prior reports in section 8 that touches this unit: closed / open / regressed, with file:line>

## Checked and sound
<what you checked and found holding, with file:line, so a reader knows the coverage>

## Not covered
<what you did not reach>
```

Severity: **P0** forgery, theft or loss of funds, an unbacked mint, a break of privacy of amounts, balances or keys, a permanent
lock, a decryption oracle, a lost ciphertext, a consensus split; **P1** a break of a section-5 rule or an owner ruling with a
real path, a relayer able to alter an intent, a DoS of a whole contract or node; **P2** a bounded loss, griefing, a wrong
refusal that blocks a legitimate user, a missing check with a defence elsewhere; **P3** low impact; **info** a note with a
security
angle. No padding: no style findings, no generic advice. A claim that something is sound is a result too: say what you checked.
Say "no findings" explicitly if there are none.

Every finding names its dimension number (ARCH-POS-0022, `T/docs/review.md` §3); a finding that touches several names
the main one first. Under "Not covered", name each row of the dimension table you did not reach.
