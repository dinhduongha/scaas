# AI audit prompt, unit `evm-metatx-factory` (DRAFT, 2026-11-16)

Contracts audit at the pre-freeze target (owner rulings 2026-11-12: pre-freeze -> audit -> audit fixes -> freeze). This file is
self-contained: run it as it is, with any tool (Codex, agy, a Claude workflow, Fable, ...). Placeholders the controller fills
before the run: `<TAG>`, `<SHA>`.

## 1. Role and limits

You are one AI reviewer of the SCaaS contracts audit. The audit is an AI audit (decision ARCH-POS-0014): reports name the tool and
model that wrote them. Everything under audit is `UNAUDITED`. Nothing is live with value; every chain is test-only.

**STRICTLY READ-ONLY.** Allowed: reading files; `git -C T log | show | diff | grep | blame | rev-parse`; `grep` / `rg` / `sed -n` /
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

Write exactly one file: `scratchpad/ai-audit/results/<YYYYMMDD-HH>-<tool>-<model>-<effort>-evm-metatx-factory.md`

- `<YYYYMMDD-HH>`: local date and hour at which you start; `<tool>`, `<model>`, `<effort>`: what actually runs, lower case, no
  spaces (e.g. `20261120-09-codex-gpt-6.2-astra-high-evm-metatx-factory.md`, `20261120-09-agy-gemini-4-argon-high-evm-metatx-factory.md`). Use the tool's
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

Attackers: any EOA or contract; a relayer (may refuse or delay, must never forge or alter); a front-runner; a colluding key holder
or `msig` member; a malicious token, DEX, executor, verifier or factory caller; a role holder exceeding its grant; a replayer
across chain id, `chainUid`, registry generation, token, release, kind, operation or nonce lane; a chain whose gas, block limit or
precompiles differ from the SCaaS testnet. Goals: forgery, theft, an unbacked mint, a leak of amounts or balances, a permanent
lock, replay, griefing that blocks others, a call that cannot fit a block (EIP-8037, EIP-7825). Prefer a concrete call sequence
to a pattern match. Across units: every optimisation that replaced code with shared code, a library or a module (DELEGATECALL)
must keep behaviour; say so when it does not.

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
  never report the old 24 KiB limit. `WrappedToken`, `WrappedRegulatedToken` and the confidential regulated releases miss 60 / 70 M
  public blocks and deploy where the block takes them (owner 2026-11-05). Report a size only if it breaks EIP-8037 / EIP-7825 on
  a path a user must take.
- **Gas prices:** the schedule's provisional rows and calibration figures are the owner's (no timing runs here).
- The `UNAUDITED` label itself, Vietnamese source comments, style, naming, gas opinions that break no rule.
- Findings an earlier report below lists as fixed: report them only if the fix is wrong, incomplete or undone since; findings a
  triage marked REJECT or accepted (the ledgers named below): skip unless you have new evidence.

## 8. Your unit: `evm-metatx-factory`

The meta-transaction pipeline every token uses (typed entries, envelopes, nonce lanes, fees, the relay-fee router), the plain and wrapped base token kinds and their modules, and the factory with its chain-neutral releases.

**Scope (paths under `T/`):**
- `smartcontracts/evm/src/metatx/` (incl. `RelayFeeRouter.sol`, `WrappedLib.sol`, the Normal / Wrapped token cores and modules)
- `smartcontracts/evm/src/common/{MetaTxLib,FeePolicy,SaltedEIP712,SSTORE2,ERC7739Lib}.sol`
- `smartcontracts/evm/src/factory/` (with `OpenFactoryLib.sol`, added 2026-11-25: `checkRouter`, an external `view` library
  the factory links, split out when G-3 took `OpenFactory` over its size line, under the owner's pre-approval recorded in
  CTR-GOV-0033's Change), `src/trade/ITradeToken.sol` (interface only)

**Specifications and rules to read first:**
- `T/docs/contracts/metatx.md`, `T/docs/contracts/token-wrappers.md`, `T/docs/contracts/asset-suite.md`
- decisions: CTR-MTX-0018, -0025, -0026, -0028, -0029, -0030 and the merge rulings (spec 2026-11-04 Q1-Q7, MD-1 to MD-11); CTR-TOK-0001, -0005, -0029, -0031; CTR-GOV-0028 (`chainUid` on direct entries), -30 (wrap caps); NET-ALL-0022, NET-ALL-0085 (service pull), NET-EVM-0011
- `T/smartcontracts/vectors/typed/typed_ops.json`, the typehash pins (`*TypehashIsPinned` tests), `T/smartcontracts/evm/test/vectors/erc7739_kat.json`

**Invariants to check (beyond section 5):**
1. One intent runs once: typed entries against the generic execute path, nonce lanes and `cancelNonce`, the same intent through two entries or two modules.
2. EIP-712: domain `(name, version, chainId, verifyingContract, salt = chainUid)` as specified per contract; typehashes equal the pinned strings; the unbound `relayer` / `feeRecipient` canonicalised exactly as `MetaTxLib.canon` and clients do; nested structs (`CancelOrder(TradeOrder)`, `ReceiverFee(MetaTransfer)`, `RelayFee`, `WrapOrder`).
3. ERC-7739 nested typed data and the refusal of raw-hash ERC-1271.
4. The module split (A admin, P pipeline / pay, T trade, W wrap, R regulated, Z Zether, Q PQZ, S PQZ state): DELEGATECALL storage, `msg.sender` read as the real sender, reentrancy across modules, return data, selector routing complete and unique.
5. Fees: fee 0 valid everywhere; `FeePolicy`; the relay-fee router and its executor (target with code, `RelayTargetNoCode`); no fee path lets a relayer take more than signed.
6. CTR-TOK-0001: only contracts call `approve`, are spenders or call `transferFrom`; an EOA never holds or grants an allowance.
7. Wrap and unwrap on every path move `totalWrapped`; `maxWrapSupply <= maxSupply` when both non-zero; cap changes delayed by `grantDelay`, carry `chainUid`, floor `>= totalWrapped()` / `>= totalSupply()`; wrap / unwrap limit windows (CTR-TOK-0031); `reserveValue()`.
8. Factory: chain-neutral releases (CTR-TOK-0029: one address per release on every chain, chain values in each clone's code), the catalogue, CREATE3, `initialize` cannot be front-run or re-run, the EIP-1167 clone with appended data, `ChainEnvCode`.
9. Pay records: `payNo` as `bytes32`, `PayMeta.save`, the service pull.
10. **The factory's G-1 and G-3** (added 2026-11-26; Changes of 2026-11-24 under CTR-GOV-0033; G-9, G-10 of the re-review):
   every creation path (`_create`, `createDex`, `createInstance`) indexes the instance before its initializer runs, so
   `registryFor(target)` names one registry for the whole creation transaction (a revert unwinds both); `configureChain`
   checks the router through `OpenFactoryLib.checkRouter` (its code hash the admin's, not 0 or the empty hash; `chainUid()`
   this chain's; `registry()` an account with code; `smartKeyCloneHash()` its registry's; `factory()` the factory itself; a
   call that answers no word fails closed); the split keeps behaviour (an external library called by DELEGATECALL: no
   storage, `address(this)` not read, `self` passed in, errors verbatim; the link in every release's bytecode and its
   `LinkClosure` pins).

**Prior reports (do not re-report what they list as fixed; give the closure table):**
- `T/pqz-core/research/code-review-2026-10-26/README.md` (whole-contract review at `64549aa4`) and `code-review-2026-10-19/README.md`
- `T/docs/research/security-review-record.md` (index of every review, and what no review covered)
- `scratchpad/review-ua-mtx-merge/` (A-regulated, B-metatx-ua, C-pqz-zether, D-factory-gov-dex-pqchat, recheck-*, recheck2-*)
- `T/docs/research/paytax-codex-review.md`, `paytax-fable-review.md`, `T/docs/research/eip7702-audit-2026-10-30.md`
- the review-fix round (2026-11-24 to -26, local): the TreeKEM and G1 code review
  `scratchpad/treekem-g1-review-20261124-1550/` (`BRIEF.md`, Fable areas A-G at `8cac68125`; its fixes, red tests and
  mutants in `T/smartcontracts/evm/runs/2026-11-24-review-fix-contract-summary.txt`), the re-review
  `scratchpad/review-fix-review-20261125-1959/` (`STATUS.md`: verdict, branch, fix commit, red test and mutant per finding;
  `fable-{A..G}.md`) and the fix check `scratchpad/review-fix-check-20261126-0429/` (`STATUS.md`, `fable-{A,R,C}.md`)

**Gate evidence at the tag (read for what was run; a green gate proves nothing by itself):**
- the tag's closing gate summary under `T/smartcontracts/evm/runs/` (every forge directory at the default set, the set-sensitive tests at the other three sets)
- `T/smartcontracts/evm/runs/2026-11-15-3zh-core-g2.txt`, `2026-11-15-burner-wrap-caps.txt`, `2026-11-15-pqz-three-keys-round/summary.txt`, `2026-11-13-fix3-chainuid/summary.txt`, `2026-11-14-msig-members/mutants.txt`, `2026-11-15-3zh-mldsa.txt`
- `T/smartcontracts/evm/runs/2026-11-24-router-g1-summary.txt` (G1 and the factory)
- the review-fix round: `T/smartcontracts/evm/runs/2026-11-24-review-fix-contract-summary.txt` (with
  `2026-11-24-review-fix-contract-mutants.py`), `2026-11-26-review-fix4-contract-summary.txt`, and the round's closing
  matrix (`2026-11-26-round-matrix.sh` and its summary)
- `T/smartcontracts/evm/size-baseline.json` with `T/scripts/size_gate.py` (the size ratchet, ceiling 64 KiB)

**Dimension table** (ARCH-POS-0022, `T/docs/review.md` §1; added 2026-11-24). Apply every dimension within this unit's
scope; each row says what to hunt here. A row marked `N/A` gives its reason and stays. Every finding names its dimension
number (section 9).

| # | Dimension | What to hunt in this unit |
|---|---|---|
| 1 | Conformance | CTR-MTX-0018, -0025, -0026, -0028 to -0030, the merge rulings Q1-Q7 and MD-1 to MD-11, CTR-TOK-0001, -0005, -0029, -0031, CTR-GOV-0028, -0030, NET-ALL-0022, -0085, NET-EVM-0011 one by one in `src/metatx/`, `src/common/{MetaTxLib,FeePolicy,SaltedEIP712,SSTORE2,ERC7739Lib}.sol` and `src/factory/`; `docs/contracts/metatx.md`, `token-wrappers.md`, `asset-suite.md` BUILT rows with tests; CTR-GOV-0033's factory Changes (G-1, G-3; invariant 10). |
| 2 | Cryptography | EIP-712 domain separation per contract (`SaltedEIP712`: name, version, chainId, verifyingContract, salt = `chainUid`); typehash strings and nested struct encoding (`CancelOrder(TradeOrder)`, `ReceiverFee(MetaTransfer)`, `RelayFee`, `WrapOrder`); `MetaTxLib.canon` zeroing the unbound `relayer` / `feeRecipient`; ERC-7739 nested typed data and the raw-hash ERC-1271 refusal (`ERC7739Lib.sol`); the CREATE3 / clone salt and the appended chain data (`ChainEnvCode`) as a binding to the chain. |
| 3 | Security | One intent runs once (typed entries vs the generic execute, two entries, two modules); nonce lanes and `cancelNonce`; a relayer altering a fee or recipient; front-running `initialize` on a clone; role checks on cap changes with `grantDelay` and `chainUid`; CTR-TOK-0001 (no EOA allowance). |
| 4 | Rules that do not bend | Every `mtx*` relayable with fee 0 (`FeePolicy`); explicit parameters on every typed entry; no EIP-7702 path in the meta-tx signer checks; nothing upgradable (the factory catalogue only adds releases); one address per release on every chain (CTR-TOK-0029); no chain assumption in `FeePolicy` or the relay-fee router. |
| 5 | Secrets and privacy | Pay records (`payNo`, `PayMeta.save`): business identifiers in clear (ARCH-POS-0017); what a public observer learns from `RelayFeeRouter` events. |
| 6 | Robustness and denial of service | Batch sizes, module loops, the relay-fee router's executor call (`RelayTargetNoCode`), griefing of a nonce lane, wrap / unwrap limit windows that one user can exhaust for others (CTR-TOK-0031, R10 accepted), the largest typed op within 2^24 and EIP-8037. |
| 7 | Failure handling | Named errors; no partial state after a failed module call; reentrancy across modules and through the relay executor; return-data bubbling; a failed fee transfer after the operation ran. |
| 8 | Consistency across languages and layers | Every typehash and digest equal to `T/smartcontracts/vectors/typed/typed_ops.json`, `test/vectors/erc7739_kat.json`, `metatx_kat.json`, and to what clientkeys `evm.js` / `metaop.js`, `ua-rs` `wallet/eip712.rs` and the SDK `op/` build; `mtxSelectors()` equal the node's `typed.rs` / `guard.rs` rows and `selector_audit.json` in both directions. |
| 9 | Contract specifics | The module split (A, P, T, W, R, Z, Q, S): DELEGATECALL storage, `msg.sender`, selector routing complete and unique; layout pins `test/v2/layout/NormalToken.json`, `WrappedToken.json`, `namespaces.json`; typehash pins; the size gate (`WrappedPqzToken` in `_above64KiB`); gas pins with old -> new figures; the factory catalogue and EIP-1167 clones; the `OpenFactoryLib` link (invariant 10). |
| 10 | Performance and cost | Meta-tx overhead against `test/vectors/metatx-overhead-presplit.json` and the docs' figures; who pays the relay fee and the state gas of SSTORE2 records. |
| 11 | Interfaces and misuse | Typed entries hard to misuse: one entry per operation, no generic `bytes` path that a client could sign by mistake; error codes stable across modules. |
| 12 | Tests | Every refusal with a positive twin; the typehash pins can fail; vectors read by the forge tests and by every client; mutants of `MetaTxLib.canon` (a non-zero unbound value). |
| 13 | Operations and the supply chain | N/A for config (no off-chain code); `smartcontracts/evm/lib/` pins (`scripts/evm_libs.sh check`) where the factory or `SSTORE2` relies on an imported library; SPDX headers. |

## 9. Report format (Markdown, English)

```
# evm-metatx-factory: <tool> <model> <effort> at <SHA>
Summary: counts P0 / P1 / P2 / P3 / info; one line per P0 and P1.

## Findings
### MTX-1 [P1] <short title>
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
refusal that blocks a legitimate user, a missing check with a defence elsewhere; **P3** low impact; **info** a note with a security
angle. No padding: no style findings, no generic advice. A claim that something is sound is a result too: say what you checked.
Say "no findings" explicitly if there are none.

Every finding names its dimension number (ARCH-POS-0022, `T/docs/review.md` §3); a finding that touches several names
the main one first. Under "Not covered", name each row of the dimension table you did not reach.
