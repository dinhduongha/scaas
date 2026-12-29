# Spec: a declared path per PQ verify kind, and Zether refused without EIP-2537

2026-12-21. **Status: BUILT on branch `pq-kind-path` (plan Tasks 1 to 19; the round's review and CI matrix are Task 21); UNAUDITED** ([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)).
Docs only; plan: [2026-12-21-pq-kind-path](../plans/2026-12-21-pq-kind-path.md). One review round (Fable, areas A and
B) and its re-review (Fable, R1) are fixed in this text; the second re-review (Fable, R2) left six P3 rows, fixed here
with no further round. The owner accepted the four applied defaults the same day (§10, now closed). It carries out three
owner rulings of 2026-12-21:

- **Ruling 1**, [ARCH-POS-0044](../../decisions/ARCH-POS-0044.md)'s Change of 2026-12-21: a chain profile may declare
  the verification path of each of the five PQ verify kinds, and a declared `precompile` fails closed per kind.
- **Ruling 2**, [ARCH-POS-0046](../../decisions/ARCH-POS-0046.md): an EVM chain without EIP-2537 refuses classical
  Zether; no software BLS12-381 verify is built for it.
- **Ruling 3**, [NET-EVM-0006](../../decisions/NET-EVM-0006.md)'s Change of 2026-12-21: every EVM deploy target runs
  Amsterdam, and the deploy checks on the live chain that EIP-2537 and EIP-8037 are active; without either it is
  refused. Ruling 2 is the Zether-specific name of its EIP-2537 half.

**Where the rules are.** This spec defines no rule text of its own. Each rule is in the component doc that owns its
layer, and the sections below link it, then state the properties the build must have and the tests that show them
(rule ids `KP-n`). A plan built from this spec writes the code; it takes no signature from here.

| Rule | Normative text |
|---|---|
| The declared path decides, fail closed per kind | [accounts.md, the Change of 2026-12-21](../../contracts/accounts.md#pq-kind-path) |
| The profile's field `pqPaths`, its validation, today's values | [evm.md, NET-EVM-0015](../../networks/evm.md#pq-paths) |
| Zether refused without EIP-2537, the named refusal | [zether.md, CTR-ZTH-0052's Change](../../contracts/zether.md#zether-no-eip2537) |
| The live fork gate: EIP-2537 and EIP-8037 checked on the chain | [evm.md, NET-EVM-0006's Change](../../networks/evm.md#fork-live-gate) |

**Layers** ([ARCH-POS-0022](../../review.md#ARCH-POS-0022)).

| Layer | Section, or the reason there is none |
|---|---|
| Core math (`pqz-core`, `zether-prover`) | N/A: no proof, transcript or parameter changes |
| Verification: precompile (`pqz-core/nethermind`) | N/A: the plugin is unchanged; §3 is about a precompile another chain serves |
| Contract: EVM | §3 (no `src/` edit: KP-9), §7 (the built refusals) |
| Contract: Soroban, Solana, NEAR, Algorand, Move, TON, Cosmos | N/A: each verifies the PQ kinds in the contract or by its own host function, and has no path to declare; `pqPaths`, EIP-2537 and EIP-8037 are EVM terms, and a family's Zether on its own BLS12-381 host functions (Soroban CAP-59) is that family's round, untouched here |
| `ua-rs` and the other signers | N/A: both paths verify the same signed bytes; no signer reads a path |
| SDK | §5 |
| App cores | N/A: they quote and send through the SDK |
| Node | §4 (PLANNED, nothing to build) |
| Verifier service | §6 |
| CLI and bindings | N/A: §5 changes a read inside the SDK and adds no field, record or error to a binding or to the CLI's config |
| Vectors and `clientkeys` | §3 (the edge rows, a new generated file); §1 (the readers of the table, `clientkeys` among them) |
| Operations: deploy, catalogue, gas rows | §1, §2, §7, §8 (deploy); §5 KP-14 (gas rows); the catalogue is unchanged |

**Facts this spec starts from** (read in the tree at `b4a7b17ca`).

- "The chain profile" of the five PQ verify kinds is the chain's row in `smartcontracts/evm/chain-uids.json`
  (`DeployBase._chainProfile`, found by chain id and `chain_uid`). The files
  `smartcontracts/evm/src/chains/<key>/chain-profile.json` hold the fork, the caps, `eip2537` and `disabledKinds`; no
  deploy code reads a PQ path from them. The declaration of ruling 1 therefore goes into the row, beside
  `ownPrecompiles`, where the deploy already reads and where the run-time test profile is already confined.
- As built ([ARCH-POS-0044](../../decisions/ARCH-POS-0044.md) item 7), a kind has a candidate only when the row sets
  `keepsOwnPrecompiles` and lists the kind at its own `0x…5caa` address; a kind without a candidate gets its software
  path with no probe and no refusal; the two flags are per family. So a chain that serves one ML-DSA precompile at an
  address of its own cannot be listed at all today, and every kind there runs in software.
- The deploy JSON already records `<kind>_path` as `precompile <address>`, `cache` or `solidity`.
- The SDK reads a kind's path from the deployed registry (`verifierOf(kind)`, then the verifier's `PRECOMPILE()`),
  not from a profile. The node reads `chain-uids.json` for the chain's identity only.
- The rule has more readers than `DeployBase` and the chain step (`script/pq_verifiers.py`). The standalone PQZ e2e
  builds its own generation-1 registry by `ml_path` (`script/pqz/e2e.py`), from the candidate and the flag. The
  `mldsaalt` group (`script/onchain/MldsaAlt.s.sol`, `mldsaalt.sh`, `mldsaalt.py`, `mldsa_on.py`) deploys the opposite
  flag value and reads the deploy JSON's `mldsa_precompile` and `fndsa_precompile`, taking a missing field as `on`.
- `DEPLOY_ZETHER` is refused today where `DeployBase`'s own probe (`UAPrecompileProbe`, an `eth_call` with no `to`)
  does not pass EIP-2537, by an unnamed message. The probe runs in forge, after the chain step may have sent its
  wrappers. The same probe result decides the registry's EIP-2537 kinds, `zether-bls12381` among them, and
  `_checkGen1Kinds` requires them under that result alone. The profile's `eip2537` is read by tests only.
- The fork gate of a whole set (`script/forkcheck.py set-gate`, `FORKCHECK_SET_FORK`) reads the declared `evmFork`
  only, and passes `scaas-testnet` and `local-…-testnet` without a profile file. Nothing checks an EIP on the live
  chain before the chain step sends. `forkcheck.py` has no case for EIP-2537 or EIP-8037: its check (5) reads one
  contract's release data, and `test/forkcheck/cases.json` holds opcode cases for the exec check.
- `deploy.sh evm` is not the only sender. Creations are also sent by the chain step run alone, by the scripts of
  `script/pqz/` and `script/onchain/`, by `deploy_pqchatstore.py`, by `deploy.sh hedera` (`script/hedera/DeployHedera.s.sol`, with no
  `set-gate`), and by the test harnesses that broadcast `script/Deploy.s.sol` or `DeployHedera.s.sol` on an anvil of
  their own (KP-23 lists them). `deploy_pqchatstore.py local` starts its anvil at
  `cancun`; every other harness starts it at `amsterdam`.
- A chain without the Amsterdam fork is not supported, and [NET-EVM-0018](../../decisions/NET-EVM-0018.md)'s
  single-contract path is superseded ([ARCH-POS-0033](../../decisions/ARCH-POS-0033.md), owner 2026-11-30); its five
  checks' code stays as a backup that no deploy relies on.
- `eth_estimateGas` of a creation holds the EIP-8037 code deposit on anvil 1.9.0 at `amsterdam`: 1,530.29 gas per
  runtime byte, against 200.10 at `osaka`, the same with and without `--enable-tx-gas-limit` and at a 30 M and a
  200 M block (`smartcontracts/evm/runs/2026-12-21-eip8037-estimate-probe.txt`). Not measured on Nethermind yet.

## 1. The chain profile: schema and validation (KP-1, KP-2)

**Status: BUILT on branch `pq-kind-path`: the check `f91727968` (`script/test_deploybook.py`), the other readers of the table `87ad291f4`; UNAUDITED (review D-2).** Normative: [evm.md](../../networks/evm.md#pq-paths).

Required properties.

- **KP-1. One declaration per kind, complete or absent.** A row either has no `pqPaths`, and then nothing of this
  spec applies to it, or declares all five kinds. A row never mixes `pqPaths` with `keepsOwnPrecompiles` or
  `ownPrecompiles`, so no kind has two sources.
- **KP-2. A malformed declaration stops every reader, of the table and of a run-time profile.** One check refuses
  by name each of: a field that is not an object; a kind missing or an unknown key; a path that is not one of the
  kind's two; a `precompile` without a non-zero 20-byte address or without its `source`; a software path that carries
  an address; two kinds at one address; `pqPaths` beside `keepsOwnPrecompiles` or `ownPrecompiles`. A declared
  address that equals a Draft EIP's number is no refusal (owner 2026-12-21, §10 item 3): KP-21 and KP-22 hold for it
  as for any other address. The table check
  (`deploybook.py`, which the deploy runs before anything is sent) applies it to every row. A run-time test profile
  never passes through the table (the sender and `DeployBase` read `PQ_TEST_PROFILE_JSON` themselves), so the sender
  applies the same function to the profile it uses, and `DeployBase` refuses the same cases on the profile it reads,
  table row or run-time profile.

Tests. One case per refusal of KP-2, each from a valid row with one change, plus the valid row as the positive
control, once per reader (the table check, the sender on a run-time profile, `DeployBase` on a run-time profile); the
row of every chain in today's table still passes; a mutant per refusal (the check removed) turns its case red. A test
compares the path names and the kind list of the Python check with `DeployBase`'s. Each other reader of the table
runs its own test over a fixture table that holds a declaring row, never the committed table:
`clients/clientkeys/test/evm.test.js`, the `evm_chain_profiles` tests of `scaas-rpc` and `scaas-sdk`,
`smartcontracts/vectors/chainuid/gen_chain_uid.py` and `migrate_table.py`,
`pqz-core/nethermind/chain/patch-chainspec.py`, and the node (KP-11).

## 2. The deploy: `DeployBase`, the chain step, the deploy JSON (KP-3 to KP-8, KP-20)

**Status: BUILT on branch `pq-kind-path`: the chain step `81975228d` (`script/test_pq_verifiers.py`), `DeployBase` `c0d2877e8` (`test/ua/UADeploy.t.sol`); UNAUDITED (review D-2).** Normative: [accounts.md](../../contracts/accounts.md#pq-kind-path); runbook:
[evm.md](../../networks/evm.md#registry-line-deploy).

Required properties.

- **KP-3. The declaration decides, alone.** On a declaring row each kind's backend is the declared one, for every
  value of the environment the deploy accepts: neither flag, no activation and no answer of the chain moves a kind
  from its declared path to the other. The declaration states the path, not whether the kind is installed: that
  stays the built fit rule (`_pqKindFits`, `_cacheFits`), one rule for both kinds of row. A declared kind that does
  not fit the chain's budget is not installed, as today, and the deploy JSON records it (`<kind>_path`:
  `not installed`, with the cap and the budget) beside today's console line. A row declares all five kinds also where
  the chain's `disabledKinds` holds some: the entry is the path the kind takes where it fits (owner 2026-12-21,
  §10 item 5).
- **KP-4. Fail closed per kind.** A kind declared `precompile` whose wrapper creation reverts in simulation refuses
  the run `PQ_PROBE_FAILED <kind>`, with no transaction sent; `DeployBase` refuses `PQ_WRAPPER_MISSING <kind>` where a
  declared wrapper holds no code. In neither case is a registry installed, with or without that kind. A wrapper
  already at its address is checked too: the chain step `eth_call`s the kind's two probe rows at the declared address
  and refuses the same way, so a precompile removed after the wrapper's creation stops the deploy.
- **KP-5. Kinds are independent.** A row with one kind on `precompile` and its siblings on software deploys with one
  wrapper; the siblings' addresses are never called, by the chain step or by forge.
- **KP-6. The address is the declared one.** The wrapper's CREATE2 address is a function of the declared address, and
  no code path substitutes the kind's `0x…5caa` address or an EIP's. `DeployBase` and the chain step compute the same
  address from the same row.
- **KP-7. A flag is refused, not ignored.** On a declaring row a deploy whose environment sets `MLDSA_PRECOMPILE` or
  `FNDSA_PRECOMPILE` is refused `PQ_FLAG_WITH_PATHS` before anything is sent; a deploy-set label (`DEPLOY_SET`) is
  such a deploy, with or without a flag beside it.
- **KP-8. A row without `pqPaths` behaves as today**, bit for bit: the flags, `ownPrecompiles`, the activation, the
  deploy sets, the wrapper addresses. No pin, gas figure, bytecode or deploy address of such a chain moves.
- **KP-20. Every reader of the rule follows the declaration.** The rule is read in `DeployBase._pqVerifier`, in the
  chain step and in the standalone PQZ e2e's `ml_path`; on a declaring row all three give the declared path and the
  same wrapper address, and `ml_path` never installs the cache verifier for a kind declared `precompile`. The
  `mldsaalt` group, which deploys the opposite flag value, does not run on a declaring row: it is refused by KP-7's
  name.
- **The deploy JSON** tells, without another file, which rule decided (`pq_path_source`: `profile` or `flags`) and
  each kind's path; on `profile` every installed kind's `<kind>_path` equals the declaration, and `mldsa_precompile`
  and `fndsa_precompile` hold `profile`. A reader of those two fields takes `on` or `off` and refuses any other value
  or a missing field by name; none reads a missing field as `on`.

Tests. On a run-time test profile that declares `mldsa65` on `precompile` and the four others on software: the deploy
succeeds with exactly one wrapper (KP-5); the same with the precompile absent is `PQ_PROBE_FAILED mldsa65` and zero
sends (KP-4, over the counting RPC stub the sender's tests use); the same with the wrapper's code missing at forge
time is `PQ_WRAPPER_MISSING` and no registry transaction; each flag set, to `on` and to `off`, is refused, and so is
`DEPLOY_SET=mldsa-on` with neither flag set (KP-7); a declared address other than the kind's `0x…5caa` one gives a
wrapper bound to the declared one (KP-6, compared between Solidity and Python per kind); the creation the sender
sends is byte for byte the creation it simulated (KP-4, KP-6); a wrapper already present over a precompile that no
longer answers is `PQ_PROBE_FAILED` (KP-4); a kind declared `cache` on a chain whose budget it does not fit is not
installed and the JSON says `not installed` (KP-3); `ml_path` on the declaring profile gives the declared wrapper for
`mldsa65` and the cache for its siblings, as a row of its table test, and the `mldsaalt` group on that profile is
refused (KP-20); a deploy JSON whose two fields hold `profile`, or lack them, stops each of their readers (KP-20). Positive control for KP-8: the existing `UADeploy.t.sol` and `test_pq_verifiers.py`
cases run unchanged, and the SCaaS testnet row's wrapper addresses are compared before and after. Mutants: the flag
read restored on a declaring row; the software path taken after a failed probe; the kind's own address in place of
the declared one; the refusal of KP-7 removed; the flag read restored in `ml_path`; the sent creation rebuilt from
the kind's own address; a missing field read as `on`. `src/` is not edited: runtime and init bytecode of every contract stay
byte-identical, and the size gate does not move.

## 3. The registry's verifiers and their probes (KP-9, KP-10, KP-21, KP-22)

**Status: BUILT on branch `pq-kind-path`, `0249df34d`; no contract change; UNAUDITED (review D-2).** Normative: [accounts.md](../../contracts/accounts.md#pq-kind-path) and the
built rule above it.

- **KP-9. The wrapper is unchanged.** `MldsaVerifier` and `FndsaVerifier` already take the candidate as a constructor
  argument, probe it under the cap-derived gas and revert on a failed probe; no storage, entry, typehash, layout pin or
  bytecode moves.
- **KP-10. The precompile has the verifier's interface or the kind stays in software.** A declared address must answer
  `pk ‖ sig ‖ message` with one 32-byte word, 1 or 0, within the probe gas. A precompile with another interface fails
  the probe, so the row declares the software path until an adapter verifier exists. An adapter is a new contract and
  its own spec: **PLANNED, no round named**, because no listed chain serves such a precompile today.

- **KP-21. A declared address holds no code.** A precompile is served by the client, so the account at its address
  has no code. A deployed contract can answer both probe rows and still accept one more input, or be changed later:
  every UA of that kind on the immutable registry would be forgeable. Before it simulates, the chain step reads the
  code at each declared `precompile` address, at the pinned block and under the node-list rule of its other reads
  ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)), and refuses `PQ_PRECOMPILE_HAS_CODE <kind>` where any is
  there, with nothing sent. `DeployBase` requires the same before any registry transaction. What then passes is an
  address with no code that answers both rows with a 32-byte word, which only an address the client serves does. A
  chain whose precompile account carries code (a stub) cannot be declared `precompile`: **PLANNED, no round named**,
  because no listed chain has one; it declares the software path. The wrappers are not edited (KP-9).

  **Where each case runs.** Forge stands in for a precompile by `vm.etch`, and an etched stand-in is code, so no
  forge fixture both answers and holds no code. The cases of §2 and §3 that need a declared `precompile` are
  therefore placed as follows.
  - **The chain step** (KP-4, KP-5, KP-6, KP-21, KP-22), over the counting RPC stub the sender's tests use: the stub
    answers the code read and the calls of an address apart, so it gives an address with code that answers
    (`PQ_PRECOMPILE_HAS_CODE`), one without code that answers (the positive control, a wrapper sent), and one
    without code that answers wrongly.
  - **`DeployBase`**, in forge: the code read at a declared address is one overridable read, as `_runtimeProfile`
    and `_precompiles` are. The harness of the cases that must deploy (KP-5, KP-6) answers it "no code" for its
    etched stand-in; the refused case runs the production body over the same stand-in; a test shows that the
    production body gives the account's real code (an etched address, an empty one). The mutant removes the
    requirement in the production body, never in a harness.
  - **One real positive**, on the local Nethermind copy (`pqz-core/nethermind/chain/copy.sh`), under a run-time
    profile that declares one kind `precompile` at that kind's own `0x…5caa` address, which the client serves: the
    whole deploy with neither half replaced, the wrapper installed and one verify through it. A task of the plan,
    run by hand as the other copy runs are and recorded in `smartcontracts/evm/runs/`.
- **KP-22. The edge rows are run at the declared address, by the deploy.** Two probe rows do not show a lax
  precompile. `smartcontracts/vectors/ua/pq_precompile_edge.json` (**BUILT**, `b2a1e0b78`; generated, then checked) holds per
  kind rows in the precompile's own layout, `pk ‖ sig ‖ 32-byte message` at the kind's lengths, which is all the
  wrapper ever sends (`PqUA`'s fixed split). Each row carries its expected reading. A `1` row expects one 32-byte
  word 1. A `0` row expects anything `PqUA.callBool` reads as false: the word 0, a revert, an empty answer or another
  length, because a sound precompile may revert on a malformed encoding. No row has another length of any part: the
  registry cannot send one. There is one group per class in which a lax verifier forges or locks out, each with its
  valid twin. How a row of each class is built:
  - **ML-DSA, the `‖z‖∞` bound** (`mldsa44`, `mldsa65`, `mldsa87`). A real key pair of the generator, and a signing
    loop that differs from the standard one in the `z` rejection alone: it keeps the first attempt whose `‖z‖∞` is
    the wanted value and which passes every other rejection check. Such a row satisfies the verify equation and
    breaks only that bound. Five rows per kind from a fixed seed: `γ1 − β − 1` (the valid twin, the largest value
    accepted), and `γ1 − β` and a value above it (refused) once per side, a coefficient equal to `+‖z‖∞` and one equal
    to `−‖z‖∞` (`z-bound-pos`, `z-bound-neg`, `z-over-pos`, `z-over-neg`: the encoding's range is asymmetric,
    `−γ1 + 1` to `γ1`, so a verifier that bounds one side only or is off by one on the other passes a row of one side;
    review F-2 of 2026-12-22). The loop is the generator's own and is in no client.
    The exact values are rare per attempt (an estimate, not measured: thousands of attempts a row); a row the
    generator cannot produce goes to the owner with its attempt count and is never dropped silently.
  - **ML-DSA, the hint encoding.** Byte changes of a valid signature under the real key, as
    `test/ua/MlDsa.t.sol` `test_malformed_hints` makes them, for all three kinds: non-zero padding; a repeated index
    with the count raised by one; two indices of one polynomial swapped, so that they are out of order (the
    generator takes a signature that has a polynomial with two hints). Each keeps the hint masks, so the row
    verifies exactly where the check is missing. The valid twin is the signature unchanged. A count byte above ω
    is not a row: a verifier without the count check reads the count bytes as indices, the masks change and it
    refuses too, so the row would show nothing, and no row on a real key can show that check missing. The same
    check's other half, a decreasing count, is not covered by that argument: on a signature whose last non-empty
    polynomial holds one hint, at index 0, lowering the trailing counts keeps every mask, so a verifier without it
    accepts a second encoding; such a signature is too rare to generate, so no row is asked for (review F-4 of
    2026-12-22). The file's note names both as left out for those reasons; `test_malformed_mldsa` and `test_malformed_hintCount` keep it
    as a test of the software path.
  - **ML-DSA, the degenerate-key tests are not rows.** `test_malformed_zBound` and `test_malformed_hintCount` run
    `verifyExpanded` over an expanded key with `Â = 0`, which no public key gives, so nothing of them can be sent to
    a precompile. They stay as tests of the software path, beside the rows above.
  - **ML-DSA, the EIP-8355 cases and the rejected ACVP rows.** Only a case whose formatted message is the pure form
    of a 32-byte message (`0x0000 ‖ 32 bytes`) is a row. Every other case is left out, and the file's note counts
    the cases left out per source; a source with no such case is named there as absent.
  - **Falcon** (`fndsa512`, `fndsa1024`). The classes are those of the `wire` rows of
    `smartcontracts/vectors/fndsa/verify.json`, which are already `pk ‖ sig ‖ message`: the norm bound (`norm-eq`,
    accepted at the bound, and `norm-over`); the norm kept in 32 bits, which the reference code saturates against
    (`norm-wrap-i32` at 2^31, read negative by a signed accumulator, and `norm-wrap-u32` at 2^32 + ⌊β²⌋, read as the
    bound by an unsigned one; both on synthetic keys, both refused; review V-5 of 2026-12-22); a non-canonical compressed signature (`minus-zero`, `dec-minus-zero`,
    `dec-2047`, `dec-2048`, `unused-bit`, `padding`, `sig-header-unpadded`); a public-key coefficient at or above `q`
    (`pk-coeff-q`, `h_i + q`; `pk-coeff-q-exact`, a coefficient 0 written as exactly `q`, on a key of its own whose
    signature `m32q-valid` is its twin; review F-2 of 2026-12-22); a wrong header byte (`pk-header-other`, `pk-header-high`, `sig-header-other`); a changed salt or
    message. A class that file holds at a 32-byte message is taken as it is; one it holds at another message length
    is generated again at 32 bytes by the same generator (`pqz-core/ffi/src/bin/fndsa-vectors.rs`), with its valid
    twin. No changed signer is needed. Its `frame-*` rows (other lengths) and its message-length rows are not edge
    rows.

  A forge test runs every row of the file against `MlDsa.sol` and `FnDsa.sol` through the wrappers' software path,
  so the expected readings are the software path's. For each kind declared `precompile` the chain step `eth_call`s
  every row of the kind at the declared address, at the pinned block and under the kind's probe gas, before any
  send, and refuses `PQ_EDGE_FAILED <kind>`, naming the row, on any answer but the expected reading. Zero sends. A
  profile entry's `source` only points to where the chain specifies its precompile; it is no evidence and nothing
  reads it. A finite list of rows does not prove two acceptance sets equal:
  [ARCH-POS-0044](../../decisions/ARCH-POS-0044.md)'s "Cost if wrong" stands.
- **The caps stay per kind.** A declared precompile runs under the kind's precompile cap (`_pqPrecompileCap`) and is
  probed under `PqUA.probeGas` of it. A chain that prices its precompile above that fails the probe and declares the
  software path; a cap per chain is not part of `pqPaths` (out of scope, no listed chain needs one).

Tests. The existing probe tests (length, failed probe, cap property) on a non-`5caa` address; a stand-in that answers
with another length or a two-call form makes the creation revert; a stand-in that burns more than the probe gas makes
it revert. KP-21: a contract at the declared address that answers both probe rows correctly is refused
`PQ_PRECOMPILE_HAS_CODE`, with zero sends over the counting RPC stub and with no registry transaction in forge; the
same address without code, answering, deploys (positive control); mutants: the code read removed in the chain step,
and in `DeployBase`. KP-22: the two software verifiers give every row's expected reading (positive control); every row has
exactly the kind's `pk`, `sig` and 32-byte message lengths; a stand-in precompile that is right on both probe rows
and answers the word 1 on one `0` row of a class is refused `PQ_EDGE_FAILED` naming that row, one case per class and
kind family, zero sends, and so is one that does not answer the word 1 on a `1` row; a stand-in that reverts on a `0`
row passes; mutants: the edge call skipped; a class dropped by the generator (its `--check` and the class-list test
turn red); the changed signing loop restored to the standard one (the `z` rows above the bound cannot be made, the
generator fails).

## 4. The node (KP-11)

**Status: PLANNED, nothing to build.** Reason: the node chooses no path. It reads `chain-uids.json` for the chain's
identity (`scaas-node/src/config.rs`) and relays what the deployed registry verifies; the path is fixed in the
verifier the registry holds.

- **KP-11. The node reads no `pqPaths`.** A field it does not read must not stop it: the table with a declaring row
  still loads. Test: the node's table test over a table that holds a declaring row.

The operator's part is unchanged: a lane's gas cap covers the kind's cap on that chain's path
([ops.md](../../node/ops.md)).

## 5. The SDK and its gas rows per chain (KP-12 to KP-14)

**Status: BUILT for KP-12 and KP-13 on branch `pq-kind-path`, `b97546413` (UNAUDITED; review D-2); PLANNED for KP-14 (data, after a declaring chain's
deploy).** Normative: [scaas-sdk.md](../../clients/scaas-sdk.md#pq-kind-path).

- **KP-12. The SDK never takes a path from a profile.** It reads each kind's path from the deployed registry, as
  built. Nothing in a profile it loads changes a quote's path.
- **KP-13. The path is per kind, for all five kinds.** On a chain where one ML-DSA kind is on the precompile and
  another on the cache, a signer of the first is quoted from its `precompile` row and a signer of the second from its
  `cache` row, also when one operation has both. A Falcon kind is read the same way (`FndsaVerifier` has
  `PRECOMPILE()`), and a Falcon row carries its path: as built, `verify_row` filters by path only for a kind with
  cache parts, so a `fndsa512` row measured on a precompile would also answer a registry whose Falcon verifier is the
  Solidity one, an under-quote. As built, one answer covers every ML-DSA kind of an operation and is "cached" when any of
  them names no precompile: correct for the cached kind, and for the other it finds no `cache` row and falls back to
  the whole estimate (the safe side, no figure). Since the P-256 rows are in the table (2026-12-29), `solidity` is
  no Falcon path only: a P-256 kind (`0x0100`, `0x0101`) whose verifier found no P256VERIFY at its deployment is read
  the same way, its registry writes having a second row on that path (`op/gas.rs` `twin_path`).
- **KP-14. A chain's gas rows are measured on its declared paths.** The rows of a declaring chain carry, per signer
  kind, the path the chain declares; the reference table's ML-DSA rows, which assume the precompile, answer only for a
  kind whose verifier names one.

Tests. KP-12: two chain profiles that differ only in a field shaped like `pqPaths` give the same quote. KP-13: a
registry stand-in with `mldsa65` on a precompile-backed verifier and `mldsa44` on the cache: each kind's quote takes
its own row; an operation with both takes both; a failed read of one kind's verifier is the cached side for that kind
only; a stand-in with `fndsa512` on a precompile and `fndsa1024` on Solidity: each takes the row of its own path, and
a failed read is the Solidity side. Mutants: the single answer for all kinds restored; the path filter dropped for a
Falcon kind.

## 6. The verifier service (KP-15)

**Status: BUILT (a check of built behaviour) on branch `pq-kind-path`, `754ca7e47` (`tests/usable.rs`'s `the_cache_follows_the_key_s_own_kind`): the check found no bug, so no fix; UNAUDITED (review D-2).** Normative:
[ops.md](../../node/ops.md#pq-kind-path).

- **KP-15. The verdict key follows its own kind's path.** The service's key (`mldsa65` by default, or `mldsa44`)
  needs its expanded key cached exactly where the registry's verifier of that kind names no precompile, whatever the
  other ML-DSA kinds' paths are.
  On a chain that declares `mldsa65` on `cache` it starts only with the key cached, and its verdict is accepted under
  the cached cap (5,950,000); on a chain that declares `mldsa65` on `precompile` it needs no cache.

Tests. The service's start check on two registry stand-ins (`mldsa65` cached with `mldsa44` on a precompile, and the
reverse): it asks for the cache in the first only; one case with an `mldsa44` key on the reverse stand-in asks for it.

## 7. The live fork gate, and Zether without EIP-2537 (KP-16 to KP-19, KP-23 to KP-25)

**Status: BUILT on branch `pq-kind-path`: the live fork gate `f287db164`, its senders `bf679b7a3`, `12f609223`,
`b93320506` (the commits and tests in [evm.md](../../networks/evm.md#fork-live-gate)); the contracts' own Zether refusals
and the registry's kind predicate as before (`test/zether/ZetherNoEip2537.t.sol`, `DeployBase`); the name
`ZETHER_NO_EIP2537` `1a14b4d1c`; UNAUDITED (review D-2).**
Normative: [evm.md, NET-EVM-0006's Change](../../networks/evm.md#fork-live-gate),
[ARCH-POS-0046](../../decisions/ARCH-POS-0046.md) and [zether.md](../../contracts/zether.md#zether-no-eip2537).

**The live fork gate (ruling 3).** A declared fork is not enough: a chain can declare Amsterdam and lack one of its
EIPs (the SCaaS testnet runs Amsterdam without EIP-7954, on purpose).

- **KP-23. EIP-2537 and EIP-8037 are checked on the live chain before anything is sent, by every sender.** The
  gate is one implementation. It runs after `set-gate` where the entry has one and before any transaction of the
  run, at one pinned block, under the node-list rule of the chain step's reads
  ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)). Both checks always run, and a refusal names each one that
  failed.
  - **EIP-2537.** The BLS12-381 rows of `script/UAPrecompileProbe.sol`, asked by an `eth_call` with no `to`, as
    `DeployBase._precompiles` asks them (MSM at `0x0c` and `0x0e` with a point outside the subgroup refused, a
    pairing, the map). Not passed: `FORK_NO_EIP2537`.
  - **EIP-8037.** Two `eth_estimateGas` calls of one fixture creation at two runtime sizes, `R1` = 1,000 and `R2` =
    4,000 bytes. The fixture is an init code that returns `R` zero bytes; its length and its count of non-zero bytes
    are the same for both sizes, so the two calls have one calldata cost. Each call
    names `from` (the run's sender) and `data` (the init code) and nothing else: no `to`, no `gas`, no `value` and
    no fee field. The check is the slope `(E2 − E1) / (R2 − R1)` against the window 1,400 to 1,700 gas per byte,
    both ends inclusive, compared in integers with no division: it passes when
    `1,400 × 3,000 ≤ E2 − E1 ≤ 1,700 × 3,000`, that is 4,200,000 to 5,100,000, and is `FORK_NO_EIP8037` otherwise,
    on either side (the window accepted by the owner 2026-12-21; only the owner widens it). With EIP-8037 the code deposit is state gas at `STATE_GAS_PER_BYTE` (1,530, the constant
    `DeployBase` gates with) and the estimate holds it (`pq_verifiers.gate` already reads the estimate as regular
    plus state); before it the deposit is 200 per byte. Measured on anvil 1.9.0: 1,530.29 at `amsterdam`, 200.10 at
    `osaka` (`smartcontracts/evm/runs/2026-12-21-eip8037-estimate-probe.txt`).
    - *Why a slope.* What a chain adds to every estimate cancels in the difference: the intrinsic and creation
      cost, a charge on the calldata (an L2's data fee), a fixed pad. A chain without EIP-8037 whose estimates are
      high for such a reason stays at its own per-byte figure and is refused. The window's width covers a client
      whose estimate is a search result: a tolerance of 1.5 % on each estimate moves the slope by under 41. A chain
      whose per-byte figure is outside the window is refused; one inside it that is not 1,530 passes this gate and
      is left to the release gas gate, which measures.
    - *The sizes.* At 1,530 per byte the two creations total 1.74 M and 6.33 M gas (measured), far below 2^24. So
      EIP-7825 plays no part, on a client that caps regular gas and on one that caps the whole transaction, and no
      state-gas reservoir rule is reached. The slope, not either total, is compared.
    - *The block.* Both estimates name the pinned block by its number. A node that refuses the block parameter
      falls under KP-25.
    - *Nethermind.* The plan's first task, before any code of the gate is written, runs
      `smartcontracts/evm/runs/2026-12-21-eip8037-estimate-probe.sh`'s probe on the local Nethermind copy and
      records it in `smartcontracts/evm/runs/`. A slope outside the window there stops the plan and goes to the
      owner with its numbers; the window is not widened without the owner.

    The built readers of state gas (`script/pqz/public_wraps_e2e.py`, by `trace_transaction`) need a mined
    transaction, so they cannot be the gate; they stay the record after a deploy.
  - **The senders.** The gate binds every entry that sends a transaction creating a contract of this repository on
    an EVM chain:
    - `deploy.sh evm`, a first deploy and a later generation (`UA_GEN_BOOK`, which has no chain step), and through
      it `script/onchain/matrix.sh`, `mldsa_on_local.sh`, `mldsa_on_copy.sh`, `scripts/e2e-zether.sh` and
      `scripts/e2e-public-wraps.sh` and `docker/e2e.py`;
    - `deploy.sh hedera` (`script/hedera/DeployHedera.s.sol`), which has no `set-gate` today: with the gate it is
      refused `FORK_NO_EIP2537` on every Hedera network, since HSCS has no EIP-2537 and Hedera is no deploy target
      ([NET-EVM-0006](../../decisions/NET-EVM-0006.md)'s Change of 2026-12-05); the BUILT text of
      [hedera.md](../../networks/hedera.md) changes with the build;
    - the chain step run alone (`script/pq_verifiers.py`, as `script/onchain/mldsaalt.sh` runs it);
    - the senders of `script/pqz/` (`e2e.py`, `public_wraps_e2e.py`) and `pqz-core/nethermind/chain/e2e.py`, which
      sends its own creations;
    - the groups of `script/onchain/` that broadcast (`run.sh`, `zether.sh`, `zetherpool.sh`, `pqzkeys.sh`,
      `wraplimits.sh`, `rescue.sh`, `pq.py`, `sched.py`, `mldsa_on_pqz.py`) and any forge run under
      `script/release.sh` that broadcasts;
    - `script/deploy_pqchatstore.py` (`deploy`, `probe`, `local`);
    - the harnesses that broadcast on an anvil of their own: `script/Deploy.s.sol` by `scaas-node/tests/e2e.rs`
      and `e2e_ua_portable_soroban.rs`, `script/hedera/DeployHedera.s.sol` by `scaas-node/tests/e2e_hedera.rs`,
      then `clients/scaas-sdk/tests/common/anvil.rs`, `clients/pqchat-core/tests/common/chain.rs`,
      `clients/pqvault-core/tests/e2e.rs`, `scaas-pqz-verifier/tests/anvil.rs`,
      `smartcontracts/soroban/scripts/e2e-ua-portable-local.sh`.

    An entry that sends several runs to one chain passes the gate once, before its first. The list was read at
    `c793a1fd1`. A test checks it both ways, as the selector lists are checked. Its unit is the send site, not the
    file: every place outside `legacy/` that broadcasts a forge script or sends a raw transaction to an EVM chain,
    so `deploy.sh` counts once per arm. Each site must be on exactly one of three lists, and the test fails on a
    site on none and on a listed site that is gone:
    - **gated**: the sites above, each shown to pass the gate before it sends;
    - **calls only**: a site that sends to contracts already deployed and creates none, with the reason on its
      entry: `clients/scaas-rpc/tests/anvil.rs` (transfers), `docker/e2e.py`'s own raw sends, and the node's and the
      clients' production senders (`scaas-node/src/submit.rs`, `scaas-rpc`) unless the scan finds a creation there;
    - **no deploy target**: a site whose chain takes no deploy, with the reason on its entry: the stub servers
      (`clients/scaas-sdk/tests/public_wraps.rs`, `clients/scaas-sdk/tests/common/fake_chain.rs`,
      `clients/scaas-rpc/tests/evm_fakes.rs`, `script/test_pq_verifiers.py`: no chain behind them); the harnesses
      under the run directories `runs/`, `smartcontracts/evm/runs/` and `clients/scaas-sdk/runs/`, each a path from
      the repository root, never a `runs` directory at any depth (review A-7 of 2026-12-22) (a run record's own
      throwaway chain, the `osaka` regimes of `runs/2026-12-21-eip8037-estimate-probe.sh` among them); `forkcheck.py`'s check (4) (the backup's own chain at
      an older fork, below; owner 2026-12-21).
  - **No sender runs before Amsterdam.** `deploy_pqchatstore.py local` starts its anvil at `amsterdam`, not
    `cancun`, and `deploy_pqchatstore.py` refuses a chain whose declared fork is not `amsterdam` as `set-gate` does,
    in place of sending after NET-EVM-0018's five checks. `forkcheck.py` keeps those checks as the backup
    [ARCH-POS-0033](../../decisions/ARCH-POS-0033.md) names; its check (4) runs cases on an anvil at an older fork,
    which is that backup's own throwaway chain: no deploy runs it and it sends no release. The BUILT text of
    [pqchat.md](../../contracts/pqchat.md) on the `cancun` gate changes with the build.
- **KP-24. One rule on every EVM chain, none exempt.** The two keys `set-gate` passes without a profile file
  (`scaas-testnet`, `local-…-testnet`) get both live checks like every other chain. `set-gate` stays first: a chain
  whose declared fork is not `amsterdam` is still refused `FORKCHECK_SET_FORK` without a call.
- **KP-25. Fail closed.** A check never counts as passed by default, unlike `DeployBase._precompiles`, where a
  failed probe call requires nothing. Each node's verdict comes from that node's own answers, and nodes are compared
  by verdict, never by an estimate's number: two honest clients give different estimates at one block. Under
  [ARCH-POS-0015](../../decisions/ARCH-POS-0015.md) the gate sits as follows.
  - **Failover (the default).** One node answers the whole gate. A gate call that this node refuses or fails, the
    block parameter included, refuses the run under the check's name, saying so. Here the gate departs from the
    chain step's other reads, which restart on the next node: a node that cannot answer the gate is not skipped.
  - **Agreement (`--rpc-agree`).** Every node gives its verdict per check; a node whose call is refused or fails
    gives none. A check passes only when a strict majority of the listed nodes give the verdict "passes"; anything
    else refuses the run under the check's name. It is the strict-majority rule applied to verdicts, not unanimity.

<a id="rpc-identity-window"></a>
**The chain's identity after the gate (owner 2026-12-22).** An RPC that reports another chain id or another block-0
hash during a run than it reported at the gate is an untrusted RPC. The defence is
[ARCH-POS-0015](../../decisions/ARCH-POS-0015.md): a list of nodes with the strict-majority option, or an RPC the
operator trusts. It is no further check in the tooling.

- **The gate identifies the chain once**: the pair (chain id, block 0) an entry passes, else the pair its first node
  names.
- **The tooling reads the pair again before a send where that is cheap**, and refuses `FORK_GATE_CHAIN` on another
  pair: the chain step (every node of the send list, then each node before each of its attempts), the shared sender
  `fork_live_gate.recipients` (`deploy_pqchatstore.py` sends through it), `script/pqz/e2e.py` before every attempt of
  a signed transaction, and `deploy.sh evm` on its RPC before each forge batch. The other senders of KP-23 pass the
  gate and read the pair no second time; nothing requires them to.
- **The window between a check and the HTTP write that follows it is not closed, and nothing here claims it is.** A
  check and a send are two requests. A backend that moves to another chain with the same chain id inside that window
  (another block 0, so a copy of a test chain) takes the signed transaction; this is accepted as the operator's
  trust in its RPC, not a defect, for every kind and every sender. A chain with another chain id is not reached:
  the chain id is in the signature (EIP-155).

`forkcheck.py` and `test/forkcheck/cases.json` hold no reusable case for either EIP (the facts above): both checks
are new code beside `set-gate`, the first reusing the probe contract.

Tests. Zero sends asserted on every refusal.

- **Over the counting RPC stub** the sender's tests use, where no fork's opcodes take part, so each case has one
  cause. Probe rows answered and a slope of 200: `FORK_NO_EIP8037` alone. A slope of 1,530 and the probe rows
  failing: `FORK_NO_EIP2537` alone. A slope of 200 with both estimates raised by one large constant:
  `FORK_NO_EIP8037` (a one-point bound would pass it). A slope above the window: `FORK_NO_EIP8037`. A slope of 1,530
  with both estimates raised by one constant: passes. The window's ends: `E2 − E1` of 4,200,000 and of 5,100,000 pass;
  4,199,999 and 5,100,001 are `FORK_NO_EIP8037`. A call that carries `gas`, `to`, `value` or a fee field, or lacks
  `from`, fails the stub's case. Failover (KP-25): a first node that errors on each call in turn, or refuses the
  block parameter, with a sound second node behind it: refused, and the second node is never asked. Agreement: two
  nodes whose estimates differ inside the window: passes; two nodes whose verdicts differ: refused; three nodes, two
  passing and one failing: passes (unanimity would refuse it); three nodes, one passing, one failing and one in
  error: refused.
- **On anvil, under a local key** (which `set-gate` takes as `amsterdam`, so this is also the declared Amsterdam
  chain that lacks an EIP). At `osaka`: `FORK_NO_EIP8037` is named. That `FORK_NO_EIP2537` is not named there is
  asserted only if the probe's creation passes `forkcheck.py`'s allow-list scan at `osaka`; if it does not, the
  probe halts on an opcode and not on a precompile, and the single-name case is the stub's. At a hardfork before
  Prague: both names. Positive control: anvil at `amsterdam`, with and without `--enable-tx-gas-limit`, passes both
  and the deploy goes on.
- **Per sender.** Each entry of KP-23's list refuses on the failing stub or on the `osaka` anvil with zero sends,
  and passes at `amsterdam`; the completeness test of the list; `deploy_pqchatstore.py local` at `amsterdam`.
- **Mutants.** Each check removed; the exemption of the local and testnet keys restored; a failed call counted as
  passed; the window's lower bound lowered to 200; its upper bound removed; the slope replaced by the one-point
  bound `E ≥ R × 1,530`; the verdicts' comparison replaced by the numbers'; the gate removed from one sender; an end of
  the window made exclusive; failover moving to the next node on a failed gate call; the strict majority replaced
  by unanimity; a site moved from "gated" to "no deploy target" without its gate (the per-sender case turns red).

**Zether (ruling 2).** KP-23 makes EIP-2537 present on every EVM deploy target, so
Zether needs no declaration of its own. ARCH-POS-0046 is the Zether-specific name beside it, for a forge run that
still meets a failing probe (a bare `forge script` outside KP-23's entries, or an RPC that moves to another chain
after the gate, which is the accepted window [above](#rpc-identity-window) and no case of Zether's alone).

- **KP-16. Derived, not listed.** Whether a chain has EIP-2537 is what the live probe answers. No list of chains or
  kinds exists for Zether, `disabledKinds` gains no Zether entry, and no deploy code reads the profile's `eip2537`,
  which stays a record.
- **KP-17. The deploy refuses by name.** `DEPLOY_ZETHER` where `DeployBase`'s probe does not pass EIP-2537 is
  `ZETHER_NO_EIP2537`, in place of the unnamed message built today, before any registry, factory or Zether
  transaction of the forge run. The chain step's own creations (wrappers, `PqzKeyVerifier`) may already be on chain,
  as [evm.md](../../networks/evm.md#registry-line-deploy) says of `DRAFT_PROBE_UNAVAILABLE`.
- **KP-18. The kind follows the same predicate, as built.** A generation-1 registry holds `zether-bls12381` exactly
  where the probe passes (never on Hedera), `_checkGen1Kinds` requires it under that same result, and only
  `_deployZether`, behind KP-17, enables a Zether token kind. A registry deploy without `DEPLOY_ZETHER` asks for no
  Zether and is not refused `ZETHER_NO_EIP2537`; on a chain whose probe fails it is KP-23 that refuses the run.
  Nothing here is changed: no profile field is added to either predicate.
- **KP-19. The contracts stay the authority.** The deploy checks are extra guards: with them removed, a Zether
  verifier's creation and a Zether token's `initialize` still revert on a chain without the precompiles.
- **The SDK: nothing to build.** No deploy target lacks EIP-2537, so there is no chain on which the SDK could refuse
  a Zether operation from a profile; its `ChainProfile` gains no field, and a failed call shows the contract's
  revert.
- **The node: PLANNED, nothing to build.** It simulates a job before sending, and the contract's revert is its answer.

Tests. KP-17: `DEPLOY_ZETHER` over a failing probe is refused by name with no registry transaction; over a passing
probe it deploys (positive control). KP-18: over a failing probe a registry deploy without `DEPLOY_ZETHER` installs
no `0x0141` and `_checkGen1Kinds` passes; over a passing probe the registry holds it and a registry without it is
refused by `_checkGen1Kinds`. KP-19: the existing `ZetherNoEip2537.t.sol`. Mutants: the probe result ignored in
`_deployTokenFactory`; `0x0141` installed whatever the probe says.

## 8. What each listed chain declares today

**Status: BUILT data, unchanged by this spec.** The table is in [evm.md](../../networks/evm.md#pq-paths). In short: no
row declares `pqPaths`; the SCaaS testnet stays on `ownPrecompiles` and the two flags, so its two deploy sets keep
working; since 2026-12-26 that row also lists both Falcon precompiles, for the chain of its next reset, and no other row
lists one. The table's path column is the rule's result where a deploy is taken:
a chain whose profile says `cancun` or `osaka`, or that has no profile file, takes none
(`FORKCHECK_SET_FORK`, `FORKCHECK_PROFILE`; [ARCH-POS-0033](../../decisions/ARCH-POS-0033.md)). Every profile with `eip2537: false` (Avalanche, Polkadot Hub) is one of
those, so the fork gate refuses it before any Zether question. BNB Smart Chain has no `chain-profile.json` and lists
no precompile; a `pqPaths` row for it deploys nothing until the chain serves the precompile, its profile file exists
and says `amsterdam`, and the live checks of §3 and §7 pass there.

## 9. Other primitives with a precompile

**Status: PLANNED, each in its own round.** The ruling extends the same rule to every primitive with a precompile:
the profile declares the path and the address, a declared `precompile` fails closed by name, and the software path
stands where [ARCH-POS-0018](../../decisions/ARCH-POS-0018.md) gives one. Today each has its own built selection,
which stays until its round: the `PQZ` precompile by its self-test and `PQZ_KEY_VERIFIER`
([evm.md](../../networks/evm.md#registry-line-deploy)); P-256 by a probe, with OpenZeppelin's verifier as the software
path; `FNDSA_MULTI`, which has no software path ([ARCH-POS-0018](../../decisions/ARCH-POS-0018.md)'s Change of
2026-12-13); EIP-2537 by the live probe (§7). Reason for PLANNED: none of them blocks a chain today, and each
needs its own measured rows.

## 10. The owner's answers (closed)

Each item had a default, applied in the text above; the owner accepted all of them on 2026-12-21 (items 3 and 5 below,
and the two defaults of the round-2 fix: `forkcheck.py`'s check (4) is the backup's own throwaway chain, on the "no
deploy target" list of KP-23, and the slope window of KP-23 stays 1,400 to 1,700, widened only by the owner). A former item, whether
NET-EVM-0006 and ruling 2 overlap, is closed by ruling 3: the fork gate, declared and live, makes EIP-2537 present on
every EVM deploy target, and ARCH-POS-0046 is the Zether-specific name of that half. Another former item, whether
ruling 3 ends [NET-EVM-0018](../../networks/evm.md#NET-EVM-0018)'s single-contract path, was no question:
[ARCH-POS-0033](../../decisions/ARCH-POS-0033.md) superseded that path on 2026-11-30, and the gate binds every sender
(KP-23).

1. **A precompile SCaaS does not run.** The wrapper's constructor probes it with two rows only (one valid, one
   invalid); one that accepts more than `MlDsa.sol` or `FnDsa.sol` would be a forgery path. Default: the deploy
   itself requires no code at the declared address (KP-21) and the expected answer to every edge row of the kind
   (KP-22), each run, with zero sends; the wrappers are not edited. The alternative, the same no-code check inside
   the wrapper's constructor, would hold for any deployer and would move the wrappers' bytecode and the SCaaS
   testnet's wrapper addresses: not taken, since anyone can read `PRECOMPILE()` and the code at it.
2. **No keep commitment for another chain's precompile.** A declaring row carries no `keepsOwnPrecompiles`; a chain
   that later removes or re-prices its precompile locks out the kind's holders on that registry (the verifier and its
   cap are immutable). Default: accepted, the `source` naming the chain's fork specification.
3. **A declared address that is also a Draft EIP's number.** Ruled (owner 2026-12-21): taken as declared, since the
   profile states where this chain serves the function and KP-21 and KP-22 hold for it like for any other address;
   probing an address because an EIP names it stays refused (`DRAFT_PROBE_UNAVAILABLE`).
   [CTR-UA-0069](../../contracts/accounts.md#CTR-UA-0069)'s "never a candidate" now holds for rows without `pqPaths`
   only, and KP-2's check has no Draft-number case.
4. **A flag set on a declaring row** is refused (KP-7) rather than ignored. Default: refused.
5. **A declared kind that does not fit the chain's budget.** Default (KP-3): not installed, as built for every row
   today, and recorded in the deploy JSON. The alternative is to refuse the run by name, which would make `pqPaths`
   unusable on a chain whose `disabledKinds` holds a PQ kind (Base, OP, Arbitrum, Celo) unless the deploy also read
   that list. Ruled (owner 2026-12-21): the default.
