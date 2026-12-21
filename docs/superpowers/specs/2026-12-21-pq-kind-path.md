# Spec: a declared path per PQ verify kind, and Zether refused without EIP-2537

2026-12-21. **Status: SPECIFIED, nothing built; UNAUDITED** ([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)).
Docs only; no plan yet. One review round (Fable, areas A and B) is fixed in this text and not yet re-reviewed. It
carries out three owner rulings of 2026-12-21:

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

## 1. The chain profile: schema and validation (KP-1, KP-2)

**Status: SPECIFIED.** Normative: [evm.md](../../networks/evm.md#pq-paths).

Required properties.

- **KP-1. One declaration per kind, complete or absent.** A row either has no `pqPaths`, and then nothing of this
  spec applies to it, or declares all five kinds. A row never mixes `pqPaths` with `keepsOwnPrecompiles` or
  `ownPrecompiles`, so no kind has two sources.
- **KP-2. A malformed declaration stops every reader, of the table and of a run-time profile.** One check refuses
  by name each of: a field that is not an object; a kind missing or an unknown key; a path that is not one of the
  kind's two; a `precompile` without a non-zero 20-byte address or without its `source`; a software path that carries
  an address; two kinds at one address; `pqPaths` beside `keepsOwnPrecompiles` or `ownPrecompiles`. The table check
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

**Status: SPECIFIED.** Normative: [accounts.md](../../contracts/accounts.md#pq-kind-path); runbook:
[evm.md](../../networks/evm.md#registry-line-deploy).

Required properties.

- **KP-3. The declaration decides, alone.** On a declaring row each kind's backend is the declared one, for every
  value of the environment the deploy accepts: neither flag, no activation and no answer of the chain moves a kind
  from its declared path to the other. The declaration states the path, not whether the kind is installed: that
  stays the built fit rule (`_pqKindFits`, `_cacheFits`), one rule for both kinds of row. A declared kind that does
  not fit the chain's budget is not installed, as today, and the deploy JSON records it (`<kind>_path`:
  `not installed`, with the cap and the budget) beside today's console line. A row declares all five kinds also where
  the chain's `disabledKinds` holds some: the entry is the path the kind takes where it fits (§10 item 5).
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

**Status: SPECIFIED; no contract change.** Normative: [accounts.md](../../contracts/accounts.md#pq-kind-path) and the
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
- **KP-22. The edge rows are run at the declared address, by the deploy.** Two probe rows do not show a lax
  precompile. `smartcontracts/vectors/ua/pq_precompile_edge.json` (**SPECIFIED**; generated, then checked) holds per
  kind the rows `pk`, `sig`, `message` and the expected word, 1 or 0, one group per class in which a lax verifier
  forges or locks out, each with its valid twin:
  - ML-DSA (`mldsa44`, `mldsa65`, `mldsa87`): `‖z‖∞` at and above the bound; the hint encoding (order, a count above
    ω, non-zero padding); a wrong length of each part; the EIP-8355 cases; the rejected ACVP rows.
  - Falcon (`fndsa512`, `fndsa1024`): the norm bound; a non-canonical compressed signature; a coefficient of the
    public key at or above `q`; a wrong header byte and a wrong length of each part.

  The rows are those the tests already hold (`test/ua/MlDsa.t.sol` `test_malformed_*`, `test_acvp_mldsa`,
  `test_eip8355_cases`; `test/ua/FnDsaVectors.t.sol` over `smartcontracts/vectors/fndsa/verify.json`); the generator
  writes them into the one file, and a forge test runs the file against `MlDsa.sol` and `FnDsa.sol`, so the expected
  words are the software path's. For each kind declared `precompile` the chain step `eth_call`s every row of the kind
  at the declared address, at the pinned block and under the kind's probe gas, before any send, and refuses
  `PQ_EDGE_FAILED <kind>`, naming the row, on any answer but the expected word. Zero sends. A profile entry's
  `source` only points to where the chain specifies its precompile; it is no evidence and nothing reads it. A finite
  list of rows does not prove two acceptance sets equal: [ARCH-POS-0044](../../decisions/ARCH-POS-0044.md)'s
  "Cost if wrong" stands.
- **The caps stay per kind.** A declared precompile runs under the kind's precompile cap (`_pqPrecompileCap`) and is
  probed under `PqUA.probeGas` of it. A chain that prices its precompile above that fails the probe and declares the
  software path; a cap per chain is not part of `pqPaths` (out of scope, no listed chain needs one).

Tests. The existing probe tests (length, failed probe, cap property) on a non-`5caa` address; a stand-in that answers
with another length or a two-call form makes the creation revert; a stand-in that burns more than the probe gas makes
it revert. KP-21: a contract at the declared address that answers both probe rows correctly is refused
`PQ_PRECOMPILE_HAS_CODE`, with zero sends over the counting RPC stub and with no registry transaction in forge; the
same address without code, answering, deploys (positive control); mutants: the code read removed in the chain step,
and in `DeployBase`. KP-22: the two software verifiers pass every row of the file (positive control); a stand-in
precompile that is right on both probe rows and wrong on one row of a class is refused `PQ_EDGE_FAILED` naming that
row, one case per class and kind family, zero sends; mutants: the edge call skipped; a class dropped by the generator
(its `--check` and the class-list test turn red).

## 4. The node (KP-11)

**Status: PLANNED, nothing to build.** Reason: the node chooses no path. It reads `chain-uids.json` for the chain's
identity (`scaas-node/src/config.rs`) and relays what the deployed registry verifies; the path is fixed in the
verifier the registry holds.

- **KP-11. The node reads no `pqPaths`.** A field it does not read must not stop it: the table with a declaring row
  still loads. Test: the node's table test over a table that holds a declaring row.

The operator's part is unchanged: a lane's gas cap covers the kind's cap on that chain's path
([ops.md](../../node/ops.md)).

## 5. The SDK and its gas rows per chain (KP-12 to KP-14)

**Status: SPECIFIED for KP-12 and KP-13 (a change of built code); PLANNED for KP-14 (data, after a declaring chain's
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
  the whole estimate (the safe side, no figure).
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

**Status: SPECIFIED (a check of built behaviour); the fix, if the check finds one, PLANNED.** Normative:
[ops.md](../../node/ops.md#pq-kind-path).

- **KP-15. The verdict key follows its own kind's path.** The service's key (`mldsa65` by default, or `mldsa44`)
  needs its expanded key cached exactly where the registry's verifier of that kind names no precompile, whatever the
  other ML-DSA kinds' paths are.
  On a chain that declares `mldsa65` on `cache` it starts only with the key cached, and its verdict is accepted under
  the cached cap (5,950,000); on a chain that declares `mldsa65` on `precompile` it needs no cache.

Tests. The service's start check on two registry stand-ins (`mldsa65` cached with `mldsa44` on a precompile, and the
reverse): it asks for the cache in the first only; one case with an `mldsa44` key on the reverse stand-in asks for it.

## 7. The live fork gate, and Zether without EIP-2537 (KP-16 to KP-19, KP-23 to KP-25)

**Status: the live fork gate SPECIFIED, nothing built; the contracts' own Zether refusals and the registry's kind
predicate BUILT (`test/zether/ZetherNoEip2537.t.sol`, `DeployBase`); the name `ZETHER_NO_EIP2537` SPECIFIED.**
Normative: [evm.md, NET-EVM-0006's Change](../../networks/evm.md#fork-live-gate),
[ARCH-POS-0046](../../decisions/ARCH-POS-0046.md) and [zether.md](../../contracts/zether.md#zether-no-eip2537).

**The live fork gate (ruling 3).** A declared fork is not enough: a chain can declare Amsterdam and lack one of its
EIPs (the SCaaS testnet runs Amsterdam without EIP-7954, on purpose).

- **KP-23. EIP-2537 and EIP-8037 are checked on the live chain before anything is sent.** Every `deploy.sh evm` run
  of a whole set, a later generation's included, after `set-gate` and before the chain step's first transaction,
  makes two checks by zero-send calls at one pinned block, under the node-list rule of the chain step's other reads
  ([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md)):
  - **EIP-2537.** The BLS12-381 rows of `script/UAPrecompileProbe.sol`, asked by an `eth_call` with no `to`, as
    `DeployBase._precompiles` asks them (MSM at `0x0c` and `0x0e` with a point outside the subgroup refused, a
    pairing, the map). Not passed: `FORK_NO_EIP2537`.
  - **EIP-8037.** A measurement that only a chain with EIP-8037 gives: the `eth_estimateGas` of the creation of a
    fixed fixture contract with a runtime of `R` bytes. With EIP-8037 the code deposit is state gas,
    `STATE_GAS_PER_BYTE` (1,530, the constant `DeployBase` gates with) per byte, inside the estimate
    (`pq_verifiers.gate` already reads the estimate as regular plus state); before it the deposit is 200 per byte. An
    estimate below `R × 1,530`: `FORK_NO_EIP8037`. The fixture and `R` are chosen so that no chain charging 200 per
    byte reaches the bound. The built readers of state gas (`script/pqz/public_wraps_e2e.py`, by
    `trace_transaction`) need a mined transaction, so they cannot be the gate; they stay the record after a deploy.
- **KP-24. One rule on every EVM chain, none exempt.** The two keys `set-gate` passes without a profile file
  (`scaas-testnet`, `local-…-testnet`) get both live checks like every other chain. `set-gate` stays first: a chain
  whose declared fork is not `amsterdam` is still refused `FORKCHECK_SET_FORK` without a call.
- **KP-25. Fail closed.** A check whose call a node refuses, or on which the nodes do not agree, refuses the run
  under the same name, saying so. It never counts as passed, unlike `DeployBase._precompiles`, where a failed probe
  call requires nothing.

`forkcheck.py` and `test/forkcheck/cases.json` hold no reusable case for either EIP (the facts above): both checks
are new code beside `set-gate`, the first reusing the probe contract. A single contract deployed under
[NET-EVM-0018](../../networks/evm.md#NET-EVM-0018) on a chain before Amsterdam does not pass through this gate; see
§10 item 6.

Tests. Each on a local chain or over the counting RPC stub the sender's tests use, zero sends asserted on every
refusal. A chain without EIP-2537 (anvil at a hardfork before Prague, under a local key): `FORK_NO_EIP2537`. A chain
without EIP-8037 that has EIP-2537 (anvil at `osaka` under a local key, which `set-gate` takes as `amsterdam`):
`FORK_NO_EIP8037`; this is also the declared Amsterdam chain that lacks one. A stub that answers as Amsterdam for the
estimate and fails the probe rows: `FORK_NO_EIP2537`. A stub that errors on each call in turn: refused (KP-25).
Positive control: a local anvil at `amsterdam` passes both and the deploy goes on. Mutants: each check removed; the
exemption of the local and testnet keys restored; a failed call counted as passed; the bound lowered to the
200-per-byte figure.

**Zether (ruling 2).** KP-23 makes EIP-2537 present on every EVM deploy target that `deploy.sh evm` reaches, so
Zether needs no declaration of its own. ARCH-POS-0046 is the Zether-specific name beside it, for a forge run that
still meets a failing probe (a bare `forge script`, or a chain that changes between the gate and the forge step).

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
working; no row lists a Falcon precompile. The table's path column is the rule's result where a whole set deploys:
a chain whose profile says `cancun` or `osaka`, or that has no profile file, takes no whole set at all
(`FORKCHECK_SET_FORK`, `FORKCHECK_PROFILE`). Every profile with `eip2537: false` (Avalanche, Polkadot Hub) is one of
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

## 10. Open for the owner

Each has a default, already applied in the text above; the owner may override. A former item, whether
NET-EVM-0006 and ruling 2 overlap, is closed by ruling 3: the fork gate, declared and live, makes EIP-2537 present on
every EVM deploy target, and ARCH-POS-0046 is the Zether-specific name of that half.

1. **A precompile SCaaS does not run.** The wrapper's constructor probes it with two rows only (one valid, one
   invalid); one that accepts more than `MlDsa.sol` or `FnDsa.sol` would be a forgery path. Default: the deploy
   itself requires no code at the declared address (KP-21) and the expected answer to every edge row of the kind
   (KP-22), each run, with zero sends; the wrappers are not edited. The alternative, the same no-code check inside
   the wrapper's constructor, would hold for any deployer and would move the wrappers' bytecode and the SCaaS
   testnet's wrapper addresses: not taken, since anyone can read `PRECOMPILE()` and the code at it.
2. **No keep commitment for another chain's precompile.** A declaring row carries no `keepsOwnPrecompiles`; a chain
   that later removes or re-prices its precompile locks out the kind's holders on that registry (the verifier and its
   cap are immutable). Default: accepted, the `source` naming the chain's fork specification.
3. **A declared address that is also a Draft EIP's number.** Not ruled. Recommended: taken as declared, since the
   profile states where this chain serves the function and KP-21 and KP-22 hold for it like for any other address;
   probing an address because an EIP names it stays refused (`DRAFT_PROBE_UNAVAILABLE`). That would narrow
   [CTR-UA-0069](../../contracts/accounts.md#CTR-UA-0069)'s "never a candidate" to rows without `pqPaths`, which
   only the owner can do; until then no rule text says it, and a row whose declared address is a Draft EIP's number
   is not merged.
4. **A flag set on a declaring row** is refused (KP-7) rather than ignored. Default: refused.
5. **A declared kind that does not fit the chain's budget.** Default (KP-3): not installed, as built for every row
   today, and recorded in the deploy JSON. The alternative is to refuse the run by name, which would make `pqPaths`
   unusable on a chain whose `disabledKinds` holds a PQ kind (Base, OP, Arbitrum, Celo) unless the deploy also read
   that list. Recommended: the default.
6. **A single contract under [NET-EVM-0018](../../networks/evm.md#NET-EVM-0018)** deploys on a chain before
   Amsterdam, which ruling 3's "every EVM deploy target runs Amsterdam" does not allow when read alone. Default:
   ruling 3 is applied to whole sets (`deploy.sh evm`), where `set-gate` already stands, and NET-EVM-0018 is left as
   it is, with its own EIP-2537 requirement (NET-EVM-0006's Change of 2026-11-30). Recommended: the owner says
   whether NET-EVM-0018 ends; on such a chain EIP-8037 cannot pass, so the live gate there would be a refusal of
   every such deploy.
