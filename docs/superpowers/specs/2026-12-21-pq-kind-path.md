# Spec: a declared path per PQ verify kind, and Zether refused without EIP-2537

2026-12-21. **Status: SPECIFIED, nothing built; UNAUDITED** ([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)).
Docs only; no plan yet. It carries out two owner rulings of 2026-12-21:

- **Ruling 1**, [ARCH-POS-0044](../../decisions/ARCH-POS-0044.md)'s Change of 2026-12-21: a chain profile may declare
  the verification path of each of the five PQ verify kinds, and a declared `precompile` fails closed per kind.
- **Ruling 2**, [ARCH-POS-0046](../../decisions/ARCH-POS-0046.md): a chain without EIP-2537 refuses classical Zether;
  no software BLS12-381 verify is built for it.

**Where the rules are.** This spec defines no rule text of its own. Each rule is in the component doc that owns its
layer, and the sections below link it, then state the properties the build must have and the tests that show them
(rule ids `KP-n`). A plan built from this spec writes the code; it takes no signature from here.

| Rule | Normative text |
|---|---|
| The declared path decides, fail closed per kind | [accounts.md, the Change of 2026-12-21](../../contracts/accounts.md#pq-kind-path) |
| The profile's field `pqPaths`, its validation, today's values | [evm.md, NET-EVM-0015](../../networks/evm.md#pq-paths) |
| Zether refused without EIP-2537, the named refusal | [zether.md, CTR-ZTH-0052's Change](../../contracts/zether.md#zether-no-eip2537) |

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
- The SDK and the standalone PQZ e2e read a kind's path from the deployed registry (`verifierOf(kind)`, then the
  verifier's `PRECOMPILE()`), not from a profile. The node reads `chain-uids.json` for the chain's identity only.
- `DEPLOY_ZETHER` is refused today on a chain whose live probe (`UAPrecompileProbe`) does not pass EIP-2537, by an
  unnamed message; the profile's `eip2537` is read by tests only.

## 1. The chain profile: schema and validation (KP-1, KP-2)

**Status: SPECIFIED.** Normative: [evm.md](../../networks/evm.md#pq-paths).

Required properties.

- **KP-1. One declaration per kind, complete or absent.** A row either has no `pqPaths`, and then nothing of this
  spec applies to it, or declares all five kinds. A row never mixes `pqPaths` with `keepsOwnPrecompiles` or
  `ownPrecompiles`, so no kind has two sources.
- **KP-2. A malformed declaration stops every reader of the table.** The table check (`deploybook.py`, which the
  deploy runs before anything is sent) refuses by name each of: a field that is not an object; a kind missing or an
  unknown key; a path that is not one of the kind's two; a `precompile` without a non-zero 20-byte address or without
  its `source`; a software path that carries an address; two kinds at one address; `pqPaths` beside
  `keepsOwnPrecompiles` or `ownPrecompiles`.

Tests. One case per refusal of KP-2, each from a valid row with one change, plus the valid row as the positive
control; the row of every chain in today's table still passes; a mutant per refusal (the check removed) turns its case
red. A test compares the path names and the kind list of the Python check with `DeployBase`'s.

## 2. The deploy: `DeployBase`, the chain step, the deploy JSON (KP-3 to KP-8)

**Status: SPECIFIED.** Normative: [accounts.md](../../contracts/accounts.md#pq-kind-path); runbook:
[evm.md](../../networks/evm.md#registry-line-deploy).

Required properties.

- **KP-3. The declaration decides, alone.** On a declaring row each kind's backend is the declared one, for every
  value of the environment the deploy accepts: neither flag, no activation and no answer of the chain moves a kind
  from its declared path to the other.
- **KP-4. Fail closed per kind.** A kind declared `precompile` whose wrapper creation reverts in simulation refuses
  the run `PQ_PROBE_FAILED <kind>`, with no transaction sent; `DeployBase` refuses `PQ_WRAPPER_MISSING <kind>` where a
  declared wrapper holds no code. In neither case is a registry installed, with or without that kind.
- **KP-5. Kinds are independent.** A row with one kind on `precompile` and its siblings on software deploys with one
  wrapper; the siblings' addresses are never called, by the chain step or by forge.
- **KP-6. The address is the declared one.** The wrapper's CREATE2 address is a function of the declared address, and
  no code path substitutes the kind's `0x…5caa` address or an EIP's. `DeployBase` and the chain step compute the same
  address from the same row.
- **KP-7. A flag is refused, not ignored.** On a declaring row a deploy whose environment sets `MLDSA_PRECOMPILE` or
  `FNDSA_PRECOMPILE` is refused `PQ_FLAG_WITH_PATHS` before anything is sent; a deploy-set label is such a deploy.
- **KP-8. A row without `pqPaths` behaves as today**, bit for bit: the flags, `ownPrecompiles`, the activation, the
  deploy sets, the wrapper addresses. No pin, gas figure, bytecode or deploy address of such a chain moves.
- **The deploy JSON** tells, without another file, which rule decided (`pq_path_source`: `profile` or `flags`) and
  each kind's path; on `profile` every `<kind>_path` equals the declaration.

Tests. On a run-time test profile that declares `mldsa65` on `precompile` and the four others on software: the deploy
succeeds with exactly one wrapper (KP-5); the same with the precompile absent is `PQ_PROBE_FAILED mldsa65` and zero
sends (KP-4, over the counting RPC stub the sender's tests use); the same with the wrapper's code missing at forge
time is `PQ_WRAPPER_MISSING` and no registry transaction; each flag set, to `on` and to `off`, is refused (KP-7); a
declared address other than the kind's `0x…5caa` one gives a wrapper bound to the declared one (KP-6, compared between
Solidity and Python per kind). Positive control for KP-8: the existing `UADeploy.t.sol` and `test_pq_verifiers.py`
cases run unchanged, and the SCaaS testnet row's wrapper addresses are compared before and after. Mutants: the flag
read restored on a declaring row; the software path taken after a failed probe; the kind's own address in place of
the declared one; the refusal of KP-7 removed. `src/` is not edited: runtime and init bytecode of every contract stay
byte-identical, and the size gate does not move.

## 3. The registry's verifiers and their probes (KP-9, KP-10)

**Status: SPECIFIED; no contract change.** Normative: [accounts.md](../../contracts/accounts.md#pq-kind-path) and the
built rule above it.

- **KP-9. The wrapper is unchanged.** `MldsaVerifier` and `FndsaVerifier` already take the candidate as a constructor
  argument, probe it under the cap-derived gas and revert on a failed probe; no storage, entry, typehash, layout pin or
  bytecode moves.
- **KP-10. The precompile has the verifier's interface or the kind stays in software.** A declared address must answer
  `pk ‖ sig ‖ message` with one 32-byte word, 1 or 0, within the probe gas. A precompile with another interface fails
  the probe, so the row declares the software path until an adapter verifier exists. An adapter is a new contract and
  its own spec: **PLANNED, no round named**, because no listed chain serves such a precompile today.

Tests. The existing probe tests (length, failed probe, cap property) on a non-`5caa` address; a stand-in that answers
with another length or a two-call form makes the creation revert.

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
- **KP-13. The path is per kind.** On a chain where one ML-DSA kind is on the precompile and another on the cache, a
  signer of the first is quoted from its `precompile` row and a signer of the second from its `cache` row, also when
  one operation has both. As built, one answer covers every ML-DSA kind of an operation and is "cached" when any of
  them names no precompile: correct for the cached kind, and for the other it finds no `cache` row and falls back to
  the whole estimate (the safe side, no figure).
- **KP-14. A chain's gas rows are measured on its declared paths.** The rows of a declaring chain carry, per signer
  kind, the path the chain declares; the reference table's ML-DSA rows, which assume the precompile, answer only for a
  kind whose verifier names one.

Tests. A registry stand-in with `mldsa65` on a precompile-backed verifier and `mldsa44` on the cache: each kind's
quote takes its own row; an operation with both takes both; a failed read of one kind's verifier is the cached side
for that kind only. Mutant: the single answer for all kinds restored.

## 6. The verifier service (KP-15)

**Status: SPECIFIED (a check of built behaviour); the fix, if the check finds one, PLANNED.** Normative:
[ops.md](../../node/ops.md#pq-kind-path).

- **KP-15. The verdict key follows its own kind's path.** The service's `mldsa65` key needs its expanded key cached
  exactly where the registry's `mldsa65` verifier names no precompile, whatever the other ML-DSA kinds' paths are.
  On a chain that declares `mldsa65` on `cache` it starts only with the key cached, and its verdict is accepted under
  the cached cap (5,950,000); on a chain that declares `mldsa65` on `precompile` it needs no cache.

Tests. The service's start check on two registry stand-ins (`mldsa65` cached with `mldsa44` on a precompile, and the
reverse): it asks for the cache in the first only.

## 7. Zether without EIP-2537 (KP-16 to KP-19)

**Status: the contracts' own refusals BUILT (`test/zether/ZetherNoEip2537.t.sol`); the named refusal from the profile
SPECIFIED.** Normative: [ARCH-POS-0046](../../decisions/ARCH-POS-0046.md) and
[zether.md](../../contracts/zether.md#zether-no-eip2537).

- **KP-16. Derived, not listed.** Whether a chain has EIP-2537 is the chain profile's `eip2537`; no second list of
  chains or kinds exists for Zether, and `disabledKinds` gains no Zether entry.
- **KP-17. The deploy refuses by name.** `DEPLOY_ZETHER` on a chain whose profile does not declare EIP-2537, or whose
  live probe does not pass it, is `ZETHER_NO_EIP2537` naming which of the two, before anything is sent.
- **KP-18. The kind gate refuses by name.** No deploy step enables a Zether token kind or installs the UA kind
  `zether-bls12381` on such a chain; a step asked to is refused with the same name.
- **KP-19. The contracts stay the authority.** The profile check is an extra guard: with it removed, a Zether
  verifier's creation and a Zether token's `initialize` still revert on a chain without the precompiles.
- **The SDK** refuses a Zether operation on a chain whose profile declares no EIP-2537 before it signs or sends, by
  its disabled-kind refusal with EIP-2537 as the reason: **PLANNED** with the SDK's next EVM round; until then the
  chain's own revert is what a caller sees.
- **The node: PLANNED, nothing to build.** It simulates a job before sending, and the contract's revert is its answer.

Tests. KP-17: a profile with `eip2537: false`, one without the field and one with `true` over a failing probe, each
refused with zero sends; `true` over a passing probe deploys (positive control). KP-18: the enabling step on the first
three. KP-19: the existing `ZetherNoEip2537.t.sol`. Mutants: the profile read removed; the probe result ignored.

## 8. What each listed chain declares today

**Status: BUILT data, unchanged by this spec.** The table is in [evm.md](../../networks/evm.md#pq-paths). In short: no
row declares `pqPaths`; the SCaaS testnet stays on `ownPrecompiles` and the two flags, so its two deploy sets keep
working; no row lists a Falcon precompile; EIP-2537 is declared absent on Avalanche (both) and Polkadot Hub (both),
so classical Zether is refused there. BNB Smart Chain has no `chain-profile.json` and lists no precompile; a `pqPaths`
row for it waits for the chain to serve the precompile and for a probe run against it.

## 9. Other primitives with a precompile

**Status: PLANNED, each in its own round.** The ruling extends the same rule to every primitive with a precompile:
the profile declares the path and the address, a declared `precompile` fails closed by name, and the software path
stands where [ARCH-POS-0018](../../decisions/ARCH-POS-0018.md) gives one. Today each has its own built selection,
which stays until its round: the `PQZ` precompile by its self-test and `PQZ_KEY_VERIFIER`
([evm.md](../../networks/evm.md#registry-line-deploy)); P-256 by a probe, with OpenZeppelin's verifier as the software
path; `FNDSA_MULTI`, which has no software path ([ARCH-POS-0018](../../decisions/ARCH-POS-0018.md)'s Change of
2026-12-13); EIP-2537 by `eip2537` and the probe (§7). Reason for PLANNED: none of them blocks a chain today, and each
needs its own measured rows.

## 10. Open for the owner

Each has a default, already applied in the text above; the owner may override.

1. **A precompile SCaaS does not run is probed with two rows only** (one valid, one invalid), the rows the wrapper's
   constructor holds. A precompile that accepts more than `MlDsa.sol` or `FnDsa.sol` on an edge class would be a
   forgery path. Default: a `precompile` entry's `source` names a recorded run of every edge-class row of the kind's
   vectors against that chain, and the row is not merged without it; the deploy does not rerun it.
2. **No keep commitment for another chain's precompile.** A declaring row carries no `keepsOwnPrecompiles`; a chain
   that later removes or re-prices its precompile locks out the kind's holders on that registry (the verifier and its
   cap are immutable). Default: accepted, the `source` naming the chain's fork specification.
3. **A declared address that is also a Draft EIP's number** is taken as declared: the profile states where this chain
   serves the function. Probing an address because an EIP names it stays refused (`DRAFT_PROBE_UNAVAILABLE`).
   Default: allowed; it narrows [CTR-UA-0069](../../contracts/accounts.md#CTR-UA-0069)'s "never a candidate" to rows
   without `pqPaths`.
4. **A flag set on a declaring row** is refused (KP-7) rather than ignored. Default: refused.
5. **[NET-EVM-0006](../../networks/evm.md#NET-EVM-0006)'s Change of 2026-11-30** makes a chain without EIP-2537 no
   deployment target at all; ruling 2 names Zether only. Default: NET-EVM-0006 is unchanged, and ARCH-POS-0046 records
   the confirmation for Zether.
