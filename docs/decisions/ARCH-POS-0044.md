<a id="ARCH-POS-0044"></a>
### ARCH-POS-0044 — Falcon verify precompiles in the PQZ plugin, and one decider for the deploy of the five PQ verify kinds
- old: — · status: current · owner: yes · date: 2026-12-08 · normative: decisions/ARCH-POS-0044.md#ARCH-POS-0044 · superseded-by: —

**Rule.** The owner's rulings of 2026-12-08 that the [Falcon precompile spec](../superpowers/specs/2026-12-08-fndsa-precompile.md) implements (its §0, items 1 to 7,
in full). The spec's rules `FP-n` carry them out; each item's status is stated with it. Items 8 to 10 of that §0
(owner 2026-12-09: Falcon's 64 gas per message word, the price rule, one rule for the five kinds) are in the spec and
in [CTR-PQZ-0011](CTR-PQZ-0011.md)'s Change of 2026-12-08.

1. **A Falcon verify precompile in the PQZ Nethermind plugin, in the Merkle hash round.** The plugin gains a Falcon
   verify precompile at the [Merkle hash plan](../superpowers/plans/2026-12-08-pqz-merkle-hash.md)'s Task 9. It does not wait for FIPS 206.
2. **Rust, behind a thin C# shell.** The Falcon code is Rust (the vendored falcon-rs), in the plugin's pinned native
   library; the precompile itself is a thin C# shell, as `MlDsaPrecompile.cs` is for ML-DSA.
3. **The spec's writer and reviewer.** The Falcon precompile spec is written by Opus and reviewed by Codex: an
   exception to [ARCH-POS-0036](ARCH-POS-0036.md) for that spec. (Its revisions 7 to 10 were written by Fable, as
   ARCH-POS-0036 states.)
4. **The ML-DSA gaps in the same round and the same spec.** The gaps the Falcon review found in the built ML-DSA
   deploy and schedule (FP-13; FP-16 by item 6) are handled in the same round and in that one spec, because all of it
   is signing; they are not split into a round or a spec of their own.
5. **An activated PQ verify precompile's price never rises** (ML-DSA 44, 65, 87 and Falcon; FP-4). A verifier's cap is
   fixed in an immutable registry, so a higher price could strand its holders.
   - Scope (owner 2026-12-09): the rule binds a key that is already active on a running chain. A later schedule of
     that chain never raises it, because the immutable registries deployed there hold the cap.
   - It never blocks computing a price: the calibration and its checker produce figures above an active price like
     any other, and such a figure raises the calibrated price, the owner informed (owner 2026-12-13,
     [CTR-PQZ-0011](CTR-PQZ-0011.md#calibration-raise); before that ruling such a figure went to the owner).
   - On a chain reset the genesis schedule carries the calibrated price (FP-4, "Where the calibrated prices enter").
     Every chain is test-only today, so a reset is how a higher figure enters.
   - `FNDSA_MULTI` (owner 2026-12-14): the item holds for the key `fndsaMulti` as written, with the keep rule: per
     row `k` and for `fndsaMultiSelftestGas`. It is not narrowed for this key, although no contract holds a cap for
     it yet. Rules: [CTR-PQZ-0052](../contracts/pq-zero-knowledge.md#CTR-PQZ-0052),
     [CTR-PQZ-0053](../contracts/pq-zero-knowledge.md#CTR-PQZ-0053).
6. **The ML-DSA Draft-candidate probing and the verify-only carry are refused by name in this round** (FP-16); their
   redesign comes later. The reviews of the spec's revisions 1 to 4 kept finding gaps in them, and no chain uses them.
7. **One decider for the deploy of the five PQ kinds** (ML-DSA-44, 65 and 87, Falcon-512 and 1024; FP-6, FP-9, FP-13,
   FP-16). It replaces the two deploy stages and their handoff of the spec's revisions 1 to 7.
   - (a) **`DeployBase` alone decides each kind's path, and the chain is the handoff.** Code at the wrapper's CREATE2
     address, whose constructor reverts on a failed probe, is the proof that the candidate answers on that chain.
     Nothing is handed in: no `*_VERIFIER` env, no per-kind outcome, no saved `match`. Per kind: its flag off, or no
     listed candidate, or the fork block before the listed activation gives the Solidity verifier
     ([ARCH-POS-0018](ARCH-POS-0018.md)); listed and active gives the address `DeployBase` computes from the kind, the
     candidate, the probe rows and the cap-derived gas with `DEPLOY_SALT`; no code there is refused by name
     (`PQ_WRAPPER_MISSING <kind>`). This restates the generation-1 kind rule (owner 2026-10-31 (a), 2026-11-15) and
     MD-15 of the ML-DSA spec.
   - (b) **The chain step only sends.** For each listed, active candidate with no code at that address it simulates
     the CREATE2 by `eth_call` at one pinned block through the node list ([ARCH-POS-0015](ARCH-POS-0015.md)); a
     revert refuses by name with nothing sent (`PQ_PROBE_FAILED <kind>`, never a fall back to Solidity); else it
     sends. It runs no probe rows of its own and prints nothing `DeployBase` reads. With `UA_GEN_BOOK` the step is
     skipped: a later generation forwards to the holder's verifier.
   - (c) **The cap is bound into the wrapper.** The constructor probes under a gas limit that is a constructor
     argument derived from the registry cap of that kind, so the cap is part of the CREATE2 address. No script checks
     a cap.
   - (d) **Draft probing and the verify-only carry leave the build.** Their script code moves to `legacy/`
     (`MldsaVerifyOnly.sol` stays in `src/`). Two one-line named refusals stay where the input is read, both before
     any registry transaction: the chain profile's flag (`DRAFT_PROBE_UNAVAILABLE`) and a non-empty `gen_verify_only`
     (`VERIFY_ONLY_UNAVAILABLE`). Item 6's content is unchanged; only where the refused code lives changes.
   - (e) **Two flags** (replacing the one flag of the spec's revision 8): `MLDSA_PRECOMPILE`, as built, for the three
     ML-DSA kinds and `FNDSA_PRECOMPILE` for the two Falcon kinds, each read once in `DeployBase`, each `on|off`,
     default `on`. A deploy-set label maps to a value of both, and the set check reads both. The split costs nothing
     and keeps the built flag: no rename of `MLDSA_PRECOMPILE` and its readers, no old name silently ignored.

**Status** (2026-12-13, branch `pqz-anonymity-build`; everything **UNAUDITED**).
- Items 1 and 2: **BUILT**. `pqz-core/ffi/src/fndsa.rs` (the export `pqz_fndsa_verify`),
  `pqz-core/nethermind/Nethermind.Pqz/FnDsaPrecompile.cs`, `FnDsaKat.cs`; tests `pqz-core/ffi/tests/fndsa.rs`,
  `fndsa_vectors.rs`, `Nethermind.Pqz.Test/FnDsaTests.cs`; rows `smartcontracts/vectors/fndsa/verify.json`.
- Items 3 and 4: done (the spec, its §7).
- Item 5: **BUILT**. `PqzChainSpecEngineParameters.cs` and `chain/add-schedule.py` refuse `PQ_PRICE_RAISED` and
  `PQ_KEY_DROPPED`; tests `Nethermind.Pqz.Test/ScheduleRulesTests.cs`, `add-schedule.py --check`. For `fndsaMulti`
  the same two refusals are built on branch `fndsa-multi-build` (not merged).
  The calibrated ML-DSA prices are in the genesis schedule of `pqz-core/nethermind/chain/engine-pqz.json`; the Falcon
  keys are first active in its schedule 1 (`pqz-core/nethermind/runs/2026-12-13-t13-pool-schedule.md`).
- Items 6 and 7: **BUILT** (status of 2026-12-14, branch `pqz-pool-l2-u`: `5126b3e4f`, `0a3491fc0`, `2f6699397`,
  `7c59037cc`, `8d338a6ad`; the L2 plan's Part U, which took over the Merkle hash plan's Part C). The rule texts, the
  files and the tests are in [accounts.md](../contracts/accounts.md#fndsa-precompile-path) (the verifiers, the one
  decider, the two flags), [CTR-UA-0069](CTR-UA-0069.md) (the candidates, the Draft refusal),
  [CTR-UA-0064](CTR-UA-0064.md) (the verify-only refusal) and the runbook of
  [networks/evm.md](../networks/evm.md#registry-line-deploy) (the sender, the deploy sets, the matrix). **SPECIFIED,
  not measured:** lower caps on the precompile path and the published gas rows. Run on a local copy of the chain only
  (`runs/2026-12-05-pqz-pool-l2-U5-copy.txt`; the standalone PQZ e2e's failure on the ML-DSA cache path is two known
  limits, kept by the owner 2026-12-14, [CTR-UA-0023](CTR-UA-0023.md)'s Change of that day); the SCaaS testnet's chain profile alone lists the Falcon addresses, for its next reset ([NET-EVM-0015](NET-EVM-0015.md)'s Change of 2026-12-26), so both Falcon kinds are on the Solidity verifier on every
  other listed chain.

**Why.** A Falcon verify in Solidity costs 2.27 to 2.35 M gas (`fndsa512`) and 4.73 to 4.93 M (`fndsa1024`); a
precompile brings it to a calibrated price of the order of the ML-DSA precompiles'. One decider removes the handoff
between two deploy stages, which the reviews of the spec's revisions 1 to 7 kept finding gaps in.

**Cost if wrong.** A precompile whose acceptance set differs from `FnDsa.sol`'s is a forgery or a lock-out on the
chains that use it; a price that rose after activation could strand the holders of a verifier whose cap is immutable.

**Source.** Owner 2026-12-08 (items 1 to 7; item 7 (e) the same day, replacing one flag by two), 2026-12-09 (the scope
of item 5; Part C leaves the round), 2026-12-13 (item 5's raise rule), 2026-12-14 (item 5 holds for `fndsaMulti` as written). Spec: [Falcon precompile](../superpowers/specs/2026-12-08-fndsa-precompile.md) §0, revision 10.

**Change (owner 2026-12-21), a chain profile may declare the path of each PQ verify kind** (owner: yes; BUILT on
branch `pq-kind-path`, the tests and commits in [accounts.md](../contracts/accounts.md#pq-kind-path); UNAUDITED;
[spec](../superpowers/specs/2026-12-21-pq-kind-path.md)). Item 7 gains a second way to decide a kind's
path; items 1 to 6 and item 7 (b), (c) and (d) stand.

- **The declaration.** A chain profile may declare, for each of the five PQ verify kinds, its verification path:
  `precompile` with the address the chain serves it at, or the kind's software path, `cache` for `mldsa44`, `mldsa65`
  and `mldsa87` (the registry's check over the cached expanded key) and `solidity` for `fndsa512` and `fndsa1024`.
  Some chains serve only some PQ precompiles, for example ML-DSA-65 alone.
- **The address is the chain's.** It is what the chain profile states for that chain, never taken from an EIP and never
  assumed to be the `0x…5caa` address.
- **Fail closed per kind.** A kind declared `precompile` whose wrapper probe fails refuses the deploy by name,
  `PQ_PROBE_FAILED <kind>`. Nothing detects a path and nothing falls back: the kind is not moved to its software path,
  no other address is tried, and no registry is installed without the kind. Item 7 (d) stands: an address is never
  probed because an EIP names it.
- **The two flags stay** (item 7 (e)) as the rule of a chain profile that declares no per-kind path, with the listing and
  the activation of item 7 (a). The deploy sets are unchanged.
- **[ARCH-POS-0018](ARCH-POS-0018.md) holds.** A kind without a precompile runs on its software path. A software path
  that does not fit 2^24 (the ML-DSA verify on the uncached FIPS 204 key) is no path a chain profile can declare; it goes to
  the owner with numbers.
- **The same rule for every other primitive with a precompile**, each in its own round (the spec's §9).

The rule text is [accounts.md](../contracts/accounts.md#pq-kind-path) (the deploy, the verifiers, the deploy JSON)
and [evm.md](../networks/evm.md#pq-paths) (the chain profile's field, its validation, today's values).
**Why.** As built, a kind has a candidate only at its own `0x…5caa` address on a chain that keeps its own precompiles,
so a chain that serves one ML-DSA precompile at an address of its own cannot use it; and the flags are per family, so
one kind cannot be put on its software path while a sibling keeps the precompile. A declared path per kind uses the
one precompile and keeps each kind's path a reviewed line of the chain profile.
**Cost if wrong.** A precompile of another chain whose acceptance set differs from `MlDsa.sol`'s or `FnDsa.sol`'s is a
forgery or a lock-out there, and a chain that removes or re-prices it strands the holders of an immutable verifier
(the spec's §10, items 1 and 2). The deploy narrows the first and does not remove it: a declared address must hold
no code and must answer the kind's edge rows ([accounts.md](../contracts/accounts.md#pq-kind-path)).
**Source.** Owner 2026-12-21, on the controller's proposal.
