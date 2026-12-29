# legacy/fndsa-precompile — the Draft ML-DSA probe and the verify-only carry, refused this round

Reference only, not built, not tested. Whole-file copies, as they stood at commit `291d72d6c` (branch `pqz-pool-l2-u`,
before the pool L2 plan's Task U2; backup, not delete), of the deploy code that the
[Falcon precompile spec](../../../../docs/superpowers/specs/2026-12-08-fndsa-precompile.md) revision 10, FP-16 (owner
2026-12-08, §0 items 6 and 7 (d)), takes out of the build. What is left in its place is one named refusal each:
`DRAFT_PROBE_UNAVAILABLE` (a chain profile with `probe_draft_precompiles`, read in `DeployBase._refuseDraftProbe`) and
`VERIFY_ONLY_UNAVAILABLE` (a deploy book with `gen_verify_only` entries, read first in `DeployBase._deployUARegistryGen`).

Task U2 (the Draft candidates and the verify-only carry):
- `script/DeployBase.sol`: the Draft probe (`_draftProbe`, `_draftConfirmed`, `DRAFT_PROBE_UNCONFIRMED`, the Draft branch of
  `_mldsaCandidates` and `_mldsaPrecompile`, `_mldsaEdgeRows`, the fuller probe) and the verify-only carry of
  `_deployUARegistryGen` (`_genKinds`' `gen_verify_only` loop, `GEN_DIFFERENTIAL_MISSING`, `_voKind` with
  `GEN_KEY_FORM_IMPOSSIBLE`, `GEN_VERIFY_ONLY_NO_PRECOMPILE`, `GEN_VERIFY_ONLY_UNBOUND`, `GEN_VERIFY_ONLY_CAP`,
  `GEN_PQZ_DEBIT_BOUND`; `VO_VERIFIER_OVERHEAD`, `_voInit`, `_voCreate2`, `_precompileOf`).
- `script/DeployUAGen.s.sol`: its NatSpec on the `gen_verify_only` entries.
- `script/pq_verifiers.py`: the `verify-only` and `differential` subcommands (`differential`, `majority`, `verify_only`,
  `vo_args`, `kat_rows`, `rpc_call`), the Draft candidates (`candidates(i, draft)`, `draft_allowed`, `chain_draft`,
  `edge_rows`); `script/test_pq_verifiers.py`, the cases that pinned them.
- `scripts/deploy.sh` (`smartcontracts/scripts/deploy.sh`): the `evm` chain step that also ran with `UA_GEN_BOOK`.
- `test/ua/UADeploy.t.sol`: `test_deploy_gen2_overGen1_fromBook` (a verify-only kind carried),
  `test_deploy_keyForm1_precompileHome_named`, `test_deploy_verifyOnlyNoPrecompile_named`, `test_deploy_debitBound_named`,
  `test_candidates_default_noDraft`, `test_candidates_flag_withoutBook_refused`, `test_candidates_flag_fullerProbe`,
  `test_deploy_voUnbound_named`, `test_deploy_voDifferentialMissing_named`, `test_deploy_voCapBelowCallGas_named` and their
  helpers; `test/helpers/DeployHarness.sol`, `setDraft` and `voInit`.

Task U3 (one decider for the five PQ verify kinds, FP-9 and FP-13: the chain profile in `chain-uids.json` decides each
kind's backend, nothing handed in), from the same `291d72d6c` copies unless named:
- `script/DeployBase.sol`: the ML-DSA part of `_pqPrecompiles` (the `PqPrecompileProbe` KAT probe and MD-15's refusal of a
  failed probe with `MLDSA_PRECOMPILE=on`), `_pqProbeInit`, `_mldsaPrecompile` (a candidate answering in this run's EVM),
  `_mldsaVerifier` with its handed-in branch (`MLDSA44_VERIFIER` / `MLDSA65_VERIFIER` / `MLDSA87_VERIFIER`, `_mldsaCreate2`'s
  F-6 check), the `mldsa87` part of `_checkGen1Kinds`.
- `script/PqPrecompileProbe.sol` (copied at `146144d83`): its ML-DSA part; `script/onchain/MldsaAlt.s.sol` (copied at
  `146144d83`): its reads of the three `MLDSA<x>_VERIFIER`.
- `scripts/deploy.sh`: the export of the three `MLDSA<x>_VERIFIER` from the chain step.
- `test/ua/UADeploy.t.sol`: `test_mldsa87_precompileOrCache`, `test_mldsaPrecompileFlag`, `test_mldsaProbeFailureRefuses`,
  the `mldsa87` rows of `test_gen1KindGate_pqKinds`; `test/helpers/DeployHarness.sol`: `forceMl`, `setMldsa`, `realPq`,
  `mldsaCandidates`, `mldsaPrecompileOf`, the `ml87` argument of `forcePq`, `setPqz` and `checkGen1Kinds`;
  `test/governance/GovDeploy.t.sol` (copied at `146144d83`): the `mldsa87` verifier handed in to
  `test_deployPqzPublishesEveryKind` and the `0x0134` cases of `test_deployPqzRefusals` with `Mldsa87VerifierStandIn`.

Task U4 (the chain step is a sender, FP-9 "The chain step is a sender" and "Reads"): `u4/script/pq_verifiers.py` and
`u4/script/test_pq_verifiers.py`, whole-file copies at `4fa8963d5`: the sender's own KAT probe of each ML-DSA candidate
(`answers`, `candidates`), the F-6 check of a created wrapper (`PRECOMPILE()`, `held_call`'s verify of the KAT row within
the cap's hold), the `MLDSA<x>_VERIFIER=` lines, the single-RPC reads and sends, and `candidates_own_only` that pinned
them. In their place the step simulates each creation at one pinned block over the node list and sends nothing on a revert
(`PQ_PROBE_FAILED`); `DeployBase` finds each wrapper by its address.

Task U5 (FP-11, FP-13): `u5/script/onchain/verifiers.py` and `u5/script/pqz/e2e.py`, whole-file copies at `106997255`: the
matrix's resolution of each PQ verifier by its position in the base book over one RPC URL, and the standalone e2e's
`MldsaVerifier` deploys at the fixed addresses `0x…5caa0012` / `0x…5caa0013` (`ML44`, `ML65`) at the 200,000 cap. In their
place the matrix resolves each kind by its named deploy field and checks `KIND()` / `PRECOMPILE()` against the deploy JSON
over the node list; the e2e calls the sender and FP-9's per-kind rule (`ml_path`), the cache path at its caps otherwise.

`src/ua/MldsaVerifyOnly.sol` stays in `src/` with its own contract tests (an API is not dropped); the registry's
verify-only path (spec 2026-11-19-registry-verify-only-kinds) is unchanged. The redesign the spec's FP-16 lists is owed in a
later round. The authoritative copy is git history: `git show 291d72d6c:smartcontracts/evm/<path>`.
