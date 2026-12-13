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

`src/ua/MldsaVerifyOnly.sol` stays in `src/` with its own contract tests (an API is not dropped); the registry's
verify-only path (spec 2026-11-19-registry-verify-only-kinds) is unchanged. The redesign the spec's FP-16 lists is owed in a
later round. The authoritative copy is git history: `git show 291d72d6c:smartcontracts/evm/<path>`.
