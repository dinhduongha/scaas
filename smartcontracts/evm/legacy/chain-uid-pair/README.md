# legacy/chain-uid-pair — the chain-pair rule and its deploy gate, retired

Reference only, not built, not tested. Whole-file copies, as they stood before plan
[`2026-12-02-chain-uid-derived.md`](../../../../docs/superpowers/plans/2026-12-02-chain-uid-derived.md) T3 (backup, not
delete), of the code that NET-ALL-22's derived `chain_uid` retired:

- `script/DeployBook.sol`: `_requireKindHere`, `_bookKinds`, `bookKinds`, `_bookKindsAt` (the deploy gate:
  `HOME_CHAIN_SHARED_GENESIS`, `KIND_UNKNOWN`), and the table read by the pair `(chainId, chainUid)` with `chainUid` the raw
  genesis hash; its six callers sat in `script/DeployBase.sol` (`_deployTokenFactory`, `_deployPqChat`, `_deployPqVault`,
  `_deployUARegistry`, `_deployUARegistryGen`) and `script/onchain/PqChat.s.sol`.
- `script/deploybook.py`: `kind_check` and the `kind-check` CLI; the resolver by `(chainId, raw block 0)`.
- `scripts/deploy.sh` (`smartcontracts/scripts/deploy.sh`): the kind loop over `kind-check`.
- `chain-uids.json` (`smartcontracts/evm/chain-uids.json` at the parent of T3's table commit `ae7d0371a`): the table those
  copies read, with `homeChainKinds`, `otherKinds` and their notes and `chainUid` the raw genesis hash (review D-9).
- Their tests: `script/test_deploybook.py` (`home_chain_kinds_refused`), `test/governance/DeployBook.t.sol`
  (`test_homeChainKindsRefused`, `test_kindGateWhereCreated`, `test_registryRefusedOnSharedGenesis`) and
  `test/governance/GovDeploy.t.sol` (`test_pqVaultRefusedOnSharedGenesis`).

Why: one genesis shared by two chains (ETH and ETC, Avalanche C-Chain and Fuji) now gives two `chain_uid` words, so a
record bound to `chain_uid` alone names one chain; the kind lists `homeChainKinds` / `otherKinds` left `chain-uids.json`
(spec [`2026-12-02-chain-uid-derived.md`](../../../../docs/superpowers/specs/2026-12-02-chain-uid-derived.md) §5, §8).
The authoritative copy is git history: `git show <commit>:smartcontracts/evm/<path>` at the parent of the T3 commit.
