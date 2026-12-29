# Linea (`linea-mainnet`)

Public EVM mainnet. Row `linea-mainnet` of [`chain-uids.json`](../../../chain-uids.json): chain id **59144**, genesis hash
`0xb6762a65689107b2326364aefc18f94cda413209fab35c00d4af51eaa20ffbc6`, chain_uid `0xfddbd90e55b1506df8a00bdb10da4083f9e42cceffcbcbd64e0682764e83fe89` (derived, NET-ALL-0022), network `mainnet`.

**EVM tier** ([NET-EVM-0020](../../../../../docs/networks/evm.md#NET-EVM-0020), owner 2026-11-26): Tier 2: deployable once the chain raises its code size. Block 2,000 M, every kind fits; `osaka`, runtime 24,576 B (controller classification, owner may move it).

Chain profile [`chain-profile.json`](chain-profile.json) (`draft`, SDK plan T40), from the probes of 2026-11-22
(`clients/scaas-rpc/runs/2026-11-22-evm-probes.py`; summary `2026-11-22-evm-probes-summary.txt` beside it; one sample each, the
24-h and 7-day windows of NET-EVM-0019 still to run):

- **Fork:** `osaka` by opcodes and the head's fields. A SCaaS set deploys after the chain's Amsterdam fork (NET-EVM-0006).
- **Caps:** runtime 24,576 B, init code 49,152 B; block gas limit 2,000,000,000 (read 2026-11-22);
  per-transaction cap none detected.
- **Finality:** `tag finalized`: H7 served it and never moved back in the first sample.
- **Transaction type:** 2 (the head carries an EIP-1559 base fee).
- **L1 fee:** priced in the gas price Linea gives (`linea_estimateGas`, served by the chain's own RPC, not by every provider).
- **EIP-2537:** present (Zether on the precompile).
- **Note:** finalized is L1 finality only on providers that serve it (rpc.linea.build); two providers answered finalized = head (H5 FAIL); txGasCap none detected.
- **No PQZ or ML-DSA precompile** on this chain: PQZ runs OFFCHAIN (the proof checked by the contract verifier) or the PQZ
  kinds stay off; ML-DSA runs on the registry's expanded-key cache; nothing here assumes a precompile.
- **Explorer:** Etherscan v2, `lineascan.build`; verification (NET-EVM-0012) with the API key named by `VERIFY_API_KEY_ENV`; the key
  itself never enters the repo.
- **RPC:** from the environment, passed to `smartcontracts/scripts/deploy.sh evm <rpc>`; no URL or key committed.
