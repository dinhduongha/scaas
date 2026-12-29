# BNB Smart Chain testnet (`bsc-testnet`)

Public EVM testnet. Row `bsc-testnet` of [`chain-uids.json`](../../../chain-uids.json): chain id **97**, genesis hash
`0x6d3c66c5357ec91d5c43af47e234a939b22557cbb552dc45bebbceeed90fbe34`, chain_uid `0x7409872130b1504b545b446c7ffd215135525706d34fd389fd166a3ea86bfb5a` (derived, NET-ALL-0022), network `testnet`.

**EVM tier** ([NET-EVM-0020](../../../../../docs/networks/evm.md#NET-EVM-0020), owner 2026-11-26): *Tier 3: not yet eligible.* Not measured: no `chain-profile.json` (controller classification, owner may move it).

- **No PQZ or ML-DSA precompile** on this chain: PQZ runs OFFCHAIN (the proof checked by the contract verifier) or the PQZ
  kinds stay off; nothing here assumes a precompile.
- **Explorer:** BscScan (Etherscan v2 API), `testnet.bscscan.com`; verification (NET-EVM-0012) with `VERIFY_EXPLORER=etherscan` and the API key named by
  `VERIFY_API_KEY_ENV` (e.g. `ETHERSCAN_API_KEY`); the key itself never enters the repo.
- **RPC:** from the environment, passed to `smartcontracts/scripts/deploy.sh evm <rpc>`; no URL or key committed.
- A real deploy needs this chain's Amsterdam fork (`evm_version = "amsterdam"`, `foundry.toml`).
