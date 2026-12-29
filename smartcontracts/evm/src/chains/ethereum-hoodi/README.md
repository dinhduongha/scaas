# Ethereum Hoodi (`ethereum-hoodi`)

Public EVM testnet, Ethereum's second testnet beside Sepolia (its key keeps its own name, NET-EVM-0013). Row `ethereum-hoodi` of
[`chain-uids.json`](../../../chain-uids.json): chain id **560048**, genesis hash
`0xbbe312868b376a3001692a646dd2d7d1e4406380dfd86b98aa8a34d1557c971b`, chain_uid `0x66be7cea77edc35f11a2d398b586079fb8768f2c14dd0ba4638a930e55dd7379` (derived, NET-ALL-0022), network `testnet`.

**EVM tier** ([NET-EVM-0020](../../../../../docs/networks/evm.md#NET-EVM-0020), owner 2026-12-16): **Tier 1: supports Glamsterdam.** Amsterdam since its Glamsterdam fork on 2026-12-15: runtime 65,536 B and init 131,072 B measured; the contract set deploys today.

Chain profile [`chain-profile.json`](chain-profile.json) (`draft`), from JSON-RPC reads of 2026-12-15 and 2026-12-16 on three
public endpoints (publicnode, drpc, ethpandaops), which returned the same block hash; no transaction was sent (`eth_simulateV1`,
`eth_createAccessList`, `eth_estimateGas` from a fixed address; one sample each, the 24-h and 7-day windows of NET-EVM-0019 still to run):

- **Fork:** `amsterdam`. Glamsterdam activated at epoch 143,616 (slot 4,595,712), 2026-12-15 19:12:24 UTC; the first block with
  `blockAccessListHash` (EIP-7928) is 4,219,717 ([EF blog 2026-12-01](https://blog.ethereum.org/2026/12/01/glamsterdam-hoodi-reschedule),
  [EIP-7773](https://eips.ethereum.org/EIPS/eip-7773)). The node and the SDK detect Amsterdam by that header field.
- **Caps:** runtime 65,536 B (65,537 B refused), init code 131,072 B (131,073 B refused), EIP-7954; per-transaction regular gas
  16,777,216 (EIP-7825, regular gas only under EIP-8037: an ≈ 18.2 M execution loop failed with a 166 M allowance). Block gas limit
  187,934,814 (read at block 4,221,420, 2026-12-16), still rising by the validators' ±1/1024 vote from 60,000,000 at the fork
  towards the 200,000,000 announced with the activation (EF blog 2026-12-01); the settled value is UNCONFIRMED on chain.
- **State gas (EIP-8037):** 1,530 gas per byte (code deposit slope measured 1,530.29 with the hash and initcode-word charges); a new
  slot 97,920, a new account 183,600.
- **Finality:** `tag finalized` (the beacon chain's finalized block; served on every endpoint read).
- **Transaction type:** 2 (the head carries an EIP-1559 base fee).
- **L1 fee:** none.
- **EIP-2537:** present (`eth_config` lists the seven BLS12-381 precompiles; Zether on the precompile).
- **Fit:** every kind fits the block read: the largest transaction the repository measures, a full PQ registration with its
  PQZ proof at 84.7–108.9 M (`TODO.md`; × 1.05 ≤ 114.4 M), is below 187.9 M; nothing is disabled (`disabledKinds` absent), as on
  Sepolia.
- **No PQZ, ML-DSA or Falcon precompile** on this chain (`eth_config`): PQZ runs OFFCHAIN (the proof checked by the contract
  verifier) or the PQZ kinds stay off; ML-DSA runs on the registry's expanded-key cache; nothing here assumes a precompile
  ([ARCH-POS-0018](../../../../../docs/decisions/ARCH-POS-0018.md)).
- **Explorer:** Etherscan v2, `hoodi.etherscan.io`; verification (NET-EVM-0012) with the API key named by `VERIFY_API_KEY_ENV`; the key
  itself never enters the repo.
- **RPC:** from the environment, passed to `smartcontracts/scripts/deploy.sh evm <rpc>`; no URL or key committed.
