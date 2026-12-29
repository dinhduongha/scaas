# OP Sepolia (`op-testnet`)

Public EVM testnet. Row `op-testnet` of [`chain-uids.json`](../../../chain-uids.json): chain id **11155420**, genesis hash
`0x102de6ffb001480cc9b8b548fd05c34cd4f46ae4aa91759393db90ea0409887d`, chain_uid `0x07d002d53ea41a1f9bfd3267bdbd45df3b27b72fc547681296a27900eb7ae9a8` (derived, NET-ALL-0022), network `testnet`.

**EVM tier** ([NET-EVM-0020](../../../../../docs/networks/evm.md#NET-EVM-0020), owner 2026-11-26): *Tier 3: not yet eligible.* Block 40 M: `mldsa44`, `mldsa65`, `mldsa87` and PQZ disabled.

Chain profile [`chain-profile.json`](chain-profile.json) (`draft`, SDK plan T40), from the probes of 2026-11-22
(`clients/scaas-rpc/runs/2026-11-22-evm-probes.py`; summary `2026-11-22-evm-probes-summary.txt` beside it; one sample each, the
24-h and 7-day windows of NET-EVM-0019 still to run):

- **Fork:** `osaka` by opcodes and the head's fields. A SCaaS set deploys after the chain's Amsterdam fork (NET-EVM-0006).
- **Caps:** runtime 24,576 B, init code 49,152 B; block gas limit 40,000,000 (read 2026-11-22);
  per-transaction cap none detected.
- **Finality:** `tag finalized`: H7 served it and never moved back in the first sample.
- **Transaction type:** 2 (the head carries an EIP-1559 base fee).
- **L1 fee:** `op-stack`: `GasPriceOracle.getL1Fee` (0x420…000F) over the unsigned transaction, added to the quote (the node: `params.l1_fee = "op-stack"`; the SDK: plan T38).
- **EIP-2537:** present (Zether on the precompile).
- **Note:** txGasCap: none detected (an eth_call on op-reth may not apply EIP-7825).
- **No PQZ or ML-DSA precompile** on this chain: PQZ runs OFFCHAIN (the proof checked by the contract verifier) or the PQZ
  kinds stay off; ML-DSA runs on the registry's expanded-key cache; nothing here assumes a precompile.
- **Explorer:** Etherscan v2, `sepolia-optimism.etherscan.io`; verification (NET-EVM-0012) with the API key named by `VERIFY_API_KEY_ENV`; the key
  itself never enters the repo.
- **RPC:** from the environment, passed to `smartcontracts/scripts/deploy.sh evm <rpc>`; no URL or key committed.
- **Disabled kinds** (owner 2026-11-22: the kinds disabled, ARCH-POS-0018 confirmed, decisions CLI-SDK-0032):
  each PQ kind's largest transaction, regular and regular + EIP-8037 state gas (Amsterdam, measured), against the block gas limit 40,000,000 by
  accounts.md's MD-5 rule (regular × 1.05 < 2^24, total × 1.05 within the limit); `chain-profile.json` `disabledKinds`; the SDK
  refuses a disabled kind `KindDisabled` before anything is signed:

  | Kind | Largest transaction | Regular | Total | Total × 1.05 | Verdict |
  |---|---|---|---|---|---|
  | `mldsa44` | cache part 0 | 9,740,000 | 41,455,370 | 43,528,138 | **disabled** |
  | `mldsa65` | cache part 1 | 10,230,000 | 43,512,090 | 45,687,694 | **disabled** |
  | `mldsa87` | cache part 2 | 10,730,000 | 45,578,810 | 47,857,750 | **disabled** |
  | `fndsa512` | register | 2,734,649 | 9,119,339 | 9,575,305 | fits |
  | `slhdsa128s` | register | 1,116,222 | 14,362,962 | 15,081,110 | fits |
  | `fndsa1024` | verify cap (register not measured) | 5,250,000 | 5,250,000 | 5,512,500 | fits |
  | PQZ (`pqz`) | an operation ≈ 43 M; `storePqzPop` 49.1 M at `n2304-kmax4096` | — | ≈ 43,000,000 | ≈ 45,150,000 | **disabled** |

  `mldsa44` is disabled by the same rule: its cache part (41.5 M) is above the limit too (the ruling's text names
  `mldsa65`, `mldsa87` and PQZ; the probe table had not carried `mldsa44` then).
