### NET-EVM-0007 — EIP-7702 is off on the SCaaS testnet and mainnet
- old: — · status: current · owner: yes · date: 2026-10-30 · normative: networks/evm.md#NET-EVM-0007 · superseded-by: —

**Rule.** EIP-7702 is off on the SCaaS testnet 7622 from its next reset (fs3 Task 13) and on the mainnet 22776 from its
launch. 7622: `"eip7702TransitionTimestamp": 0` is removed from `~dockers/mba-chain-nethermind/genesis.json` (backup
`genesis.json.bak-pre-no7702-20261030`); a reset must start from that chainspec, never from a scratchpad genesis copy
(17 stale copies still enable 7702). 22776: no chainspec exists yet; the launch chainspec must not enable 7702. Customer
chains keep 7702, so the contract rule (CTR-UA-0024, rulings D1–D5) stays on every chain and the forge tests are its proof.
Owner ruling 2026-10-30 (after the 2026-10-29 EIP-7702 hot-wallet drain). Status: decided; chainspec edited 2026-10-30,
effective at the fs3 Task 13 reset; 22776 at launch.
**Why.** SCaaS's own chains need no 7702 (every SCaaS action is relayable and key-signed), and an account that cannot
delegate cannot be swept by a phished authorization.
**Cost if wrong.** Wallets that rely on 7702 batching or sponsorship do not work on 7622 / 22776; the SCaaS testnet can
no longer exercise 7702 end to end.
**Source.** [research/eip7702-node-check-2026-10-30.md](../research/eip7702-node-check-2026-10-30.md) (throwaway node with the new chainspec: type-4 refused, `eth_estimateGas` -32603 "EIP-7702 is not enabled", `eth_sendRawTransaction` -32000 `InvalidTxType`; legacy and EIP-1559 transfers mined; the backup chainspec mined the same type-4 transaction); [research/eip7702-audit-2026-10-30.md](../research/eip7702-audit-2026-10-30.md) §1.

**Addendum (2026-10-31): verified on 7622.** The fs3 Task 13 reset started from `~dockers/mba-chain-nethermind/genesis.json` (`grep -c 7702` = 0 before and after `patch-chainspec.py`); on the live node a type-4 transaction with a fixed gas limit and a distinct raw type-4 transaction through `eth_sendRawTransaction` were both refused with `-32000 InvalidTxType: Transaction type in Custom is not supported`, and an EIP-1559 transfer mined. Log `pqz-core/nethermind/runs/2026-10-31-pqz6-live.txt`. Status: **done** for 7622 (branch `fs3-t13-rollout`, fs3 Task 13 phase C).
