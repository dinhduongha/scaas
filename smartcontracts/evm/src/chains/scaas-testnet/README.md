# SCaaS testnet — Nethermind private, Clique

Chain đích **đầu tiên** cho Zether (quyết định #5: gas không phải ràng buộc, nên
chạy private trước).

**EVM tier** ([NET-EVM-0020](../../../../../docs/networks/evm.md#NET-EVM-0020), owner 2026-11-26): **Tier 1: supports Glamsterdam.** Amsterdam from block 1, runtime ceiling 131,072 B; the contract set deploys today.

| | |
|---|---|
| chainId | **22779** (`0x58fb`) from the reset before the pre-freeze tag (owner 2026-11-26, [NET-EVM-0002](../../../../../docs/networks/evm.md#NET-EVM-0002); the SCaaS mainnet is 22777); before it 7622 (`0x1dc6`, 2026-10-07 to that reset) and 9000 (`0x2328`), which is also Evmos Testnet. Genesis was reset: state started empty, every contract redeployed |
| genesis hash | `0x4fae5254…1ab2` from that reset, chain_uid `0xe3faa0cd…2e19` (derived, NET-ALL-0022; computed, [NET-EVM-0002](../../../../../docs/networks/evm.md#NET-EVM-0002)); the first one, `0x24e43dcbfc9624b23bf89409acd104d6e5671e2c41d8c192373d65519321c464` (UA R330), stays the client vectors' fixed constant |
| client | Nethermind 1.39.0 |
| consensus | Clique, period 5s, **một** signer `0xdE36845C…` |
| gasLimit | `0x1000000` = 16.777.216 |
| maxCodeSize | **64 KiB** (`0x10000`) from block 6432 (2026-10-11, owner: ahead of Glamsterdam); 24,576 before. Probed: 65,536 B deploys, 65,537 B refused |
| EVM thực tế | **through Fusaka + BPO2** (since the 2026-08-31 chainspec fix) |
| MinGasPrice | 0 (base fee 0, gas free) |

## Forks (current state)

The chain runs every fork through Fusaka + BPO2: PUSH0, TSTORE/TLOAD, MCOPY, BASEFEE and CLZ are live; all seven
BLS12-381 precompiles (EIP-2537) answer with the right byte counts; EIP-7951 (secp256r1 at `0x100`), EIP-7825
(16,777,216 gas per-transaction cap), EIP-7623 and EIP-7934 are active. Build with `FOUNDRY_PROFILE=scaas-testnet`
(`evm_version = "osaka"`, `foundry.toml`). The precompiles for both Zether curves (bn254 and BLS12-381) are available.

History: before 2026-08-31 the genesis declared Geth-style fork keys (`londonBlock: 0`, `pragueBlock: 0`, …) that
Nethermind silently ignores, so the chain ran pre-London (no base fee, no PUSH0, no EIP-2537) and this chain profile had to
be `berlin`. The chainspec was rewritten with Nethermind keys; details in
`~dockers/mba-chain-nethermind/pqz-nethermind/README-chainspec.md` (the chain's directory of the stack since owner
2026-11-20). Lesson kept: Nethermind ignores unknown transition keys
without a log line, so every activation is **probed**, never trusted (`TRAPS.md` §"Private chain").

Classical Zether is open on every chain with EIP-2537, this one included (owner ruling 2026-10-31, CTR-ZTH-0052). PQZ (post-quantum
zero knowledge, a separate item from classical Zether) runs on any chain whose `PQZ` precompile passes the self-test (CTR-PQZ-0001) — today only this chain
(`docs/history/specs/2026-10-06-pq-zether-design.md`, precompiles `0x…0F01`/`0x…0F10`).

## gasLimit có đủ không

Đủ cho spike đo gas per-transaction. Một `transferConfidential` với ring = 2 nằm
dưới 16,7 M. Nếu sau này bật batch lớn hoặc ring lớn thì phải nâng — nâng gasLimit
trên Clique làm được **không cần reset** (signer vote), khác với đổi genesis.
