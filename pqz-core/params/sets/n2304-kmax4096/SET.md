# Parameter set `n2304-kmax4096` (the default set)

Candidate E of the n-study (plan 5h Task 7c), approved by the owner on 2026-10-21; it supersedes the approved
[`n2560-kmax16384`](../n2560-kmax16384/SET.md) (n 2560, `K_MAX` 16,384) as the target of plan 5h Task 8. The default set of the `pqzl` crate, of
`gate.sh` and, since plan 5h Task 8d part 1, of `pqz-ffi` (the node's library, owner 2026-10-21: the default set on
chain) and, since plan 5h Task 8d part 2, of the contracts (the committed `smartcontracts/evm/src/pqz/PqzSet.sol`). Input:
[`set.toml`](set.toml); every other file here is derived (see [`../README.md`](../README.md)).

| Item | Value |
|---|---|
| ring | n = 2304 = k·d, k = 36, d = 64 |
| q | 61,275,424,977,257 ≈ 2^45.80 (prime, q ≡ 9 mod 16: l = 4 NTT; q − 1 divisible by 2^3·19·43·431, PQZH's radices) |
| Δ | ⌊q / 2^18⌋ = 233,747,196 (even: a rounding tie at \|noise\| = Δ/2 ≈ 2^26.8 is possible in principle, never for an honest ciphertext, whose noise stays below E = 2^26; `pqz_dec` rounds ties up, the prover's M_i half away from zero, as before; noted for the 8b review) |
| `K_MAX` | 4,096; digit sums `M_i` 16 bits, carries 13 bits, `e_T` / `e'` + 2^26 in 27 bits |
| norm bounds | β_s 38 (CBD(1)), β_e 173 (CBD(20)), β_2 64; B_FRESH 13,212; worst case 4,095 · B_FRESH = 54,103,140 < E = 2^26 (margin 1.24), mint margin 3.08 (`worstcase_noise.json`) |
| proof MLWE rank (`kmlwe_min`) | 36 (`e-s1.txt`: every one of the 16 specs (txs / txs0 since the three-key round, K3-0004) meets MSIS β 463–472, hiding MLWE uSVP 472, dual_hybrid 465 / 466 at `pqz_delta` 1.00366) |
| encryption, no hints | uSVP β 496; full estimate 2^142.2 classical / 2^129.6 quantum (dual_hybrid β 487 / 489) (`pqzl/params/n-study/enc-n.txt`, row 18) |
| encryption with hints (op 7 groups) | since the R0 review fix (R0-1, `s_aud` = 3: audited groups of 3 legs, 32·3 = 96 worst-case hints): DDGR20 β 463.04, dual_hybrid − offset 453.04 / 456.04 [estimate: a 3-β margin on a heuristic, `pqzl/params/anon/hints-s.txt`] — `s_aud` here rests on that heuristic: the lattice-estimator has no hints, so the study runs dual_hybrid on LWE(n − h) and subtracts the primal offset uSVP(n − h) − DDGR20(h); no hinted dual estimate exists; `s` = 4 would give 443.21 / 445.21, the direction is conservative and the smaller `s` was chosen (Fable's R0 review, decisions CTR-PQZ-0004 Change 2026-10-26); groups of 4 without the auditor (64 hints): 473.91, 463.91 / 466.91; was 468.47 / 458.47 at 80 hints |
| e_s0 | budget, exactness of every norm proof (16 relations incl. txm4 / txm8, txs / txs0) and Fiat–Shamir rounds (λ = 4 read from the headers: 183.20 bits; the final challenge from the η-filtered set the cores sample since the R0 review fix, R0-C3: P = 0.9143, 2/\|C\| = 2^-129.67): MET (`e-s0.txt`) |
| proofSystemId | PQZL `keccak256("scaas/pqz/lnp22/mlwe-d64k36-q46l4/v7")` = `0x9c2af7b3…f1e0e2` (the 16 headers regenerated 2026-12-02, comment lines only, owner 2026-12-02; v6 `0x41852bdc…a504fc` of the three-key round 2026-11-13, K3-0004b: T-36, retired; v5 `0xef1ffbcb…90336e` retired); PQZL_SPLIT_ID `keccak256("scaas/pqz/lnp22/mlwe-d64k36-q46l4/split-v2")` = `0x63c37fa4…6a3194` (opening tokens, `R_TXS`, K3-0004; `split-v1` `0xbcebf7a0…d87a43` retired 2026-12-02); PQZH `keccak256("scaas/pqz/pqzh/ligero-fq46-n45752k952t120-keccak256-zk-proven/v4")` = `0x13c3adfc…ed70d6` (T-35 role tags, T-36; v3 `0x046859a8…944ead` retired) (set.toml `pqzl_id` / `pqzl_split_id` / `pqzh_id`; decisions CTR-PQZ-0009; the R0 review fix's v4 / v2 and earlier ids retired, gen_set.py `RETIRED`) |
| owner approval | 2026-10-21 (supersedes the approved `n2560-kmax16384`; progress.md) |
| stored-blob packing width (P46 ruling, owner 2026-10-21) | ⌈log2 q⌉ = 46 bits (P46: 4 coefficients per 23 bytes); `PqzSet.sol` `PACK_BITS`; built in 8d part 2: stored `ct` 13,340 B (64-bit lanes 18,560), `acc` 417 slots |
| `ROLL_MAX` | **64** since the three-key round (decision 2026-11-14 on CTR-PQZ-0041: the holder's signed rollover sizes it, worst case `n` entries + `n` skip marks, an `mldsa65` or 2-of-2 `mldsa65` `msig` holder through the ML-DSA precompile, both relay paths: 11,929,549 at 64 on `uaExecute` with the `msig`, 13,382,678 at 80; `test/pqz/PqzRollSignedGas.t.sol`). Before it, 80 (`set.toml` `roll_max` → `PqzSet.ROLL_MAX`, plan 5h Task 8d part 2b; controller proposal, owner may override): the largest multiple of 16 under 0.75 · 2^24 on both relay paths, the relayed full rollover 12,119,170 gas via `mtxExecute`, 12,277,522 via `uaExecute` (the binding path; 305,390 under; re-measured on the split bytecode, `runs/2026-10-27-metatx-split-gas-n2304-kmax4096.txt`), 96 would be 13,390,402 / 13,548,754 [measured, linear fit on the split bytecode, `runs/2026-10-27-metatx-split-gas-n2304-kmax4096.txt:495,504`; the pre-split scan gave 13,382,390 / 13,539,505, `smartcontracts/evm/runs/2026-10-26-t8d2b-fix-rollscan-n2304-kmax4096.txt`] |
| minimum block gas limit (EIP-8037; owner 2026-11-14, CTR-PQZ-0037) | fits a 60 M block: the worst single transaction of the three-key build is op 1 on an opening token with the auditor, `uaExecute`, 7,123,864 regular + 47,218,860 state = 54,342,724 (`storePqzScopedPop` 52,634,283; `test/pqz/PqzThreeKeysGas.t.sol`, 2026-11-14) |
| on chain | the SCaaS testnet's set: image `scaas/nethermind-pqz:2.2.0-pqz5` (library `dd0e7668…`, `OP_SELFTEST` `d6c01fbc…`) with provisional rows (`pqz-core/nethermind/chain/engine-pqz-provisional-n2304.json`) since 2026-10-26; measured gas per relation: [`../README.md`](../README.md#one-transactions-gas-per-relation-measured-plan-5h-task-8d-part-2b) |
| PQZH | built (plan 5h Task 8c part 2): preset B (radices 2/7/17/19/43/431, n 45,752, k 952, t 120; owner 2026-10-22), `pqzh_set.rs` generated from `set.toml` `[pqzh_preset]`; `MAX_PROOF_PQZH` 327,680 (owner 2026-10-25: the audited R_TXM M = 4 with G = 2 has the bound 296,248 B; was 262,144), `MAX_INPUT` 524,288; in pqz-ffi, the vectors and the gate; conditions: [PQZH.md](PQZH.md) |
| upstream KAT | `lazer-3330e48-kat.json`: pqz-core = upstream LaZer 3330e48 (+ HEXL), 19/19 |

Proof sizes of the vectors at the current ids (`smartcontracts/vectors/pqz/n2304-kmax4096/proof_pqzl.json` under PQZL
`…/v7`, byte-identical C = Rust = wasm32; one honest proof each, fixed `rnd32`, so a point measurement, not a protocol
maximum): TRANSFER 46,698 B, TRANSFER0 46,321, BURN 45,838, REFRESH 45,829, REGISTER 30,386, DISCLOSE-SENDER 30,811,
-RECEIVER 31,551, -AUDITOR 31,562; op 7 with the auditor M = 1 / 2 / 4 / 8: 46,701 / 47,500 / 63,887 / 80,321 B
(G = 1 / 1 / 2 / 3), without 46,351 / 46,863 / 47,851 / 64,593 B (largest 80,321 B, the M = 8 row; M8-on-boundary
80,288 B; 17,983 B under `MAX_PROOF` 98,304); the split transfer (`proof_pqzl_split.json`, `PQZL_SPLIT_ID` `…/split-v2`)
61,321 / 60,934 B with / without the auditor. Measured at PQZL v6 (the three-key round's vectors): TRANSFER 46,660,
REGISTER 30,379, the largest op 7 row 80,288 B; at PQZL v5 (the R0 review fix's vectors): TRANSFER 46,662,
REGISTER 30,381, the largest op 7 row 80,290 B (core L0 review 2026-12-02, Codex A-12). PQZH audited M = 4 293,112 B
(bound 296,248). Object sizes: pk 18,432 B, ciphertext 18,560 B, op 1
statement 93,312 B (auditor on). Heap: C prover arena peaks after the R0 review fix (the gate's bench,
`pqz-core/runs/gate/n2304-kmax4096-fnv-c.jsonl`) 380 MB (R_TX) / 471 MB (R_TXM M = 2) / 1,345 MB (R_TXM M = 8 with the
auditor: needs `PQZ_ARENA_MB=2048`); before it 117 MB (R_REG) … 937 MB (R_TXM M = 8), `pqzl/runs/t8b-n2304-bench.txt`;
Rust peaks in the 8b report.

Files: `set.toml` (input), `pqz_set.h`, `rust/set.rs`, `set.json`, `PqzSet.sol`, `<rel>_params.sage` (gen_set.py),
`pqz_<rel>_params.h` + `codegen.txt` (LaZer codegen), `rust/<rel>.rs` (to_rust.py), `e-s1.txt`, `e-s0.txt`,
`lazer-3330e48-kat.json` (+ `-build.txt`). The first generator of these specs, `gen_pa.py` / `regen.sh`, is kept in
[`../legacy/n2304-kmax4096/`](../legacy/README.md).
