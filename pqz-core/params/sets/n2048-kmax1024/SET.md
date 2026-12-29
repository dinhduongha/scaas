# Parameter set `n2048-kmax1024` (the P6 parameters; not recommended; frozen until the R0 review fix of 2026-10-25, not since)

**Not recommended** (owner 2026-10-25): this set runs under the owner's exception to the β ≥ 450 bar — op 7's
shared randomness at 64 worst-case hints reaches DDGR20 451.92 but dual_hybrid − offset only 443.92 / 444.92 [estimate]
(below), lower margins than every other set. It stays built and tested as the reference set; a deployment picks
`n2304-kmax4096` (the default) or a larger set.

The PQZL parameters main has run since P6 (CTR-PQZ-0003): the set of the committed vectors at the top level of
`smartcontracts/vectors/pqz/`, of the contracts until plan 5h Task 8d part 2 (they build at every set since then: `at-set.sh`), of `pqz-stmt`'s build without a set
feature, of `pqz-ffi`'s default build until 8d part 1 (now `n2304-kmax4096`) and of PQZH (Ligero over the same q). One set per library build: C `PQZ_SET=n2048-kmax1024` (`pqzl/build.sh`), Rust feature
`set-n2048-kmax1024` (crates `pqzl`, `pqz-stmt`, `pqz-ffi`). See [`../README.md`](../README.md) for how sets work.

| Item | Value |
|---|---|
| ring | n = 2048 = k·d, k = 32, d = 64 |
| q | 2^42 − 215 = 4,398,046,510,889 (prime, q ≡ 9 mod 16: l = 4 NTT) |
| Δ | 2^26 − 1 = 67,108,863 (odd) |
| `K_MAX` | 1,024 credits between refreshes; digit sums `M_i` 14 bits, carries 11 bits, `e_T` / `e'` + 2^24 in 25 bits |
| norm bounds | β_s 36 (CBD(1)), β_e 164 (CBD(20)), β_2 64; B_FRESH 11,872 |
| proof MLWE rank (`kmlwe_min`) | 33 (LaZer's default, `set.toml` since the R0 review fix; `e-s1.txt`, the set's first: every one of the 16 specs (txs / txs0 since the three-key round, K3-0004) meets MSIS β 452–461, hiding MLWE uSVP 470, dual_hybrid 462 / 464 at `pqz_delta` 1.00366) |
| encryption, no hints | the cheapest recorded attack: dual_hybrid β 466 / 469, 2^136.1 classical / 2^124.3 quantum; uSVP separately β 476, 2^139.0 / 2^126.1 (`pqzl/params/estimator.txt` §1, "PQZ enc"; `pqzl/params/aprime/aprime.txt` "today enc"; review R0-C10 / Codex 3w u5-7) |
| encryption with hints (op 7 groups) | since the R0 review fix (R0-1, `s_aud` = 2: audited R_TXM groups of 2 legs, 4 without): 64 worst-case hints in both cases, DDGR20 β 451.92, dual_hybrid − offset 443.92 / 444.92 classical / quantum [estimate] (`pqzl/params/anon/hints-s.txt`): the owner exception widened to dual_hybrid ≈ 444 (2026-10-25). Before the fix (groups of 4 + the auditor copy at coefficients 0..15, 80 hints) the recorded exception was DDGR20 446.0 with "dual_hybrid on the hinted instance not measured" (CTR-PQZ-0003, 2026-10-15); the hint study then measured dual_hybrid − offset 437.97 / 438.97 there (review finding F-6: the exception is the dual figure, ≈ 444 now) |
| proofSystemId | PQZL `keccak256("scaas/pqz/lnp22/mlwe-d64k32-q42l4/v7")` = `0xef784a3a…d7a68e` (the 16 headers regenerated 2026-12-02, comment lines only, owner 2026-12-02; v6 `0xa626d57b…d222ee` of the three-key round 2026-11-13, K3-0004b: T-36, retired; v5 `0xc752e7f5…c6cdfe` retired); PQZL_SPLIT_ID `keccak256("scaas/pqz/lnp22/mlwe-d64k32-q42l4/split-v2")` = `0x5be7c364…2db716` (opening tokens, `R_TXS`, K3-0004; `split-v1` `0x953512b6…8f49c0` retired 2026-12-02); PQZH `keccak256("scaas/pqz/pqzh/ligero-fq42-n32756k817t121-keccak256-zk-proven/v4")` = `0x3cf01f83…f58439` (T-35 role tags, T-36; v3 `0x56293621…a7df5d` retired) (set.toml `pqzl_id` / `pqzl_split_id` / `pqzh_id`; decisions CTR-PQZ-0009; the R0 review fix's v4 / v2 and earlier ids retired, gen_set.py `RETIRED`) |
| owner approval | P6 (CTR-PQZ-0003); the v3 id since the Fiat–Shamir fix (CTR-PQZ-0009 F6), its own v4 id since plan 5h Task 8d, v5 since the R0 review fix; kept frozen as the reference set (owner 2026-10-21) until the R0 fix regenerated its reg / dr / audited txm headers (2026-10-25) |
| stored-blob packing width (P46 ruling, owner 2026-10-21) | ⌈log2 q⌉ = 42 bits (every set packs at its own `PACK_BITS`); built in 8d part 2: stored `ct` 10,836 B (64-bit lanes 16,512), `acc` 339 slots |
| `ROLL_MAX` | **80** since the three-key round (decision 2026-11-14 on CTR-PQZ-0041: the holder's signed rollover sizes it, worst case `n` entries + `n` skip marks, an `mldsa65` or 2-of-2 `mldsa65` `msig` holder through the ML-DSA precompile, both relay paths: 11,813,484 at 80 on `uaExecute` with the `msig`, 13,155,770 at 96; `test/pqz/PqzRollSignedGas.t.sol`). Before it, 96 (`set.toml` `roll_max` → `PqzSet.ROLL_MAX`, plan 5h Task 8d part 2b; controller proposal, owner may override): the largest multiple of 16 under 0.75 · 2^24 on both relay paths, the relayed full rollover 11,711,856 gas via `mtxExecute`, 11,870,208 via `uaExecute` (the binding path; 712,704 under; re-measured on the split bytecode, `runs/2026-10-27-metatx-split-gas-n2048-kmax1024.txt`), 112 would be 12,872,336 / 13,030,688 [measured, linear fit on the split bytecode, `runs/2026-10-27-metatx-split-gas-n2048-kmax1024.txt:495,504`; the pre-split scan gave 12,864,324 / 13,021,439, `smartcontracts/evm/runs/2026-10-26-t8d2b-fix-rollscan-n2048-kmax1024.txt`] |
| minimum block gas limit (EIP-8037; owner 2026-11-14, CTR-PQZ-0037) | fits a 60 M block: the worst single transaction of the three-key build is `storePqzScopedPop`, 5,337,972 regular + 43,790,130 state = 49,128,102 (op 1 on an opening token with the auditor, `uaExecute`: 46,049,748; `test/pqz/PqzThreeKeysGas.t.sol`, 2026-11-14) |
| PQZH | yes (Ligero over F_q, `pqzh/ligero`): THE preset (n 32,756, k 817, t 121), `pqzh_set.rs` generated from `set.toml` `[pqzh_preset]`; `MAX_PROOF_PQZH` 327,680, `MAX_INPUT` 524,288 (owner 2026-10-25: the audited R_TXM M = 4 with G = 2 has the bound 279,756 B, input 429,137 B; were 262,144 / 393,216); conditions: [PQZH.md](PQZH.md) |

Proof sizes (committed vectors, `proof_pqzl.json`): TRANSFER 42,729 B, TRANSFER0 42,422, BURN 41,943, REGISTER 28,191,
DISCLOSE-SENDER 28,970; op 7 with the auditor M = 1 / 2 / 4 / 8: 42,771 / 43,575 / 58,319 / 85,126 B (G = 1 / 1 / 2 / 4), without
42,401 / 42,940 / 43,935 / 59,005 B (largest 85,167 B, M8-on-boundary: 13,137 B under `MAX_PROOF` 98,304); PQZH audited M = 4
277,036 B (bound 279,756).

Files: `set.toml` (input), `pqz_set.h`, `rust/set.rs`, `set.json`, `PqzSet.sol` and the 16 `<rel>_params.sage` specs
(generated by [`../gen_set.py`](../gen_set.py)); the LaZer codegen headers `pqz_<rel>_params.h` and their Rust form
`rust/<rel>.rs` (moved here from `pqzl/params/`, whose `*.sage` specs and estimator logs stay the record of how this set's
first headers were made; regenerated by the R0 review fix: `codegen.txt`, nine headers unchanged, reg / dr / txm4 / txm8 /
txm16 new), `e-s1.txt`; the upstream LaZer golden KAT `lazer-3330e48-kat.json`. `e-s0.txt` (GATE MET for the 16
relations; first committed with the 8b gate logs, re-run by the R0 review fix, `145eaf39`).
