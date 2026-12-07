### CTR-UA-0047 — `bls12381-multi` (0x0121): key data, id, the stored `ua ‖ s`, no keyHash
- old: — · status: current · owner: yes · date: 2026-11-19 · normative: contracts/accounts.md#CTR-UA-0047 · superseded-by: —

**Rule.** One kind, `0x0121`, weighted t-of-n with a signer bitmap; `d = apk ‖ u16 t ‖ u16 n ‖ n × (pk_i ‖ u16 w_i)`, 2 ≤ n ≤ 64,
`w_i ≥ 1`, `1 ≤ t ≤ Σ w_i`, no other weight bound; no keyHash; `keyPtr` holds `ua ‖ s` (48-byte limbs); `vkLength(0x0121)` = 228
(a flag); `keyOf` returns `apk`; off-chain verifiers take `d`.
**Status.** BUILT on EVM, ua-rs, clientkeys, ua-py / ua-go / ua-cs / ua-dart, the bindings (spec 2026-11-19-bls12381-multi
§0.1; commits in [accounts.md §1.6.2](../contracts/accounts.md#bls12381-multi)). UNAUDITED.
**Why.** One kind covers plain t-of-n (unit weights), weighted thresholds and n-of-n (the stored `apk`, no per-member work);
without a keyHash an old `pop` cannot squat a set; storing `ua` saves the expansion and keccak of `d` on every verify (≈ 15 k
at n = 64) for 32 bytes once; 48-byte limbs save ≈ 6.4 M state gas at n = 64.
**Cost if wrong.** Equivalent access structures under different ids (harmless without a keyHash); a verifier that recomputed
`ua` instead of reading it would accept a forged pointer (the stored-`ua` mutant pins it).
**Source.** Owner 2026-11-19 (the remaining questions as proposed: Q1 one kind, Q2 threshold BLS as a plain `0x0106` key shown
attestation-only; Q4 cap 64 as proposed; Q5 no keyHash as proposed; R2-Q1 `ua` in the key pointer and R2-Q3 no weight bound
beyond `msig`'s, approved; revision 4: all 10 choices approved and revision 4 run — choice 1, off-chain verifiers take `d` —
and the 7 choices approved — choices 1, `vkLength(0x0121)` = 228, and 2, `keyOf` returns `apk`; R2-Q1's two conditions:
`vkLength ≠ 0` and each entry checks its own form's length). Owner 2026-11-19: `bls12381-multi`, number `0x0121`, reserved
since UA design rev 1.3; "no consumer" is not a reason, build it.
