### CTR-UA-0050 — `bls12381-multi`: surplus on the verify path, the minimal form on every stored path through `verifyMinimal`
- old: — · status: current · owner: yes · date: 2026-11-19 · normative: contracts/accounts.md#CTR-UA-0050 · superseded-by: —

**Rule.** `σ ‖ signers` (160 B) in the ABI, named `signature` / `signers` at the node, the SDK and every client API (one hex:
`HEX_ARGS_REFUSED`); `W(S) ≥ t` on `requireAuthorized`; every stored or hash-committed path also requires every signer
necessary, through `IUAMinimalVerifier.verifyMinimal`; an `msig` member of kind `0x0121` by a direct call from the `msig` library
with the verifier from a fourth appended word; `apk(S)` pinned (stored, add, subtract with a per-component Fp negation).
**Status.** BUILT on EVM (`f5f30b48c`, `f1e88035b`), the node (`d02f07d32`), scaas-sdk (`ed0b3ab37`). UNAUDITED. A stored path
whose generation has no `0x0121` verifier is `false`: a gen-2 `msig` whose `0x0121` member is a gen-1 record can never accept
that slot (controller call, owner auto-run 2026-11-19: kept as stated in spec §5.3; the planned verify-only / N-generations
round, spec `2026-11-19-registry-verify-only-kinds.md`, resolves it: writes go to `holderOf(member)`).
**Why.** Extra signers keep the hot path cheap at near-n; stored evidence stays canonical, so a front-runner cannot store a
different `pop` for the same record (review F2's second option).
**Cost if wrong.** A non-canonical stored signature; a stored path that took `verify` would accept surplus evidence.
**Source.** Owner 2026-11-19: Q7 extra signers allowed; Q6 named fields (the remaining questions as proposed, review F6); revision 4: the N1
mechanism approved (direct call, no new registry entry), the plan's choices 2 (`minimal: bool` in ua-rs and clientkeys) and 5
(`UASafeVerifier` `enum Mode { Verify, Minimal, Pop }`), the seven choices 3 (Fp negation, not a third pairing pair or a G2MSM by
`r − 1`) and 4 (the fourth word `_lib` appends, not a getter).

Change (controller call, owner auto-run 2026-11-20; the Fable build review of 2026-11-19, findings B1–B3, kept outside the
tracked files; status: BUILT on EVM and the node, UNAUDITED): (B1) old, a gen-2 `msig` could list a gen-1 `0x0121` member
whose slot can never sign there (every stored path `false`, the hot path counting accepted slots only); new,
`UARegistryRegLib._slotCap` refuses a surplus-form member of a kind the generation does not verify (`UAMemberUnknown`), at
registration and update. (B2) old, the node refused the packed 160 bytes as `HEX_ARGS_REFUSED` (spec §5.1) without saying it
can only do so beside `signers`; new, the rule as enforced: refused beside `signers`; a `UASig` without `signers` is every
other kind's (no kind without a chain read; `schnorr-bls12381` is 160 bytes too) and reaches the chain; an `msig` slot of a
group is named `{index, members, sig: σ, signers}` (`InnerSig` `{index, sig: σ, signers}`), the node packing `sig`. (B3) a
test row for `updateMsig` with a group member (the route through `UARegistryAuxLib._core`): surplus refused, minimal accepted.
