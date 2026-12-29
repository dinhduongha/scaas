<a id="CTR-GOV-0022"></a>
### CTR-GOV-0022 — PQZ_PROOF: bit 24, the PQZ kinds, any holder, effect from the next debit, disabling freezes the value
- old: — · status: current · owner: yes · date: 2026-11-07 · normative: decisions/CTR-GOV-0022.md#CTR-GOV-0022 · superseded-by: —

**Rule.** Bit 24 `PQZ_PROOF` is a power of the PQZ kinds 4, 5, 12, 13, held by any holder (an EOA, a single-key UA, an `msig`, a contract), in `ISSUER_BITS`, never contract-only and never delay-relaxed (`RegulatedBase._delayedRelaxBits` stays 5, 6, 7); a plain PQZ kind's `roles.issuer` takes bit 24 alone. `setProofStore(uint8 next)` is `use(24)`: `ProofStoreInvalid(next)` for 2 and above, a no-op on the current value, else `ProofStoreSet(previous, next)`, applied from the next debit ([pq-zero-knowledge.md CTR-PQZ-0035](../contracts/pq-zero-knowledge.md#CTR-PQZ-0035)). `disableFeature(24)` freezes `proofStore` at its value. Relayed through the `GovernanceRouter`: `mtxSetProofStore` over `UASetProofStore`, fee mode `NONE`; the token's own allow-list is unchanged (a direct entry). `governance_bits.json` row 24 carries its name and sentence.
**Status.** BUILT on branch `ua-mtx-merge`: T61 `6fb7a845`, `d4ae676d` (tests `test/governance/GovProofBit.t.sol`); UNAUDITED. The freeze question of the proof-path spec §5, answered by T60's matrix: LOG changes no 2^24 verdict (PQZH LOG costs 0 regular under the EIP-7976 floor), so disabling bit 24 takes no debit away on 2^24; one 64 M node-limit row differs (`n2560-kmax16384` PQZL op 7 M = 8, no auditor, direct).
**Why.** O4, O10: the proof storage mode is the holder's operational choice, not a protocol constant, and a token that gives it up must keep one fixed mode.
**Cost if wrong.** A holder that switches to LOG raises every debit's cost (PQZL +380 k to +874 k regular); one that switches to NONE leaves rebuilding a past statement to the transaction's calldata.
**Source.** Owner rulings O4, O10 (proof-path spec, approved 2026-11-07); spec `superpowers/specs/2026-11-06-pqz-proof-path.md` §5, §12; plan T61.
Change (owner 2026-11-13, [CTR-GOV-0028](CTR-GOV-0028.md)'s Change; status: BUILT, build 3zb + 3zc, branch `burner-wrap-caps`; UNAUDITED): the holder's direct entry carries the chain word, checked after the caller and before any write: `setProofStore(uint8 next, bytes32 chainUid_)`; `UASetProofStore` signs `bytes32 chainUid` after `next`.
Change (2026-12-24; from R28 of the taxed payment spec, [PTX-0034](../superpowers/specs/2026-12-22-pqz-taxed-payment.md#PTX-0034); owner: yes, 2026-12-22; status: BUILT, branch `pqz-tax-contract`; UNAUDITED): `proofStore` has a third value, 2 (`NONE_FEE`: no log, the fee of a taxed payment's landing kept in state), so `ProofStoreInvalid(next)` is for 3 and above.

Change (owner 2026-12-27; owner: yes; status: BUILT, UNAUDITED, tests `smartcontracts/evm/test/pqz/PqzProofStore.t.sol`, `test_feeVersions` of `pqz/PqzVerifierFee.t.sol`; it changes R28 of 2026-12-22): `proofStore`
value 2 `NONE_FEE` is removed, with the mapping of fees behind it and the view `taxedFeeOf`; their code moves to
`legacy/`. Old: 0 `NONE`, 1 `LOG`, 2 `NONE_FEE`, 3 and above `ProofStoreInvalid`. New: 0 `NONE`, 1 `LOG`, 2 and above
`ProofStoreInvalid`. The fee of a taxed payment's landing comes from state on every token instead: `verifierFee` keeps
a version per change and the payment records its version in the word it already writes
([PFS-0015](../superpowers/specs/2026-12-27-payment-from-state.md#PFS-0015)). One source for one fact. Bit 24
`PQZ_PROOF`, `setProofStore`, `mtxSetProofStore` and the typed op `UASetProofStore` are unchanged;
`ProofStoreInvalid(next)` is for 2 and above again.
