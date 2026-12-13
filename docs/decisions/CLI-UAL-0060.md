<a id="CLI-UAL-0060"></a>
### CLI-UAL-0060 — The PQZ proof path (B) on the client, release 3h (owner 2026-11-09)
- old: — · status: current · owner: yes · date: 2026-11-09 · normative: decisions/CLI-UAL-0060.md#CLI-UAL-0060 · superseded-by: —

**Rule.** Beside path (A), `ua-rs` decrypts a PQZ balance of a 3h token over parts it checked itself before the key is used: each
credit by its sender's debit proof, verified by the library (`pqz_ffi::precompile`) over a statement it rebuilds with its own key
in the credited leg (and the leg / group pairing the relation defines); the holder's own `v_f` by `ownTag`; a migration credit
by re-encryption, or by its P when the store holds no seed of its version; a TRIVIAL entry from its amount
(no-oracle spec §4.14). Viewing (`balanceProven`) takes its words from any source; a debit (`prove*Proven`) takes every word and
code that fixes `T`'s bytes from a source under R1–R5. Every debit of either path carries `ownTag` and `memoHash =
keccak256(memo ‖ ownTag)`. The owner's rulings of 2026-11-09, in full:
1. **C-PP-6:** an MPC quorum member gets a keyless check now (`checkProven`, the C function `scaas_ua_pqz_check` without a
   handle): the quorum's own last debit and every credit since by their P; the MPC partial decryption waits for the threshold
   protocol; with a P gone from history the fallback is the proof-path spec §9.6's (seed rebuild, an operator, rotation).
2. **The reference reader:** `pqz-read --command balanceProven` reads path (B)'s words and history (+1–1.5 agent-days).
3. **Vector rows:** the rows for a NONE debit's header and a relayed debit's envelope binding are a test-only follow-up of T62
   on `ua-mtx-merge` (T62a, after T77), taken at the next sync.
4. **Releases:** release 3h only; the readers refuse an earlier PQZ token by a named error; the pre-3h `memoHash` formulas
   (no-oracle spec §4.10, T15k) move to `clients/ua-rs/legacy/ua-rs-sign/`.
5. **Review:** a full Fable review of the spec delta (design, security, crypto) before any code; Codex only on the owner's word.
**Why.** The proof-path spec (`ua-mtx-merge` 3h, T58–T65) made row (B) of the no-oracle spec §3 buildable: the sender's `T` from
state, P in history, `ownTag` for own debits; a holder restored from its seed then decrypts key-safely without a trusted reader
(research `pqz-leg-proof-option.md` §15A, the owner's agreed design of 2026-11-06).
**Cost if wrong.** A part accepted without a valid check is §1's key-recovery oracle; a debit over words from an untrusted
source is a balance bit (research §3.3).
**Change (owner 2026-11-09, on the Fable review of the delta, approve with fixes):** (6) a quorum member's `pk` comes from
its own DKG record, as a named `pk` field of `scaas_ua_pqz_check`, and the source names no key the check certifies against (a
key word of the quorum at the version checked is `Argument`; an older version's key, a migration credit's `pk_f`, is a sender
key, the Fable re-check's P3-A); (7) a `provenAdd` refusal refuses that one credit and keeps the session (every check is keyless or under
`K_v`, so closing it buys no key safety); (8) a migration credit whose old seed the store does not hold is checked by its P
like any credit. With them the review's other fixes: one NONE header shape per debit form (burn and refresh without
`_bindMode`, unwrap's `unwrapBinding`), `confidentialFee` constant per token, the leg / group pairing named among what binds
safety, `header` and `proof` as named fields (the reader decodes the log), a running sum in the session, the older-own-debit
residual control (no-oracle spec §4.14, §5).
**Status.** BUILT (2026-11-09, branch `ua-rs-sign`, plan T20d): the spec delta T20d0 (`5c9cabfe`, revised after the Fable review
`ff956a6a`, its re-check `e9b39a2b`); 3h's formats in every client T20d1 (`c62c3e48`); the record and tail parsers T20d3
(`b0887815`, `0478f4e4`); `ownTag` and the 3h `memoHash` in every debit T20d2 (`84a33fb5`); `balanceProven` T20d4 (`c9faa53a`); the
proven debits T20d5 (`f6bcf36e`); seal advice and the reinstall table T20d6 (`30c62cde`); the quorum's `checkProven` T20d7
(`24157ab5`, `9c122136`); the bounds and `pqz-read --command balanceProven` T20d8 (`734b58de`, `8b4a0c22`, `bcea8f90`); the C ABI
and bindings T20d9 (`7f7ae8ba`, `dc7e3efd`); the oracle harness through path (B) and the round's mutants T20d10 (`526b2577`,
`b0d8efea`, 13 of 13 killed); the client docs T20d11 ([ua-libraries.md](../clients/ua-libraries.md), path (B)). Gate summaries and
mutant records: `smartcontracts/evm/runs/2026-11-09-ua-rs-sign-t20d*`. Not reviewed as built (plan T21). UNAUDITED.
**Source.** owner 2026-11-09; [plan](../superpowers/plans/2026-11-05-ua-rs-sign.md) T20d;
[proof-path spec](../superpowers/specs/2026-11-06-pqz-proof-path.md) §9, §13.3.
