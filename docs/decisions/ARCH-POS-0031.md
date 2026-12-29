<a id="ARCH-POS-0031"></a>
### ARCH-POS-0031 — Anonymity pools for PQZ and Zether: the owner's direction for the research spikes
- old: — · status: current · owner: yes · date: 2026-11-29 · normative: decisions/ARCH-POS-0031.md#ARCH-POS-0031 · superseded-by: —

**Rule.** The answers to the open questions of the PQZ anonymity note (§15) and the Zether anonymity note (§9), both of
2026-11-28 (direction 1, PQ stealth
notes delivered into a pool, and direction 3, a pool modelled on Privacy Pools; no ring signatures; association-set
provider optional and off by default; ragequit always available). PQZ and Zether stay separate designs.

Shared by both pools:
- **Hidden amounts from the start.** The first spec carries hidden-amount deposits from the confidential balance (PQZ
  grade (a): op 1 to the pool sink, then `R_NOTE_IN`; Zether Z-a: transfer to the NUMS sink, LegoGroth16 and a Σ link),
  not public denominations first.
- **Public-amount deposits are an option, off by default**: fixed denominations only, a list set at token creation; no
  variable public amounts.
- **Withdraw authority is the zero-knowledge proof of `nk` alone**, with no UA signature, as a token property fixed at
  creation; deposit and ragequit stay signed by the depositor UA; the context word binds recipient, amount, relayer and
  fee.
- **Pool sink accepted** as new state of a token with the property: a key expanded from a public seed (PQZ) or a NUMS
  point (Zether), no known secret, never rolled or spent, its credits kept in state; it is not a UA.
- **Auditor link** (deposit ↔ withdraw, `label` encrypted to the auditor key and proven): a token-creation option, off by
  default; without it the auditor reads amounts and endpoints only.
- **Delivery records stay in contract state** (never-lose-ciphertext covers the KEM-wrapped note opening), wrapped to a
  **separate payment KEM key version** of the recipient UA, not the CTR-UA-0032 key used elsewhere.
- **Regulated kinds 12 / 13 may enable the property** with association mode `CHAIN_DERIVED` mandatory. `FORCE` does not
  reach value inside the pool (only `nk` or the depositor's ragequit moves it): an accepted risk.
- **Exclusion under `CHAIN_DERIVED`**: the issuer excludes a label by a governance call (a governance bit, non-zero
  `ref` as freezes carry); ragequit stays open, a frozen depositor ragequits to its own account, where the value stays
  frozen.
- **Tree**: depth 32, the last 30 roots accepted.

PQZ:
- **Hash: both rows of the note's §5.** An algebraic hash over `F_q` (Poseidon2-type, S-box `x^3`), with its own
  cryptanalysis study and review before a spec, is the software path; an SIS (Ajtai) hash as a precompile op is the
  second choice, which a chain enables or disables (on the SCaaS testnet it is switchable).
- **Chains without the PQZ precompile**: the property may run on an `OFFCHAIN` token; the verifier UA's signed verdict
  then decides the pool's soundness, and a dishonest verifier can drain the pool (threat T27): an accepted risk.
- **Hidden withdraw step B** (`R_NOTE_OUT`, ≈ 15–16 M regular gas [estimate]): measure first; split into two
  transactions only if it does not fit 2^24 with ≈ 1 M headroom.

- **The hidden-amount deposit is two transactions, one action.** Step 1 (op 1 to the sink, ≈ 9.17 M regular gas
  [measured]) and step 2 (`R_NOTE_IN`, ≈ 13.5–14.8 M [estimate], bound by the calldata floor of a ≈ 210–230 KB Ligero
  proof, not by the precompile's ≈ 3.3 M verify) do not fit one transaction under 2^24, precompile or not. The SDK sends
  both as one user operation: step 2 refers to the step-1 credit (`entryRef`) and consumes it once; until step 2 lands the
  value waits in the sink and step 2 may be retried. The spike also measures smaller Ligero parameters (rate, rows, opened
  columns); if step 2 falls far enough that both fit one transaction, a single entry is considered then.
- **A step-1 credit never expires and is recovered from the seed and the chain.** If the app stops between the steps,
  the value waits in the sink: step 2 has no deadline. The SDK finds the depositor UA's own op-1 credits to the sink with
  no step 2, re-derives their randomness `(r, e1, e2)` from the seed (the CTR-PQZ-0023 path), recovers the digits from
  `v_t − pk_poolᵀr − e2 = Δ·d` (no decryption: the sink has no secret), and sends step 2; a test stops between the steps
  and recovers with a fresh install from the seed alone. Nobody else can consume a pending credit: step 2 needs its
  opening and the depositor UA's signature, and its proof binds the new leaf and its owner. A lost seed leaves the credit
  in the sink for good, the same loss as a lost wallet key. Under `CHAIN_DERIVED` the admission is decided at step 1 (the
  debit) and recorded with the credit, so a freeze between the steps leaves no credit half-admitted; ragequit stays open
  once the leaf is in the tree. The two steps reveal nothing beyond the deposit's depositor UA and time, plus the gap
  between them.
- **The SCaaS testnet keeps the 2^24 transaction cap** (EIP-7825); it is not raised to 32 M for the pool. Under 2^25
  the hidden deposit (two proofs, ≈ 23–24 M) and the hidden withdraw (two proofs ≈ 27–28 M, one merged circuit
  ≈ 17–18 M) would each fit one transaction [estimate], but the split path stays on every chain and gas is not saved.
  The spike measures both merged forms; a switchable 32 M cap on the testnet is reconsidered on those numbers.

Zether:
- **Withdraw proof: PLONK / KZG over BLS12-381** with our own universal multi-party ceremony, open to contributors (sound
  if one participant is honest, so no dependency on an outside group).
- **Z-1ofN** (one-out-of-many over a window of recent notes, no setup) is kept as a later research item, a fallback
  without setup.
- **A software Zether verify** (≈ 50–130 M gas today [estimate], over 2^24) is a research item for Zether as a whole, so
  that Zether and its pool can run without EIP-2537 (ARCH-POS-0018).

**Status.** Research direction; nothing is built or specified. The next step is the research spikes of each note (PQZ
§14: the hash and one measured withdraw relation; Zether §8: the ceremony and a measured withdraw), then a spec per
token family.
**Why.** The notes' open questions decide the shape of the spikes; asking them before measuring keeps the spikes on one
design.
**Cost if wrong.** A spike measures the wrong relation; an accepted risk (`FORCE` outside the pool, an `OFFCHAIN` pool's
trust in its verifier) turns out unacceptable to an issuer and needs a token-property switch.
**Source.** Owner answers, 2026-11-29, to the questions of [research/2026-11-28-pqz-anonymity.md](../research/2026-11-28-pqz-anonymity.md) §15 and [research/2026-11-28-zether-anonymity.md](../research/2026-11-28-zether-anonymity.md) §9.
