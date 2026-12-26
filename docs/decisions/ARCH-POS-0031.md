<a id="ARCH-POS-0031"></a>
### ARCH-POS-0031 — Anonymity pools for PQZ and Zether: the owner's direction for the research spikes
- old: — · status: current · owner: yes · date: 2026-11-29 · normative: decisions/ARCH-POS-0031.md#ARCH-POS-0031 · superseded-by: —

**Rule.** The answers to the open questions of the PQZ anonymity note (§15) and the Zether anonymity note (§9), both of
2026-11-28 (direction 1, PQ stealth
notes delivered into a pool, and direction 3, a pool modelled on Privacy Pools; no ring signatures; association-set
provider optional and off by default; ragequit always available). PQZ and Zether stay separate designs.

Shared by both pools:
- **Hidden amounts from the start.** The first spec carries hidden-amount deposits from the confidential balance (PQZ
  grade (a): op 1 to the pool sink, then `R_NOTE_IN`; Zether Z-a: transfer to the NUMS sink, LegoGroth16 and a Σ link;
  CP-PLONK is the deposit proof built now and LegoGroth16 is PLANNED, the [later Change of 2026-12-06](#zether-deposit-lego-planned)
  below), not public denominations first.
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

**Change (owner 2026-11-30), after the research spikes** (still a research direction; no spec):
- **Zether pool setup:** the withdraw's PLONK / KZG reference string is the EIP-4844 KZG ceremony transcript of 2^15 G1
  powers (BLS12-381), extended by our own contribution and open to further contributors; it is sound if one participant,
  us included, is honest. This replaces the fresh universal ceremony above. Ceiling: a circuit over 2^15 needs a new
  ceremony (the measured withdraw is a 2^13 domain, 8,195 G1 powers; with an association set a 2^14 domain).
- **Zether hidden-amount deposit (Z-a):** both proof systems, chosen at token creation: (1) a commit-and-prove PLONK /
  KZG on the same reference string, the default; (2) LegoGroth16, which needs a circuit-specific phase-2 ceremony of its
  own over a phase 1 large enough for it. The Σ link to the Zether ciphertext is the same for both. **Kept
  2026-12-06:** both stay; CP-PLONK is built now, LegoGroth16 is PLANNED (the [later Change of that day](#zether-deposit-lego-planned)
  below, which replaces that day's CP-PLONK-only Change).
- **PQZ pool hash:** both external-matrix variants, chosen at token creation: the Cauchy MDS matrix in the full rounds,
  and Poseidon2's own matrix with full rounds added to cover the skipped-round attack (ePrint 2026/306). Each needs its
  cryptanalysis review before a spec; the Cauchy MDS variant is the default.
- **PQZ hidden withdraw at the default set `n2304-kmax4096`:** one transaction (the merged circuit, 15.79 M regular gas
  [computed from measured bytes], 0.99 M under 2^24); the ≈ 1 M headroom asked above is met at that figure.
- **After the review fix round (owner 2026-11-30):** the merged hidden withdraw at `n2304-kmax4096` measured 16.00 M
  (0.77 M under 2^24) in the crate's row forms (verifier dense work 4.4× `R_REG`) against 15.79 M (0.99 M) in the
  spike's first layout (10.5×); every layout (the first, the crate's, the crate's without the padded last rows by a
  column count that divides 2,304, and others the spike finds) is measured in bytes and gas, and the one calibration of
  verify per relation, run when the heavy streams have finished, picks the layout; the one-transaction ruling above
  stands if the picked layout keeps ≈ 1 M headroom at the calibrated price. At `n2560-kmax16384` step B's 0.46 M and the
  hidden-payout ragequit's 0.14 M headroom are accepted. Ragequit limits: in the option, a note may be passed on once
  only (a note made by an in-pool transfer keeps its owner), so every note stays ragequittable by its depositor; in the
  default, a deposit made for another owner has no ragequit (a stated limit). CI gains the spike's stdlib generator
  check (`gen_params.py --check`).
- **Layout L3 (owner 2026-11-30):** the one product layout of every pool relation with encryption groups, at every set:
  full rows in the big groups at the preset's columns, the leftover values sparse, one norm over both (merged hidden
  withdraw at `n2304-kmax4096`: 95 rows, 15.78 M [computed at the `R_REG` price], 0.996 M under 2^24); L0, L1 and L2 stay
  build options for measurement only. The calibration confirms it; if L3's calibrated price at `n2304-kmax4096` passes
  ≈ 6.2 M the layout or the one-transaction form is reconsidered. `n2304-kmax4096` is the set the pool is designed and
  tuned for; the other sets serve a customer that asks for them.
- **Other sets** (customer chains only, owner 2026-11-14): at `n2560-kmax16384` the hidden withdraw is two transactions
  (the merged circuit is 18.03 M, over 2^24), and step B's 0.88 M headroom (15.89 M) is accepted; `n2816-kmax65536` has
  no pool (no PQZH, and `x^3` is no permutation of its field): a PQZ token at that set cannot take the property.
- **PQZ SIS hash:** it does not fit a 2^24 transaction at depth 32 (a path is ≈ 594 KB of Ligero proof [estimate],
  ≈ 38 M gas of calldata floor; about 8 levels fit), so the algebraic hash over `F_q` is the pool's hash wherever that cap
  applies (the SCaaS testnet included). The SIS hash stays a precompile op a chain switches on or off: on for a chain
  without a per-transaction cap and with blocks large enough for the withdraw, off elsewhere. A spike measures the SIS
  relation in Ligero to replace the estimate. A precompile for the algebraic permutation (a depth-32 insert is
  ≈ 5.3–5.6 M gas in Solidity [measured]) stays a later research item.
- **Ragequit, both pools (PQZ and Zether), a token-creation option with two values.** Default: a withdraw's change or
  new note keeps the spender as its owner (no in-pool transfer of a note to another owner), so every note stays in its
  depositor's line and the depositor's ragequit (its UA's signature and the note's opening) spends the note's own
  nullifier. Option: the depositor may also ragequit a note it created for another owner, with its signature and the
  note's opening and without the owner's `nk`; then the nullifier is derived from a per-note secret its creator holds
  (with the leaf index and a per-pool constant), so a ragequit and a withdraw of one note publish the same nullifier
  and only the first is paid; a note its owner passed on again is not ragequittable by the original depositor (open).
- **Verification paths of the PQZ pool (the spec's required scope).** Every pool proof is PQZH (Ligero) and has no
  Solidity path that fits (≈ 400–530 M gas [estimate]), so each runs on the PQZ precompile (`PRECOMPILE`) or on the
  verifier UA's verdict (`OFFCHAIN`): the hidden deposit's step 1 (op 1, `R_TX`) and step 2 (`R_NOTE_IN`), the public and
  hidden withdraws (`R_NOTE_OUT`, the merged circuit, with or without the association tree) and the ragequit's proof. The
  public deposit, the tree insert, the root window, the nullifier set, the `CHAIN_DERIVED` association roots and the
  delivery records need no proof (Solidity; the delivery records are ciphertexts in state). Two extensions follow and
  belong to the spec: (1) the precompile gains the new relations through `pqz-ffi` / `stmt` (new relation ids, vectors,
  a full gate, an audit round; on 22776 only after the production gates; each relation's price from the one calibration
  after the builder optimisation); (2) `OFFCHAIN` is PQZL-only today: for the pool, `scaas-pqz-verifier` verifies the
  new PQZH relations and an `OFFCHAIN` pool token admits them.
- **Who signs in the PQZ pool:** every pool action a UA signs (the public deposit, the hidden deposit, the ragequit, in
  either ragequit value) needs a PQ signing UA, the holders of [CTR-PQZ-0012](../contracts/pq-zero-knowledge.md#CTR-PQZ-0012)
  (otherwise `UAPqzHolder`), so no classical key moves value into or out of the pool; a withdraw carries no UA signature
  (the proof of `nk`), and its recipient is any UA or address. The signature itself is checked on the UA's path
  ([CTR-UA-0023](../contracts/accounts.md#CTR-UA-0023)): the ML-DSA precompile where the chain has it (the SCaaS testnet's
  `MldsaVerifier`), else the pure-Solidity verifier with its cache.
- **The payment KEM key, both pools (owner 2026-11-30):** its own record space in the UA registry (a registry release),
  one key per family: the record carries `family` (`zether-pool`, `pqz-pool`), each family's key with its own version
  and rotation, derived from the seed on its own path, the delivery record's KDF labelled with the family; the hybrid
  ML-KEM-1024 + X25519 runs only in clients (the contracts store the key and the ciphertexts, no precompile and no
  verifier); a delivery record the recipient cannot open is the payer's to resend (the note stays in the pool).
- **PQZ pool spec answers (owner 2026-11-30):** the leaf precommitment `p = H(a ‖ ρ)` accepted (merged hidden withdraw
  ≈ 15.87 M, ≈ 0.90 M under 2^24 [estimate], the calibration deciding); the auditor link a separate encryption group (with
  the link the hidden withdraw is two transactions); **the hidden deposit's step 2 carries no signature**, replacing "step 2
  needs the depositor UA's signature" above: the depositor commits the new leaf at step 1 (its `pqzAuth` binds the
  commitment), step 2's proof binds the sink credit to exactly that leaf, so nobody else consumes the credit, anyone may
  send step 2, and it fits 2^24 on every chain (without the ML-DSA precompile too); the pool bodies and the hash in linked
  external libraries, the state in the token.
- **Zether pool spec answers (owner 2026-11-30):** the state in the token, the pool bodies and Poseidon in linked
  external libraries; the hidden-amount withdraw ships in the same release as the hidden deposit; the regulated Zether
  kinds are 10 / 11 (the "12 / 13" above names the PQZ ids); the shared payment KEM record is defined once, in the Zether
  pool spec (ZAP-0054), and the PQZ pool spec takes its family 2. Accepted risk: a forged Zether pool withdraw proof (a setup or
  soundness failure) can drain the token's `SHIELD_POOL` up to `totalShielded`; no on-chain bound or rate limit.
  Under `PAUSE` a pool's ragequit stays open, its payout skipping the receiver check (a CTR-GOV-0017 addition: as unwrap,
  ragequit is never paused, ARCH-POS-0031's "ragequit always available"); neither `PAUSE` nor bit 5 `FREEZE` is required
  on a pool token of the regulated kinds 10 / 11 (owner 2026-11-30, revised: the pool does not change what those bits
  mean or force them on a token): without `FREEZE` the token has no exclusion (only its holder calls `poolExclude`);
  without `PAUSE` an exclusion can be delayed by deposits that keep its association path stale, a stated limit of such
  a token; `poolExclude` checks neither bit's state (exclusion runs after a pause, no batch exclusion); the hidden-amount entries carry an explicit Σ proof
  of knowledge of the commitment's opening (≈ 0.06 M gas [estimate], one 5-point MSM) from the start, so their soundness does not wait on a
  written commit-and-prove argument (owner 2026-11-30).
- **The pool hash's review (owner 2026-11-30):** the "review before a spec" of the algebraic hash over `F_q` (both
  external-matrix variants) is the AI review: Fable's review of the cryptanalysis study (the spike review, area F) and a
  Codex review of the same study, its parameters, generator and implementations; an external cryptanalysis review is a
  gate before 22776 only (with the other production gates), not before the spec or a testnet build.
- **PQZ pool spec review answers (owner 2026-11-30):** the two inputs that absorbed two sponge blocks (`H_7(a ‖ ρ)` and
  the `LINEAGE` nullifier `H_2(nk ‖ ρ)`) use the one-permutation compression with its own domain tag, raising their
  generic quantum preimage level to the one-block level (≈ 183 bits at `n2304-kmax4096`, Codex F-1) and saving a
  permutation each; the label and the association leaf of a hidden deposit are inserted at step 2 (step 1 then fits 2^24
  without the ML-DSA precompile), provided the spec shows no race reopened, else such chains take only ML-DSA-44 /
  FN-DSA depositors; neither `PAUSE` nor `FREEZE` is required on a PQZ pool token (as for Zether: without `FREEZE` no
  exclusion, without `PAUSE` an exclusion can be delayed); the step-1 commitment is hiding, `c = H(β ‖ p)`, the label
  coming from state at step 2.
- **PQZ pool spec, after its fix round and Fable's re-review (owner 2026-11-30):** the association insert of a hidden
  deposit stays at step 1 where step 1 fits 2^24 (chains with the ML-DSA precompile); where it does not, the insert
  moves to step 2, and a `CHAIN_DERIVED` token on such a chain takes the Poseidon2-matrix hash variant (step 2 ≈ 14.8 M
  [estimate]); still two transactions, the association index stays `depositNo`. With the auditor link on, the payout
  is released only by the link transaction, so the link cannot be skipped (measured first): a public withdraw is two
  transactions, a hidden withdraw three (step A, the link, step B; the link inside step B would be ≈ 18 M, over 2^24). The merged hidden withdraw's headroom on the real calldata at `n2304-kmax4096` (≈ 0.92 M down to ≈ 0.32 M in the worst
  `CREATOR` case [estimate]) is not decided: an open owner question (corrected by the owner's clarification of
  2026-12-07, ARCH-POS-0031's Change of that day, with the current figures); the cases that do not fit at the other sets
  (the hidden ragequit on an opening token and the link at `n2560-kmax16384`, step 1 with a delivery on a PQZH value
  token) are restricted there, measured first.
- **PQZ pool, a deferred payout's receiver (owner 2026-11-30, spec §18 Q8):** a payout that lands after the withdraw
  (by the link or step B) rechecks the receiver at payout (CTR-AS-0007, no exception); a refused receiver makes the payout
  revert with nothing consumed, and it lands once the receiver is allowed again or frozen. An issuer that never acts
  holds the payout (accepted).
- **PQZ pool, a verifier quorum raised after the first spend (owner 2026-11-30, spec §18 Q9):** a stated limit: an
  issuer may raise the verifier quorum (`pqzSetVerifier`) while a step B or a link is pending; a continuation that then
  no longer fits 2^24 waits until the issuer sets a quorum that fits; no counter, no refusal of the verifier change.
- **PQZ pool, an unreadable delivery record (owner 2026-11-30):** the same rule as the Zether pool below, one rule for
  the shared payment KEM record: no on-chain repair or resend; `mtxPoolDeliver` is dropped from the PQZ spec (it
  replaces the earlier on-chain resend for PQZ); a resent opening reaches the payee off chain, is validated against the
  scanned pages and kept in its wallet's vault, outside seed-only recovery.
- **Zether pool, an unreadable delivery record (owner 2026-11-30):** no on-chain repair: a resent opening reaches the
  payee off chain and stays in its wallet's vault, outside seed-only recovery (a stated limit); under `CREATOR` the payer
  may ragequit and deposit again. No `mtxPoolRedeliver`, signed or open.
- **No software Zether verify on EVM:** every EVM target has EIP-2537 ([NET-EVM-0006](../networks/evm.md#NET-EVM-0006), Change 2026-11-30), so
  the research item above for an EVM software path is dropped; Zether and its pool run wherever EIP-2537 is.

**Source.** The Change: owner answers, 2026-11-30, to the questions of the PQZ spike ([research/2026-11-30-pqz-pool-hash.md](../research/2026-11-30-pqz-pool-hash.md)) and the Zether spike ([research/2026-11-28-zether-anonymity.md](../research/2026-11-28-zether-anonymity.md) §11).

Change (owner 2026-12-01, the PQZ anonymity design's contract-layer review, `scratchpad/anonymity-contract-review-20261201-1324/`; status: SPECIFIED in the [PQZ contract layer](../superpowers/specs/2026-11-30-pqz-anonymity-contract.md)):
- **Regulated kinds 12 / 13 need not use `CHAIN_DERIVED`**: any association mode is allowed on them; a deposit then
  follows the token's own sender and receiver rules (PQP-0070). This replaces "`CHAIN_DERIVED` mandatory" above for the PQZ
  design; the Zether design's kinds 10 / 11 keep `CHAIN_DERIVED` (its controller call 2, owner-confirmed 2026-11-30)
  until the owner rules on them.
- **`CHAIN_DERIVED` requires `ragequitMode = CREATOR`** (a creation check), so the label's depositor always has an exit
  and "ragequit stays open" holds for a deposit made for another owner too (review A-2, option (a)).
- **One sink key per chain and parameter set**, its seed without the token, stored once and shared by every pool token
  of that set; no per-token sink key (review A-10, option (a)).
- **A refused fee recipient at a deferred payment** (the link, step B; frozen or denied): it is paid nothing, the fee
  goes to the payout's recipient, which receives the full value; nothing is burned and the payment lands (review A-11,
  option (b)).
- **`poolExclude` kept as specified**, under `CHAIN_DERIVED` only.

Change (owner 2026-12-01, the same review's second set of answers; status: SPECIFIED in both designs' contract layers):
- **Ruling 9, the Zether design too:** kinds 10 / 11 take any association mode, `CHAIN_DERIVED` requires `CREATOR`, and a
  deposit is admitted by the token's own sender and receiver rules, as the PQZ design's kinds 12 / 13 (one rule on every
  chain; replaces the Zether reading kept in the Change above).
- **No terminal spend at a full tree**, in both designs: the tree holds 2^32 leaves (≈ 1.2 × 10^16 gas of inserts,
  ≈ 74 years of full 60 M blocks), unreachable in practice; at a full tree deposits and withdraws revert `TreeFull` and
  ragequit stays open, a stated limit; the mechanism (circuit gadget, record bit, SDK rule) and its tests are removed.
- **Zether relay and sink, confirmed:** every Zether pool entry is a direct call, none on `mtxSelectors()` /
  `_uaAllowed` (the hidden deposit's relayer paid by `t.beneficiaryUA`, the rest at fee 0); the sink keeps no aggregate
  account, each deposit's own record `R` holding its credit.
- **Layers and build order:** L0 core mathematics → L1 verification (the precompile, the verifier service; Zether:
  EIP-2537, no layer of its own) → L2 contract → L3 `ua-rs` → L4 SDK → app cores → CLI, bindings, clients (ARCH-POS-0022's
  Change of the same day); build order (b), replacing (a): the contract layer is built after L0 and L1, with its
  proof-carrying tests and the Zether verifying-key libraries from the start.

Change (owner 2026-12-01, the PQZ and Zether anonymity designs' L0/L1 review; status: SPECIFIED in the PQZ core,
verify and contract layers):
- **The price calibration is a mandatory exit gate of L1**: the PQZ precompile's prices per relation, set and pool id
  (`pool_calib`) are measured and checked against each relation's 2^24 ceiling before L2 is built; the owner schedules
  the timing run (PQP-0053).
- **The sink key's seed takes the parameter set's own name**, not `SET_DIGEST` (which moves with gas pins and self-test
  constants): one key per chain and parameter set (PQP-0005), fixed before any vector is generated, with the vector
  generation order stated (PQP-0119).

Change (controller, 2026-12-02, the PQZ anonymity contract layer's re-review; controller calls 57-61 of the PQZ
spec's §17, the review's calls 48-52, the owner may override; owner: no; status: SPECIFIED in the
[PQZ contract layer](../superpowers/specs/2026-11-30-pqz-anonymity-contract.md)):
- **The shared sink key is checked by the token** (call 57, review R2-A-1): `initialize` expands the key from its seed
  (its own `chainUid`, the set's name) and refuses a pointer whose data hashes otherwise, `PoolSinkKeyMismatch()`. The
  review's call 48 named a per-set constant written by the set generator; the seed carries `chainUid`, so the token
  expands the key instead (under 1 M regular gas, no state [estimate]).
- **A refused fee recipient at a deferred payment** (the Change of 2026-12-01 above, narrowed; call 58, review R2-A-2):
  only the fee-recipient hook's decisions (frozen, not allowed, denied, not eligible) redirect the fee; an unavailable
  or gas-starved compliance registry reverts the paying entry with nothing consumed.
- **A redirected fee follows the payout's own path** (call 59, review R2-A-3): the payout's recipient passes the
  receiver check at the paying entry, a step A's link included; a refusal holds the fee with the deferred payout
  (ruling 16). An event names each redirect (review R2-A-7).
- **Kinds 12 / 13 take the merged hidden withdraw** where PQP-0003's conditions hold (`ALL`, no link, the Cauchy matrix,
  `PRECOMPILE`, `n2304-kmax4096` or `n2048-kmax1024`); nothing else sends them to the two-step form (review R2-A-4).
- **Step 1's relayed twin signs `UAPqzPoolDepositHidden`** (call 60, review R2-X-1); **the public deposit and the ASP
  root are direct `call` rows** with no envelope (call 61, review R2-X-4).

Change (controller, 2026-12-02, the anonymity `ua-rs` layers' review, `scratchpad/anonymity-uars-review-20261202-0029/`;
controller call 62 of the PQZ spec's §17, the owner may override; owner: no; status: SPECIFIED in the
[PQZ `ua-rs` layer](../superpowers/specs/2026-11-30-pqz-anonymity-ua-rs.md#PQP-0090)):
- **The PQZ pool seed is keyed by the note owner's UA** (call 62, review U-1): `poolSeed = HKDF-SHA256(ikm = BIP-39
  seed, salt = "scaas.ua.pq.v1", info = "scaas.pqz-pool.v1" ‖ ua, L = 32)`, the Zether design's rule (ZAP-0053), one rule
  in both designs, replacing the account and index in the info, which named no account and index per UA and let two
  UAs on one seed issue the same address. For an `msig` UA the seed is the building or issuing member's, keyed by the
  `msig`'s UA, as the opening KEM key of a scoped record (CLI-SGN-0050); a restore rebuilds every address secret from the
  mnemonic and the UA.

Change (controller, 2026-12-02, the anonymity SDK layers' review, `scratchpad/anonymity-sdk-review-20261202-0823/`;
controller calls 64-68 of the PQZ spec's §17, the owner may override; owner: no; status: SPECIFIED in the
[PQZ SDK layer](../superpowers/specs/2026-11-30-pqz-anonymity-sdk.md#PQP-0092), the PQZ `ua-rs` layer and the node spec,
and in the Zether design's own files for its side):
- **The payee's payment KEM key travels in the payment request** (call 64, both designs; review P-3, Z-1): the request
  carries the canonical 1,601-byte key as a fixed-length named field; the payer checks it against the request's
  `kemPkHash` and reads nothing keyed by the payee while it builds; only the payee's own issuance check compares the key
  with its registry record. A build-time read keyed by the payee would give a node the depositor-to-payee link the
  chain hides. Restated by the owner 2026-12-02 (the O4 Change below, owner: yes): the payer reads nothing secret
  keyed by the payee; public data keyed by the payee may be read.
- **Unsigned pool entries at the gateway** (call 65, both designs; review X-1, X-2): the gateway's operation door takes
  the pool entries that carry no signer as `call` jobs, the proof the authority; a node sends one only when the
  entry's bound relayer names it and its fee meets its quote, after its simulation; the PQZ step 2, which pays no fee,
  under the gateway's existing fee-0 rule. The Zether pool rows enter the node spec (NODE-GW-0003, NODE-JOB-0030).
- **Which block a pool read uses** (call 66, both designs; review Z-2): the proof's root is read at the head, where the
  30-root window and the chain refuse a stale or reorganised root and a refusal rebuilds the proof; a note is shown as
  received only from final blocks (CLI-SDK-0010).
- **The Zether reference string** (call 67, Zether only; review X-4): the SDK fetches the final transcript, checks it
  against the existing `POOL_TRANSCRIPT_SHA256` and derives the powers from it; no second pin.
- **The tree arithmetic is exported by `ua-rs`** (call 68, both designs; review X-5): the root from the leaf pages, the
  association root, an ASP list's root and the membership and exclusion paths are public calls of the facade, read
  against the vectors' hash rows, and the SDK calls them; CLI-SDK-0001 (no hash a byte format fixes in SDK code) is kept.
- With them (not numbered calls; review P-1, X-9): the PQZ SDK's client behaviour toward the verifier service
  (PQP-0096 … PQP-0105) follows the lean verifier service: no descriptor, sealing, padding or per-signer assertion bound;
  a variable-length verifier member counts at VS-0034's 64 KiB result bound, which at the maximum step-2 proof fits only
  at `n2048-kmax1024` (16,581,528 against 2^24 alone; 17,406,872 at `n2304-kmax4096`) [computed], a stated limit put to
  the owner; `NO_FITTING_PATH` is an SDK-local refusal.

Change (owner 2026-12-02, the watch-only research note's options and questions; owner: yes; status: SPECIFIED in both
designs' layers, the PQZ overview's ruling 17 and the Zether overview's ruling 14; no merged code: the L0 build
branches predate it, `pqz-anonymity-build` with its plan's Tasks 1–5 and `zether-anonymity-build` with Tasks 1–9 and
Task 10 uncommitted, built on the former relation and reworked as each plan's rework entry says, after the
`core-l0-spec` PR is in `dev` (owner)):
- **Watch-only is option O4: three key tiers in both pools.** A spend secret `ask`, its image `ak`, a nullifier key
  `nk` (one per UA in PQZ, one per UA and token in Zether), the incoming view value `o = hash(ak, nk)` and a
  diversifier `d_k` per address, with the address `a_k = hash(o, d_k)`. The **incoming view key** `(o, d_k)` sees the
  notes delivered to the UA's addresses and issues payment requests, and under `LINEAGE` cannot see spends; the **full view key** adds
  `ak` and `nk`, sees every spend, change and hidden amount, and cannot withdraw; the **spend key** is the withdraw
  authority. The withdraw (public, step A, merged hidden; every Zether withdraw circuit) and the `LINEAGE` ragequit
  prove the chain from `ask`: two more hashes (PQZ: tags 13 and 14, tag 3 now the address compression; Zether: tags
  `AK` and `IVK`, `OWNER` taking `d_k`). Statements, records and entries are unchanged. (Amended by calls 112 and
  113 below: each tier is a scoped handle, one `(o, d_k)` computing one address, `ask` the indispensable spend-secret
  input; a Zether `LINEAGE` ragequit shows an incoming key's holder its delivered note's `nf` by the public index.
  Read with call 118 below and the owner's option a of 2026-12-02 below: each tier's material is stated; any inference
  from it plus public chain data and the deliveries and openings it can decrypt is possible; nothing further is claimed.)
- **Q2:** the withdraw authority of the rule above and of PQZ ruling 4 and Zether ruling 5 reads "the zero-knowledge
  proof of the spend secret alone", replacing "the proof of `nk`"; "only `nk` or the depositor's ragequit moves it"
  reads "only the spend secret or the depositor's ragequit".
- **Q3:** one PQZ view key covers every pool of the UA (a PQZ address carries no pool); a Zether view key is per token.
- **Q4:** a view key never re-proves a pending step B or link; only the spend key proves (the derivations those proofs
  need stay on the spend branch).
- **Q5:** no change to CTR-PQZ-0019's or CTR-ZTH-0030's derivations: a view key does not see an own hidden deposit's
  amount beyond what the chain gives.
- **Q6:** no key version in the view branch: a view key is valid for ever and cannot be revoked (accepted).
- **Q7:** no proof-based per-note disclosure now.
- **Under `CREATOR` the incoming view key sees the received lines** (owner: yes, 2026-12-02, a stated limit, no
  mechanism; review F-1 of the O4 review): it carries the payment KEM seeds, so it opens each delivery and holds each
  received note's `ρ`, which under `CREATOR` gives the note's nullifier, its change secret and the change pad or mask;
  the key so sees the spends, change values and hidden amounts of every line the UA received, to the line's end (the
  creator's view); only the UA's own deposits stay hidden from it. The PQZ overview's ruling 17, the Zether
  overview's ruling 14, both §12 texts and both tier tables (PQP-0126, ZAP-0087) state it. (Amended by call 110 below:
  the whole line only for a note delivered with `passed = 1`; read with call 118 and the owner's option a of 2026-12-02
  below: no table enumerates what follows from a received `ρ`; each overview lists known disclosures as examples.)
- **Per-version incoming keys** (owner: yes, 2026-12-02, option 1 of review Z-1, both designs): a key hierarchy by
  payment KEM version. `ivkSeed_v = KDF(ivkSeed, kemVersion)` and the address diversifier `d_k = F_{ivkSeed_v}(k)`
  (`k ≥ 1`), the payment KEM keys from one root per UA and family with a seed per version below it (ZAP-0054's path). Two
  incoming keys: the shared one (the root `ivkSeed` and the KEM root: every version, so every token or pool, later
  ones included; PQZ: Q3's one key over every pool) and a per-version one (`ivkSeed_v` and that version's KEM seed:
  only the tokens or pools that use it). A wallet rule, the user's choice: for a key of token or pool `T` alone, the
  wallet dedicates a KEM version to `T` (one `setPaymentKemKey`) and issues `T`'s payment requests under it; otherwise
  every token shares a version and only the shared key exists. The registry shows how many versions a UA has, never
  which token uses which. A Zether shared key (and the full key) opens the UA's deliveries on every Zether pool token
  (a stated limit). No circuit, contract or delivery-record change; vectors for the new derivation (PQP-0090, PQP-0126,
  ZAP-0053, ZAP-0054, ZAP-0087, PQP-0116, ZAP-0077).
- **Late dedication** (owner: yes, 2026-12-02, both designs, a stated limit): when a wallet dedicates a payment KEM
  version to a token or pool `T` after `T` has already received under the shared version, the per-version key sees
  `T`'s deliveries only from the dedication onward; the earlier ones stay under the shared version, and showing them
  takes that version's key too, which opens every other token on it. Payment requests already issued for `T` under the
  shared version stay usable (a request has no expiry or fixed amount; the payer reads no registry state for it) and
  are delivered under it, so the user re-issues a request under the dedicated version to each payer; from the
  dedication the wallet issues no new request for `T` under the shared version. No funds risk: the spend key and the
  root view keys see every version. The export display shows the dedication point (block) and names the earlier
  version that still covers `T`'s history. Default: dedicate at `T`'s first payment request when the user wants a
  per-token key. Test: `T` moves from version 1 to 2; the version-2 key misses the deliveries before the point, the
  root key sees all, an old version-1 request still lands and is recovered by the root key (PQP-0126, PQP-0114, PQP-0117,
  ZAP-0087, ZAP-0075, ZAP-0078; both overviews' rulings 17 and 14).
- **Published payment requests; call 64 restated** (owner: yes, 2026-12-02, both designs): a lookup by the payer is
  not a privacy defect (a wallet may read many UAs' receiving data, cache it and spread its reads over its ARCH-POS-0015
  list; a read proves no payment). Call 64 now reads: the payer reads nothing secret keyed by the payee (no secret key
  material); public data keyed by the payee (the public `kemPk`, a published request, registry records) may be read;
  the SDK's "reads keyed by the reader's own UA only" becomes "reads nothing secret of another UA", which closes the
  O4 review's R2-Z-4. Optionally a UA publishes in the registry, beside the payment KEM record, the full `kemPk` once
  per version (already stored by `setPaymentKemKey`) and per token a request `(token, kemVersion, k, a_k)` by
  `setPaymentRequest` (typed `UAPaymentRequestRecord` under `PURPOSE_PAYMENT_KEM`, anyone may send it, fee 0
  allowed, write-once in publication order, views by count, page and latest), one transaction each; a payer then
  pays with the payee's UA alone, reading both under the decryption-read rule and checking the key against its hash
  and the record's chain word and token. The registry request has no amount or expiry. One off-chain request can
  serve many payers and payments without expiry and may be public. See [CLI-QR-0002](CLI-QR-0002.md) for the
  off-chain suggestion (owner 2026-12-16). With per-version keys a payment through a published request
  falls under its version; a separate receiving channel uses its own dedicated version. No circuit or
  delivery-record change (ZAP-0054, ZAP-0055, ZAP-0056, ZAP-0074, ZAP-0075, ZAP-0077, ZAP-0087, PQP-0080, PQP-0090, PQP-0092, PQP-0112,
  PQP-0114, PQP-0116, PQP-0126; both overviews' rulings 17 and 14).
- **Parameter sets:** SCaaS chains use `n2304-kmax4096`; `n2560-kmax16384` serves customer chains only, where the
  PQZ hidden ragequit with an opening-token EOA verdict or an `OFFCHAIN` `mldsa65` verdict keeps ≈ 0.05 M under 2^24
  after the chain [estimate; corrected 2026-12-07 with the packed wire form and the counted ABI, per shape in the
  contract spec's [table](../superpowers/specs/2026-11-30-pqz-anonymity-contract.md#ragequit-n2560), an ML-DSA-65
  depositor with the auditor copy: Cauchy `LINEAGE` 23,656 under with two openings and an EOA verdict and 25,704 under
  with no opening and a single-key `mldsa65` verdict; Poseidon2 `LINEAGE` over in both shapes (16,919,448 and
  16,917,400); two openings with an `mldsa65` verdict over in every matrix and `C` (16,796,568 under `CREATOR` up to 17,126,296
  for Poseidon2 `LINEAGE`). The listed hidden shape exceeds the budget at maximum proof length. If the chosen exit
  fails its applicable fit check, the SDK returns `AnonExitUnfit` with zero sends. A public ragequit requires a separate
  choice, fit check, proof and depositor authorization]:
  a stated limit for customer chains, not a blocker. The Zether withdraw circuits stay under
  2^14 (≈ 15.5 k gates at most [estimate]).

Change (controller, 2026-12-02, the O4 review's second round, `scratchpad/anonymity-o4-review-20261202-1032/`; controller
calls 70-72 of the PQZ spec's §17, the owner may override; owner: no; status: SPECIFIED in both designs' `ua-rs` and
SDK layers, PQP-0126, PQP-0116, PQP-0117, ZAP-0087, ZAP-0077, ZAP-0078, ZAP-0054):
- **The root keys' reach on an `msig`** (call 70; review R2-Z-1): the shared and the full view key cover the payment
  KEM versions made from the exporting seed, every one, later ones included; on an `msig` UA a version made from
  another member's seed is outside them (a stated limit). The import checks every listed version whose `kemPkHash` the
  carried root rebuilds, at least one, and shows the others as outside the key.
- **Dedications fail closed** (call 71; review R2-Z-2): a wallet restored from the seed, and any handle without the
  dedication list or whose list does not name the version, issue no payment request until the user has confirmed the
  dedications (`KemDedicationsUnconfirmed`); a view-key export carries the dedication entries of its scope, so a view
  handle refuses a request that breaks them.
- **The rest of the round as proposed** (call 72; reviews R2-Z-3 … R2-X-2): a dedication keyed by `(ua, family,
  version)` on every chain, the version number unused in every registry the wallet uses; a shared or full handle
  re-reads the watched UA's version list at each scan under the decryption-read rule (public data, which the owner's
  restatement of call 64 below allows); the Zether shared or full key's
  reach on another `CREATOR` token named in full; the PQZ leaf rebuilt with `a_k` under the opening key's version; the
  SDK's view-key rows and tests by tier and scope, the dedication refusals the SDK's, `ua-rs` carrying the entries.

Change (controller, 2026-12-02, the O4 review's third round, `scratchpad/anonymity-o4-review-20261202-1032/fable-R3.md`;
controller calls 73-78 of the PQZ spec's §17, under the owner's principle of lean specs (compute only what is needed,
remove a mechanism rather than grow it); the owner may override; owner: no; status: SPECIFIED in ZAP-0054, PQP-0080, both
designs' `ua-rs` and SDK layers, PQP-0126, PQP-0116, PQP-0117, ZAP-0087, ZAP-0077, ZAP-0078, NODE-GW-0003, the `job-api.md` rows):
- **A published request binds its order** (call 73; review R3-C-1): `UAPaymentRequestRecord` gains `uint32 seq`,
  required equal to `paymentRequestCount(ua, family, token)` (`UAPaymentRequestSeq`), so a record signed and never
  landed dies once another lands; the used-key slot and `UAPaymentRequestUsed` are dropped.
- **No channel** (call 74; review R3-X-1): a dedication is token → version and covers every request for that token,
  off-chain or published; a separate receiving channel is a token-dedicated version the user publishes under.
- **The view-key wire form** (call 75; review R3-U-1): the `u16` count stays (the SDK's cap 1,024 entries), each entry
  `(chainUid, token, version)`; the dedication point (the block at which the version's `setPaymentKemKey` landed)
  and the list of earlier versions stay in the sealed store as display data only; custody role 3 stays.
- **Confirming dedications** (call 76; review R3-S-1): one confirm call per design; versions the registry lists at
  import that no carried entry names are shared; only a version first seen later waits for confirmation.
- **A late dedication republishes** (call 77; review R3-X-3): the token's published request is republished under the
  dedicated version (one `setPaymentRequest`, confirmed by the user), shown pending until it lands.
- **The rest of the round as proposed** (call 78; reviews R3-N-1, R3-C-2, R3-X-2, R3-X-4): the selector `0x55904983`
  pinned, the entry in the `UA_WRONG_GENERATION` list, `aK` bounded by family at the node; an empty latest view at
  count 0 and the payer's `AnonRequestNone`, storage-word reads at a pinned layout, `UAPaymentRequestVersion`; role 3
  in the SDK custody rows with the cosigner's member check; a published request's disclosure and the registry-read
  address stated.

Change (controller, 2026-12-02, the O4 review's fourth round, `scratchpad/anonymity-o4-review-20261202-1032/fable-R4.md`;
controller calls 79-85 of the PQZ spec's §17; the owner may override; owner: no; status: SPECIFIED in ZAP-0054, ZAP-0053,
PQP-0080, PQP-0090, PQP-0092, both designs' `ua-rs` and SDK layers, PQP-0126, PQP-0115, PQP-0116, PQP-0117, ZAP-0087, ZAP-0076,
ZAP-0077, ZAP-0078, both §12 texts):
- **A payment by UA alone pays only verified records** (call 79; review R4-X-1, closed rather than stated): this amends
  the owner Change of 2026-12-02 above, whose payer only checked the record's chain word and token. `setPaymentRequest`
  keeps the record's signature by SSTORE2, as `setPaymentKemKey` does (its pointer packed in the request's first slot,
  so no new slot; ≈ 1,530 state gas per stored byte [estimate]: a 64 B signature ≈ + 0.1 M, an `mldsa65` one ≈ + 5.1 M);
  the payer rebuilds the payment KEM record's and the request record's digests from the words it read and checks both
  signatures under key data whose hash is the UA it was given (CTR-UA-0002; CTR-UA-0013). For an `msig` the reader rule of
  CTR-UA-0074 ties only structure version 0 to the id, so a payee at a version ≥ 1 (or with an `msig` member at a version
  ≥ 1, or an ERC-1271 member) is paid by UA only under ARCH-POS-0015's majority option with at least three nodes
  (amended by the fifth round's Change below, calls 93 and 94: every `msig` payee, at any version; an ERC-1271 member
  refused in every case). Any
  failure is `AnonRequestUnverified` with zero sends; a payer with three or more nodes reads under the majority option
  in every case (defence in depth). Stated residue: a node withholds, or serves an earlier genuine request or a genuine
  record that never landed, each paying the payee's own address. The "a lying node can redirect it" limit is removed.
- **A signed request stays pending** (call 80; review R4-C-1): the SDK keeps it until it lands or its `seq` is passed;
  a late dedication of a token with a published or pending request republishes it.
- **Dedication lists** (calls 81, 82; reviews R4-S-1, R4-U-1): the confirm call adds entries, a contradicting entry
  and a list with two versions for one token or one version for two tokens of one chain are `Argument`.
  For the scope of version uniqueness across chains, see the well-formed list in
  [PQP-0126](../superpowers/specs/2026-11-30-pqz-anonymity-ua-rs.md#PQP-0126) for PQZ and
  [ZAP-0087](../superpowers/specs/2026-11-30-zether-anonymity-ua-rs.md#ZAP-0087) for Zether.
  The carried list is complete for the versions at the export (a later one is taken as shared: R3-S-1's limit) and the import
  shows each version's status; any handle refuses a version first seen until confirmed; `ua-rs` enforces the 1,024-entry cap at export and import. Amended by the Change of 2026-12-14 below; the confirm call adds entries on the spend handle and keeps nothing on a view handle (PQP-0126, ZAP-0087).
- **Custody role 3** (call 83; review R4-X-2): the cosigner checks against the role-2 attestation it kept when it
  approved the version; with none kept it shows the member as not verified and approves nothing by default.
- **Republication order and the dedication point** (call 84; review R4-S-2): the republication is sent once the
  version's record has landed; the point is re-read from the `UAPaymentKemSet` event, display data only.
- **Table gaps** (call 85; review R4-X-3): a public deposit takes a payee UA alone with the hidden deposit's refusals;
  the `KemVersionDedicated` tests cover publication in both directions.

Change (owner 2026-12-14; owner: yes for the rule, owner: no for the reading, controller call 297 of the PQZ spec's
§17, the owner may override; status: SPECIFIED in PQP-0126, PQP-0116, PQP-0117, ZAP-0087, ZAP-0077, ZAP-0078; Codex
fix re-read 3 of 2026-12-14, P-7):
- **A shared or a full view handle fails closed** (owner: yes): when it issues a payment request, the read of that
  chain's `paymentKemVersions` the issuance already makes decides; a listed version its bytes do not know refuses the
  request (`KemDedicationsUnconfirmed`) until a new export, and is shown as unconfirmed for watching. This replaces,
  for issuing, calls 76 and 81's "a listed version no entry names is shared" and R3-S-1's stated limit. Cost: after
  a new version is published on a chain, shared and full keys stop issuing there until the user exports again. No
  funds are at risk (privacy and bookkeeping only). Rejected: watch-only shared and full keys; a stated limit only.
  A per-version handle is unchanged.
- **The carried known versions** (call 297; owner: no): a shared or a full export carries `knownVersions` after its
  entries (at most 2,048, `u64be`, strictly ascending; malformed is `Argument`); a version is known when that list or
  a carried entry names it. The `check` domains become `-V2`; nothing was built on `-V1`. Amends call 75's wire form.

Change (owner: yes, 2026-12-02; status: SPECIFIED; review X-7 of the O4 review): a wallet may self-relay a withdraw on the user's explicit choice; the ruling is recorded once, as NODE-JOB-0030's Change of 2026-12-02 (NODE-GW-0003 points to it).

Change (owner: yes, 2026-12-02, with the owner's correction of the same day; status: SPECIFIED in ZAP-0054 and its §10
row, PQP-0080, both designs' `ua-rs` (ZAP-0074, ZAP-0075, ZAP-0076; PQP-0112, PQP-0114, PQP-0115) and SDK layers (ZAP-0077,
PQP-0116), both overviews' rulings 14 and 17 and vectors, `accounts.md` beside CTR-UA-0032 (a pointer to ZAP-0054),
NODE-GW-0003 and the `job-api.md` rows): **the payment KEM at UA registration.** The shared payment KEM version
(version 1 of family 1, the Zether pool, and of family 2, the PQZ pool) is registered with the UA, as the
confidential-balance key is: an optional attribute of `register`'s `attrs` (`UAAttrs` gains `UAPaymentKemAttr[]
paymentKems`, `{family, version, kem, sig}` as named fields, at most one per family), checked and stored as
`setPaymentKemKey` (the same typed record and signature, write-once, the version list) after the record is stored.
Only for anonymity: the record serves pool tokens only, and it is per UA and family, never per token. Private
receiving is on by default: the wallet registers both families at registration, whatever tokens the chain has; the
user may switch it off. A UA registered without it, or an older UA, registers version 1 at its first receive (its
first payment request or publication, the request issued once the record has landed). Dedicated versions stay
`*_publish_kem` on the user's choice; per-token published requests stay `setPaymentRequest`. The SDK's registration
auto-split moves the entries into following `setPaymentKemKey` calls first, then the proof into `storePqzPop`, at
ARCH-POS-0033's share of the block gas limit (cited without a figure; the figure follows ARCH-POS-0033 once branch
`register-split-66` merges); the node's relayed split names them. Controller calls beside the ruling, numbered and
corrected by the fifth round's Change below (calls 86–92): the entry stays outside the PoP (its own signature is its
authority, so no CTR-UA-0007 typehash moves, a copy to another chain may drop it, and a front-run without it is repaired
by `setPaymentKemKey`); a group (an `msig`, MuSig2, FROST, `bls12381-multi`) carries none by default; `registrationOf`
returns no entries (the choice that it returned them is withdrawn); the six registration entries take new selectors
and `UARegistered` a new topic 0 (ZAP-0054); a family the registry's `paymentKemFamilies()` does not list takes no entry
and registers at first receive.

Change (controller, 2026-12-02, the O4 review's fifth round, `scratchpad/anonymity-o4-review-20261202-1032/fable-R5.md`;
controller calls 86-96 of the PQZ spec's §17; the owner may override; owner: no; status: SPECIFIED in ZAP-0054 and its
§10 rows, ZAP-0053, ZAP-0074 to ZAP-0079, ZAP-0087, PQP-0080, PQP-0092, PQP-0112 to PQP-0116, PQP-0119, PQP-0126, both §12 texts,
`accounts.md`'s pointer beside CTR-UA-0032, CLI-SDK-0009, NODE-GW-0003, the `job-api.md` rows, `sponsorship.md`):
- **The registration choices numbered** (calls 86-92; review R5-U-2): the seven controller choices made beside the
  owner's ruling "payment KEM at UA registration" are calls 86-92, as judged and corrected below.
- **A group carries no entry by default** (call 87; reviews R5-C-2, R5-X-3): an `msig` and the group-key kinds
  (`0x0110`-`0x0113`, `0x0121`) register without an entry and register their version at first receive on the group's
  explicit choice, the custody terms (ZAP-0053, PQP-0090: the building participant alone opens and spends) shown before
  any participant signs. On chain a classical-dominant `msig`'s entry fails `UAUnauthorized`; a PQ-eligible one's
  `pop` slots, accepted at registration, may sign one.
- **`registrationOf` does not carry the entries** (call 88; review R5-C-1): the choice that it returned them is
  withdrawn; it returns `attrs.paymentKems` empty, the blob does not move, the entries are read through `paymentKemAt`,
  and the one-transaction and split forms leave the same state word for word.
- **Six selectors and the event** (call 89; review R5-X-1): `registerBlsMulti` `0x5f0c0ad6` → `0x8af5d800` beside the
  five stated; `UARegistered`'s topic 0 moves; the node's rows, `selector_audit.json`, the indexer, every reader and
  `portable.json`'s registration rows move with them; `0x0121` may carry entries on chain.
- **The family list** (call 90; review R5-S-1): the registry's `paymentKemFamilies()` bit mask; a registry without it
  registers as before (amended by the sixth round's call 98: refused by name); a `PaymentKemFamily` simulation
  refusal registers without the entries.
- **One entry per family** (call 91), through `setPaymentKemKey`'s path after step 8.
- **The split's figures** (call 92; reviews R5-P-1, R5-X-4): an `mldsa65` registration with its proof and both
  entries ≈ 4.9 M regular and ≈ 105-108 M in all on the precompile, ≈ 21.6 M regular on the cached path, which
  therefore splits by the regular cap (2^24) whatever the block [estimate from measured,
  `clients/scaas-sdk/gas/reference.json`]; `setPaymentKemKey` ≈ 2.5 M + ≈ 1,530 a signature byte (measured since, with the KEM key's check of CTR-UA-0079 in each entry (`smartcontracts/evm/test/vectors/sdk_gas/UARegistry.json`, rows `payment-kem-0x0131`, `payment-kem-two-0x0131`): ≈ 4.6 M regular and ≈ 106–109 M in all on the precompile, ≈ 21.3 M regular and ≈ 123 M in all on the cached path, `register` with its proof ≈ 9.3 M regular, each `setPaymentKemKey` 6.04 M regular and 14.23 M in all, its state ≈ 3.1 M + ≈ 1,530 a signature byte; the split by the regular cap stands); ARCH-POS-0033's block
  share cited without a figure until branch `register-split-66` merges; sent as `register`, `storePqzPop`, then one
  `setPaymentKemKey` per entry.
- **Every `msig` payee under the majority read** (call 93; review R5-F-1): this amends call 79's version split; an
  `msig` payee at any structure version, or a payee whose quorum uses an `msig` member, is paid by UA alone only under
  ARCH-POS-0015's majority option with at least three nodes, else `AnonRequestUnverified` with zero sends; a
  single-signature payee keeps the one-node rule.
- **The payer's key-data read** (call 94; review R5-U-1): the registration's whole key data hashed against the id for
  every kind, `requirePortable`'s form for both records, a quorum needing an ERC-1271 member refused in every case, and
  `UAPaymentSigLength` for a signature past the chain's code-size limit (withdrawn by the sixth round's call 97).
- **Operators** (call 95; review R5-N-1): the default registration's cost and follow-up jobs stated; quotas and registration policies count per registration (amended by call 103: only the node's own split's follow-up jobs); an entry's `sig` outside `requirePortable`'s form `BAD_PAYLOAD`.
- **Small rows** (call 96; review R5-U-2): `ua-rs` decides the dedication count and form only; the calldata row is
  ABI, not typed data; the registration display names copying and the extra signatures; the registered versions are
  the registering handle's own, shared.

Change (controller, 2026-12-02, the O4 review's sixth round, `scratchpad/anonymity-o4-review-20261202-1032/fable-R6.md`;
controller calls 97-104 of the PQZ spec's §17; the owner may override; owner: no; status: SPECIFIED in ZAP-0054 and its
§10 row, ZAP-0076, ZAP-0077, ZAP-0079, PQP-0080, PQP-0115, PQP-0116, PQP-0119, both overviews' test and vector rows, both `ua-rs`
and SDK layers, NODE-GW-0003, `sponsorship.md`):
- **The payment KEM record stores like `setKemKey`** (call 97; review R6-C-1): `setPaymentKemKey` and the
  registration's entries store `kemPk ‖ sig` by `SSTORE2.writeChunks` (pieces of at most 32,768 B), so any signature
  the kind allows is stored; `UAPaymentSigLength` is withdrawn, since a contract cannot read a chain's code-size
  limit. `setPaymentRequest` keeps one `SSTORE2.write` blob for its signature: over 65,534 B, or a `CREATE` the chain
  refuses, it reverts the library's `SSTORE2WriteFailed` at the effects, and such a UA is paid on an off-chain request.
- **No earlier-release path** (call 98; review R6-X-1; amends call 90): a registry without `paymentKemFamilies()` is
  no target of this release, every chain being reset; the SDK refuses to register on it by name
  (`RegistryReleaseUnsupported`, zero sends), and neither the SDK nor the node keeps the earlier registration
  selectors or `UARegistered` topic 0. The `PaymentKemFamily` simulation fallback stays.
- **Vector rows by rule** (call 99; review R6-X-2): every row of `ua/portable.json` and `ua/nested.json` carrying
  `args.attrs` gains `paymentKems`, empty in the existing rows; the SDK's registration blob (`v: 1`) omits
  `paymentKems`, so `registration_blobs.json` does not move.
- **`PLAIN` rows** (call 100; review R6-N-1): the six registration entries are the node's `PLAIN` (`REG`) rows of
  `typed.rs`; the pins name them, `guard.rs`'s registry rule and `selector_audit.json`.
- **The event's `attrs`** (call 101; review R6-C-2): `UARegistered` emits `attrs.paymentKems` empty, as
  `registrationOf` returns it; the entries have their own `UAPaymentKemSet`; both forms' `UARegistered` data equal.
- **The payer's key data** (call 102; review R6-U-1): the key data `registrationOf` returns (for `bls12381-multi`
  expanded from the pointer's `ua ‖` limb form; for a kind that stores no key, an `msig` among them, the blob's key data alone, keyed on the kind by call 105), hashed whole against the
  id; a `bls12381-multi` payee vector.
- **The quota's follow-up jobs** (call 103; review R6-N-2): only those the node's own split creates from one
  `POST /v1/ua/register` count with the registration; a `setPaymentKemKey` sent as its own job is counted and priced
  by its own row.
- **The `msig` tests** (call 104; review R6-T-1): a genuine version-0 record landed before an `updateMsig`, read with
  three agreeing nodes, paid; one of three nodes serving a retired-slot record outvoted; call 79's text above marked
  amended by calls 93 and 94.

Change (controller, 2026-12-02, the O4 review's seventh round, `scratchpad/anonymity-o4-review-20261202-1032/fable-R7.md`;
controller calls 105-108 of the PQZ spec's §17; the owner may override; owner: no; status: SPECIFIED in ZAP-0054, ZAP-0076,
ZAP-0077, PQP-0080, PQP-0115, PQP-0116, both overviews, both `ua-rs` and SDK layers; call 95's text above marked amended by
call 103, review R7-D-1):
- **The payer's key data by kind** (call 105; review R7-U-1): for a kind that stores no key (an `msig` among them,
  whose `keyPtr` after an `updateMsig` holds its current structure) the blob's key data alone, as
  `UAStore.registration` keys it.
- **The record's read** (call 106; review R7-C-1): the payment KEM record read as `setKemKey`'s (length word,
  pointers, pieces in order; the key the first 1,601 B); the length word bounded by the payee kind's largest stored
  signature before any piece is read, a larger count `AnonRequestUnverified`; the record's pointer list in the
  layout pin.
- **A buildable bound vector** (call 107; review R7-T-1): a valid `msig` request signature whose stored form passes
  65,534 B refused `SSTORE2WriteFailed`, beside one member signature fewer accepted.
- **Blob registrations** (call 108; review R7-X-1): a UA registered from a registration blob, a sponsored one
  included, carries no entry and registers version 1 at its first receive.

Change (controller, 2026-12-02, Codex's pass on the L0 changed by O4,
`scratchpad/anonymity-o4-review-20261202-1032/codex-L0.md`; controller calls 109-117 of the PQZ spec's §17; the owner
may override; owner: no; status: SPECIFIED in both cores, PQP-0051, both overviews, both `ua-rs` and SDK layers, both
L0 plans; the owner's rulings on F-1's `CREATOR` limit, Z-1, published requests and registration are not reopened):
- **Constraint fingerprints in the pool id's digest row** (call 109; C-1): each opTag's `keccak256` of its constraint
  system's canonical encoding, generated by the circuit builder into `cs-fingerprints.json` and read by `gen_set.py`;
  a pool label's row is written only once the file exists; one rewired private edge under the same label refuses. The
  L0/L1 plan's Tasks 4, 20 and 21 and its rework entry for the built Task 4 say how. Withdrawn by owner 2026-12-02,
  option a (below).
- **Full-line tracking needs `passed = 1`** (call 110; C-2): an incoming key follows a received line to its end only
  when the note was delivered with `passed = 1`; one delivered with `passed = 0` is followed to its first kept change
  (PQZ) or first withdraw (Zether); the SDK scan accepts such a delivery and shows it as unpassed; vectors test both
  flags through a kept change.
- **Who reads a hidden Zether payout** (call 111; C-3): whoever holds `nsec`: under `LINEAGE` the owner and a full view
  key, under `CREATOR` also the label's depositor and an incoming key that follows the line (ZAP-0064, ZAP-0087).
- **Tiers are scoped handles** (call 112; C-4): one `(o, d_k)` computes one address; address issuance, delivery
  opening and the complete witness are the handles' of PQP-0126 and ZAP-0087; `ask` is the spend secret without which
  no withdraw is proved.
- **A Zether `LINEAGE` ragequit and the incoming key** (call 113; C-5): the key derives no `LINEAGE` nullifier and
  identifies no ordinary withdraw, but a ragequit publishes the leaf index with `nf`, so a holder that recognized the
  delivered leaf identifies it.
- **Address unlinkability** (call 114; C-6): the hash claim covers the address values alone; published requests of
  one UA link their addresses (the accepted publication disclosure).
- **Key-chain negatives** (call 115; C-7): a complete witness with a wrong `ask` and the correct `ak`, refused by the
  intact circuit and accepted by the single-edge mutant; Zether's `wMemo` `nk` wire case on the hidden `LINEAGE`
  withdraws only.
- **Zether gate baseline** (call 116; C-8): circuit 7's pre-chain count is 14,927 [measured], ≈ 15,317 with the chain
  [estimate].
- **PQZ names** (call 117; C-9): `d_k` for the address diversifier throughout, `δ` for the payout digit vector in the
  merged hidden withdraw and the hidden ragequit.

Change (controller, 2026-12-02, Codex's re-check of the L0 pass,
`scratchpad/anonymity-o4-review-20261202-1032/codex-L0-R2.md`; controller calls 118-125 of the PQZ spec's §17; the
owner may override; owner: no; status: SPECIFIED in both cores, PQP-0051, both overviews, both `ua-rs` layers, both L0
plans; the owner's rulings are not reopened, their texts annotated "read with call 118"):
- **Each tier's power is one material-based rule** (call 118; R-4 … R-7, replacing the tier descriptions of calls 110,
  112 and 113 and amending 111): a holder of a tier computes exactly what follows from the tier's material (incoming:
  `o`, the address seed, the payment KEM seeds of its scope; full: adds `ak`, `nk` and the full branch's derivations;
  spend: `poolSeed`) with public chain data and the deliveries and openings it can decrypt; nothing more is claimed.
  PQP-0011 and ZAP-0028 each carry one consequence table with its tests: under `LINEAGE` a ragequit of a received note or
  of its change shows its index and `nf`, and through a public `changeIndex` the withdraw that made the change; under
  `CREATOR` the current spend, its amounts and the successor's spend are stated apart (PQZ's `vMemo` pad takes the
  output `ρ′`, Zether's `wMemo` mask the input `ρ`); a hidden Zether payout is read from `wMemo` by a holder of the
  spent note's current `nsec` (with `v` for the change value) and from the credit by the recipient and a `FULL`
  auditor (ZAP-0064); a received note's opening comes from its delivery or an imported opening, and a `C1` /
  `CREATOR` ragequit proof needs only the opening and executes only with the depositor's authorization. Handle
  restrictions read "the API refuses", apart from what the material computes (PQP-0126, ZAP-0087, both export
  confirmations, both §12 texts and privacy tables). Its consequence tables and the "Computes" columns withdrawn by
  owner 2026-12-02, option a (below); the material rule kept.
- **View-key vectors** (call 119; R-4, R-7): both `CREATOR` change notes spent again, checked against a full-view
  control; a `LINEAGE` withdraw then a ragequit of its change; a `C1` / `CREATOR` ragequit proof from an incoming
  opening, refused without the depositor's authorization. Withdrawn by owner 2026-12-02, option a (below), with the
  tables it tested.
- **The fingerprint's encoding** (call 120; R-1): framed and byte-exact (gate kinds, ordered operands, coefficients,
  literals, typed statement projections before constant folding), one preimage and digest pinned as the `probe` row.
  Withdrawn by owner 2026-12-02, option a (below).
- **Fingerprints of a bound label** (call 121; R-2): absence only before the label's first binding; then the builder's
  current output with exactly 31 distinct opTags per set and matrix, checked by `gen_set.py` first. Withdrawn by owner
  2026-12-02, option a (below).
- **The one-edge negative** (call 122; R-3): honest output bound in a temporary ledger first, counts held fixed, exactly
  the 13 `C0` opTags per matrix; the real ledger generated before it is checked. Withdrawn by owner 2026-12-02, option
  a (below).
- **The op-13 digest in the plan** (call 123; R-10): both pool ids in Task 21's preimage in PQP-0051's order, with a
  vector.
- **Zether key-chain negatives over every variant** (call 124; R-8): all 16 withdraw circuits and the `LINEAGE`
  ragequit; the `wMemo` `nk` case on circuits 8–11.
- **`d_k` in the PQZ plan** (call 125; R-9): every witness declaration and address-constraint test.

Change (owner 2026-12-02, option a on Codex L0 C-1; owner: yes; status: SPECIFIED in PQP-0051 and the PQZ L0/L1 plan's
Tasks 4, 20, 21 and rework entry): **the per-opTag constraint fingerprint is removed.** No `cs-fingerprints.json`, no
framed encoding, no probe circuit, no freshness rule for such a file, no fingerprint in the pool id's digest row, and
`gen_set.py` runs no Rust check; controller calls 109 and 120–122 are withdrawn. A relation change that moves only a
private wire is not seen by the digest row; it is closed by process: any relation change takes a new label and so a
new pool id (`proofSystemId`), new vectors in every client and the full gate (AGENTS.md "Cryptography"), and the
per-opTag proof vectors catch a prover that no longer matches the verifier. Residual, stated: a relation edit made
with a forgotten label bump and consistently regenerated vectors is caught only by review. Call 123 (both pool ids in
the op-13 preimage) stays.

Change (owner 2026-12-02, option a on the per-tier consequence tables; owner: yes; status: SPECIFIED in PQP-0011, ZAP-0028,
ZAP-0064, PQP-0126, ZAP-0087, both export confirmations, both SDKs' scans by tier, both overviews' rulings 17 / 14, privacy
texts and tables and view-key tests): **the consequence tables are removed.** PQP-0011's and ZAP-0028's rows, the
"Computes" columns of PQP-0126 and ZAP-0087 and every absolute claim of what a tier cannot learn go, with the tests tied
only to them (controller call 119). Kept: the material per tier and scope (shared, per version, an `msig` member's
seed), the API's refusals per handle, the owner-ruled limits (the `CREATOR` incoming view, the per-version scope, late
dedication), and one sentence: any inference from the tier's material plus public chain data and the deliveries and
openings it can decrypt is possible; the spec claims nothing further. Each overview keeps a short list of known
disclosures, examples and not exhaustive, positive statements only: an incoming key sees every received note of its
scope and issues its addresses; under `CREATOR` an incoming key identifies a received note's spend with its amounts
and change; a full key sees the UA's spends, changes and hidden amounts and can confirm a guessed amount of an own
hidden deposit against the public leaf (Q5's amount is shown unverified by the API, not hidden from the key's
material); a public ragequit can link the withdraw that created its change. The export confirmations are drawn from
that list, in general terms. Tests left: the API's refusals per handle and each tier's recovery of its own notes.
Owner follow-up the same day: the important negative points stay as **guarantees of computability**, never as claims
about what a holder learns. PQP-0011 and ZAP-0028 list six, each with its assumption and its test or mutant: G1 no view
key computes a withdraw or a key-proving ragequit proof, or signs (needs `ask`; `ak` one-way; the circuit binds the
key chain); G2 no tier computes a higher tier's key (`o` one-way in `ak` and `nk`, `ak` in `ask`, HKDF one-way); G3 a
per-version key computes neither the root nor another version (HKDF one-way); G4 under `LINEAGE` an incoming key
cannot compute a received note's nullifier (needs `nk`), while public data such as a ragequit's leaf index may still
show a spend; G5 an outsider holding no key cannot link two addresses of one UA, decrypt a delivery's amounts or
compute a nullifier (PRF, KEM, hidden inputs), except that published payment requests link their addresses; G6 no
ragequit executes without the depositor's authorization (the contract's check). Existing tests are reused (the
wrong-`ask` witnesses, the key-chain mutants, the scope tests); two are added (`view_key_fields_by_tier` for G2, a
`C1` / `CREATOR` ragequit proof from an incoming opening refused without the depositor's authorization for G6). The
ragequit privacy rows and confirmations read: it can link the withdraw that created its change (public data); earlier
hops may be inferable.

Change (controller, 2026-12-02, Codex's third L0 check and Fable's eighth round,
`scratchpad/anonymity-o4-review-20261202-1032/codex-L0-R3.md`, `fable-R8.md`; controller calls 126-129 of the PQZ
spec's §17; the owner may override; owner: no; status: SPECIFIED):
- **The spend tier's material** (call 126; S-5, F8-7): the complete spend handle is the BIP-39 seed for the UA, so
  `poolSeed` and, beside it, the payment KEM root (a sibling derivation, not below `poolSeed`); the witness's sources
  by branch: `ask` from `poolSeed`, `nk` from `fvkSeed`, `d_0` from the unversioned `ivkSeed`, `d_k` from `ivkSeed_v`.
- **PQZ's cooperative ragequit** (call 127; S-12, F8-4): as Zether's ZAP-0022 / ZAP-0046: under `LINEAGE` the depositor
  alone has no ragequit of a note it does not own (qualified by calls 135 and 151); the note's owner proves, the depositor signs `poolAuth`, the payout the
  depositor's; two separate refusals (the owner's facade, the token); the SDK offers it with payout 1 only.
- **The auditor's read of a hidden Zether payout** (call 128; S-10): whenever the withdraw carries the copy, `OPTIONAL`
  included.
- **Zether Task 10's grouping** (call 129; S-15): cheats and mutants by the circuits each applies to.

Change (controller, 2026-12-02, Codex's fourth L0 check and Fable's ninth round,
`scratchpad/anonymity-o4-review-20261202-1032/codex-L0-R4.md`, `fable-R9.md`; controller calls 130-140 of the PQZ
spec's §17; the owner may override; owner: no; status: SPECIFIED; the owner's option-a rulings above unchanged):
- **Known disclosures as upper bounds** (call 130; T-4, T-16, F9-5): what a holder may compute, depending on mode and
  path (examples, not exhaustive; an item can overstate a given case, never understate it); "may" with the condition
  where it varies (a delivered or replacement opening held; a `β = 0` kept change's free `ρ′`; a successor's secret). The conditions are replaced
  by call 141.
- **Display states** (call 131; T-5): an own hidden deposit's original value `unknown` without a confirmed
  transfer-recovery value (every view handle), a later `w` on its line `unverified`; the option-a Change's "Q5's amount
  is shown unverified by the API" reads as these two states. Owner: yes, 2026-12-02 (Q5 ok).
- **Guarantee wording** (call 132; T-11–T-15, F9-1–F9-4): each assumption for the actual secret input; G2's exact-field
  test of the three exportable forms; G3 labelled-HKDF output separation with address and KEM checks apart; G4 / G5
  nullifier unpredictability without the mode's secret, holders of an opening excluded, address unlinkability for bare
  address values only (a payment request names its UA).
- **Witness sources and seed scope** (call 133; T-1, T-2): per field (free and chained `ρ′`, the change's diversifier,
  the original hidden value by transfer recovery); material, history and export confirmations per controlling seed on
  `msig` and group-key UAs.
- **Recovery** (call 134; T-3): a `LINEAGE` line followed only with its owner's `nk`; an import receipt-only on an
  incoming handle.
- **Cooperative exit** (calls 135, 136; T-6, T-7, F9-8): shown for excluded and full-tree `LINEAGE` notes; PQZ states
  ZAP-0046's lock and warns; the handoff carries the public ragequit fields, checked by the depositor's `…_sign`.
- **Zether details** (calls 137–139; T-8, T-9, T-10, F9-7, F9-9): ZAP-0023's immediate predecessor; the auditor reader's
  explicit `absent`; a named `auditorCopy` input; the `w`-range pair at circuits 0–15.
- **`v1` exemption** (call 140; F9-6): PQP-0051's label bump applies to a released relation; nothing was released under
  `v1`, so the O4 key chain enters it. Replaced by call 143.

Change (controller, 2026-12-02, Codex's fifth L0 check and Fable's tenth round,
`scratchpad/anonymity-o4-review-20261202-1032/codex-L0-R5.md`, `fable-R10.md`; controller calls 141-153 of the PQZ
spec's §17; the owner may override; owner: no; status: SPECIFIED; the owner's option-a rulings and the Q5 reading
unchanged):
- **Known disclosures, unconditional** (call 141; U-7, U-12, F10-6): each item a broad "may" with no condition; a full
  key may compute everything an incoming key may for every note its seed built or received, on every pool or token
  its KEM scope covers; call 130's path conditions withdrawn.
- **Guarantee assumptions** (call 142; U-8 … U-11, F10-7): one assumptions paragraph per design (seed entropy;
  labelled, one-way, mutually separated derivations from the BIP-39 seed, siblings and signing keys included; the
  hash a PRF and one-way; KEM / AEAD IND-CCA; sound relations); each guarantee names its secret (PQZ's link: an
  opening of the pending `linkCommit`; the `CREATOR` nullifier: `ρ`); nullifier rows vary only the mode's secret with
  an equality control; tests are "exercised by".
- **`v1`** (call 143; U-14, F10-5): the first implementation of the pool relations' proofs; the owner's process
  applies to every later relation edit.
- **Cooperative-exit handoff** (calls 144, 145; U-1, U-2, F10-2): the complete typed operation (PQZ); the local
  verification applies the contract-equivalent proof-byte checks (both).
- **Recovery and scope** (calls 146-150; U-3 … U-6, U-13, F10-1, F10-3, F10-4): an outgoing deposit restored by its
  public identity, payee and opening from the memo or sealed store else `unknown`, an "outgoing" note state;
  traversal and duplicate-nullifier checks only on handles that return the nullifier; scope by the seed's role
  (builder, KEM custodian, note owner); a passed change's owner from the request when built, from the memo when
  recovered; a Zether hidden credit's amount only with the account read key or a readable spend.
- **Exits and inputs** (calls 151-153; U-15, U-16, F10-8): the unilateral `CREATOR` exit needs the live note's
  complete opening; Zether's hidden-amount withdraw takes an optional change payee's request; PQP-0114's step-1 row
  carries the lock warning.

Change (controller, 2026-12-02, Fable's eleventh round, `scratchpad/anonymity-o4-review-20261202-1032/fable-R11.md`;
controller call 154 of the PQZ spec's §17; the owner may override; owner: no; status: SPECIFIED; wording and homes
only, no byte format, relation or contract check):
- **Fable R11's P3 rows** (call 154; F11-1 … F11-8): PQZ's known disclosures name the line's deposit amount
  (`seedLeg`) among what an incoming key may learn under `CREATOR`, still an unconditional "may"; each list item an
  unconditional upper bound of its case, the lists examples, not exhaustive; A3 covers the pending commitments' tags;
  G5 and Zether's G2 worded by builder and sibling; PQZ's handoff verify is PQP-0104's `verify_offchain` call (PQP-0052's
  one dispatch, op 12, the token's `poolPsid`); Zether's strict verify lives in the pool crate, reached through
  `ua-rs`'s `poolVerifyRagequit`; `poolRecover` returns no owner address in either design and an outgoing deposit's
  opening is kept in the vault; a line's traversal is the seed holding its nullifier secret (`nk` under `LINEAGE`,
  `ρ` under `CREATOR`).

Change (controller, 2026-12-02, Codex's sixth L0 check, `scratchpad/anonymity-o4-review-20261202-1032/codex-L0-R6.md`;
controller calls 155-172 of the PQZ spec's §17; the owner may override; owner: no; status: SPECIFIED; the owner's
option-a structure and the Q5 reading unchanged; no byte format, relation or contract check moves):
- **Guarantees** (calls 155-157; V-1 … V-3; each design in its own core): A5 is knowledge soundness of fresh proofs and
  the binding of the stored leaf (and PQZ's pending `cw`, `linkCommit`) to its opening, G1 against the honestly
  generated note or commitment it targets; G6's secret is satisfying the recorded depositor UA's authorization policy,
  quorum included; `CREATOR` traversal is the current note's `ρ`, a successor followed when its `ρ′` derives from it
  (PQZ `H_8`, Zether `hash2(RHO, ·)`) or its opening is held.
- **Zether strict verify and label** (calls 158-160; V-4 … V-6): `verify_strict` serves the ragequit circuits 16 and
  17 only, other circuits refused, `cCp` and Σ / PoK fixtures through the verifiers that consume them; each byte-check
  failure named (`BadProof(Subgroup)` asserted at the boundary); the label builder takes a typed deposit source
  (hidden 1, public 2) and one hidden and one public label are pinned against ZAP-0024.
- **PQZ self-test bytes** (call 161; V-7): the `RAGEQUIT-PUB C0` self-test pairs carry proof bytes at every set with a
  pool and under both matrices; Task 21 loads each source row before the digest.
- **Tests that can fail** (calls 162-170; V-8 … V-16; ARCH-POS-0023): PQZ's first-pass salted `H_8` row and its mutant,
  the carry gadget tested alone, the pool seed and the deposit fold pinned against independent encodings, the length
  check counted before the first hash, the `2^32 − 1` range control; Zether's flag constraints with paired mutants and
  single drops recorded as equivalent, the PLONK copy compared with masking on, the key digest varied by `role` alone.
- **PQP-0006 and PQP-0033 wording** (calls 171, 172; R6 leads): `π` is in every pool hash's domain except `H_13`, `C_14`,
  `C_3` (domain zero); PQP-0033's later bullets keep the free-successor qualification.

Change (controller, 2026-12-02, Codex's seventh L0 check, `scratchpad/anonymity-o4-review-20261202-1032/codex-L0-R7.md`;
controller calls 173-192 of the PQZ spec's §17; the owner may override; owner: no; status: SPECIFIED; the owner's
option-a structure and the Q5 reading unchanged; no byte format or contract check moves):
- **Claims narrowed** (calls 175, 178, 189; W-3, W-6, W-17): G6's quorum reads as accepted signer weight reaching the
  recorded threshold; Zether's depositor opens and ragequits every note of its line on the `passed = 1` path and
  otherwise only notes whose live opening it holds (revocability and `PAUSE` likewise); A5 adds honest-verifier zero
  knowledge of honest proofs, so G1 holds for an observer of earlier proofs (this inference was withdrawn by calls
  246, 266 and is now stated under assumption A6, call 267: the Changes of the two Fable full passes and of their
  check, below).
- **Interfaces reshaped** (calls 179-182; W-7 … W-10): Zether's hidden-withdraw points are prepared once and `ctx`
  computed from them before PLONK and Σ; Zether's `verify` takes the external `cCp` points; PQZ's pool `prove` draws
  OS randomness inside (caller-chosen randomness only under `test-hooks`); PQZ's pool `verify` decodes one canonical
  statement as its single source.
- **Plans and tests** (calls 173, 174, 176, 177, 183-188; W-1, W-2, W-4, W-5, W-11 … W-16): Zether's rework list
  includes Tasks 4, 5, 9; the flag constraints tested by paired mutants with single drops equivalent (ZAP-0073); PQZ's
  isolated carry fixture outside `cheat.json`; Task 14's reproducibility check; a genuine `p2` positive; the detached
  tag-flag mutant; a test-only zero challenge; op 12's selected row `A0C0L0U1` with the rule asserted; the
  conservation's addend counts explicit.
- **PQP-0006 and PQP-0033 wording** (calls 190-192; R7 leads): `π` in every tagged hash; reclaim needs the complete opening,
  `a′` included; the same-`ρ` example under one first-pass salt.

Change (controller, 2026-12-02, Codex's eighth L0 check, `scratchpad/anonymity-o4-review-20261202-1032/codex-L0-R8.md`;
controller calls 193-208 of the PQZ spec's §17; the owner may override; owner: no; status: SPECIFIED; the owner's
option-a structure and the Q5 reading unchanged; no byte format or contract check moves; shapes that remove each hazard
rather than added checks):
- **Zether proving shape** (calls 193, 194, 204; X-1, W-7, X-2, X-3): one consuming public entry per committing proof
  (prepare, digest over the fresh points, PLONK, Σ and PoK, openings dropped), no public type holding a CP opening;
  Σ absorbs the unreduced digest, PLONK `digest mod r`; the CP binding test where the deposit circuit exists.
- **Claims qualified** (calls 195, 201, 205, 208; W-6, X-8, X-9, R8 lead): Zether finality and `wMemo` need the live
  opening and the depositor's authorization; the ragequit has one flag; the 1,984-byte example is public-amount;
  ZAP-0051 carries the qualification.
- **PQZ tests and inputs** (calls 196-199, 202, 203; X-4 … X-7, X-10, X-11): the `p2` control made in Task 16; one
  deterministic `prove_seeded` with a hook selector; the production carry-range kill by the spike's field-carry
  fixture; exact `max_proof_len` per matrix; one `rows()` type; the output-flag equation's own fixture.
- **Wording** (calls 200, 206, 207; W-11, R8 leads): decision 8's reproducibility check; PQP-0006's empty leaf; PQP-0033's
  imported opening.

Change (controller, 2026-12-02, Codex's ninth L0 check, `scratchpad/anonymity-o4-review-20261202-1032/codex-L0-R9.md`;
controller calls 209-217 of the PQZ spec's §17; the owner may override; owner: no; status: SPECIFIED; the owner's
option-a structure and the Q5 reading unchanged; no byte format or contract check moves). The review's P2 count did not
converge and its rows sat in the plans' hand-written interface detail, so by the lean-spec rule (owner 2026-12-01) that
detail is removed:
- **Properties, not signatures** (call 209; Y-1, Y-3, Y-4, Y-6, X-7): each L0 plan states its proving and verifying
  interface once as required properties (Zether P1–P6: one consuming entry per committing proof taking each needed
  input once and drawing every other secret, the digest per statement, one opening per commitment, the plain prover,
  the verifier with external CP points, one seed per call under `test-hooks`; PQZ Q1–Q4: OS randomness inside the
  prover, the one-source verifier, one deterministic `test-hooks` prover with a hook selector, the length bound from
  recorded row counts) and names no signature, helper struct or field layout beyond them.
- **Spec and tests** (calls 210-217; Y-2, Y-5, Y-7, Y-8, Y-9, X-3, R9 leads): ZAP-0019's digest for public-amount
  withdraws and ZAP-0061's for hidden ones; `nsec` reveals `w`, the change value needs `v` too; refusal-only rows
  counted apart; the kept-owner equality's own fixture and mutant; freshness checked per commitment role; the
  committed-circuit refusal on the deposit; §15's two `β′` items apart; PQP-0033's sources of `a′`.

Change (controller, 2026-12-02, Codex's tenth L0 check, `scratchpad/anonymity-o4-review-20261202-1032/codex-L0-R10.md`;
controller calls 218-222 of the PQZ spec's §17; the owner may override; owner: no; status: SPECIFIED; the owner's
option-a structure and the Q5 reading unchanged; no byte format or contract check moves; the plans keep properties and
gain no signature):
- **Zether digests** (calls 218, 219, 221; Z-1, Z-2, Z-4): the deposit's digest `D` (the EIP-712 digest of
  `ZetherPoolDepositHiddenStatement`) is an input of its consuming call, absorbed unreduced by its Σ link and PoK and
  taken `mod r` by PLONK, tested with `D ≥ r`; an L0 vector row's digest follows the prover that made it (a test word
  for plain-prover rows, isolated fixtures and the deposit's input; the seeded call's own digest for a committing
  withdraw), L2 adding rows and replacing none; P1 forbids a CP opening, not the deposit's transfer opening.
- **PQZ tests** (calls 220, 222; Z-3, Z-5): the no-second-pass equation `x·β = 0` has its own fixture and mutant;
  Task 7's compatibility replay reads the set's `proof_pqzh.json` alone, at each pool set's own directory, and fails
  on zero rows.

Change (controller, 2026-12-02, the Fable check of the R10 fix,
`scratchpad/anonymity-o4-review-20261202-1032/fable-L0-R10fix.md`; controller calls 223-225 of the PQZ spec's §17; the
owner may override; owner: no; status: SPECIFIED; wording only, no test, mutant, byte format or contract check moves):
- **Zether** (calls 223, 225; F10-1, F10-3): the P1 call computes a committing withdraw's digest and the plain prover
  takes `ctx` from its caller; a test that recomputes a call-computed digest encodes it in the test itself, not
  through the call's encoder.
- **PQZ** (call 224; F10-2): if another retained constraint also refuses the no-second-pass fixture, the single drop
  is an equivalent mutant and the paired drop is the kill; the row is not refusal-only.

Change (controller, 2026-12-02, Codex's eleventh L0 check,
`scratchpad/anonymity-o4-review-20261202-1032/codex-L0-R11.md`; controller calls 226-230 of the PQZ spec's §17; the
owner may override; owner: no; status: SPECIFIED; the owner's option-a structure and the Q5 reading unchanged; no byte
format or contract check moves; the plans keep properties and gain no signature):
- **Zether tests** (calls 226, 230; AA-1, AA-5): the condition-4 value-mismatch fixtures are entry-bound, made under
  the digest of their own final fields and points (the deposit's under `D`), so the entry's Σ drop alone changes the
  verdict; the nonce-log test compares two fresh calls for one note and payout, not two proofs of one statement.
- **PQZ kill rule** (calls 227, 228; AA-2, AA-3): a killing cheat row is defined by acceptance under its named mutant,
  the single drop or a task's named paired drop; equivalent single drops are recorded apart and a row is counted
  once; the input-flag boolean drop follows the same rule as the no-second-pass drop.
- **Both plans, each on its own** (call 229; AA-4): a task's implementation and passing tests are committed locally
  before its mutants run, as `scripts/mutant_guard.py` requires; the mutant record is a second commit.

Change (controller, 2026-12-02, the Fable check of the R11 fix,
`scratchpad/anonymity-o4-review-20261202-1032/fable-L0-R11fix.md`; controller calls 231-234 of the PQZ spec's §17; the
owner may override; owner: no; status: SPECIFIED; no byte format or contract check moves; the plans keep properties
and gain no signature):
- **PQZ, a conditional removed** (call 231; F11-1): Task 11's branch on a boolean check of the output flag did not
  converge in four rounds, so by the lean-spec rule (owner 2026-12-01) it is removed. The `CREATOR` flag constraints
  are exactly `β` boolean, `x` boolean, `x·β = 0` and `β′ = β + x`, with no separate check on `β′`, one fixture and
  one single-drop mutant each (`x` boolean's are new). This supersedes call 224, the second half of call 227 and
  call 228: no paired drop, no equivalent-mutant record, and the cheat rule is again "exactly one constraint broken".
- **Zether** (calls 232, 234; F11-2, F11-4): the condition-4 fixtures are stored, seeded rows the vector check
  regenerates; the nonce-log test names the deposit's two calls beside the withdraw's.
- **Both plans, each on its own** (call 233; F11-3): a survivor's fix is committed before the mutants run again; the
  last commit holds the mutant record and the runner's list only.

Change (controller, 2026-12-02, the Fable check of that fix,
`scratchpad/anonymity-o4-review-20261202-1032/fable-L0-F11fix.md`; controller calls 235-237 of the PQZ spec's §17; the
owner may override; owner: no; status: SPECIFIED; PQZ only, wording only, no test, mutant, byte format or contract
check moves): PQP-0119 (b) names the refusal-only rows as the exception to "each kills its mutant" (call 235; F12-1);
the output-flag and input-flag fixtures state that every other constraint is met as it reads at that value, `ρ′`
included (call 236; F12-2); call 220 notes its fallback case removed by call 231 (call 237; F12-3).

Change (controller, 2026-12-02, Codex's twelfth L0 check,
`scratchpad/anonymity-o4-review-20261202-1032/codex-L0-R12.md`; controller calls 238-244 of the PQZ spec's §17; the
owner may override; owner: no; status: SPECIFIED; the owner's option-a structure and the Q5 reading unchanged; no byte
format or contract check moves; the plans keep properties and gain no signature):
- **Assumption A5, each core on its own** (call 240; AB-3): G1 relied on a Merkle-path binding A5 did not state. PQZ's
  A5 now names the collision resistance of the tree node `C`, Zether's that of `hash2` under the `NODE` tag: a leaf
  and path extracted under a statement's root are the stored leaf of that index. Nothing else is added.
- **Zether** (calls 238, 241; AB-1, AB-4): the credit's and the auditor link's value-mismatch fixtures recompute their
  typed digest in the test from the final row; the release step generates and checks one product-transcript proof
  row per circuit, so ZAP-0079 holds as written.
- **PQZ** (calls 242-244; AB-5, AB-6, R12 lead): the link's ciphertext binding has its own single-drop mutant; the
  self-test digest is written before the set constants are regenerated; PQP-0119 (b) notes the refusal-only witness.
- **Both plans, each on its own** (call 239; AB-2): the mutant list is committed with the implementation and the
  last commit holds the record only, replacing call 233's wording.

Change (controller, 2026-12-02, two Fable full passes over L0,
`scratchpad/anonymity-o4-review-20261202-1032/fable-L0-full-zether.md` and `fable-L0-full-pqz.md`; controller calls
245-266 of the PQZ spec's §17; the owner may override; owner: no; status: SPECIFIED; the owner's option-a structure
and the Q5 reading unchanged; no byte format or contract check moves; clauses, named tests and single-drop mutants
only):
- **G1 narrowed, each core on its own** (calls 246, 266; FZ-2): the sentence "so G1 holds also for an observer of
  earlier honest proofs" (call 189) did not follow from knowledge soundness and zero knowledge, so by the lean-spec
  rule it is withdrawn, not backed by a new assumption: simulation extractability is stated as a residual that
  A1–A5 do not give and neither spec claims.
- **A5's key-chain binding, each core on its own** (calls 245, 258; FZ-1, FP-2): Zether's A5 names the collision
  resistance of `hash2` under `OWNER` and `IVK`, PQZ's that of tags 3 and 14, which G1's "A5 binds the key chain"
  used without stating.
- **Zether tests** (calls 247-255; FZ-3 … FZ-11): the out-of-span forged proof; a cheat and a mutant for each
  constraint the list lacked; one negative and mutant per Σ equation; the earlier cheats at every circuit; the PoK's
  digest form at the withdraw; the strict entry's mutants; the selector test; `a2` for `o2`; the `β` preimage rows.
  Call 256: the overview's §14 counts 19 circuits.
- **PQZ tests** (calls 257, 259-265; FP-1, FP-3 … FP-9): fixtures and single-drop mutants for the low-limb equation,
  the `aspRoot` equality and the `v` rows; a killer or a mutant for seven unmatched rows; two mutants whose answers
  could not differ repaired; Task 26's red and PQP-0111's gate wording; the exact carry range; the constants section
  and `step1.json`; the digest row's two negatives; the variants the chain cheats run on.

Change (controller, 2026-12-02, the Fable check of that fix,
`scratchpad/anonymity-o4-review-20261202-1032/fable-L0-FZFPfix.md`; controller calls 267-274 of the PQZ spec's §17; the
owner may override; owner: no; status: SPECIFIED; no byte format or contract check moves; no mechanism added):
- **Assumption A6, each core on its own** (call 267; F13-1 … F13-3): the residual of calls 246 and 266 (the bullet "G1
  narrowed" above) left "a relayer can refuse or delay, never forge or alter" unsupported for the pools, where the
  proof is the only binding of a spend's recipient and fee. Non-malleability is therefore a stated assumption, not a
  residual: each proof system of a spend (Zether: the PLONK copy with its CP column, the Σ links and PoKs; PQZ: PQZH's
  Ligero under the pool transcript) is simulation-extractable in the random-oracle model with its whole statement
  absorbed. A6 is UNAUDITED and an item of the next AI audit round ([ARCH-POS-0014](ARCH-POS-0014.md)); only the Σ result
  is cited. Under A6, G1 holds for an observer of honest proofs and the overviews' relayer rows stand; each plan
  tests a re-targeted honest proof per spend kind, with a mutant that drops the statement from the binding (the
  conclusion scoped to a witnessless party by call 275, below).
- **PQZ tests** (calls 268, 271, 272, 274; F13-4, F13-7, F13-8, F13-10): the auditor leg's digits and shared `r` per
  op (op 10, op 11, the hidden ragequit); call-site range mutants apart from the gadget's; the carry test at `m = 3,
  4, 5`; the hash note's §3.3 follows PQP-0011's key chain.
- **Zether tests** (calls 269, 270; F13-5, F13-6): the ten Σ equations listed with negative and mutant; the strict
  entry's `Encoding` and `Length` checks.
- **Both plans, each on its own** (call 273; F13-9): fixture parameters named.

Change (controller, 2026-12-02, Codex's thirteenth L0 check,
`scratchpad/anonymity-o4-review-20261202-1032/codex-L0-R13.md`; controller calls 275-285 of the PQZ spec's §17; the
owner may override; owner: no; status: SPECIFIED; no byte format or contract check moves; no mechanism added; A6 stays
UNAUDITED):
- **A6 scoped, each core on its own** (call 275; AC-1): observing proofs gives a party without a witness for a
  different statement no way to authorize it; an unchanged resubmission and a party proving with its own witness
  (G6's case) are outside the assumption.
- **PQZ's A6** (calls 276, 277, 279; AC-2, AC-3, AC-5): its scope is by rule, every pool op whose entry verifies a
  pool proof, the proof alone (op 8 included) or beside the depositor's `poolAuth` (op 12; call 286); its model is the classical random-oracle model, the quantum case named as UNAUDITED in the same
  audit item and no more than the PQZH threat model's T10; `ctx` is each entry's own typed digest, and the retarget
  test iterates the eight relation names.
- **Zether's A6** (calls 278, 280; AC-4, AC-6): the citation states what its theorem gives; the retarget test
  asserts the digest against its own encoding first.
- **Tests** (calls 281-285; AC-7 … AC-10, R13 lead): Zether's out-of-span fixture is entry-bound and its `passed`
  boolean fixture sits at circuit 17; PQZ's constants test compares the sponge IV with Rust, the Task 4 rework names
  its two new mutants, and Task 22's pool-id mutant is the shared guard's.

Change (controller, 2026-12-02, the Fable check of that fix,
`scratchpad/anonymity-o4-review-20261202-1032/fable-L0-ACfix.md`; controller calls 286-291 of the PQZ spec's §17; the
owner may override; owner: no; status: SPECIFIED; wording and test scope only; A6 stays UNAUDITED; the owner closed
the L0 review loop after this round):
- **PQZ** (calls 286, 291; F14-1, lead): A6's scope rule is every pool op whose entry verifies a pool proof, so the
  signed ragequit (op 12) is inside it; PQP-0021's step-2 relayer sentence points at A6.
- **Zether** (calls 287, 288, 290; F14-2, F14-3, F14-5): the citation claims nothing specific of its theorem's
  conditions; `ctx` is each entry's own digest, the ragequit's and the deposit's included; the retarget test's
  digest assertion runs on the two call-computed withdraws, both encoders under the omission mutants.
- **Records** (call 289; F14-4): call 267 and its bullet note the scope call 275 gave.

**Source.** The O4 Change of 2026-12-02 above: owner answers to the watch-only note's §9 ([research/2026-12-02-pool-watch-only.md](../research/2026-12-02-pool-watch-only.md)), its option O4 and questions Q2–Q7 as proposed.
Change (owner 2026-12-05; owner: yes; status: PLANNED): the pieces the two pool designs share are built once, by the
PQZ pool's contract layer (L2) first: both pool fields of `ConfidentialConfig` (PQP-0001, ZAP-0001), the GovernanceRouter
release with both exclusion ops ([CTR-GOV-0034](CTR-GOV-0034.md)) and the payment KEM record (ZAP-0054, PQP-0080). The Zether
pool's contract layer consumes them and builds none of the three.

Change (2026-12-06, clarifications from the questions of the two L2 plans; controller, the owner may override;
owner: no; status: SPECIFIED, nothing built): each is written at its rule, marked "clarification 2026-12-06, from the
L2 plan". Those that move a rule's text:
- **PQZ.** PQP-0026: the delivery's well-formedness check runs before the statement and the proof (old: after the
  proof), as PQP-0020 and PQP-0024 place it. PQP-0003: the merged form's set list is the generated flag
  `PqzSet.POOL_MERGED_WITHDRAW`, from `set.toml` (old: two set names); `poolAssocStep()` reads
  `registry.verifierOf(mldsa65)` and that verifier's `PRECOMPILE()`, and answers 0 on a token that is not
  `CHAIN_DERIVED`. PQP-0005: the sink pointer is `deps[ENV_PQZ_POOL_SINK]`, index 1. PQP-0124: the commit that moves
  `selector_audit.json` or `typed_ops.json` adds the node rows the node's equality tests read (old: every node row in
  the node's round). PQP-0119: L0's fixture state need not be reachable through the token's entries;
  restated after the plans' review (X-6): the entry-bound rows are made in two steps from the token's own state
  (`entries-fixture.json` by a forge test, `entries.json` by the generator's stage `entries`), old: forge puts the
  token at L0's fixture state. PQP-0002: eligibility reads `HAS_POOL` once and the two pool ids are not compared (old:
  five conditions, "the release publishes the pool verifier set" its own; answer 4). PQP-0009: the delivery record's
  `leafIndex = 2^32 − 1` needs no other marker, a deposit's delivery reads its leaf from the deposit record (old:
  unstated; answer 12). PQP-0004: both hash libraries of the set are in each kind's link closure, deployed once per set
  (old: "one hash library per set and `hashMatrix`", the closure unstated; answer 14). PQP-0003, corrected after the
  review (A-6, A-7): `poolAssocStep()` is 1 iff `verifierOf(mldsa65)` is non-zero and its `PRECOMPILE()` call
  succeeds with exactly one non-zero word, else 2, `UAStore.noPrecompile` not reused (old: "the registry's own
  test"); `POOL_MERGED_WITHDRAW` is contract-only, in `SET_DIGEST` and outside the id-digest rows, so a later flip
  needs no pqz gate (old: unstated).
- **Zether.** ZAP-0002: `depositProofSystem = 1` on a release without circuit 19 reverts `DepositProofSystemNotBuilt()`
  (old: no error named; this clarification first wrote `PoolConfigInvalid(7)`, replaced by the owner's
  [Change of 2026-12-06](#zether-deposit-lego-planned)). ZAP-0015: the transfer's cheap checks run directly before (6). ZAP-0009: the key libraries are linked into
  the pool verifier set, which serves the key words. ZAP-0080: its chains sentence follows ZAP-0002 as changed by
  [ARCH-POS-0038](ARCH-POS-0038.md) and NET-EVM-0006's Changes (old: "refused at creation").
- **Both.** PQP-0124, ZAP-0084: the commit that moves `selector_audit.json` or `typed_ops.json` adds the node rows the
  node's equality tests read, in the Zether design too (old: ZAP-0084 gave every node row to the node's round); both
  `gov_router` rows land with the router release ([CTR-GOV-0034](CTR-GOV-0034.md)'s Change of 2026-12-06). PQP-0042, ZAP-0066: a page over 100 reverts the factory's `PageTooLarge(uint256 n)`. PQP-0001, PQP-0002, ZAP-0001,
  ZAP-0002: the numbers of `ConfigFieldForOtherKind` (4) and `PoolConfigInvalid` (the field's position), the list's
  order the checks' order.
Change (owner 2026-12-06; owner: yes; status: current): two answers to the L2 plans' questions. (1) Task 1 of the
PQZ pool's L2 plan (a sketch of the faces and libraries, then a stop with its numbers) is accepted as the size
measurement the PQZ overview's §2 asks for before a plan. (2) The `UARegistry` size against the payment KEM record
(ZAP-0054, PQP-0080): a sketch is run first for real numbers (branch `registry-size-sketch`; **ruled on its numbers the same day: a fourth
library, the registry rearranged to its lines, `paymentKems` kept at registration, the Change of 2026-12-06 under
CTR-TOK-0024**); the owner chooses the
lever on those numbers, and no lever is chosen before. The cap on env dependencies is
[CTR-TOK-0029](../contracts/token-wrappers.md#CTR-TOK-0029)'s Change of the same day.

Change (owner 2026-12-06; owner: yes; status: SPECIFIED): the Zether pool's PLONK / KZG reference string is the EIP-4844 KZG ceremony's 2^15 sub-transcript **as published, with no contribution of ours** (ZAP-0041): soundness rests on its 141,416 contributions, one honest participant sufficing; the release pins that transcript's sha256 and generates its keys from it, so no offline operators are needed for this string. A later release may add a contribution, which gives new keys and a new release version, never a change to a token. The LegoGroth16 option (ZAP-0043) is unchanged and waits for the L0 plan's Task 16 finding.

Change (owner 2026-12-06; owner: yes; status: current): **the group of the PQZ pool's `entries.json` rows (kept in
the face, or a body module of the kind) is the controller's choice by the measured numbers.** Task 1 of the PQZ pool's
L2 plan measures every face, every body module and every pool library under each candidate grouping and stops with the
table; the controller then picks the best option by those numbers (the plan's controller call 9) and records it with
them. Its limits: no new body module and no contract over its size-gate line; if no grouping meets both, the numbers
go to the owner and nothing is chosen. [CTR-TOK-0030](../contracts/token-wrappers.md#CTR-TOK-0030) is unchanged: the pool's
bodies are in linked libraries (PQP-0004), so a row's own code is a thin body in either place.

Change (controller, 2026-12-06, the adjudicated Codex pass on the two pool L2 plans, A-18 / B-15; owner: no, the owner
may override; status: SPECIFIED, nothing built): **the delivery record's third member is `sealedNote`** (old:
`sealed`), in `PqzPoolDelivery` (PQP-0081, PQP-0109's `D`) and `ZetherPoolDelivery` (ZAP-0055). `sealed` is a reserved word
of Solidity (solc 0.8.38: "Expected identifier but got reserved keyword 'sealed'"), so the struct as specified did
not compile. One name in every layer (type string, Solidity, ABI, node JSON, vectors), under the explicit-parameters
rule, rather than a Solidity-only name beside the typed-data one. **Typehashes that move** (PQZ; each is `keccak256`
of a type string that names `D`, and none was pinned or built: no pool vector exists in `dev` or on either L0 build
branch): `PqzPoolDelivery` itself (old `PqzPoolDelivery(uint8 kemScheme,bytes kemCt,bytes sealed,bytes creatorMemo)`,
new `PqzPoolDelivery(uint8 kemScheme,bytes kemCt,bytes sealedNote,bytes creatorMemo)`), `UAPqzPoolDepositHidden`,
`PqzPoolPublicDeposit`, `PqzPoolWithdraw`, `PqzPoolWithdrawHidden`, `PqzPoolWithdrawStepA`, and with them every `ctx`
word and signed digest of those structs. Unmoved: the structs that do not name `D` (`PqzPoolRagequit`,
`PqzPoolRagequitAuth`, `PqzPoolAspRoot`, `PqzPoolNoteIn`, `PqzPoolWithdrawStepB`, `PqzPoolLinkOpen`), step 1's folded
`memoHash` and the Zether `deliveryHash` (both over `abi.encode(delivery)`, which carries no member name), every
length (`|sealedNote|` 133 B, Zether 93 B) and every Zether typehash.

Change (owner 2026-12-06; owner: yes; status: SPECIFIED): the Zether pool's PLONK / KZG reference string is the EIP-4844 KZG ceremony's 2^15 sub-transcript **as published, with no contribution of ours** (ZAP-0041): soundness rests on its 141,416 contributions, one honest participant sufficing; the release pins that sub-transcript (as extracted, by the sha256 of the extracted file: the [controller's Change below](#zether-release-transcript-pin)) and generates its keys from it, so no offline operators are needed for this string. A later release may add a contribution, which gives new keys and a new release version, never a change to a token. The LegoGroth16 option (ZAP-0043) is unchanged and waits for the L0 plan's Task 16 finding (the finding is the research note's §11.6; the option's status is the [Change below](#zether-deposit-lego-planned): kept, PLANNED).

Change (owner 2026-12-06; owner: yes; status: SPECIFIED in ZAP-0001, ZAP-0009 and ZAP-0043; **Replaced in part** the same day by the [next Change](#zether-deposit-lego-planned): the dropping of LegoGroth16 and of the `depositProofSystem` field does not stand; what stays is that CP-PLONK, circuit 18, is the deposit proof system built now and that the pool has 19 keys today): the deposit proof system of the Zether anonymity pool is **CP-PLONK only** (circuit 18, on ZAP-0041's reference string). LegoGroth16 (circuit 19) and the `depositProofSystem` field of `ZetherPoolConfig` are dropped; nothing was deployed, so no token carries either. Reasons: LegoGroth16 needs a per-circuit phase 2 over `δ` and `η` that no existing tool runs; its crate (`legogroth16` 0.18.0) rests on arkworks 0.4, a further major beside the pool's 0.5 and `zether-prover`'s 0.6; no audit of it was found; and the hidden-amount withdraw needs CP-PLONK in any case. The pool now has **19 keys** (16 withdraw, 2 ragequit, 1 deposit; `POOL_KEY_DIGESTS` over `circuitId` 0–18). A later release may reopen LegoGroth16 with measured gas. Source: the owner's answer to the Zether anonymity research note's §11.6 (the L0 plan's Task 16).

<a id="zether-deposit-lego-planned"></a>
Change (owner 2026-12-06; owner: yes; status: SPECIFIED): **LegoGroth16 stays a specified deposit proof system of the Zether anonymity pool; it is not built yet.** This replaces, in the Change above, the dropping of LegoGroth16 and of the `depositProofSystem` field; the rest of that Change and that day's reference-string Change stand.
- `ZetherPoolConfig` keeps `depositProofSystem` (seven fields, as before the Change above): 0, CP-PLONK (circuit 18, on ZAP-0041's reference string), the default and the one built in the L0 round; 1, LegoGroth16 (circuit 19), status PLANNED, built in a round of its own.
- **Until circuit 19 is built, a token creation naming LegoGroth16 fails closed** with the named error `DepositProofSystemNotBuilt` (ZAP-0002): nothing is deployed, and no default resolves to it.
- **The L0 release has 19 keys** (16 withdraw, 2 ragequit, 1 deposit CP-PLONK; `POOL_KEY_DIGESTS` over `circuitId` 0–18). Circuit 19's key, its digest and its phase pins come with its build round (20 keys then).
- **What that build round must settle** (open items of the option, not reasons to drop it): the per-circuit phase 2 over `δ` and `η`, which no existing tool runs (protocol, verifier, cryptography review); the crate, `legogroth16` 0.18.0 on arkworks 0.4, or its port to arkworks 0.6 on the fork `dinhduongha/docknetwork-crypto`, branch `ark-0.6`, whose outputs are byte-identical to the 0.4 crate's (stated by the owner; the round repeats that equality as a test), which is `zether-prover`'s major and so needs no further [ARCH-POS-0030](ARCH-POS-0030.md) exception; the key's serializer (ZAP-0009); its audit status (UNAUDITED until an [ARCH-POS-0014](ARCH-POS-0014.md) round covers it); the measured gas.
- Normative text: ZAP-0001, ZAP-0002 and ZAP-0009 ([contract spec](../superpowers/specs/2026-11-30-zether-anonymity-contract.md#ZAP-0009)), ZAP-0043 ([core spec](../superpowers/specs/2026-11-30-zether-anonymity-core.md#ZAP-0043)). Code comments on the build branch that name CP-PLONK as the only deposit proof system follow this one; the L0 code itself (keys and vectors over `circuitId` 0–18, circuit 19 refused) already matches it.

Source: the owner's correction, later on 2026-12-06, of the Change above: a deposit proof system that is specified and not yet built stays an option, and is refused by name until its build round.

<a id="zether-release-transcript-pin"></a>
Change (controller 2026-12-06, the L0 review's rounds 5 and 6, R5-1 and R6-4; owner: no; status: BUILT): what the Zether pool's release pin covers. `POOL_TRANSCRIPT_SHA256` is the sha256 of the release's final transcript, the committed file `smartcontracts/vectors/zether-pool/srs/eip4844-2p15.json`: the EIP-4844 ceremony's 2^15 sub-transcript (32,768 G1 and 65 G2 points), extracted in the pool crate's form by `zether-pool-setup extract` (deterministic; 3,552,323 bytes; sha256 `fcb5f57e…7706`). It is not the sha256 of the published `transcript.json`. That file's sha256 (`8ed1c738…c848`, its Git LFS oid at `ethereum/kzg-ceremony` 38185acb, 253,714,449 bytes ≈ 254 MB) is a provenance constant of the extraction tool, cited by ZAP-0042, never a release pin: `extract` refuses any other input, and `extract --check` (a manual workflow, `pool-transcript.yml`) compares its output with the committed file. Clients fetch exactly the committed file (the pinned download beside a release is that file at the release commit) and check it against `POOL_TRANSCRIPT_SHA256`: one pin, no truncated download. Normative text: ZAP-0041, ZAP-0042 ([core spec](../superpowers/specs/2026-11-30-zether-anonymity-core.md#ZAP-0041)), ZAP-0009, ZAP-0079.


**Change (owner 2026-12-07), the PQZ pool's Merkle hash op, frontier writes and ciphertext wire form** (owner: yes;
status: SPECIFIED, nothing built; the rules are in the layer specs named below; every gas figure is a spike
measurement or an estimate until the calibration and the contract build):
- **A native Merkle hash op, two modes.** The PQZ precompile gains op 15 `OP_POOL_MERKLE_HASH`
  ([PQP-0054](../superpowers/specs/2026-11-30-pqz-anonymity-verify.md#PQP-0054)). It computes the pool trees' hashes only, with the token's matrix, Cauchy MDS or Poseidon2;
  the contract reads every input and writes all state. Its header carries the op byte, `hashMatrix`, a mode byte
  and a 32-bit index. Each mode always runs 32 compressions and refuses, fail closed, a word `≥ q`, a non-zero
  unused bit or pad byte, a wrong length and an unknown byte.
  - **`APPEND`**, the frontier append: the canonical leaf the entry has established (step 2's is the proof-bound
    leaf from its calldata) and the frontier nodes at the set bits of the index; the contract reads the index and
    those nodes from its own storage, never from calldata; it returns the new root and the node at the lowest zero
    bit of the index. It serves every frontier insert, the deposits' (op 8's entry) included. The contract keeps its
    own checks: every leaf word `< q` before it is sent, `TreeFull` before the call, the call's success and its
    exact output length.
  - **`PATH`**, one leaf's path: the leaf and its 32 siblings, the index giving the side at each level; it returns
    the path's 32 nodes, the root last (the contract stores nodes of the path, so the root alone is not enough).
    It serves the `CHAIN_DERIVED` association tree's stored-node write and the exclusion. One path per call: an
    exclusion on a frontier association tree makes two calls with the same siblings. The contract never relies on a
    sibling a caller supplied unchecked: for the stored-node write and the exclusion on a stored-node tree it reads
    every sibling from its own storage; for the exclusion on a frontier tree it takes them from the argument and
    requires the first call's root to equal the stored association root before it writes anything
    ([PQP-0007](../superpowers/specs/2026-11-30-pqz-anonymity-contract.md#PQP-0007)).
  - **Price:** one constant row per mode, set and matrix; the calibration sets it. `APPEND`'s spike measurements at
    `n2304-kmax4096` are 88,000 (Cauchy) and 130,000 (Poseidon2) at its optimised p99, and at most 247,148 of
    regular gas on the EVM side, against 5,545,534 and 3,988,498 for the Solidity insert. `PATH` is an estimate from
    the same per-compression time, about the same figures; it is not measured.
  - Op 13's self-test covers both modes.
- **The Solidity insert stays, as the software path** ([ARCH-POS-0018](ARCH-POS-0018.md)): a pool token that does not call
  the precompile hashes by the Solidity library in both modes' places, and storage is byte-identical with or without the op
  ([PQP-0007](../superpowers/specs/2026-11-30-pqz-anonymity-contract.md#PQP-0007)).
- **Lazy frontier writes.** An insert writes only the frontier node at the lowest zero bit of its index (two slots),
  not every zero-bit node. A frontier entry is current only at a set bit of the next index; an entry at a zero bit
  may be stale, and every reader uses the set-bit entries only. The software path follows the same rule. Measured at
  index 0: 68 → 6 slots written, 6,071,040 less state gas and 854,656 less regular gas; at index 999, 634,056 less
  regular gas (PQP-0007).
- **The output ciphertext travels packed.** In every pool entry that takes an output ciphertext in calldata (ops 10,
  11, the hidden ragequit of op 12, and 14) the fields `u`, `vRecipient` and `vAuditor` carry the token's stored
  form, every coefficient in `LOG2Q` bits (46 at `n2304-kmax4096`, 50 at `n2560-kmax16384`), in place of the
  64-bit-lane form; each stays its own named field, none holds two components. The contract refuses a coefficient
  `≥ q` and a non-zero padding bit, and rebuilds the exact 64-bit-lane statement bytes for the precompile, so the
  relations, the statement layouts and the `proofSystemId` do not change. For the same ciphertext the statements and
  proofs of ops 10, 11 and 12 do not change either; the link's (op 14) do, in the 32-byte `ctx` word, which hashes the
  packed fields (corrected after review: the first text said no statement changes). The whole ciphertext stays in state,
  as before ([CTR-PQZ-0007](../contracts/pq-zero-knowledge.md#CTR-PQZ-0007)). At `n2304-kmax4096` op 10 loses 5,248 B of
  calldata, 335,872 gas at the floor ([PQP-0027](../superpowers/specs/2026-11-30-pqz-anonymity-contract.md#PQP-0027)). Clients,
  the node, the vectors and every encoder change with the contract.
- **The Poseidon2 matrix** (`hashMatrix = 1`) stays a token-creation option; the op serves both matrices in both modes.
- **The two-step hidden withdraw stays the fallback form**, and `poolWithdrawForm()`'s conditions are unchanged
  ([PQP-0003](../superpowers/specs/2026-11-30-pqz-anonymity-contract.md#PQP-0003), re-evaluated with the figures above). At `n2304-kmax4096`, at the calldata floor, which
  binds [estimate; the ABI figures corrected after review, counted from the specified structs]: the merged form with
  the Cauchy matrix is 15,678,360 on the spike's argument bytes, 15,772,568 with the counted ABI and 15,891,352 with a
  `CREATOR` pass delivery, the dearest case (a `PRECOMPILE` token has no openings), and stays merged; with the
  Poseidon2 matrix it is 16,231,320, 16,325,528 and 16,444,312, inside 2^24 by 332,904 gas in the last case, and
  stays two-step until the final ABI's bytes, the calibrated price and the wire codec's gas are measured; an
  association path, the auditor link, an `OFFCHAIN` token and `n2560-kmax16384` stay two-step. `PATH` does not move
  the association form: a withdraw writes no association node, and no merged relation with an association path exists.
  `PATH` lowers the association tree's writes [estimate]: the exclusion from ≈ 9.2 M to ≈ 0.55 M on a frontier tree (Cauchy, the leaf's two
  permutations counted; ≈ 0.93 M relayed)
  and from ≈ 4.4 M to ≈ 1.5 M on a stored-node tree, and the stored-node write from ≈ 4.4 M to ≈ 1.5 M. The rules
  that rest on the Solidity cost of those writes (`poolAssocStep()`, and its Poseidon2 requirement where it is 2)
  stay as they are until the contract build measures them.
- **State gas of the stored ciphertext, corrected** (contract spec,
  [the payout blob](../superpowers/specs/2026-11-30-pqz-anonymity-contract.md#payout-blob)): a hidden payout's blob holds
  the ciphertext in the stored form inside op 1's complete layout: with the auditor at `n2304-kmax4096` 13,621 B, or
  30,165 B on an opening token, 20,840,130 and 46,152,450 of state gas for those bytes, before the records (corrected
  after review: the first text counted the ciphertext's 13,432 B alone); the link's ciphertext, 13,340 B, is ≈ 20.4 M
  of payload alone (at least 20,693,250 for the transaction with its account, `STOP` byte and `spendKey`, PQP-0036),
  where the spec had priced its 64-bit-lane size at ≈ 28.5 M. State gas counts against the block limit only
  ([ARCH-POS-0033](ARCH-POS-0033.md)).

- **The merged hidden withdraw's margin at `n2304-kmax4096` is open** (owner clarification, 2026-12-07). The owner
  accepted the leaf precommitment (2026-11-30) and keeps `poolWithdrawForm()`'s selection, merged for the Cauchy
  `PRECOMPILE` form at this set; the headroom that form leaves under 2^24 has not been accepted or decided. The texts
  that recorded it as accepted (this entry's "PQZ pool spec, after its fix round" bullet, the overview's §18 Q1 and
  Q7, the verify spec's PQP-0053, the contract spec's §10) now state it as an open owner question, and no rule rests on
  an acceptance. The current figures, Cauchy, `PRECOMPILE`, the calldata floor at `max_proof_len` with the packed wire
  form and the counted ABI [computed]: basic 15,719,320 `U0` and 15,772,568 `U1` (1,057,896 and 1,004,648 under), a
  `CREATOR` pass delivery 15,838,104 and 15,891,352 (939,112 and 885,864 under). The calibration
  ([PQP-0053](../superpowers/specs/2026-11-30-pqz-anonymity-verify.md#PQP-0053)) checks the op-10 price per shape and puts
  each shape's measured headroom before the owner; `POOL_MERGED_WITHDRAW` keeps its value until the owner rules.
- **Gas levers not taken** (on the gas of pool ops 9 and 10):
  - **No further split.** No pool operation is split into more transactions to save gas. The two-step hidden
    withdraw already specified stays, as the fallback form for the configurations whose merged form does not fit;
    which configurations can merge is computed again once op 15's price is calibrated.
  - **No smaller `t` with more grinding.** Grinding at 128 bits is too heavy for phones and browsers: `t = 110` needs
    24.5 grinding bits and `t = 100` needs 33.9, against 16 today (the ring spike's table of `t`).
  - **No 16-byte salts in the proof:** the hiding margin per opening falls.
  - **No new permutation:** it would have no security evaluation.
  - **The proof's field elements are not packed to `LOG2Q` bits now.** That lever returns only if the merged hidden
    withdraw is wanted with the Poseidon2 matrix or at `n2560-kmax16384`, and it needs a new `proofSystemId`. It is
    apart from the packed output ciphertext above, a wire form of the entries' arguments that keeps the
    `proofSystemId`.

**Source.** The Change of 2026-12-07: owner rulings on the research spikes
`pqz-core/research/pool-insert-spike/RESULTS.md` and `pqz-core/research/pool-ring-spike/RESULTS.md` (branch
`pqz-pool-ring-spike`, `c26a25dc7`) and on two Codex reports on the gas of pool ops 9 and 10; applied in the PQZ
anonymity design's verify, contract, core, SDK and overview files.

Change (controller, 2026-12-07, the PQZ pool's wasm32 prove entry; the owner may override; owner: no; status: the Rust
entry BUILT, UNAUDITED, the full gate not run on this tree; no byte format, relation or contract check moves):
- **The entry.** `pqz-ffi` gains `pool::prove_with_host_randomness`, wasm32 only, under feature `prove`. A wasm32 build
  draws no OS randomness, so the entry takes a fallible source of the host's CSPRNG bytes, called once per proof before
  any proving; a source error and an all-zero buffer are refused, a fixed or reused non-zero value is not caught
  ([PQP-0052](../superpowers/specs/2026-11-30-pqz-anonymity-core.md#PQP-0052)).
- **What it changes.** On wasm32 only, the Change of 2026-12-02 (calls 179-182) under which the pool's `prove` draws its
  randomness inside and takes the caller's only under `test-hooks`; native is unchanged. Of the L0/L1 plan's controller
  call 38, the Rust prover for wasm32 exists before its first shipped caller, and its peak memory was measured through
  this entry (the harness compiles `test-hooks` in for its fixtures only). The rest of call 38 stands: the byte witness
  for C and wasm32 and a wallet
  module that calls the entry are not built, and the layer that ships that caller builds them and pays its full gate.

Change (owner 2026-12-08; owner: yes; status: SPECIFIED): the rows of op 15's `PATH` mode over the 1,000-insert tree are a
fixed sample of 32 leaves per set and matrix, not one row per leaf
([PQP-0054](../superpowers/specs/2026-11-30-pqz-anonymity-verify.md#PQP-0054)). The execution bounds the pool's price
ceilings need before L2 exists come from a forge harness and are recorded as conservative bounds
([PQP-0053](../superpowers/specs/2026-11-30-pqz-anonymity-verify.md#PQP-0053)).

Change (owner 2026-12-08; owner: yes; status: SPECIFIED, the self-test's move not built): the pool's op numbers swap.
The Merkle hash op ([PQP-0054](../superpowers/specs/2026-11-30-pqz-anonymity-verify.md#PQP-0054)) takes op 13 and the
pool self-test (`OP_POOL_SELFTEST`, [PQP-0051](../superpowers/specs/2026-11-30-pqz-anonymity-verify.md#PQP-0051)) moves
to op 15; the link stays op 14 and the proof ops stay 8–12 and 14.

| Op | Before | After |
|---|---|---|
| 13 | `OP_POOL_SELFTEST` (built on the branch, unreleased) | `OP_POOL_MERKLE_HASH` (SPECIFIED, not built) |
| 14 | `OP_POOL_LINK` | `OP_POOL_LINK` |
| 15 | `OP_POOL_MERKLE_HASH` (SPECIFIED, not built) | `OP_POOL_SELFTEST`, input exactly `u8(15) ‖ be4(0)` |

No proof, statement, pool id or vector moves: neither op has a transcript (the pool seed binds the op byte only for
ops 8–12 and 14), and neither the self-test's preimage nor the pool id rule holds an op number. The self-test's input
and its dispatch move; the earlier Change entries above keep the numbers of their day (op 15 there is the Merkle hash, op 13 the self-test).
The move is Task 0 of the [Merkle hash plan](../superpowers/plans/2026-12-08-pqz-merkle-hash.md); nothing is deployed
with value, so no compatibility step is needed.

Change (owner 2026-12-13; owner: yes; status: SPECIFIED in ZAP-0054, CTR-UA-0075, PQP-0080 and both designs' `ua-rs` and
SDK layers; the contract, the node and the vectors BUILT on EVM, plan 2026-12-05-pqz-anonymity-l2 Task 25d, branch
`request-kem-hash`, UNAUDITED; the payer's check and the wallet's default not built (L3, L4); the Codex review of both pools' L3 and L4, row D-2 on the Zether design and row D-1 on the PQZ
design): **a published payment request may name its key.** `UAPaymentRequestRecord` gains `bytes32 kemPkHash` after
`kemVersion`, optional.
- **Non-zero:** it is `keccak256(kemPk)` of the payment KEM key the request was issued for; a payer by UA accepts only
  the payment KEM record of that UA, family and version whose key hashes to it (`KemHashMismatch`, zero sends), so a
  node cannot pair one holder's request with another holder's key of the same version.
- **Zero (absent):** the behaviour before the field. The remaining limit concerns only a UA whose holders can publish
  two payment KEM keys under one version (the group UAs: MuSig2, FROST, `bls12381-multi`): a node can serve the
  request beside the other key's genuine record, and the note is undeliverable (stuck, not stolen). The specs state
  this limit.
- **No other condition:** no UA, a group UA included, is required to fill the field. The wallet fills it by default
  with the hash of its own key.
- **What moves:** the record's typehash (`0xa02d6f3b…e629` → `0xb0a40e7b…2f8a`), `setPaymentRequest`'s selector
  (`0x55904983` → `0xd25ec809`), the request views, one storage word per request that sets it, the node's `typed.rs`
  row and the vectors in `smartcontracts/vectors/ua/payment_request.json` with every reader. No circuit, statement or
  delivery record moves; an off-chain request is unchanged (it already names `kemPkHash` and carries the key).
- **Controller call beside it (owner: no; the owner may override):** the registry refuses a non-zero `kemPkHash` that
  is not the hash it stores for that version (`UAPaymentRequestKey`), from the word the version check already reads.
- **Landing:** the registry source of the release every chain is reset to (Task 25d of the plan
  2026-12-05-pqz-anonymity-l2, the pieces both pools share); nothing deployed is upgraded.

The one definition is [ZAP-0054](../superpowers/specs/2026-11-30-zether-anonymity-contract.md#request-kem-hash); the
payer's check is in each design's own text (Zether: ZAP-0076, ZAP-0056, ZAP-0077; PQZ: PQP-0115, PQP-0092, PQP-0116).

Change (owner 2026-12-16; owner: yes; status: BUILT on EVM, plan 2026-12-05-pqz-anonymity-l2 task T19b, branch
`pqz-pool-l2`, UNAUDITED): **the ASP's key is checked at the post, not at creation.** A `NAMED_ASP` pool's creation
checks only that `aspUA` is a registered UA (`PoolConfigInvalid(6)` for zero or unregistered); before, it required a
usable PQZ key of the token's class, which a token with its own `OFFCHAIN` key cannot meet (its scope is the token's
address, and a key in that scope is registrable only once the token exists). `mtxPoolPostAspRoot` checks that `aspUA`
holds a usable PQZ key of the token's class (in the token's scope where it has its own key) before its signature
(`UAPqzHolder(ua)`). A pool whose ASP never registers that key gets no roots; ragequit still exits (PQP-0030). The one
definition is [PQP-0038](../superpowers/specs/2026-11-30-pqz-anonymity-contract.md#PQP-0038).

<a id="auditor-key-before-spend"></a>
Change (controller 2026-12-19, the PQZ pool L2 build's review, E-2; owner: no, the owner may override; status: BUILT on
EVM, UNAUDITED): a PQZ pool withdraw reads the auditor's key before it spends. Old: the key of the epoch's auditor was
first read at the link and at step B, after the nullifier was gone; an own-key token's first auditor is not read at
init, and its first scoped key fixes that scope's length, so a key of another length left the payout held with no
way to land it. New ([PQP-0026](../superpowers/specs/2026-11-30-pqz-anonymity-contract.md#PQP-0026),
[PQP-0028](../superpowers/specs/2026-11-30-pqz-anonymity-contract.md#PQP-0028)): a public withdraw with the link, and step
A wherever `auditorMode != NONE`, read the current key of the auditor of the epoch they record at the token's exact
length, and refuse `AccountNotRegistered(auditorUA)` with nothing written. The later steps read the key as before (a
rotation is met by re-proving); the token's init is unchanged.

<a id="late-dedication-notice"></a>
**Payment by UA after a late dedication** (clarification 2026-12-15, Z-3, calls 77, 80 and 84, owner: no,
SPECIFIED). While republication is pending, declined or unsuccessful, the SDK bases the notice on the latest
published request for this `(ua, family, token)` under
[ZAP-0054](../superpowers/specs/2026-11-30-zether-anonymity-contract.md#ZAP-0054). If a request is published,
the notice names the version payers by UA use. At count zero it says that no request is published and payment
by UA is unavailable (`AnonRequestNone`). In either case the SDK warns that anyone may land a signed pending
request until it lands or the count passes its `seq`. The notice follows whichever request lands first.

**Zether hidden deposit recovery** (2026-12-15, Z-6, Z-7, owner: no, SPECIFIED). Ordinary transfers advance
the same sender counter as pool deposits. A log-free reader therefore needs the original counter in
[ZAP-0010](../superpowers/specs/2026-11-30-zether-anonymity-contract.md#ZAP-0010) to check the transfer location.
[ZAP-0074's deposit reader](../superpowers/specs/2026-11-30-zether-anonymity-ua-rs.md#deposit-auditor-read)
preserves the local auditor's recovery results before error conversion. The ordinary transfer API keeps
[CLI-UAL-0023](CLI-UAL-0023.md)'s uniform refusals. The counter is BUILT in the EVM
(UNAUDITED); the pool reader is not built.

<a id="zether-auditor-scan"></a>
**Zether auditor scans across key replacement** (2026-12-15, Z-11, Z-12, owner: no, SPECIFIED).
Each `zether_anon_audit_scan` is stateless. With the auditor handle alone, read every list from position
zero at one final block and validate the complete read under
[ZAP-0056](../superpowers/specs/2026-11-30-zether-anonymity-sdk.md#ZAP-0056) before local recovery.
A failed read fails the scan. The SDK persists no auditor cursor, pages or results and consumes no wallet
checkpoint. Restart, interruption and key replacement all cost a full scan. Records retained for display
live only in the local result of that call.

After a successful read, a [ZAP-0074](../superpowers/specs/2026-11-30-zether-anonymity-ua-rs.md#ZAP-0074)
`Argument` applies only to the deposit or spend passed to that call. Keep the refusal at its position,
return no recovered fields for it and continue in order. This includes a copy encrypted for a different
auditor under [CTR-ZTH-0095](CTR-ZTH-0095.md). Never infer the reason, retry with another key or change the
external trace. Public fields remain available. The distinct PQZ evidence and restore requirements of
[PQP-0036](../superpowers/specs/2026-11-30-pqz-anonymity-contract.md#PQP-0036) still apply to PQZ.

<a id="delivery-coverage"></a>
**Delivery coverage per payment KEM key** (2026-12-15, Z-9, Z-14, owner: no, SPECIFIED). A list cursor proves
nothing about a key omitted from an earlier registry read. For each pool, watched UA and handle scope and tier,
the sealed checkpoint keeps the length of the contiguous delivery prefix processed under each verified
`(family, version, kemPkHash)`. A missing entry starts at zero. Only keys the handle can rebuild and use
count. Coverage neither confirms a dedication nor changes issuance rights.

Bind each prefix to the exact ordered delivery records tried, including their positions, referenced
bytes and immutable inputs to the opening and acceptance checks. Keep authenticated evidence of that
content with the checkpoint. A note root alone cannot authenticate a delivery. On a reread, compare
against that evidence **before** skipping any trial. For every affected key, invalidate coverage
from the first changed or unverified record onward. Start at zero if no prefix can be verified.
Apply this also to absent keys before replacing the cached bytes, so their return cannot restore stale
coverage. Recompute affected scan results from the accepted read and merge them by delivery identity.

At each final scan, process every uncovered delivery for each usable key, including earlier whole pages when
a key first becomes usable or returns after a gap. Do this even when the list counts, roots and epochs are
unchanged. Apply the [replay read policy](#delivery-replay-policy) before using cached inputs.
Never select reads by a match. Apply the same acceptance, spend and display checks as on a fresh
scan. Commit coverage with the resulting local state only after the whole range succeeds. A completed trial
that finds no match counts, an interrupted or failed read does not. Restart or fail over from the last committed
checkpoint and roll coverage back with it on a reorganisation.

**Storage failure (2026-12-15, Z4-24, Z-15, Z4-29, owner: no, SPECIFIED).** Stage the changed records under a fresh
revision. Once every required item is durable, publish the checkpoint, coverage and revision together
by compare-and-swap against the previous checkpoint. On a failed write propagate the store error by name,
return no partial results and send nothing. A failure before publication leaves the previous revision
in force. An error after publication can leave the new revision visible. Before retrying, even in the
same session, read the stored checkpoint and apply the [profile anchor rule](CLI-UPR-0028.md) where
applicable. Reconcile the in-memory cursor, coverage and local state with that complete revision,
ignoring unpublished records. Retry only outstanding work, without duplicating results or advancing twice.
This applies over a plain store and over [a user profile](../clients/scaas-sdk.md#pool-manifests).
Hidden sets keep the same commit order in memory only.

The two designs define their own replay inputs
and merge keys in [ZAP-0056](../superpowers/specs/2026-11-30-zether-anonymity-sdk.md#ZAP-0056) and
[PQP-0092](../superpowers/specs/2026-11-30-pqz-anonymity-sdk.md#PQP-0092).

<a id="delivery-replay-policy"></a>
**Read policy for delivery replay** (2026-12-15, Z-13, Z-14, owner: no, SPECIFIED). Replay includes
previously [covered deliveries](#delivery-coverage). Recheck the evidence on failover or a change
of read policy even when the usable keys are unchanged. Count cached inputs only
where authenticated local records bind the exact bytes, including pointed-to code, to the chain, pool,
final block hash and sources that returned them. Apply [ARCH-POS-0015](ARCH-POS-0015.md) and
[CLI-UAL-0031](CLI-UAL-0031.md) to the **current** endpoint list, source eligibility and agreement setting.
The same eligible source in failover, or the same strict majority in agreement mode, must cover the
entire read at that block, including the registry data and every replay input. Separate page majorities,
unchanged counts and a canonical checkpoint cannot establish this.

If that evidence is missing or insufficient, start a fresh read from zero under the current policy.
Reread the complete ordered pages and all referenced bytes needed for replay together with the registry
data, bypassing ineligible caches. Do this before decapsulation, even after restart. If the read fails,
refuse replay without publishing results or advancing coverage or the checkpoint.

Change (controller 2026-12-23; owner: no, the owner may override; SPECIFIED): "the entire read at that block" in
a read longer than a source serves one final block.
[ZAP-0056](../superpowers/specs/2026-11-30-zether-anonymity-sdk.md#ZAP-0056)'s Change of that day lets such a read
go on under a newer pinned final block. Its pins count as one read here, for replay evidence only, when the same
eligible source, or the same strict majority, serves every one of them and the local records bind each run's
exact bytes to the final block hash it was read at; each bounded RPC read keeps its own pin and deadline
([CLI-RPC-0005](../clients/scaas-rpc.md#CLI-RPC-0005)). Under the majority option the later bounded reads ask for
the same agreeing group, by CLI-RPC-0005; only when no group of the earlier agreement can serve does the restart
apply. Otherwise the paragraph above applies to the inputs no
root proves.

Change (2026-12-23; SPECIFIED): the start of a scan's key read at another node or group
([PKR-0005](../superpowers/specs/2026-12-23-pqz-pool-key-refresh.md#PKR-0005)), the resume after a stopped read included
(PKR-0006), under an unchanged policy keeps the checkpoint (PKR-0003's check when the scan opens decides what stands)
and is no failover of a read.

Change (owner 2026-12-22; status: SPECIFIED, nothing built): **a taxed step B beside the untaxed one.** The two-step
hidden withdraw gains a second way to consume a step-A record: `mtxPoolPayWithTax`, whose relation `R_NOTE_OUT_TAX`
pays the committed amount as a net to the recipient, a tax to the token's tax account for that recipient and an
optional hidden relayer fee ([CTR-PQZ-0057](CTR-PQZ-0057.md)). It runs under its own pool id per set and matrix
(`poolTaxPsid()`), precompile op 17 and its own tags; `poolPsid`, its tags, statements and vectors, step A and the
untaxed step B do not change. The spend log gains event 6 for it, and its payout blob is told by the blob record,
not by op 1's layout. **Ruled with it (owner 2026-12-22; owner: yes):** a pool token created with feature 23 `TAX`
takes the two-step form whatever the other conditions of the form rule, because the taxed payout needs a step A.
Spec: [PPX-0002](../superpowers/specs/2026-12-22-pqz-pool-taxed-payment.md#PPX-0002), [PPX-0020](../superpowers/specs/2026-12-22-pqz-pool-taxed-payment.md#PPX-0020), [PPX-0043](../superpowers/specs/2026-12-22-pqz-pool-taxed-payment.md#PPX-0043).
