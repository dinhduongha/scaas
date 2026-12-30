### CTR-PQZ-0082 — pqzProofCarry: an OFFCHAIN token's transactions carry the whole proof, or its hash alone
- old: — · status: current · owner: yes · date: 2026-12-30 · normative: contracts/pq-zero-knowledge.md#CTR-PQZ-0082 · superseded-by: —

**Rule.** A PQZ token in `OFFCHAIN` mode chooses at creation, for its life, whether its transactions carry the whole
proof (the default, as built) or only the proof's hash, the proof then going to the verifier service alone. A
`PRECOMPILE` token always carries the proof.
**Accepted by the owner.** With the hash alone nobody can check the proof from chain data afterwards; whoever needs it
depends on what the verifier service or the holder kept. It does not contradict the ruling of 2026-12-28 that the
service keeps the proofs it checked by default.
**Controller calls** (owner: no, the owner may override each): the setting's name and place (`pqzProofCarry`, `PROOF` 0
and `HASH` 1); no new entry, the `proof` parameter empty on a `HASH` token and refused by name otherwise, the hash taken
from the verdict's own field; `proofStore` `LOG` with `HASH` refused by name at creation and at `setProofStore`; the
hash written to state at every landing of a `HASH` token; the verifier's descriptor stating what it keeps and for how
long; the SDK's review sentence.
**Status.** SPECIFIED, nothing built, UNAUDITED.
**Why.** A pool payout is 198,000 to 346,000 B of transaction, over the 131,072 B a public node takes by default; the
proof is 75,000 to 300,000 B of that.
**Cost if wrong.** A verifier that signs over a hash with no valid proof behind it leaves no public evidence; the
maximum loss is the one an `OFFCHAIN` token already states (CTR-PQZ-0027).
**Also accepted by the owner (2026-12-30).** Two readers cannot do without the proof and have no chain source on a
`HASH` token: an `msig` holder's own part whose tag fails, and the second auditor's reader on an own-key token without
the opening. Both depend on a kept copy and keep their named refusals. `HASH` is not refused on those tokens; the
exposure is stated at the token's creation (the SDK's and the console's review of a creation) and in the review before
signing where it applies.
