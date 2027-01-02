### CTR-PQZ-0082 — pqzProofCarry: an OFFCHAIN token's transactions always carry the proof, or always name its hash and carry the proof by choice
- old: — · status: current · owner: yes · date: 2026-12-30 · normative: contracts/pq-zero-knowledge.md#CTR-PQZ-0082 · superseded-by: —

**Rule.** A PQZ token in `OFFCHAIN` mode chooses at creation, for its life: `PROOF` (the default, as built), every
transaction carries the proof; or `HASH`, every proof landing names the proof's hash, which is required, and each transaction chooses whether it also carries the proof (owner 2026-12-30, second ruling of that day: the
choice at creation is kept, the hash is always written; the writing is its own rule, on every token,
[CTR-PQZ-0083](CTR-PQZ-0083.md)). A `PRECOMPILE` token always carries the proof.
**Weighed and not taken.** No choice at creation: then no `OFFCHAIN` token could promise its proofs on the chain.
Refusing a carried proof on a `HASH` token (this rule's first text, `PqzProofCarried`): dropped.
**The SDK's default (owner 2026-12-30).** On a `HASH` token the SDK carries the proof by default and the user can turn
that off (the hash alone). When the whole transaction does not fit the chain's size or gas limits with the proof, the
hash alone goes, and the review says so before the signature; its quote shows the gas of the chosen form and what
leaving the proof out would save.
**Accepted by the owner.** Where a landing carries the hash alone nobody can check the proof from chain data afterwards; whoever needs it
depends on what the verifier service or the holder kept. It does not contradict the ruling of 2026-12-28 that the
service keeps the proofs it checked by default.
**Controller calls** (owner: no, the owner may override each): the setting's name and place (`pqzProofCarry`, `PROOF` 0
and `HASH` 1); no new entry; on a `HASH` token an empty `proof` takes the hash from the verdict's own field and a carried one must hash to
it; `proofStore` `LOG` with `HASH` refused by name at creation and at `setProofStore`; the verifier's descriptor stating what it keeps and for how
long; the SDK's review sentence.
**Status.** BUILT in the contracts and in the node ([a `HASH` token's job](../node/job-api.md#pqz-proof-carry)), UNAUDITED; the verifier's points BUILT in `scaas-pqz-verifier`, UNAUDITED
([VS-0081](../superpowers/specs/2026-11-30-pqz-verifier-service.md#VS-0081)); the SDK's default SPECIFIED.
**Why.** A pool payout is 198,000 to 346,000 B of transaction, over the 131,072 B a public node takes by default; the
proof is 75,000 to 300,000 B of that.
**Cost if wrong.** A verifier that signs over a hash with no valid proof behind it leaves no public evidence; the
maximum loss is the one an `OFFCHAIN` token already states (CTR-PQZ-0027).
**Readers that depend on a kept copy** (no chain source for a landing of a `HASH` token that carried no bytes; the three
apply to such landings only). `HASH` is not refused on those tokens; the
exposure is stated at the token's creation (the SDK's and the console's review of a creation) and in the review before
signing where it applies.
- The second auditor's reader on an own-key token without the opening: accepted by the owner (2026-12-30).
- An `msig` holder's own part whose tag fails, on every `HASH` token: **accepted by the owner (2026-12-30; owner: yes)**, asked
  again with the full facts, the two client rules in force: an `msig` account whose own part has a wrong tag and of whose debit nobody kept the proof cannot spend that key version again: `PQZ_OWN_PART_UNPROVEN` is then final and the way out is MOK-0013's step 1; no cosigner can check the tag,
  so an honest quorum does not prevent it. Two client rules lower it (MOK-0017's Change).
- The auditor's reading of a pool link, on every `HASH` token with a pool: **accepted by the owner (2026-12-30; owner: yes)**: the
  token's auditor cannot read a pool link once its proof is lost. A check
  is lost, no money.
**Further controller calls** (2026-12-30, owner: no): the verifier software's default at a full store: it still checks and signs and says in its answer that
it kept nothing, never refuses a token for room, drops no landed `HASH` item inside its stated time for an unlanded one,
and takes a proof handed over again after the landing, its arguments compared with its own record of the request
before it is kept, a kept item never replaced (VS-0081); a `PROOF` token of the `OFFCHAIN` mode refuses an empty proof by name; a `HASH`
job of the node carries its own verdict.
