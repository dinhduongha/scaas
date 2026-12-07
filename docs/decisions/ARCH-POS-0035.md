<a id="ARCH-POS-0035"></a>
### ARCH-POS-0035 — The node and the verifier service are specified separately; client and pool behaviour lives in the pool spec
- old: — · status: current · owner: yes · date: 2026-12-01 · normative: decisions/ARCH-POS-0035.md#ARCH-POS-0035 · superseded-by: —

**Rule.** The node and the PQZ verifier service are specified separately, and neither spec defines the other's
behaviour. The verifier-service spec (`superpowers/specs/2026-11-30-pqz-verifier-service.md`, rule ids `VS-n`) specifies
the service only: the request and result formats, the checks and refusal codes, `202` and `retryable` as the service
answers them, verdict signing, the two transports as the service sees them, `msig` members, its security and its pins.
That API is the shared wire protocol; the node calls it as a client, as the SDK and relayers do. The node's rules live in
`docs/node/` and link no `VS-n` rule as their definition. Client, wallet, carrier and pool behaviour toward the service
(recipient reads, transport fit, assembly, deadlines, request authorization by class and renewal, a request's lifetime,
the restored wallet's handoff) lives in the pool spec (`superpowers/specs/2026-11-30-pqz-anonymity-sdk.md`, PQP-0096 …
PQP-0105). **Supersedes** this entry's first form of 2026-12-01 ("the verifier service is the reference for the rules it
shares with the node; the node follows it") and the owner's ruling of 2026-11-30 for the spec phase, "the node spec is
written first and is the reference over the verifier-service spec" (pool spec PQP-0095).
**Status.** SPECIFIED on branch `verifier-service` (2026-12-01): the service spec keeps VS-0026, VS-0052, VS-0053 and VS-0070 …
VS-0074 as one-line anchors pointing to the pool spec; the node docs are as merged in PR #39; the moved client rules are
OPEN there, not reviewed in their new place.
**Why.** One spec per party: a rule written in the service's spec about the node, or in the node's about the service,
made each spec's review chase the other's behaviour (the verifier-service review's rounds R6 … R10 were all client or
carrier behaviour).
**Cost if wrong.** A client rule the service and the node both rely on is stated only on the client side; a node that
reads it differently from the SDK diverges until the node's own spec states it.
**Source.** Owner ruling 2026-12-01 (through the controller): the node and the verifier service are specified separately
and do not touch each other; the service spec covers the service only.
