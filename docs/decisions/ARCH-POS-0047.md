<a id="ARCH-POS-0047"></a>
### ARCH-POS-0047 — A wait caused by what a node answers is a stated limit, never a P0 to P2 finding
- old: — · status: current · owner: yes · date: 2026-12-23 · normative: decisions/ARCH-POS-0047.md#ARCH-POS-0047 · superseded-by: —

**Rule.** A finding whose only effect is that a key read, a scan or a payout waits because of what a node answers or
fails to answer (slow, stale, wrong, missing, refusing, pruned, wrongly failed or kept too long) is not a P0 to P2
finding. It is a stated limit, and the remedy is the next node: the reader moves to the next source, and when every
source of the list is used up the read stops and the next scheduled scan resumes from its checkpoint. Only a loss of
funds, of a key or of a plaintext, a forgery, or a wrong value accepted as current stays P0 to P2. So a long read does
not judge a source's progress: a source fails only by a failed call, a timeout, a contradicting answer or a length below
its own cursor ([PKR-0006](../superpowers/specs/2026-12-23-pqz-pool-key-refresh.md#PKR-0006);
[PQP-0117](../superpowers/specs/2026-11-30-pqz-anonymity-sdk.md#PQP-0117)). Controller call (owner: no; the owner may
override): such a read takes at most B pins (default 16), then stops, keeps its checkpoint and resumes at the next
scheduled scan at the next source.
**Status.** SPECIFIED, nothing built. The Zether pool's reader (branch `zether-pool-l4-build`) still counts three pins without
progress as a failed source; ZAP-0056's Change of 2026-12-25 (d) says why and marks the change PLANNED.
**Why.** Eleven review rounds of the key-refresh spec each found a new liveness edge case in a rule that judged a
source's progress; every one was a delay, with no loss and no leak.
**Cost if wrong.** A read behind a slow or faulty node waits until the budget is spent or the list is used up, then goes
on at the next scheduled scan.
**Source.** Owner 2026-12-23.
