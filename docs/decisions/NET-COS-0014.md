### NET-COS-0014 — A transaction in a block that failed before its sequence was used is not settled
- old: — · status: current · owner: no · date: 2026-12-26 · normative: networks/cosmos.md#NET-COS-0014 · superseded-by: —

**Rule.** (Summary; normative [cosmos.md](../networks/cosmos.md#NET-COS-0014).) A listed transaction that did not succeed ends its job only after the lane account's sequence, read at or above the block's height, is above the sequence the transaction signs. Until then the job stays `broadcast`, neither `reverted` nor `dead`, and the scan goes on for the same hash. Then the nonce is read and the job ends as [NET-COS-0013](NET-COS-0013.md) says. A failure before the sequence was used is not billed.
**Status.** SPECIFIED, no code (controller call 2026-12-26; the owner may override). As built every failure in a block is final `Reverted` and billed.
**Why.** A failure in the ante handler uses no sequence and pays no fee; the same bytes can be included again, by anyone, until the lane's sequence moves. A job reported `reverted` could then execute.
**Cost if wrong.** A payment reported failed that lands later, and is paid twice by a client that signed again.
**Source.** Found while NET-COS-0013 was written; controller call 2026-12-26.
