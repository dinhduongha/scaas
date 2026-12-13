### CTR-UA-0048 — `bls12381-multi`: members sign `memberDigest(ua, ua_msg)`; two DSTs of the kind's own
- old: — · status: current · owner: yes · date: 2026-11-19 · normative: contracts/accounts.md#CTR-UA-0048 · superseded-by: —

**Status.** BUILT (as CTR-UA-0047). UNAUDITED.
**Why.** Domain separation by DST, not by preimage length: a partial is never a `0x0106` signature or a PoP, and a PoP part is
never a partial.
**Cost if wrong.** A cross-kind or cross-role replay; the equal-DST mutant is killed by the vectors.
**Source.** Owner 2026-11-19, Q11 as proposed (the Fable review's proposal: distinct DSTs for 0x0121, signing and PoP, not
shared with 0x0106).
