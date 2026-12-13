### CTR-ZTH-0049 — auditorMode NONE, FULL or OPTIONAL, chosen at initialize
- old: — · status: current · owner: yes · date: 2026-10-11 · normative: contracts/zether.md#CTR-ZTH-0049 · superseded-by: —

**Why.** A regulated token needs coverage the sender cannot opt out of (FULL: every transfer from creation, balances reconstructible by bookkeeping); others want the auditor optional per transfer (OPTIONAL) or absent (NONE). The factory refuses FULL/OPTIONAL without a key, NONE with one, and unknown values. One implementation: the token-side difference is a few checks, E6 lives in the shared verifier, and the immutable public config gives the same assurance.
**Cost if wrong.** Without FULL an auditor-enabled token proves no coverage (research finding R3); a key under NONE would be a dead key the public reads as coverage.
**Source.** owner, 2026-10-11; background `research/zether-disclosure.md` §4, §6, §7, §9.
