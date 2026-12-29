### CTR-UA-0056 — `bls12381-multi`: the aggregator checks each partial, names a bad one, emits a minimal set by default
- old: — · status: current · owner: yes · date: 2026-11-19 · normative: contracts/accounts.md#CTR-UA-0056 · superseded-by: —

**Status.** BUILT in ua-rs (`aggregate(…, surplus)`), clientkeys, scaas-sdk (`Op::bls_multi_part_ok`, `submit_bls_multi`).
UNAUDITED.
**Why.** One bad partial otherwise spoils the aggregate without saying whose it was; a minimal set is valid on every path.
**Cost if wrong.** Liveness only: the chain's check is the authority.
**Source.** Controller proposal (spec §5.4), N5 and N6 of the revision-3 fix-check; owner 2026-11-19, the 7 choices approved:
choice 6, one function `aggregate(…, surplus: bool)`, minimal when false.
