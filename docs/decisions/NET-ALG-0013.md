### NET-ALG-0013 — Algorand router: creation-time salt keeps the executor off-curve
- old: — · status: current · owner: no · date: 2026-10-29 · normative: networks/algorand.md#NET-ALG-0013 · superseded-by: —

**Rule.** Ruling T15-salt (controller 2026-10-29): do not depend on on-curve LogicSigs; the router takes a
creation-time salt (uint8 < 128) in a global; `executor()` = PREFIX ‖ router id ‖ SUFFIX ‖ `20 01 s` (dead code); the
deployer picks the lowest off-curve `s` (go-algorand `IsEdwards25519Point`); the executor is built with
`autosalt=False` (puyapy warns, intended). Status: BUILT (`23c8530a`).
**Why.** An on-curve executor address could in principle have a private key (a post-quantum DoS risk); off-curve, it
cannot.
**Cost if wrong.** The router is no longer fully stateless (spec §4.1 said so); a deploy race can orphan a router
(NET-ALG-0015).
**Source.** near-algorand Task 15 report (fix 1); ledger ruling T15-salt.
