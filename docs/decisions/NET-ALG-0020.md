### NET-ALG-0020 — Algorand: native UA kind 0x0018 algorand-address
- old: — · status: current · owner: no · date: 2026-10-28 · normative: networks/algorand.md#NET-ALG-0020 · superseded-by: —

**Rule.** Native kind `0x0018 algorand-address` (id = the address public key, member flag false) in `kinds.json` and
every reproducer (controller call, owner: the controller chooses); signature by the current authority; ruling m7: an
`algorand-address` msig member pays only if the relayer lists it in `accounts`. Status: BUILT (`824e97af`).
**Why.** A rekey is readable on chain, so the current authority can be checked, unlike NEAR access keys.
**Cost if wrong.** A kind renumbering regenerates `kinds.json` and every reproducer.
**Source.** spec §0, §4.3, §8; near-algorand Task 2 and 12 reports.
