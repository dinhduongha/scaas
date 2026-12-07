### NET-ALG-0022 — Algorand: time checks against Global.latest_timestamp
- old: — · status: current · owner: no · date: 2026-10-29 · normative: networks/algorand.md#NET-ALG-0022 · superseded-by: —

**Rule.** Every `valid_until`, expiry and delay is compared with `Global.latest_timestamp` (the previous block's
time). Status: BUILT (T11–T15, commits `b9e758d8`, `c9a0b197`, `bddf9110`, `22296ddc`).
**Why.** It is the only chain time an app can read.
**Cost if wrong.** An op is accepted up to one block past its stated validity.
**Source.** near-algorand Task 13 report (concern 4).
