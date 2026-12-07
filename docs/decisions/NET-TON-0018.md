### NET-TON-0018 — Revoke runs exactly once
- old: R10-16 · status: current · owner: no · date: 2026-10-07 · normative: networks/ton.md#NET-TON-0018 · superseded-by: —

**Why.** As built the wallet accepts `next == nonce` or `nonce + 1` (`jetton.tact:229`) and the first form sets `next + 1`, so a resend of the **same** signature runs again in the second form, consuming `nonce + 1` and sending a `CancelTag`. SPECIFIED. Test: resending the same revoke ⇒ `E_NONCE`, no second `CancelTag`.
**Source.** [history/specs/2026-10-03-net-ton.md](../history/specs/2026-10-03-net-ton.md) line 248.
