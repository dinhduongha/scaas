### CTR-PQZ-0080 — PqzMetaTx: own mixin with op arguments sliced from calldata
- old: — · status: superseded · owner: yes · date: 2026-10-08 · normative: — · superseded-by: CTR-PQZ-0021

**What it said.** `PqzToken` relayed through its own mixin `PqzMetaTx` with an `_executeOp` reading `m.data` as calldata slices (no self-call, `m.to = m.value = 0` else `PqzOpNotCanonical`), nonce spent with the fee after verify.
