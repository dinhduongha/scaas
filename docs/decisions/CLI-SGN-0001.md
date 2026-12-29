### CLI-SGN-0001 — Ephemeral agent session keys (1-8 h)
- old: req:blockchain.md:session-keys · status: open · owner: yes · date: 2026-10-07 · normative: clients/signers-clientkeys.md#CLI-SGN-0001 · superseded-by: —

**Rule.** Short-lived agent session keys (1–8 h) are an open owner requirement.
**Why.** Agents must never hold a sponsor or admin private key in plaintext; those keys live in an HSM or MPC, and an agent gets only a short-lived key bounded by a delegation contract and a per-transaction cap.
**Open.** Owner decision pending; the default stated in the normative text applies.
**Source.** [history/blockchain.md](../history/blockchain.md) line 328.
