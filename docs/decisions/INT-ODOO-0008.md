### INT-ODOO-0008 — Odoo verifies ECDSA signatures itself
- old: R13 · status: current · owner: no · date: 2026-10-03 · normative: integration-odoo-example.md#INT-ODOO-0008 · superseded-by: —

**Rule.** Odoo verifies ECDSA signatures itself
**Why.** It gives the user immediate feedback and is the third implementation of the digest, pinned by the shared test vectors; no external crypto library is a dependency of the ERP.
**Cost if wrong.** ERC-1271 contract-wallet signatures cannot be recovered and are left to the node's simulation, and a contract wallet that returns a 65-byte signature is refused.
**Source.** [history/specs/2026-10-03-blockchain-payments-design.md](../history/specs/2026-10-03-blockchain-payments-design.md) line 706.
