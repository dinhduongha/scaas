### INT-ERP-0008 — ERP-held env: custody dev-only, OpenSSL
- old: R50 · status: current · owner: no · date: 2026-10-03 · normative: integration.md#INT-ERP-0008 · superseded-by: —

**Rule.** The ERP-held `env:` custody is dev-only and signs through OpenSSL.
**Why.** Pure-Python ECDSA is not constant-time, and even around OpenSSL the key sits in the ERP process memory, which is acceptable only for development; production uses a KMS or HSM adapter.
**Source.** [history/specs/2026-10-03-blockchain-round3-design.md](../history/specs/2026-10-03-blockchain-round3-design.md) line 523.
