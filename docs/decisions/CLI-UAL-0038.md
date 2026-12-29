### CLI-UAL-0038 — The source's residual is the holder's chosen trust
- old: — · status: current · owner: yes · date: 2026-11-06 · normative: clients/ua-libraries.md#CLI-UAL-0038 · superseded-by: —

**Why.** Owner decision Q1b, 2026-11-06. A light client trusts the chain's sealing keys, another operator's node trusts that operator; neither is hidden.
**Cost if wrong.** One sealing key on a single-signer chain can seal a header over a fabricated `stateRoot`.
**Status.** SPECIFIED; also to be stated in `zether.md` and `pq-zero-knowledge.md` (plan task T19b, `ua-mtx-merge`).
**Source.** [no-oracle spec](../superpowers/specs/2026-11-06-no-decryption-oracle.md) §4.2, §7.
