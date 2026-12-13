### CLI-UAL-0032 — Requirement 2: known chain
- old: — · status: current · owner: yes · date: 2026-11-06 · normative: clients/ua-libraries.md#CLI-UAL-0032 · superseded-by: —

**Why.** A chain the holder did not configure can serve any state.
**Status.** SPECIFIED; the reference layers check it (mutants killed).
**Source.** [no-oracle spec](../superpowers/specs/2026-11-06-no-decryption-oracle.md) §4.2.
Change (2026-12-02, through NET-ALL-0022's Change of that day; owner: yes; status: BUILT on branch `chain-uid-derived` (plan T5, cc80e04a4, UNAUDITED); spec `superpowers/specs/2026-12-02-chain-uid-derived.md`): the checkable assertion becomes: `eth_chainId` equals the configured chain id and the word derived from it and block 0's hash equals the configured `chain_uid`; old, `eth_chainId` and block 0's hash equal the configured pair.
