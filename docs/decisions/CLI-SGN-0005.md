### CLI-SGN-0005 — Client rebuilds operation before signing
- old: RS4-13 · status: current · owner: no · date: 2026-10-08 · normative: clients/signers-clientkeys.md#CLI-SGN-0005 · superseded-by: —

**Rule.** A client never signs server-built typed data as is; it rebuilds the operation first.
**Source.** [history/plans/2026-10-03-r3-passkey-seed.md](../history/plans/2026-10-03-r3-passkey-seed.md) line 57.
Change (2026-10-08): `checkPayment` rebuilds a payment `MetaTransfer`; `checkOwnerCall` a `SmartKeyAccount` `MetaTransaction` signed as the account (CTR-ACC-0010). Source add: `history/specs/2026-10-08-metatx-generic-call-design.md` §3 GC-6, GC-8.
