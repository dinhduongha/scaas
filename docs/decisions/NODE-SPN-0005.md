### NODE-SPN-0005 — The Arweave credit payer: a node service, off by default, anonymous requests behind a gateway credential
- old: — · status: current · owner: no · date: 2026-11-21 · normative: node/sponsorship.md#NODE-SPN-0005 · superseded-by: —

**Rule.** (Summary; normative [sponsorship.md](../node/sponsorship.md#NODE-SPN-0005).) Off unless the operator enables it; the payer key holds Turbo credits only (NODE-GEN-0001 applied to credits); a request names the upload address, the signature type and the bucket, nothing that names a UA, and is served only behind a gateway credential within per-credential and per-IP budgets; an approval covers one object of that bucket for that address, with a short expiry; no UA-signed fallback.
**Status.** SPECIFIED, nothing built. UNAUDITED.
**Why.** Owner O1 (a) and O2 (a) of the Avalanche, Polkadot and Arweave spec (ARCH-POS-0020's Change line, owner: yes); the conditions (off by default, the credential, one object per approval, no UA fallback) are controller call C21, after Fable's review: a per-IP budget alone makes the operator a free publisher of permanent data, and a UA signature links each UA to its upload keys.
**Cost if wrong.** An operator paying for anyone's permanent uploads, or a log that links users to their files.
**Source.** [spec](../superpowers/specs/2026-11-21-avax-polkadot-arweave.md) §7.9, §12; [ARCH-POS-0020](ARCH-POS-0020.md).
