### CLI-SGN-0033 — Every SCaaS domain built with salt = chain_uid from the pinned chain profile; other salts refused
- old: — · status: current · owner: no · date: 2026-10-08 · normative: clients/signers-clientkeys.md#CLI-SGN-0033 · superseded-by: —

**Why.** The contract enforces the salt whichever wallet signs; wallets such as MetaMask check only `chainId`, so the client fills the salt itself and catches a wrong chain profile or a hostile server before asking the user.
**Cost if wrong.** Signatures that fail on chain, or a user led to sign for another chain's contract.
**Source.** [history/specs/2026-10-07-metatx-generic.md](../history/specs/2026-10-07-metatx-generic.md) §3 MG-4 ("who fills it in when signing"), MG-6.
