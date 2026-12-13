### CTR-UA-0010 — One key one purpose: registry, tags, EOAs
- old: R298(2-3-4) · status: current · owner: yes · date: 2026-10-06 · normative: contracts/accounts.md#CTR-UA-0010 · superseded-by: —

Change (2026-10-13): owner — new purpose `trade` (`scaas.ua.purpose.trade.v1`) for the `UATradeOrder` digest, the `CancelOrder` digest over a UA order hash and the `UAInvalidateNonces` digest (CTR-DEX-0025); the registry is unchanged (it takes any purpose tag), the constant joins `UAKinds` and the six UA libraries. SPECIFIED (UA-5b). Source add: owner, 2026-10-13; `history/specs/2026-10-13-ua-parity-design.md` §4.6, O4, Q4.

**Why.** One key = one purpose in four layers (derivation, registry `keyOwner`, tagged messages, EOA rules) prevents cross-scheme nonce leaks and signing oracles.
**Cost if wrong.** A foreign wallet reusing an EOA key for `bip340` remains undetectable on chain.
**Source.** `history/specs/2026-10-06-universal-account-design.md:166`

Change (2026-10-20): controller proposal (owner may override) — UA-6: purpose `authref` is removed (with `PURPOSE_AUTHREF`, `scaas.ua.purpose.authref.v1` and the co-sign step); purpose `pop` wraps `popDigest(ua, pqzKeyHash)`; purpose `zether-auth` keeps its bytes and covers only the PQZ `authDigest` (classical Zether spends by its proof alone); purpose `zether-owner` is signed by Schnorr with `x` through `requireAuthorized` (the Zether UA is a SIGNING UA). One key = one purpose gains the PQZ key: it decrypts and proves, the signer's key authorizes. Spec §5. Status: proposal; built in UA-6 (branch `ua6`, commits 9c2cbc5c; clients 294a4688..8b93de4e).
