### NET-ALL-0029 — Key management and mandate operations are MetaCall entries
- old: — · status: current · owner: yes · date: 2026-10-08 · normative: networks/README.md#NET-ALL-0029 · superseded-by: —

**Why.** `KeyOp`, `ForwardOp`, `MandateInit`, the mandate close/revoke messages, the Cosmos mandate JSON and GRAM `MandatePay`/`set_key` are SCaaS structs, not chain standards (owner, 2026-10-08); as `MetaCall` entries they share the verifier, the lanes and one vector set; native chain-key rotation is untouched; DEX order structs stay, and the `trade` op becomes the token entry `MtxTrade` where a leg is token-signed.
**Cost if wrong.** Each extra struct keeps its own domain, nonce and vectors to maintain in every client language.
**Source.** `history/specs/2026-10-08-nonevm-metacall-design.md` §3 NM-3, §6 Q3.
