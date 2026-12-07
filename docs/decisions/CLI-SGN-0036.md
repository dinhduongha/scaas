### CLI-SGN-0036 — No EOA approve of a SCaaS token; a SCaaS underlying is wrapped by signature
- old: — · status: current · owner: yes · date: 2026-10-08 · normative: clients/signers-clientkeys.md#CLI-SGN-0036 · superseded-by: —

**Why.** Owner rulings A5, A6, A9: only a contract calls `approve` on a SCaaS token; an EOA may still approve our wrapper on an outside token; wrapping a SCaaS underlying is a `TradeOrder` signed in the underlying's domain with the wrapper as `dex`, relayed as `mtxWrap`. Contract accounts approve through their own call path.
**Cost if wrong.** Clients offer screens the token refuses, or keep standing EOA allowances alive.
**Source.** [history/specs/2026-10-07-metatx-generic.md](../history/specs/2026-10-07-metatx-generic.md) §2 A5, A6, A9; §3 MG-7, MG-7b.
Change (2026-11-02, typed-signing CD; controller call; status: documented; built in typed-signing C6; the `main` merge commit is added when it lands): a wrap of a SCaaS underlying is signed as a `WrapOrder`, checked by `checkWrapOrder` / `checkUAWrapOrder` and submitted as `mtxWrapOrder` / `uaWrapOrder` (job entry); no approve screen, as before.
