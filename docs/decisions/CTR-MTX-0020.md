### CTR-MTX-0020 — Fee classes per selector: AMOUNT(i) and ABSOLUTE
- old: — · status: current · owner: yes · date: 2026-10-08 · normative: contracts/metatx.md#CTR-MTX-0020 · superseded-by: —

**Why.** A self-call carries no amount field, so the fee basis comes from the selector: `AMOUNT(i)` uses argument `i` with the 1 % cap, `ABSOLUTE` allows only an uncapped `FIXED` amount (or `NONE`), extending the confidential rule to public calls that move no amount; the wallet shows the exact fee.
**Cost if wrong.** A fee on a zero `value` is either always zero or uncheckable; a percentage of a hidden or absent amount is meaningless.
**Source.** `history/specs/2026-10-07-metatx-generic.md` §3 MG-5, §10 OQ4.
Change (2026-10-08): a `MetaTransaction` has no amount field, so the basis always comes from the selector; on contracts that charge no fee every class admits `NONE` only. Source add: `history/specs/2026-10-08-metatx-generic-call-design.md` §2 G2, §3 GC-2.
Change (2026-11-02, typed-signing CD; controller call; status: documented; built in typed-signing C2; the `main` merge commit is added when it lands): a named entry carries the fee class of its operation (amount class on `mtxUnwrap` over `wrapped`, absolute on `mtxWrap`; `test_namedEntryFeeClass`); the node and wallets read the struct's fields, not `data`.
