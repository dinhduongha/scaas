### CTR-ZTH-0035 — fund draws from the caller's public balance
- old: — · status: current · owner: yes · date: 2026-10-08 · normative: contracts/zether.md#CTR-ZTH-0035 · superseded-by: —

**Why.** The owner accepted that `fund` always burns `amount · shieldScale` public Zether units from the caller instead of pulling the underlying again: one path for every Zether token, the escrow invariant unchanged by construction, and an EOA holding a SCaaS underlying can wrap by signature and then fund.
**Cost if wrong.** An EOA with a SCaaS underlying could not fund at all; two funding paths double the escrow arguments.
**Source.** `history/specs/2026-10-07-metatx-generic.md` §3 MG-7b, §10 OQ5, §13 (N-M5).
Change (2026-11-02, typed-signing CD; controller calls, owner may override, TS-D17; status: documented; built in typed-signing C3; the `main` merge commit is added when it lands): `mtxShield` has the named entry `mtxShield(Envelope, toUA, amount, sig)` (`Shield`; `uaShield` keeps `bytes auth`, controller call).

Change (owner 2026-12-27; owner: yes; status: SPECIFIED, nothing built): a shield and a wrap-shield record their
payer, their amount and their block in state, at the credit's `pendingSeq`, in a mapping of its own beside the credit
index: one word for a payer that is an address, a second for a payer that is a derived UA
([PFS-0008](../superpowers/specs/2026-12-27-payment-from-state.md#PFS-0008), [ARCH-POS-0049](ARCH-POS-0049.md)). The
payer is the id whose balance was debited: the caller, also when it is a contract, or the signer, never the relayer.
What a shield draws from, and its event, do not change.
