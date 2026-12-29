### CTR-UA-0072 — Every generation carries the walked views; the walked interface is frozen; predecessors are trusted fully
- old: — · status: current · owner: yes · date: 2026-11-19 · normative: contracts/accounts.md#CTR-UA-0072 · superseded-by: —

**Rule.** (Summary; the normative text is [accounts.md](../contracts/accounts.md#CTR-UA-0072).) Generation 1 carries `holderOf`, `kindHome`, `verifierOf`, `verifyOnly`, `pqzHomeOf`, `txGasCap` and a forwarding `expandedKeyOf`; every constructor probes each predecessor for them; `RegistryWalkInterfaceIsPinned` pins the 53 entries, error selectors, encodings, verifier getters and the hold constant; a change needs the owner.
**Status.** BUILT on EVM: `2bbe3380d` (probes), `773ae4988` (the pin, list hash `0x9b671c727828678393537179834b1d5f55dd6ee4c21a17031ad4f4705987df8c`). UNAUDITED.
**Why.** Later generations are later code; what they call on a predecessor must not move.
**Cost if wrong.** A faulty middle generation can answer for any id; recovery is a sibling line losing its records and every later one's.
**Source.** spec `superpowers/specs/2026-11-19-registry-verify-only-kinds.md` revision 4; the owner's rulings under [CTR-UA-0058](../contracts/accounts.md#CTR-UA-0058) (W3, W4, W5, P13; M8).
Change (owner 2026-11-20: approved; owner: yes; status: BUILT, `001f11c08`): `lineReaches(address)` joins the frozen list
(53 -> 54 entries; list hash `0x9b671c727828678393537179834b1d5f55dd6ee4c21a17031ad4f4705987df8c` ->
`0x3b34c54d64d7c8c3a5984af50db132f9aa744fff8d92a9d299dc118469272ebf`): `OpenFactory`'s env check ([CTR-UA-0067](../contracts/accounts.md#CTR-UA-0067))
asks it of a later generation, so later registry code must keep it (the round's Fable review, P3-5).
