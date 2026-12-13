### NET-NEAR-0009 — NEAR: the relayer pays every storage stake; users hold no NEAR
- old: — · status: current · owner: yes · date: 2026-10-28 · normative: networks/near.md#NET-NEAR-0009 · superseded-by: —

**Rule.** NEAR storage staking is paid by the relayer through the attached deposit of every call that creates a
record, exact, the excess refunded in the same receipt (spec §2 row 15); users, UA users included, hold no NEAR (owner
2026-10-28). The relayer is reimbursed through the fee: the node's fee floor covers first-use storage, as the Solana
lane-PDA rent (controller call, accepted by the owner). Status:
BUILT (token T4–T7, DEX T8, wrappers T9, router T10, node T16; commits `54b1cf6d` … `8f2d2ac6`).
**Why.** A user who must buy NEAR to receive or pay is the friction SCaaS exists to remove.
**Cost if wrong.** A storage griefing path costs the relayer stake; the node quotes storage per job
(`storage_needed`) and refuses a fee below its floor (spec R5).
**Source.** spec §0, §2 row 15, R5; near-algorand Task 4 and 16 reports.
