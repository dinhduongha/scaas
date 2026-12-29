### NET-ALG-0002 — Algorand: the relayer pays every MBR, exactly; users hold no ALGO
- old: — · status: current · owner: yes · date: 2026-10-28 · normative: networks/algorand.md#NET-ALG-0002 · superseded-by: —

**Rule.** The relayer pays the MBR of every box a call creates by a payment to the app address in the same atomic
group, exactly (0 ⇒ no payment), users hold no ALGO (owner 2026-10-28); the relayer is reimbursed through the fee and
the node's fee floor covers first-use MBR (controller call, accepted by the owner). Ruling m4 (Task 11): an MBR payment
with `close_remainder_to` or `rekey_to` is refused. An app that creates boxes in another forwards that part by an inner
payment (paid − its own need). Status: BUILT (`b9e758d8`, `08184a1b`, `70d34e8b`).
**Why.** Exactness makes the MBR unspoofable: a short or long payment fails the group.
**Cost if wrong.** A relayer quote must match to the µALGO; the node reads every MBR from the apps' views and simulate.
**Source.** spec §0, §2 row 15; near-algorand Task 11 and 12 reports.
