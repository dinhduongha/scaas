### CLI-UPR-0008 — The profile list shows names only; a hidden profile opens only by typing its name
- old: — · status: current · owner: yes · date: 2026-11-27 · normative: clients/scaas-sdk.md#CLI-UPR-0008 · superseded-by: —

**Rule.** (Summary; normative [scaas-sdk.md](../clients/scaas-sdk.md#CLI-UPR-0008).) The list shows the user-given names only; an option hides a profile from it, after which it opens only by typing its name, as a hidden set opens only by its passphrase.
**Status.** BUILT: the list and the hidden open (plan UP6, UP8; commits aa921c1f7, d5da2f025); SPECIFIED: the clients' pickers and prompts (wave 2). UNAUDITED.
**Why.** Someone looking at the screen learns no more than the names the user chose to show.
**Cost if wrong.** The list reveals a profile its owner wanted unseen.
**Source.** Owner ruling 2026-11-27, point 6; [spec](../superpowers/specs/2026-11-27-user-profiles.md) §1 O8, §8.
