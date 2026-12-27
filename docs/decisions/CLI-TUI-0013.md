### CLI-TUI-0013 — The one native key is an EVM payer key, through the SDK
- old: — · status: current · owner: yes · date: 2026-11-17 · normative: clients/scaas-tui.md#CLI-TUI-0013 · superseded-by: —

**Rule.** (Summary; normative [scaas-tui.md](../clients/scaas-tui.md#CLI-TUI-0013).) The payer key's address, balance and linkage line, and the SDK's EVM native send; no other network; the native send out of the build until the SDK reports its ends.
**Status.** SPECIFIED. UNAUDITED.
**Why.** Controller's reading of "SCaaS only", agreed by the owner on 2026-11-24: self-relay is the only path for entries no gateway takes (SDK §13.3) and needs gas. Moved out of CLI-TUI-0001 (Fable U14); the native send's ends are U12.
**Cost if wrong.** A native-chain path in a SCaaS-only program; or no way to pay gas for self-relay.
**Source.** SDK spec §8.5, §13.3; [spec](../superpowers/specs/2026-11-17-scaas-tui.md) §16 Q-T5; owner 2026-11-24: Q-T5 correct (spec §1 O8).

Change (owner 2026-11-24, the answer to spec §16 Q-T5, on the Source line; owner: yes; status: SPECIFIED): old, a proposal awaiting the owner. New: agreed as recommended (Q-T5 (b)): the EVM payer key, its balance and the SDK's EVM native send, no other native network. The native send stays out of the build until the SDK reports its ends in `OpState` (spec §15 D8); that condition no longer waits on the owner. Nothing built. UNAUDITED.

Change (owner direction 2026-12-26, [CLI-TUI-0033](CLI-TUI-0033.md); owner: yes; status: SPECIFIED): "the one native key" names a kind, not a count. The EVM payer keys may be several, named and ordered by the user's gas-fee lists ([CLI-TUI-0034](CLI-TUI-0034.md)); with no list the payer is chosen as before. No other native network is added, and the native send's rule is unchanged.
