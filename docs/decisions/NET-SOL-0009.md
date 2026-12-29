### NET-SOL-0009 — Token-2022 extension policy
- old: RS12-7 · status: current · owner: yes · date: 2026-10-04 · normative: networks/solana.md#NET-SOL-0009 · superseded-by: —

**Rule.** SPL Token and Token-2022 are both supported through `token_interface`; a mint that is `NonTransferable`, has an active transfer hook, or charges a transfer fee is refused at every transfer.
**Why.** A transfer fee makes the receiver get less than was signed (breaking NET-ALL-0008), and fees can change after two epochs, so the check runs at every transfer rather than at registration; an active transfer hook runs arbitrary code that needs extra accounts. The owner chose this policy.
**Source.** [history/specs/2026-10-04-net-solana.md](../history/specs/2026-10-04-net-solana.md) line 706.
