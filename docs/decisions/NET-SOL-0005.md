### NET-SOL-0005 — One SmartKeyAccount PDA per subject
- old: RS12-3 · status: current · owner: no · date: 2026-10-04 · normative: networks/solana.md#NET-SOL-0005 · superseded-by: —

**Rule.** One SmartKeyAccount PDA per subject holds every mint; its balance is the token accounts owned by the PDA — no internal ledger.
**Why.** Any token account owned by the PDA counts, so tokens sent to an unusual token account of the PDA stay spendable. Keeping funds in the wallet's own token account with an `Approve` to the PDA was rejected: a token account has only one delegate, each re-approval needs a native transaction, and there are no multiple keys or recovery.
**Source.** [history/specs/2026-10-04-net-solana.md](../history/specs/2026-10-04-net-solana.md) line 700.
