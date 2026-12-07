<a id="ARCH-POS-0006"></a>
### ARCH-POS-0006 — Three use cases from the first wave
- old: UD:§1:use-cases, UD:§15:D12, canon:D12 · status: current · owner: yes · date: 2026-08-30 · normative: decisions/ARCH-POS-0006.md#ARCH-POS-0006 · superseded-by: —

**Rule.** SCaaS serves three use cases, all configurable from the first deployment: loyalty and rewards, B2B
settlement between a brand and its distributors or suppliers, and end-user payments. The technical focus is
meta-transactions, confidential amounts (Zether) and stablecoins.
**Why.** The owner chose full configuration over a staged launch. The three cases share one token, meta-transaction
and settlement core; what differs is configuration (fee mode, sponsorship, custody, confidentiality).
**Cost if wrong.** Enabling B2B from the start makes organizational custody of signing and decryption keys a launch
requirement rather than a later option.
**Source.** [research/_USER-DECISIONS.md](../research/_USER-DECISIONS.md) lines 38, 862.
