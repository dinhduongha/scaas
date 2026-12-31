### CLI-TUI-0009 — After confirm a payment has two outcomes only, nothing signed or an activity row; a UA registration has further ones; a second operation on a busy lane or `payNo` is blocked
- old: — · status: current · owner: no · date: 2026-11-17 · normative: clients/scaas-tui.md#CLI-TUI-0009 · superseded-by: —

**Rule.** (Summary; normative [scaas-tui.md](../clients/scaas-tui.md#CLI-TUI-0009).) An error before the row returns to the review as "nothing was signed"; once a row exists, an in-flight activity row and no error dialog; the form shows its lane's in-flight operations and refuses a second one on the lane or with the same `payNo`; quit and hang-up wait 30 s at most for signed rows to reach `sent`, then lock and exit; rows sent at open listed first.
**Status.** SPECIFIED; the unambiguous `submit` result is asked of SDK T10. UNAUDITED.
**Why.** Fable U2: a send error read as "failed" leads the user to pay again while the first, written ahead, still lands. U10: a quit between sign and send would leave a row sent days later from another process.
**Cost if wrong.** A double payment.
**Source.** CLI-SDK-0009, SDK spec §13.4; [spec](../superpowers/specs/2026-11-17-scaas-tui.md) §5.5, §18.

**Change (controller call 2026-12-13, the owner may override; SPECIFIED).** A UA registration has a third outcome, signed on the device and not sent; the text is [scaas-tui.md](../clients/scaas-tui.md#CLI-TUI-0009)'s Change of that date.

**Change (2026-12-29; SPECIFIED).** Two readings of the registration's third outcome: a `prepare_register` refused part-way through its signatures is shown as "not signed whole: no signature is kept and nothing was sent", and a later write is quoted only once the write before it landed; the text is [scaas-tui.md](../clients/scaas-tui.md#CLI-TUI-0009)'s Change of that date.

**Change (2026-12-30; text only).** The rule's head said "two outcomes only" beside two Changes that add outcomes for a UA registration. The head now says so: two outcomes for a payment, the further ones for a registration; no behaviour changes.
