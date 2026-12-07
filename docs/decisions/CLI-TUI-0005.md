### CLI-TUI-0005 — Text the TUI did not write is drawn through an allow-list, typed so no screen can skip it
- old: — · status: current · owner: no · date: 2026-11-17 · normative: clients/scaas-tui.md#CLI-TUI-0005 · superseded-by: —

**Rule.** (Summary; normative [scaas-tui.md](../clients/scaas-tui.md#CLI-TUI-0005).) Outside text a type of its own; chain and node names printable ASCII, the rest drawn as escapes; own labels letters, numbers, punctuation, symbols, spaces of known width; bounded; review and quote values never bounded or stripped, hidden characters escaped and the row marked; `://` broken; marks before the string at a fixed column; node `code` by pattern; errors by code, `detail` on request; text outside the screen through the same filter.
**Status.** SPECIFIED. UNAUDITED.
**Why.** A terminal executes escape sequences and reorders right-to-left text: a token name could rewrite the review, set the clipboard or the title, or move a mark out of its cell. An allow-list closes the classes a deny-list misses, and a signed value that the filter shortened would differ from the bytes signed (Fable U5, U6, U28). Controller call, extending CLI-SDK-0015's sanitising.
**Cost if wrong.** A malicious token or node rewrites what the review shows.
**Source.** CLI-SDK-0013, CLI-SDK-0015, CLI-RPC-0011; [spec](../superpowers/specs/2026-11-17-scaas-tui.md) §9, §13, §18.
