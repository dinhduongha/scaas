# Zether anonymity: L6, CLI and bindings

**Status:** FRAME (owner 2026-12-01: one file per layer; a frame says what exists and what it calls, a build plan of
this layer writes the rest). The overview, [2026-11-30-zether-anonymity.md](2026-11-30-zether-anonymity.md), holds the rulings and §0's table of every layer. Rule ids and
section numbers are the design's, unchanged. Zether ≠ PQZ.
**Layer order** (owner 2026-12-01): L0 core → L1 verification → L2 contract → L3 `ua-rs` → L4 SDK → L5 app cores →
L6 CLI and bindings → L7 clients; the node a side service.

- **Takes from below:** the [SDK](2026-11-30-zether-anonymity-sdk.md)'s calls (ZAP-0077) and their named refusals.
- **Offers above:** the `scaas` CLI's commands and the generated bindings every client links.
- **Build when:** L4, the SDK layer, is merged (ZAP-0071).

## 23. CLI and bindings (part of §23; FRAME)

<a id="ZAP-0082"></a>**ZAP-0082 — The CLI.** One command per SDK call of ZAP-0077, named after it, its options the call's named
inputs, its `--json` the SDK's API ([CLI-CMD-0002](../../clients/scaas-cli.md#CLI-CMD-0002)), every refusal a named code and a
fixed exit code ([CLI-CMD-0001](../../clients/scaas-cli.md#CLI-CMD-0001)); no secret on the command line; the view-key export writes
its bytes to a file the user names, created owner-only, never to stdout or `--json`, and the import reads a file or
stdin (ZAP-0087's custody; review X-6); a call the CLI does not offer is listed in its excluded list ([CLI-SDK-0017](../../clients/scaas-cli.md#CLI-SDK-0017)).

<a id="ZAP-0086"></a>**ZAP-0086 — Bindings** (split from ZAP-0083, 2026-12-01). Every call of ZAP-0077 is bound by the SDK's generated bindings
([CLI-SDK-0012](../../clients/scaas-sdk.md#CLI-SDK-0012)) or named in `clients/scaas-sdk/tests/binding.rs`'s Rust-only list,
which that test enforces.
