# PQZ anonymity: L6, CLI and bindings

**Status:** FRAME (owner 2026-12-01: one file per layer; a frame says what exists and what it calls, a build plan of
this layer writes the rest). The overview, [2026-11-30-pqz-anonymity.md](2026-11-30-pqz-anonymity.md), holds the rulings and §0's table of every layer. Rule ids and
section numbers are the design's, unchanged. PQZ ≠ Zether.
**Layer order** (owner 2026-12-01): L0 core → L1 verification → L2 contract → L3 `ua-rs` → L4 SDK → L5 app cores →
L6 CLI and bindings → L7 clients; the node a side service.

- **Takes from below:** the [SDK](2026-11-30-pqz-anonymity-sdk.md)'s calls (PQP-0116) and their named refusals.
- **Offers above:** the `scaas` CLI's commands and the generated bindings every client links.
- **Build when:** L4, the SDK layer, is merged (PQP-0107).

## 28. CLI and bindings (part of §28; FRAME)

<a id="PQP-0122"></a>**PQP-0122 — The CLI.** One command per SDK call of PQP-0116, named after it, its options the call's
named inputs, its `--json` the SDK's API ([CLI-CMD-0002](../../clients/scaas-cli.md#CLI-CMD-0002)), every refusal a named
code and a fixed exit code ([CLI-CMD-0001](../../clients/scaas-cli.md#CLI-CMD-0001)); no secret on the command line; the
view-key export writes its bytes to a file the user names, created owner-only, never to stdout or `--json`, and the
import reads a file or stdin (PQP-0126's custody; review X-6); a call the CLI does not offer is listed in its excluded list, as for every SDK call
([CLI-SDK-0017](../../clients/scaas-cli.md#CLI-SDK-0017)).

<a id="PQP-0125"></a>**PQP-0125 — Bindings** (split from PQP-0123, 2026-12-01). Every call of PQP-0116 is bound by the SDK's generated bindings
(`flutter_rust_bridge` for Dart, UniFFI for Python, Kotlin, Swift, Go, C#, Java; `wasm-bindgen` for the browser;
[CLI-SDK-0012](../../clients/scaas-sdk.md#CLI-SDK-0012)) or named in `clients/scaas-sdk/tests/binding.rs`'s Rust-only list,
which that test enforces.
