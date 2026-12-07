### CLI-CMD-0001 — A refusal of the CLI is a named code on stderr and a fixed exit code
- old: — · status: current · owner: no · date: 2026-11-27 · normative: clients/scaas-cli.md#CLI-CMD-0001 · superseded-by: —

**Rule.** (Summary; normative [scaas-cli.md](../clients/scaas-cli.md#CLI-CMD-0001).) A refusal prints `error: <Code> <detail>` on stderr, or `{"error", "detail"}` with `--json`; the code is the SDK's stable code or one of the CLI's named codes; a CLI detail names a flag, a file or a count (at most 64 characters, escaped), an SDK refusal prints none. Exit 0 success, 1 a refusal, 2 an unknown command or flag, 70 the runtime cannot start.
**Status.** BUILT (`clients/scaas-cli/src/main.rs` `main`, as built in plan T22; tests `clients/scaas-cli/tests/cli.rs` `one_command_per_sdk_call_both_ways` for exit 2 and `json_output_has_named_fields` for the named code; exit 1 and 70 have no test of their own). UNAUDITED. Controller call 2026-11-27: the CLI's page records behaviour the code pinned that no rule stated.
**Why.** A script tells a refusal from a usage error by the exit code and reads the stable code, never the text; no secret or remote text reaches a log through the detail.
**Cost if wrong.** A script that retries a usage error, or a detail that leaks what a refusal saw.
**Source.** [spec](../superpowers/specs/2026-11-27-scaas-cli.md) §3; T22 controller call (h) under CLI-SDK-0017.
