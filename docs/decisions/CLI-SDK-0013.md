### CLI-SDK-0013 — Errors are named, stable codes; the layers below keep their names
- old: — · status: current · owner: no · date: 2026-11-17 · normative: clients/scaas-sdk.md#CLI-SDK-0013 · superseded-by: —

**Rule.** (Summary; normative [scaas-sdk.md](../clients/scaas-sdk.md#CLI-SDK-0013).) `code()` the variant's name, appended only; `ua-rs` and `scaas-rpc` codes pass through by name, `Argument` named per call where the app contract has a name; one meaning per name across the layers; the names shared with scaas-app's contract mean the same; `BroadcastRejected` a send outcome, not an error; a node's `detail` untrusted; the SDK's own list; warnings beside a success.
**Status.** BUILT (plan T1; commit 95b8646e6; `tests/config.rs` `error_codes_are_names`). UNAUDITED.
**Why.** One name per failure from the signer to the screen; no logic keys on free text; a hostile gateway's text is no message to show (Fable F31); a send outcome is never final (CLI-RPC-0008, the `scaas-rpc` review).
**Cost if wrong.** An app maps one failure two ways, shows a phishing line from a gateway, or tells the user a send failed for good.
**Source.** CLI-UAL-0004, CLI-RPC-0008, CLI-RPC-0010; [spec](../superpowers/specs/2026-11-17-scaas-sdk.md) §15, §22.

Change (controller, 2026-11-17, with R14 and CLI-SDK-0020; status: SPECIFIED, nothing built): `RuntimeRequired` withdrawn (it existed for `chat` only); `AppDomainRefused`, `AppPurposeRefused`, `AppSaltMismatch`, `AppHandleForeign`, `AppLabelRefused` added.
