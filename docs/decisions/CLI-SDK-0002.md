### CLI-SDK-0002 — Secrets never leave the SDK; apps hold references
- old: — · status: current · owner: yes · date: 2026-11-17 · normative: clients/scaas-sdk.md#CLI-SDK-0002 · superseded-by: —

**Rule.** (Summary; normative [scaas-sdk.md](../clients/scaas-sdk.md#CLI-SDK-0002).) Keys named by plain records with string ids, a hidden set by its own session id; secrets in only as explicit `SecretBytes` inputs (passphrases, words, an imported key, root (c)'s signatures, a PRF output or platform secret), out only as a new seed's one reveal; one `SecretBytes` in `ua-rs`, reached by an id and copy calls, never a generator's codec or a pointer; sealed backup and device link the only other exits; no raw key export; nothing secret, no formatted vault and no hidden-set address in errors, events, logs or `Debug`.
**Status.** BUILT (plan T2a, T4, T9, T20; commits 9726da43c, 1e705925e, e99b7be81, 1233ed00d). UNAUDITED.
**Why.** Owner 2026-11-11 (secrets never leave the SDK, apps get handles) and 2026-11-17 (the `scaas` build opens the vault through the SDK, secrets never leave it). Plain records rather than handle objects is the controller's call: every generator carries them and no handle lifetime crosses a binding. `SecretBytes` follows the `ua-dart-frb` rule (owner 2026-11-06); copy calls instead of a pointer and one implementation in `ua-rs` answer Fable F20, F21.
**Cost if wrong.** A generator's buffer or a log keeps a passphrase or the words after the call; a finalizer frees memory a pointer still names.
**Source.** TODO 8b; CLI-UAL-0005; [spec](../superpowers/specs/2026-11-17-scaas-sdk.md) §5.

Change (owner 2026-12-02, the pool designs' three key tiers; written down 2026-12-13, round-2 review Z-10; owner: yes; status: SPECIFIED): one exception to "no raw key export": a pool view key (incoming or full; it opens and reads, never signs or proves) leaves as `SecretBytes` from the view-key export call, only after the user confirmed its disclosure row (the Zether pool's ZAP-0087, the PQZ pool's PQP-0126).

Change (owner 2026-12-14, [web custody](../clients/ua-libraries.md#wasm-browser-binding), PQP-0115 and ZAP-0076.
Binding checks specified 2026-12-15, L6-1. Status: SPECIFIED). The view-key exception allows no copy into JS or Dart.
Each pool must pass the [SDK browser custody check](../clients/scaas-sdk.md#pool-web-custody) on import, confirmed
export and the generic copy calls before the JS binding enables it. Native bindings keep the existing rule.

Change (2026-12-15, L6-4 and L6-5, SPECIFIED). A browser handle is local to one wasm instance. Under the
[browser custody rule](../clients/scaas-sdk.md#pool-web-custody), the view-key exception permits a sealed
transfer to the watching device the user approves. Each pool must pass a transfer test between fresh
instances and an automated check for aliases to secret memory in the production binding before enablement.

Change (2026-12-16, owner: no, status: SPECIFIED; re-review 5, Opus L6-12). The receiver's length checks of the
[browser custody rule](../clients/scaas-sdk.md#pool-web-custody) precede every copy of a field into wasm memory,
including the copy the generated binding glue makes before the Rust body runs.

Change (2026-12-16, owner: no, status: SPECIFIED; re-review 6, Codex and Opus L6-14). Each field of the receive crosses
into wasm as a byte-slice parameter the generated glue copies, never as a JS value the Rust code copies inside wasm, so
the [browser custody rule](../clients/scaas-sdk.md#pool-web-custody)'s check of copies sees every copy into wasm memory.
