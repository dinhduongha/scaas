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

Change (2026-12-26, controller call; review rows S2-01, S2-02, F3-3 and F3-5 of the Zether L4 round; owner: no, the
owner may override). The rule's last sentence, on what no error, event, log line or `Debug` output carries, covers
the hidden values of a confidential payment, named here: a hidden amount (a balance, a leg, a note's value, a
hidden fee or tax); a payment's reference (`payNo`) and its salt; a note's salt; how many legs of a transfer are
decoys, and which; what ties a note to its deposit. A value the chain shows is not one: a shield's, an unshield's
and a public transfer's amount, a ciphertext, a blob's salt once it is posted (a reference's salt never is). A type
that holds a hidden value prints
its name, an enum its variant, and never the field. A `Debug` text that is hashed and never written out (the
payment body's, under a derived salt) is no output of this rule. Status: BUILT for amounts, references, salts and
decoy counts in the types of `scaas-sdk`, `ua-rs`, `zether-prover` and the Zether pool crate that hold one
(`cfb6a5613`, `fb184fc5f`; `a_log_line_holds_no_hidden_value`, `a_log_line_holds_no_hidden_value_of_pqz`,
`amounts_print_no_value`), UNAUDITED; the tie of a note to its deposit has no test of its own: SPECIFIED.

**Plaintext copies in memory, best effort.** A buffer of the SDK or of `ua-rs` that held a hidden amount, a
reference or a salt in clear is cleared when it is no longer needed: it is sized before it is filled, so that no
earlier part is left behind, and zeroed on drop. This is weaker than `SecretBytes` and is no guarantee: an amount
is no key, the API takes and answers it as a plain string that its caller owns, and a copy made by a JSON tree,
by a binding's glue, by the allocator or by the compiler is outside it. No test can show that memory was cleared;
the test is a check of the sources (`a_kept_plaintext_is_in_no_command`: a kept record's plaintext goes to the
handle as bytes, never through a command's JSON). Status: BUILT for the words a payment's tag is made of, a kept
record, a taxed payment's record and its confirmation, and the Zether and PQZ request bodies (`6e4a83363`),
UNAUDITED; SPECIFIED for the copies review row F3-5 names (the debit of the PQZ pool's hidden deposit, the
answers of the pool's commands, a hex decode that grows its buffer).
