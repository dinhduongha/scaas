<a id="CLI-PQV-0017"></a>
### CLI-PQV-0017 — Controller calls of the review of CLI-PQV-0016 H1–H3 and CLI-SDK-0036 in `pqvault-core`, 2026-11-27
- old: — · status: current · owner: no · date: 2026-11-27 · normative: decisions/CLI-PQV-0017.md#CLI-PQV-0017 · superseded-by: —

**Rule.** The owner may override any. (1) **Kept parts.** A field this client does not know, a table field in a shape it
does not know (a secret that is no text, a custom list or a history of another shape) and a `null` are kept as they were
read and written back on an edit; a kept part must itself be canonical JSON, the whole item nesting at most 8 (else
`Unreadable`). (2) **The merge retypes.** Values compare by their canonical JSON; every merged value, history included, is
retyped by the merged item's table, so a secret's earlier value stays secret; a merge never un-hides a note's body (hidden
on either side, the merged note is hidden, a conflict on `hideBody` when the other side un-hid it); a tombstone on one
side against an edit on the other keeps the edit whole, `deleted` recorded in its history as a conflict on `type`; against
no edit the tombstone stands; a losing value too deep for the history, or one beside a history kept in a newer client's
shape, is not recorded (its version stays on chain). (3) **At most 64 secrets per item**, read (`Unreadable` above) and
written (`Shape` above); the merge drops the oldest history entries while the item holds more (every version stays on
chain); a custom list kept as it was counts none; a kept part is a zeroizing heap buffer, not a locked block, and stands
only where a reader would keep one (a secret's text or a plain value given as a kept part is `Shape`); a kept `null` is
no value to bound. (4) **`Item`'s `Debug` prints counts only** (CLI-PQV-0003). (5)
**`confirm` returns `Confirmed { signed, wraps, call }`**: once signed, the record comes back whatever the call did, so a
node that did not answer costs no second signature (`prepare_signed` calls it again); `Err` only when nothing was signed.
(6) `Prepared`'s fields are read-only; a front-end drops its open `Prepared`s when it locks the vault, and an abandoned
`Confirmed`. (7) The SDK's `quote_app_call` checks the payer first, counts an app row's `per_item` as the one argument
array of its name (top level or one level down; the record's signature `sig` not counted), and quotes a native or
imported signer; an `msig`, a group or a stored key stays unquoted. (8) `Merge`'s `Debug` prints counts only.
**Status.** BUILT, UNAUDITED (branch `pqvault-ui-rules`; `src/item.rs`, `src/vault.rs`, the SDK's `app_core.rs`).
**Why.** The findings of the Fable review of 2026-11-27 (C-1 to C-5, D-5, D-12, A-1, A-2, B-1, B-2) and of its re-check
(R-1 to R-8): an item a newer
client wrote stays editable, a merge never moves a hidden body or a secret into plain, a member's item cannot ask for
unbounded locked memory, a transient node error never costs a second signature.
**Cost if wrong.** (2): a delete on one device is undone by an edit on another until the user deletes again; (3): an
honest item with more than 64 secrets (history included) is unreadable on this client.
**Source.** The review `scratchpad/pqvault-ui-rules-review-20261127-1556/` and its re-check
`scratchpad/pqvault-ui-rules-recheck-20261127-1918/` (local), [CLI-PQV-0016](CLI-PQV-0016.md), [CLI-SDK-0036](CLI-SDK-0036.md).
