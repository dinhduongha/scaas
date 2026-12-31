<a id="CLI-TUI-0035"></a>
### CLI-TUI-0035 — The anonymity pools in the end-user clients: five screens, one figure of spendable notes, scans on the user's request, no notification
- old: — · status: current · owner: yes · date: 2026-12-28 · normative: decisions/CLI-TUI-0035.md#CLI-TUI-0035 · superseded-by: —

**Rule.** For the Zether pool and for the PQZ pool alike, each on its own screens, in an end-user client
(`scaas-tui`, scaas-app): (1) **The screens** are receive, deposit, withdraw, exit (the ragequit) and the view key.
The pool screens of a group account come later. (2) **One figure:** only notes in the state `spendable` are added
into a figure; it is shown apart from the token's public balance and from the confidential account balance, and is
added into neither. (3) **Scans:** a client scans a pool only when the user asks for it. (4) **No notification** of
a received note. (5) **The view key's export** on a device without a file picker of its own is left to scaas-app; a
synchronised folder is refused as its target. (6) **The console and dApp** ([app.md](../clients/app.md)) offers no
pool operation. (7) **An `OFFCHAIN` token** (PQZ): what its verifier learns is shown in the review before signing,
and only there. (8) **Zether's reference string** is fetched at the first use of the pool, with its progress shown.
**Status.** SPECIFIED, nothing built.
**Why.** They close the open questions of the two pools' client specs, so that a client decides none of them by
itself. (2) keeps a revocable, a watched or an unknown note out of any figure a user reads as money. (3) and (4)
leave no act of a client that follows from what a scan found ([ARCH-POS-0013](ARCH-POS-0013.md)). (6) follows from
where the pools' secrets are: in `ua-rs` alone.
**Cost if wrong.** A note that can be revoked read as money; a client whose requests or notices tell a node or a
push service that a note arrived; a view key in a folder a third party copies.
**Source.** Owner rulings 2026-12-28, the answers to the questions of
[the Zether pool's client spec](../superpowers/specs/2026-11-30-zether-anonymity-clients.md) §23.16 and
[the PQZ pool's](../superpowers/specs/2026-11-30-pqz-anonymity-clients.md) §28.16: the screens are receive,
deposit, withdraw, exit and the view key, a group account's later; only spendable notes are summed, apart from the
public and the confidential account balance; a scan only on the user's request; no notification of a received
note; the export on a device without a file picker left to scaas-app, a synchronised folder refused; no pool
operation in the console and dApp; the verifier's knowledge of an `OFFCHAIN` token in the review only; the
reference string fetched at the first use, its progress shown. How each reads for a screen, and the controller
calls that fill what the rulings leave open: the two specs' §23.14 and §28.14.

**Change (owner 2026-12-30).** The end-user dApp left [app.md](../clients/app.md) for scaas-app; point 6 reads for the node console, which offers no pool operation. Nothing else changes.
