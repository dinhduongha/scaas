<a id="CLI-PQC-0019"></a>
### CLI-PQC-0019 — Chat in the front-ends: Matrix rooms and PqChat sessions as two row kinds, private Matrix defaults, PqChat pushes on opt-in, chat in the web build later
- old: — · status: current · owner: yes · date: 2026-11-27 · normative: decisions/CLI-PQC-0019.md#CLI-PQC-0019 · superseded-by: —

**Rule.**
- **(G1) Two row kinds that never mix,** in every chat front-end, `scaas-tui` included: a Matrix room is marked as Matrix with
  classical end-to-end encryption, a PqChat session as PQ with its mode, epoch and members by UA; the room that carries a
  session's envelopes is never listed as a Matrix room and its held invite never as a Matrix invite
  ([CLI-PQC-0005](../clients/pqchat-core.md#CLI-PQC-0005), [CLI-PQC-0008](../clients/pqchat-core.md#CLI-PQC-0008)). The TUI chats over plain
  Matrix too, through `scaas-matrix` ([CLI-PQC-0020](CLI-PQC-0020.md)), with its device verification and recovery; every secret
  there (a recovery key) is entered in a secret field.
- **(G2) Matrix rooms:** read receipts private (`m.read.private`), public on opt-in; typing notices off, on opt-in; presence off.
- **(G3) PqChat pushes:** none by default; on the user's opt-in, `event_id_only` pushes for `net.scaas.pqchat.v1` with a generic
  text, no sender and no session name; none for a hidden profile.
- **(G4) PqChat typing:** off; a bound room carries no Matrix ephemeral event (CLI-PQC-0005, as built), and the in-session
  `typing` content is off by default.
- **(G5) Chat in the web build:** yes, later; in the browser extension: no.

**Status.** SPECIFIED; G2 to G4 are defaults of `scaas-matrix` and `pqchat-core`, nothing of them built beyond CLI-PQC-0005's
transport rule; G1 in the TUI and the apps; G5 scaas-app's.
**Why.** A public receipt, a typing notice and presence are timing metadata to the homeserver and every member; a push
reaches the seed while it may be locked and its text reaches the push service.
**Cost if wrong.** A PqChat room shown as an ordinary room, or chat metadata leaked by a default the user never chose.
**Source.** Owner ruling 2026-11-27: the recommendations of the owner questions of 2026-11-27 accepted as recommended, G2 to G5; G1 changed by the owner the same day: the TUI also chats over plain Matrix, Matrix rooms and PqChat sessions as two row kinds that never mix; [chat UI note](../research/2026-11-27-matrix-chat-ui.md) §1, §8, §9.4, §9.5, §12.
