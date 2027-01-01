<a id="CLI-UPR-0029"></a>
### CLI-UPR-0029 — The Matrix store key is a sealed item of the user profile, not an OS secret-storage item
- old: — · status: current · owner: yes · date: 2026-11-27 · normative: decisions/CLI-UPR-0029.md#CLI-UPR-0029 · superseded-by: —

**Rule.** The store key of the Matrix client's store is a sealed item of the user profile that owns that client
([CLI-UPR-0012](../clients/scaas-sdk.md#CLI-UPR-0012); the user-profiles spec §5, `matrix_store()`), the one key that leaves the
profile's arena: `scaas-matrix` ([CLI-PQC-0020](CLI-PQC-0020.md)) holds it until the profile locks, and the lock closes that
client. It is not kept in the OS secret storage. Each profile has its own Matrix (logins, session, store, crypto keys,
device id; nothing shared between profiles; one `scaas-matrix` client per open profile, closed first at a switch):
[CLI-PQC-0020](CLI-PQC-0020.md). Change 2026-11-27 (controller call): CLI-UPR-0031 folded in. `pqchat-core`'s local store stays encrypted at rest under the same key
([CLI-PQC-0009](../clients/pqchat-core.md#CLI-PQC-0009)); its device anchor stays in the platform's non-backed-up secret storage.
scaas-app's contract §11.4, which put the store key in the OS secret storage, is corrected to match (scaas-app's item).
**Status.** BUILT: the store key as a sealed item, `matrix_store()` (plan UP6; commits aa921c1f7, 7fea4c179); the profile
layer's close at lock and switch, `UserProfile::on_lock` (plan W2); the per-profile Matrix e2e over Synapse (two profiles, two
logins, two device ids, two stores under two keys, the switch closing the first client: `scaas-matrix`
`matrix_per_profile_against_synapse`, plan W8, local); each client registering its one `scaas-matrix`
client's `close` there: the TUI's BUILT (T15, `the_chat_lives_in_the_user_profile`), the apps' SPECIFIED. UNAUDITED.
**Why.** A profile holds its own chat state (CLI-UPR-0003), and every secret of it opens only with the profile; a store key in
the OS secret storage would open one profile's Matrix store without that profile's passphrase.
**Cost if wrong.** One profile's chat history readable while that profile is locked, or from another profile.
**Source.** Owner ruling 2026-11-27: the recommendations of the owner questions of 2026-11-27 accepted as recommended, G7: a sealed profile item, scaas-app's contract §11.4 fixed; [chat UI note](../research/2026-11-27-matrix-chat-ui.md) §10.

Change (controller call 2026-12-30; owner: no, the owner may override; status: BUILT (`63efb8450`; `095e94ffe` for the tree preview), one part unproven (a message drawn while the seed is locked), UNAUDITED): **the TUI's side of this rule**, stated in one place, [scaas-tui.md](../clients/scaas-tui.md#tui-user-profile): the chat core's store is the sealed part `pqchat` and the Matrix store the user profile's `matrix_store()`, its close registered by `on_lock`; an unprotected user profile has no chat; past the idle deadline, which locks the seeds and not the user profile (owner 2026-11-27), the Matrix client and the part `pqchat` stay open. The Matrix data the TUI kept before T15 (`tui-matrix/<UA>/` under the data directory, under a key that opens with the seed) is never read or moved; the TUI names it, with the UA its directory name shows and the older device still signed in, and removes it only on the user's yes. Why: a directory named by a UA outside the sealed parts tells which UA chatted here, also after the user profile is hidden.
