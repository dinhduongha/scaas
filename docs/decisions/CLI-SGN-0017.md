### CLI-SGN-0017 — Vault v3 under non-extractable device key
- old: R255 · status: current · owner: no · date: 2026-10-06 · normative: clients/signers-clientkeys.md#CLI-SGN-0017 · superseded-by: —

**Rule.** Vault v3 is an outer AES-256-GCM layer under a per-origin non-extractable device key, wrapped around the unchanged v2 vault (CLI-SGN-0002).
**Why.** All of the v2 vault is reused, and a blob leaked on its own (storage dump, log, support export, file sync) becomes useless without the chain profile's IndexedDB.
**Cost if wrong.** Once the device key is gone (site data cleared, Safari's 7-day eviction) the blob never opens again, and only the phrase recovers the keys (CLI-SGN-0020).
**Source.** [history/specs/2026-10-06-signers-followups.md](../history/specs/2026-10-06-signers-followups.md) line 135.

Change (owner 2026-11-19, the open question of scaas-sdk T13b ruling 3; owner: yes; status: SPECIFIED, not built): the device-bound outer layer is **vault v3** (`"v": 3`), no longer "v2": the seed and label vault of [CLI-SGN-0002](../clients/signers-clientkeys.md#CLI-SGN-0002) became `v: 2` in T13b (BUILT), so the layer wraps that v2 vault, a fallback writes a v2 vault, and its fixture is `test/vectors/vault_v3_fixture.json` (not yet built; the earlier specs call it `test/vectors/vault_v2_fixture.json`, short `vault_v2_fixture.json`). The id, the anchor, the device key (`device-key:v1`, `kid` `device-v1`), the outer AAD and the tombstone `{v: 2, moved}` are unchanged.
