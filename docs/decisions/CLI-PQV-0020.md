<a id="CLI-PQV-0020"></a>
### CLI-PQV-0020 — Controller calls of PqVault `file` items on Arweave, 2026-11-28
- old: — · status: current · owner: no · date: 2026-11-28 · normative: decisions/CLI-PQV-0020.md#CLI-PQV-0020 · superseded-by: —

**Calls.** (1) The file key sealed in `keyWrap` has usage `File` (4), the key `seal_for_arweave` draws (CLI-UAL-0065); spec §6.8
had pinned `Data` (2) for a file key nothing yet drew. The wrap's AAD usage byte is 4; a `Data` wrap does not open as a file key
(`Unreadable`). The two earlier `file` rows of `items.json` (`shared0/batch-1`, `shared1/batch-1`, an https url, a `Data` key)
keep their bytes, since `records.json` binds them; every reader still checks them, and `pqvault-core` reads them but refuses to
write them (`Shape`). The new row `personal1/ui-4` is the Arweave form (clientkeys' `sealFile`, `ar://`, usage 4). (2) The
writer's bounds of a `file` item: `url` is `ar://` and 43 base64url characters, `sha256` and `ctSha256` 32 B, `keyWrap` 60 B,
`size` 1 to 2^53 − 1, `mediaType` 1 to 64 B, `name` 1 to 255 B. (3) An edit of a `file` item re-seals the file key from the base
version's `kFile` to the new version's (`kFile` binds the epoch and the version); the object is not uploaded again.
(4) `confirm_file` before `check_uploaded` passed is `FileNotRead`, with no signature; the bytes read back are dropped.
(5) The upload key's signature type is 2 (ed25519), as PqChat's.
After the Fable review (2026-11-28, areas cryptography and adversarial): (6) the SDK's `seal_for_arweave` and `seal_file`
refuse a file above `SECRET_MAX` (16 MiB), what `open_file` can hand back (`FileTooLarge`), and wipe the file they seal;
(7) `create_item` / `create_items` refuse a `file` item (`Shape`): `prepare_file` is its one writer; (8) an edit of a `file`
item keeps `url`, `size`, `sha256`, `ctSha256` (`Shape` otherwise) and re-seals from the version whose wrap it carries
(`resolve` against a tombstone: the newest version with that wrap); (9) `confirm_file` borrows the `PreparedFile`, a failed
signing call retried on the same upload; (10) the writer's url bound is the reader's canonical `ar_url` form; `file_info` is
`None` for another url; (11) the vector row carries its file, and every reader opens it under the row's key.
**Status.** BUILT, UNAUDITED.
**Source.** Coordinator, on [CLI-PQV-0019](../clients/pqvault-core.md#CLI-PQV-0019).
