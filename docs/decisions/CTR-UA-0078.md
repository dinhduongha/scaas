### CTR-UA-0078 — The registry carries PQZ rotation lists
- old: — · status: current · owner: yes · date: 2026-12-23 · normative: contracts/accounts.md#CTR-UA-0078 · superseded-by: —

**Rule.** (Summary; normative [accounts.md](../contracts/accounts.md#CTR-UA-0078).) A registry change is normal while
nothing is deployed. Each registry generation keeps an append-only list of UAs for its registry key and one for each
scope, and appends a UA wherever it writes a field that UA's current PQZ word reads; four views (two lengths, two
ranges) join the walked interface, whose pin moves from 55 entries to 59, and a constructor's probe of a predecessor
asks both lengths. A library that would pass its size line gives functions to another linked external library, never a
`fallback()` route ([ARCH-POS-0029](ARCH-POS-0029.md)); controller call (owner: no; the owner may override): the same
holds for `UARegistry`'s own functions.
**Status.** BUILT in the contract, UNAUDITED; no reader is built ([spec](../superpowers/specs/2026-12-23-pqz-pool-key-refresh.md), PKR-0007).
UNAUDITED design.
**Why.** A wallet that owes a step B or a link must learn a rotated key without a read that names its own pending record
and without a read that grows with other people's pending records; the lists make that read the appends since the last
one.
**Cost if wrong.** One storage word for each version-0 key store and each proof that writes `current` (97,920 state gas
and 22,439 regular, measured), registry bytes, and the pins that move with the build.
**Source.** Owner 2026-12-23.
