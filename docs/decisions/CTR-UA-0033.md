### CTR-UA-0033 — The registration event carries `popHash`; `msig` members sign without key data; WebAuthn blobs canonical only
- old: typed-signing:TS-D4 · status: current · owner: yes · date: 2026-10-30 · normative: contracts/accounts.md#CTR-UA-0033 · superseded-by: —

**Rule.** Owner ruling 2026-10-30, two parts, one rule on every family (owner: never split a rule by chain kind). **A.** The
registration event — `UARegistered` on EVM, `UaRegistered` on Soroban, the equivalent on any other family that emits one —
carries `popHash = keccak256(pop)` (`keccak256("")` for an empty `pop`) instead of the `pop` bytes. `pop` stays in contract
state, readable through the existing views (`popOf`, `registrationOf`; it was already stored, CTR-UA-0031), so nothing is lost;
every other `register` argument (`keyData`, `attrs`, `pqzPop`) and the three `checked` values stay in the event. **B.** In
`auth = abi.encode(MemberSig[])` (`MemberSig {uint16 index; bytes keyData; bytes sig}`) — and in the `pop`, `setKemKey` and
`setPqzKey` signatures of an `msig`, which have the same format — every **registered** member carries an **empty**
`keyData`; the registry reads the member's key from the member's own record. Native members already carried empty key data
(R12); ML-DSA and the other stored kinds already did (CTR-UA-0017, `vk` at `keyPtr`). B extends "empty, read from the record"
to the classical kinds (0x0100–0x0108: `webauthn-p256`, `p256`, `ed25519`, `bip340`, `schnorr-bn254`, `schnorr-bls12381`,
`bls12381-minsig`, `bls-bn254-minsig`, `secp256k1`), which sent their key data and were checked by
`uaOf(kind, keyData) == id`. A non-empty `keyData` for a registered member is refused, as CTR-UA-0017 did for ML-DSA.

As built on EVM (controller calls, owner may override): (1) a classical member's key is read from its registration blob
`_reg[ua] = abi.encode(keyRest, pop, kemVersion)` (UA8-D7: `keyRest` is the whole key data of a non-stored kind; its
`keyPtr` is 0), a stored member's from `keyPtr` as before. Only the `keyRest` bytes are read (its length word at 0x60 and
its bytes from 0x80 of chunk 0, `SSTORE2.read(ptr, start, len)`), never the blob's `pop`: a member chooses its `pop`'s
length (a `webauthn-p256` pop has no upper bound), so reading the whole blob would let one co-signer push every check of
the `msig` past the per-member bound (review fix I1). (2) The rule is tied to the purpose `member` inside
`UARegistry._derived`: `requireAuthorized(id, PURPOSE_MEMBER, digest, auth)` takes `abi.encode(bytes(""), sig)` for every
derived id and refuses key data (`UAUnauthorized`). Why tied to the purpose and not only to the `msig` path: a gen 2 hands a
member of a kind it does not enable to gen 1 through gen 1's `requireAuthorized` under `member`; with the empty key data gen 1
reads its own record, so gen 2 needs no read of gen 1's blob and no new view. Every other purpose keeps
`auth = abi.encode(keyData, sig)` for a classical kind (single-key authorization is unchanged). (3) `MSIG_MEMBER_GAS`
35,000 → 45,000: reading the member's key from storage (cold SLOADs of the blob pointers, EXTCODECOPY) raised the worst
measured member overhead (cold, `--isolate`, a member handed to gen 1) from 19,987 to 28,544 (30,599 with the first
whole-blob read); + the caller's hold for a 400 k cap (11,349) = 39,893, rounded up to 45,000 (kept from the first build:
5 k spare, and the cap calibrations below stay). `test_T_GAS_memberPopSizeFree`: members registered with a 40,000 B `pop`
cost exactly what canonical ones cost and the at-budget structures still authorize within the bound. The `msig` structure bound (register step 4) and the PQZ-holder bound
(CTR-PQZ-0012) use the new figure, so a few structures right at a budget no longer fit (the largest `mldsa65` cap of the
2-of-3 PQ treasury at a 12 M budget: 5,921,000 → 5,911,000); `test_T_GAS_msigAtBudget` / `test_T_GAS_msigPqAtBudget`
authorize at the new bounds. (4) Launch note (review M4, for the 22776 checklist): a gen 2 of this code in front of a gen 1
built before CTR-UA-0033 would hand `abi.encode("", sig)` under `member` and the old gen 1 would refuse every classical
member (`uaOf("") != id`); the gen-2 constructor probes gen 1's UA-8 views only. Not reachable on the test-only chains (all
redeploy together); a mainnet gen 2 must sit on a gen 1 with CTR-UA-0033.

**C. WebAuthn signature blob canonical only** (owner ruling 2026-10-30, every registry). Rule: wherever a registry, or
the verifier it relies on, decodes the `webauthn-p256` signature `abi.encode(bytes authenticatorData, bytes clientDataJSON,
bytes32 r, bytes32 s)`, the input is refused unless it is byte-equal to its canonical re-encoding: head offsets 0x80 and
0x80 + 32 + pad32(len(authenticatorData)), each dynamic field = 32-byte length ‖ data ‖ zero padding, no trailing bytes.
Why: a lenient decoder gives one signature many byte strings, so a front-runner could register the same id with different
`pop` bytes and so another `popHash` (CTR-UA-0007: identical record or revert), and the canonical-only `MemberSig[]` rule
(review m3) would not hold for a WebAuthn member. As built on EVM: `WebAuthnP256Verifier._fields` reads the two lengths at
their canonical places, requires the canonical total length and compares `keccak256(sig)` with the hash of the re-encoding;
it is the verifier's first check (before the rpIdHash, flags, clientDataJSON grammar and the signature), and `verify` and
`verifyPop` share it, so it covers `register`'s PoP, the portable `msig` records (KEM / PQZ key), `requireAuthorized`
(tokens, `msig` member slots). Follow-up `webauthn-clients` (owner 2026-10-30: every verifier of this blob agrees, so no
client accepts a blob a registry refuses): `SmartKeyAccount._verifyWebAuthn` (CTR-ACC-0008) compares the blob with its
re-encoding right after `abi.decode` (a blob `abi.decode` cannot read reverts, which its ERC-1271 callers read as a
refusal); `clients/ua-rs` `verify` (`webauthn_fields`, also behind the C / C++ / Qt / FRB bindings, which do not export
`verify`) and the `clientkeys` reference verifier (`test/ua-verify.js` `webauthnFields`; `src/` only encodes) apply the
`_fields` rule as their first check. The pure ports (`ua-py`, `ua-go`, `ua-cs`, `ua-dart`) and `scaas-node` decode no
WebAuthn signature; the non-EVM families carry the assertion in their own formats (NEAR Borsh `Auth`, Algorand tag 4,
Aptos `u16be(len ad) ‖ ad ‖ cd`, Sui struct, Solana precompile, TON cells, Cosmos JSON), not this ABI blob, so they are
left as they are. Shared vectors: `signatures.json` `derived[0].negatives` gained the eight `abi-*` rows (old file in
`vectors/ua/legacy/webauthn-clients/`). Soroban: built on `ua-soroban` (T2b `657e71ab`, test
`webauthn_blob_canonical_only`). Test: `EccVerifiers.t.sol` `test_WebAuthnCanonicalOnly` (trailing byte, each offset
shifted, non-zero padding after each field, each length word beyond the data, fields swapped with offsets fixed up; RED on
the old decoder). Status: decided (owner 2026-10-30); built on `msig-pophash` in `80be9314`; clients, `SmartKeyAccount`,
shared vectors and the real-verifier `msig` test (review M2) on `webauthn-clients` in `7b229c98` (ua-rs), `66210ae1`
(clientkeys), `24d3df61` (SmartKeyAccount), `e3e25b35` (vectors), `4c6def75` (M2). Soroban still has to read the new rows:
`ua-registry` `src/test_verify.rs` `kind_webauthn_p256_negatives_fail` (branch `ua-soroban`).

NEAR and Algorand (inventory 2026-10-30): no UA registry and no registration event; an `msig` member there is a key id
inside the structure, never registered (no member record exists), and its signature carries its key in the family's own auth
format (NEAR Borsh `Auth`, Algorand tag 4). A and B have nothing to apply to there; no change. Cosmos, Move, Solana and TON
have no `msig` and no registry. Soroban is changed on its own branch (`ua-soroban`).

**Why.** The UA-Soroban T0 hard gate (2026-10-30) measured an `msig` of 3 ML-DSA-65 members putting 17,228 B of contract
events on Soroban, over the network's 16,384 B contract-events limit, because the registration event carried the whole `pop`
(its ML-DSA-65 member signatures, 3,309 B each). The hash keeps the event small on every family while the state keeps the bytes; empty member key
data shortens every `msig` authorization by each classical member's key and makes "the key comes from the record" one rule
for every member kind.

**Cost if wrong.** An indexer that rebuilt a registration from the log alone now also reads `popOf` (or `registrationOf`);
`msig` authorizations pay ~10 k gas more per classical member on EVM (the storage read), and the per-member bound is 10 k
higher. Test-only chains: no migration, no compatibility path; the earlier vector blobs are in
`smartcontracts/vectors/ua/legacy/msig-pophash/`.

**Source.** owner, 2026-10-30 (UA-Soroban T0 hard gate; task brief `.superpowers/sdd/2026-10-30-msig-pophash/task-brief.md`).
Status: decided (owner); built on branch `msig-pophash` (not merged; merge before `ua-soroban`): vectors and the clientkeys / ua-rs reference verifiers `17357941`, EVM registry + forge tests + gas pins + size baseline (`UARegistry` 37,066 → 37,181 B; 37,365 B after fix I1) `6d7010cb`, these docs `d531f769`; the review fixes (I1 key-only read, M1, M3, M4) in the `msig-pophash fix:` commit after it.

Change (2026-10-31, owner decision 4 of 2026-10-31, derived and contract member details controller call, owner may override; plan `superpowers/plans/2026-10-31-typed-signing.md`, [TS-D4]): **a native `msig` member of a portable record signs the typed digest; members are typed.** An EOA member (code-less or the 23-byte EIP-7702 designator, its own key only) signs the digest `eth_signTypedData_v4` returns for the record, 65-byte `r ‖ s ‖ v`, low s, replacing `personal_sign(memberDigest)` (ruling C7); a contract member answers ERC-1271 `isValidSignature(typedDigest, sig)`. The structure is bound by the record's `ua`, the operation by its struct type, so the native path needs no `memberDigest`. Derived members keep `memberDigest` under `member`, unchanged. Chain-bound member authorisations (`requireAuthorized`, `UAAuth`) are unchanged (CTR-UA-0024). `MemberSig[]` is passed explicitly: `registerMsig`'s `pop` and `UASig.members` are typed, never `abi.encode`d into `bytes` ([TS-D12], CTR-UA-0036); the stored bytes stay `abi.encode(members)`, so `popOf` and `pqzKeySigOf` read as before, and the canonical-encoding check of review m3 falls away because the registry re-encodes what it decoded. On EVM rule B now reads `UASig.keyData` empty under `member`, where it read `abi.encode(bytes(""), sig)`. Why: an owner rule, a wallet shows the record. Cost if wrong: a wallet that cannot sign typed data cannot be a native member of a portable record. Status: built in typed-signing P1, P2, P3, P6, P7 (typed digest), R1 (`MemberSig[]`, `UASig`).

Change (2026-11-03, **owner ruling**, built on `msig-nested`; part A, EVM, kind `msig` only): an `msig` record keeps no `pop` bytes. State keeps `keccak256(pop)` of the exact bytes the registry hashed (the `abi.encode(MemberSig[])` it assembled from the typed list) and one write-once `keccak256` per slot of the `pop`, of that member's signature object (the slot's `sig`, or an `msig` member's `abi.encode(InnerSig[])`), written with the slot's accepted bit, so each member can check its own signature; `memberSigHashOf(ua, index)` returns it, gen 2 forwards it, gen 2's constructor probes it. The bytes go in one event per slot, `UAMemberSig(bytes32 indexed ua, bytes32 indexed member, uint16 index, bytes32 purpose, bytes sig)`, `purpose` = `PURPOSE_POP_V2`, in index order, before `UARegistered`; the same store and event take a later acceptance (CTR-UA-0037). `popOf(ua)` keeps its selector: for an `msig` it returns the 32-byte `keccak256(pop)` as its `bytes`, empty for an empty `pop` (no hash written then), and `registrationOf`'s `pop` is the same; a reader tells by the record's kind. Single-key and derived kinds keep their `pop` in state and `popOf` returns its bytes, unchanged. "From state alone" no longer holds for an `msig`: the record is state plus its events, and a copy rebuilds the `pop` from the events in `index` order, checks each slot against `memberSigHashOf` and the whole against `popOf`, and sends `registerMsig`, which verifies. The node keeps and serves those bytes (NODE-IDX-0008, SPECIFIED). Staging: every other family keeps storing an `msig`'s `pop` until its round. Two forms the owner ruled the same day and replaced, recorded so the record is whole: one whole-`pop` hash with `popOf` empty; the `pop` of every kind to a hash. Vectors: each `msig` registration row of `portable.json` and `nested.json` gains `memberSigHashes`. Measured, regular + EIP-8037 state gas, before -> after. `register` (`test_T_GAS_register_ua8PerKind`, the pins): `msig-classical` 166,104 + 1,115,370 -> 166,172 + 1,115,370 (an empty `pop`: no hash written; +68 is the dispatcher, one selector renamed); `msig-pq-native` 308,120 + 6,941,610 -> 318,100 + 1,262,250; `msig-pq/n2048-kmax1024` 3,468,184 + 83,874,600 -> 3,468,184 + 73,250,280 (the regular figure is the calldata floor's, so the log bytes do not show in it; -10,624,320 state at every set); `mldsa65#1` 387,992 + 9,232,020, unchanged. Nested (`test_registrationCostRows`, `--isolate`, n2304-kmax4096): `mldsa65 200k [16x2]`, 32 signatures, 111,040 B of `pop`: 9,226,918 + 171,757,800 -> 9,673,506 + 1,262,250; `[16x3]`, 48, 166,528 B: 14,378,528 + 257,269,500 -> 14,695,013 + 1,409,130, so it now fits a 200 M block; 16 flat slots: 4,373,284 + 88,449,300 -> 4,846,552 + 3,514,410; `slhdsa128s` 8 flat: 12,211,414 + 100,542,420 -> 12,600,386 + 2,290,410; `[1x8]`: 12,604,938 + 102,294,270 -> 13,026,362 + 2,192,490. `acceptMembership` (`test_acceptanceCostRows`): a native member, 65 B, first bit of the word: 58,776 + 97,920 with nothing kept, 97,867 + 578,340 with the bytes in SSTORE2 -> 75,621 + 195,840; an `msig` member, a two-leaf list, 384 B, a later bit: 124,083 + 0, 164,803 + 968,490 -> 144,751 + 97,920. Sizes: `UARegistry` 29,498 -> 29,429 B, `UARegistryLib` 35,596 -> 35,918 B; no token moved. Tests: `test_popMemberSigHashes`, `test_copyReplaysTheStoredAcceptance`, `test_ua8_copyFromState`, `test_nestedVectors_registrations`. Mutants, each killed: the wrong bytes hashed, the hash at the wrong index, the event without the bytes, an `msig` `pop` still stored, a second write over an index, `popOf` the hash of other bytes.

Change (2026-11-08, owner, status: decided, to be built in plan task T66b part 5 on `ua-mtx-merge`; reverses the 2026-11-03 "no `popSlotsOf`"): an `msig` record also keeps a **bitmap of the slots that signed its `pop`** (one word, written at `register`), and the registry gains the typed view `popSlotsOf(ua) → (uint16[] index, bytes32[] hash)`; `popOf` stays `keccak256(pop)`. State alone then tells which slots signed the `pop` and which accepted later, so a copier (CTR-UA-0031) no longer rebuilds that set from logs; the bytes still come from the `UAMemberSig` logs or the node keeper (NODE-IDX-0008). Every family: Soroban in the same task, NEAR and Algorand in their UA rounds.
Change (2026-11-08, owner; plan T66a part 5; status: BUILT on EVM and Soroban, UNAUDITED): **the `pop` slot bitmap and `popSlotsOf`, as decided above, are built.** EVM: `UAStore.Layout` slot 19 `popSlots` (appended; slots 0–18 unmoved, `UAStoreLayout.t.sol`), written once at `register`, never by `acceptMembership`; `popSlotsOf(ua) → (uint16[] index, bytes32[] hash)`, empty for an empty `pop` and any other id, gen 2 forwarding gen-1 records; `popOf` unchanged. Soroban: `Key::PopSlots(ua)`, `pop_slots_of(ua) → (Vec<u32>, Vec<BytesN<32>>)`. NEAR, Algorand: their UA rounds. Gas: `register` of `msig-pq-native` (318,601 + 1,262,250) → (330,779 + 1,360,170), the new word. Tests `test_popSlotsOfFromVectors`, `test_popSlotsOfLaterAcceptanceSetsNoPopBit`, `test_nestedVectors_popSlotsOf`. Commits `4cbe89cd`, `00414d6f`, `65afdcff`.
