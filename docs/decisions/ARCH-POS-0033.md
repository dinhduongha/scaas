<a id="ARCH-POS-0033"></a>
### ARCH-POS-0033 — Gas under EIP-8037: regular gas against the transaction cap, regular + state against the block; every contract measured again
- old: — · status: current · owner: yes · date: 2026-11-30 · normative: decisions/ARCH-POS-0033.md#ARCH-POS-0033 · superseded-by: —

**Rule.** On every EVM target a transaction fits when its regular gas is at most the chain's per-transaction cap (2^24
where EIP-7825 applies) and its regular + EIP-8037 state gas is at most the block gas limit; nothing else is held to
2^24. Every EVM target runs Amsterdam: a chain without the Amsterdam fork is not supported (its code-size limit does not
take the contracts), which replaces [NET-EVM-0018](NET-EVM-0018.md).
The round `gas-8037` carries it out:
- **SDK.** `Limits` holds a regular cap (default: the chain's transaction cap) and a total cap (default: the block gas
  limit, or 66 % of it where a rule names the block share: a registration step, a group registration; owner 2026-12-02,
  was half); `ProfileSdkConfig` can set the limits (a profile's settings
  still only lower them); `FeeAboveCap` and the quoted maximum cost count regular + state gas. Without a measured row the
  SDK keeps the whole estimate as the regular figure (the safe side) and the quote says so; the SCaaS chain profiles opt
  in to the reference table by default.
- **Node.** Lane caps, gateway quotes and estimates apply the same two limits. BUILT (checked in the round's T6, no
  change needed): under Amsterdam the regular part is held to 2^24 by the calldata-floor check before any simulation and by
  the chain's own simulation, and the estimate (regular + state) + 20 % is bounded by `max_gas_per_tx`, the block gas limit
  and 2^32 − 1, never by 2^24 ([submit-lanes.md](../node/submit-lanes.md#amsterdam-gas), `guard::gas_capped`); a relayed PQ
  registration splits on the same total; a relay-fee job's quote is that gas limit (regular + state, the charged gas) × the
  max fee per gas ([submit-lanes.md](../node/submit-lanes.md#relay-fee-lane)).
- **Measured again, every contract and entry** (EVM; PQZ at the four sets): per entry the old figure, regular, state and
  regular + state, and per chain profile whether it fits; `reference.json`, `sdk_gas.json` and the forge pins
  regenerated, each pin naming what it pins, old → new in the commit.
- **Splits re-evaluated on the new figures:** TreeKEM and PqChat (the Adds per commit, session creation with every
  wrap, `next_wraps`, a commit with its path, a path-less commit, groups of 64 and 512), the PQ registration split, PQZ
  rollovers, multi transfers and auditor operations, PqVault share boxes, Zether multi transfers; a split that is no
  longer needed becomes one transaction, with its rule changed on the figures. The PQZ hidden deposit stays two
  transactions (its calldata floor is regular gas).
- **Checked first, before any figure is trusted:** every contract path that reads `gasleft()` (22 in `src/` on dev
  `0db2bc1e0`: the 63/64 out-of-gas checks in `PqzCore` and `UAStore`, `UAStore`'s verify floor, `PQZ_DEBIT_MIN_GAS`)
  and every call that forwards a fixed gas (11: `ERC1271_GAS`, `COMPLIANCE_REGISTRY_GAS`, the probe gases), against
  EIP-8037's text (what `GAS` returns, where a callee's state gas is charged), each with a test on anvil 1.9.0 and the
  local Nethermind copy at its worst case.
- **App calls' gas rows (owner 2026-11-30, the user-profiles wave-2 review X-6):** an app call's gas rows are selected by
  its signer (the record's signer kind decides the verify path rows); without a measured row the whole estimate stays
  regular.
- **A contract release inside the round, before reset 8b-6:** PqChat accepting `groupMode = 2`, the caps raised where
  the new figures let one transaction carry more (wraps per call, Adds per commit, members at creation; a cap that lives
  only in the SDK changes only there), a combined entry where an operation split in two now fits one and none exists
  (one entry per operation), and any fix the `gasleft()` check finds; new releases in the factory's catalogue (nothing
  deployed is upgraded), every forge directory, the set-sensitive tests at the four sets, the size gate, mutants.
  The release also adds `proofHash` to the typed `PqzAuth` (owner 2026-11-30): the token computes `keccak256(proof)` of the
  calldata and checks the holder's signature over it, on every PQZ token in both modes, so one signature authorizes the
  operation and authenticates its request to an `OFFCHAIN` verifier (the verifier-service ruling of 2026-11-30, on branch
  `verifier-service`) bound to that proof; the typehash pin moves (old → new), `ua-rs`, the SDK, clientkeys, the
  bindings and the vectors build the new struct, and the client signs after proving.
- **TreeKEM in one transaction where it fits, for every mode:** `groupMode` 0 (flat), 1 (TreeKEM, commits with their
  path) and 2 (TreeKEM, path-less commits); see the [CTR-CHAT-0025](CTR-CHAT-0025.md)
  Change of 2026-11-30.
- **TreeKEM at 512 and 1024 leaves, side by side** (owner 2026-11-30): both sizes are supported, chosen per session
  at creation and fixed: the signed session record carries the tree's size (512, depth 9, as today; or 1024, depth 10),
  one PqChat contract serving up to 1024 (the path array and the storage layout sized for 1024; a 512 session keeps
  today's bounds and gas, its extra read measured); the record's typehash and the vectors change, every client reads the
  session's size. The round measures both sizes (regular, state, total; 2^24 and the 60 M / 200 M blocks) and sets
  `TREE_CHANGES_MAX` per size where 1024 needs a lower one; the change lands in the round's contract release.
- **After tasks 1–2 (owner 2026-11-30):** (1) `TokenCall`'s 500,000 bound caps the call's regular gas only: under
  EIP-8037 a callee draws state gas from the transaction's reservoir, which no call can cap (measured: a hostile token
  under the cap drew 3,035,520 state gas); the bound is re-stated so, the total exposure stays bounded by the gas limit
  the sender sets, and the node sets a state-gas allowance per DEX settlement job (a node guarantee, in the node's
  spec); the settlement still fails closed (`MatchFailed`); the DEX stays open to any token. (2) A 1024-leaf session
  refuses ML-DSA-87 authors (its commits miss 2^24 regular whatever `TREE_CHANGES_MAX` is: the tree check alone ≈ 17.8 M
  with ML-DSA-87); ML-DSA-65 fits every row; a 512 session keeps ML-DSA-87.
- **A commit's target list in pages (owner 2026-11-30):** `addPathList` takes the list in pages, bound by a running hash
  checked against the record's `ctListHash` at completion, so a commit whose resolution is the whole tree (1,023 targets
  at 1024 leaves, ≈ 64 M asked, over a 60 M block; a group grown by Adds with few path commits, after removes, or after
  path-less Adds) fits any chain's block; in the round's contract release. Pages carry their position, land in order,
  once each (a repeat or an out-of-order page refused), and update the running hash; a commit takes the slot only when
  the list is whole and matches `ctListHash` and every other piece has landed. A commit left with some pages missing
  therefore never takes the slot, as an incomplete child today ("The slot", CTR-CHAT): the group is not blocked (another
  child completes and wins), anyone may finish it with the pieces under the signed hash, and the unfinished pages' gas
  falls on whoever sent them. **Each page is checked when it lands (owner 2026-11-30):** the signed commit carries the
  list of page hashes (`ctListHash` = keccak of that list), each page at its position is checked against its own hash,
  so a wrong page is refused at once and the right page can still land (no unsigned page can void a commit).
  Built so (controller calls, gas-8037 2026-12-01): pages of a fixed 128 entries (`PqChatTypes.PATH_PAGE`, the last
  fewer), so every client cuts the pages from the list alone and a reader checks a whole list read back against
  `ctListHash` with no page data; a page's hash is `hashStruct(PathList)` of its entries and `ctListHash` is `keccak256`
  of the page hashes (`keccak256("")` with no page); each `addPathList(epochId, page, pageHashes, ctTargets, ctHashes)`
  carries the page hashes (checked against `ctListHash`, nothing stored), so the `PqChatCommit` record and its typehash
  stay as they were and only the value of `ctListHash` changes; `commit` takes a list inline only as one page (at most
  128 entries; the size gate: `PqChatTree` 35,280 B against the 60 M line's 35,286). A page of 128
  measures 564,120 regular + 7,431,210 state gas (forge 1.9.0), so a cold list of 1,023 targets lands in eight
  transactions of about 8.4 M asked each, where the whole list asked 64.0 M.
- **`groupMode` 2 defined (owner 2026-11-30):** mode 2 is mode 1 plus path-less Adds. In mode 1 every commit carries its
  path; in mode 2 an Add may be path-less (cheaper, no healing until the next path commit, bounded by
  `pathRefreshBound` and the path-less key chain of R9 / C23), while a Remove, a refresh and a leave carry their path as
  in mode 1 (a Remove must replace the keys the removed member knew; healing is a path commit). The mode is fixed at
  creation in the signed record, shown by clients ("adds members without refreshing keys"); a path-less Add to a mode 1
  session is refused by name.
- **512 sessions with ML-DSA-87 authors (owner 2026-11-30):** the worst Adds commit (a reached tree, 32 admins replaced,
  4,124 B of info) is 17.03 M regular at 20 changes, over 2^24; the contract keeps 20 for 512, and the SDK splits such a
  commit into commits of at most 16 Adds (the 2a rule: Adds over the per-transaction cap are split by the SDK).
- **The SDK's margin on both parts (owner 2026-12-01, owner: yes; B-4 of 2026-11-30 reverted):** the SDK's 50 % margin
  covers the whole figure, regular and state, as before B-4. A forge-measured state-gas figure is not what a node
  charges: under B-4 (margin on the regular part only, the state part as measured) the PQZ shield of the M20 run on the
  local Nethermind copy was quoted 624,324 (regular 330,324 + the row's state 294,000) and used 656,790 gas, so its
  simulation was refused; with the margin on both parts it is quoted 771,324. So a quote keeps its margin on both parts.
  B-4 was built in `9d695b023` and reverted on branch `gas-8037`, UNAUDITED.
- **The splits re-evaluated on the figures (plan T5, controller calls on T2's measurements, gas-8037 2026-12-01; owner:
  no):** each split operation against the two limits (regular ≤ the transaction cap, regular + state ≤ the block), by
  `runs/2026-11-30-gas8037-measure-summary.txt`; no rule needed changing, as each rule below already decides by those
  limits or by the contract's own bound:
  the PQ registration with its PQZ key's proof (3.08 M regular, 79.0 M total) is one transaction where it fits half the
  block (the SCaaS testnet's 200 M) and two steps elsewhere (a 60 M block), the SDK's rule of 2026-11-20 as stated;
  Zether multi transfers at the contract's 16 legs (15.4 M regular, 52.1 M total; Compact 13.2 M, 49.0 M) are one
  transaction on a 60 M block, no split exists; PQZ op 7 keeps C0-10 (`M ≤ 4` where the block is 60 M: M = 8 is 61.6 M
  to 79.6 M total, M = 4 52.0 M at `n2304-kmax4096`) and the `n2048-kmax1024` PQZH `M ≤ 3` limit (its EIP-7976 calldata
  floor is regular gas); `ROLL_MAX` is regular-bound (about 10.4 M; 195,840 state); the auditor operations are under
  1 M; PqVault wraps per transaction are bounded by the block (about 19 at 60 M, 65 at 200 M), never by 2^24, as
  CTR-PQV-0009 states; TreeKEM: a whole commit in one transaction where it fits and its list is one page (the pages above),
  a session's creation with every wrap bounded by the block (11 keys and their wraps 50.6 M, 15 genesis wraps 50.7 M; 3.6
  and 4.0 M regular), `addWraps` as many as the quote takes, 1,024-leaf sessions at 8 changes with ML-DSA-87 refused,
  512-leaf ML-DSA-87 Adds split at 16 by the SDK (all above). The BLS 0x0121 group limit of 45 members stays as the
  owner ruled on 2026-11-22 ([CLI-SDK-0032](CLI-SDK-0032.md)'s Change: keep it as it is): it comes from the SDK counting the
  node's estimate above the rows (the PoP check asks `POP_GAS` up front) as regular gas, which this ruling's "without a
  measured row the whole estimate stays regular" keeps; a group of 64 measures 7.73 M regular and 28.3 M total.
- **The ML-DSA-65 verify row on a chain without the precompile (owner 2026-12-01; owner: yes; question closed):** no
  cache-path verify row is added, nothing is measured for it, and the reference table quotes no worst path. The table
  keeps the precompile price (the ruling of 2026-11-19, item 4). On a chain without the precompile the SDK's verify-path
  read (user-profiles X-1, not yet on `dev`) finds no cache row and quotes from the node's estimate, held whole as regular
  gas (this ruling's rule for an estimate without a measured row). The gap that raised it, measured on anvil 1.9.0 (no
  precompile, the registry's cached path, about 6.3 M): the router's `createToken` quoted 4,160,412 against an estimate of
  8,123,698, a 0x0131 UA's token mint estimated 6,408,643 above its quote. No code change.
**Status.** SPECIFIED; the round runs on branch `gas-8037`: tasks 1 and 2 done; of the contract release, `groupMode` 2 and
the tree's size per session (with `TREE_CHANGES_MAX` 8 at 1,024 and the ML-DSA-87 refusal), `PqzAuth.proofHash` and
`addPathList` in pages BUILT with their clients and vectors, UNAUDITED; no combined entry was missing (T2's findings); the
TreeKEM rows regenerated (T4; B-4 built, then reverted by the owner 2026-12-01), the reference table unchanged; the splits re-evaluated with no rule changed
(T5); the node's two limits checked, already BUILT (T6); the round-end matrix (T7) PLANNED (the plan's resume point).
**Why.** The SDK held whole estimates to 2^24 where only regular gas is capped (the user-profiles W8 e2e on anvil 1.9.0:
a UA registration of 5.998 M regular + 15.23 M state refused), and every figure pinned before EIP-8037's state gas was
counted needs its split.
**Cost if wrong.** Operations split or refused that fit one transaction; or, the other way, a transaction quoted to fit
that a chain refuses.
**Source.** Owner 2026-11-30: the cap rule agreed; every contract measured again (old, regular, state, regular + state),
PQZ tokens and TreeKEM first; TreeKEM in one transaction across the three modes if the figures allow; chains without
Amsterdam not supported (the code-size limit); without a measured row the whole estimate stays the regular figure;
the `gasleft()` and forwarded-gas check first, and the contract release before reset 8b-6.

Change (owner: yes, 2026-12-02; status: BUILT on branch `register-split-66`, UNAUDITED): the block share is **66 %** of the
chain's block gas limit, was 50 %: a registration carrying its PQZ key's proof goes in two steps when its whole gas
(regular + state) is above 66 % of the block gas limit, each step and its quote handed back to the submit held to the same
66 % (`GasAboveBlockShare`), and a group registration (`register_bls_multi`) on a chain without a per-transaction cap is
held to it too; the regular gas is still held to the chain's per-transaction cap (`GasAboveTxCap`). Computed in integers,
`limit / 100 * 66 + limit % 100 * 66 / 100` (no overflow; equal to `limit * 66 / 100` rounded down). Tests
(`clients/scaas-sdk`): `account::register::tests` `pq_registration_split_at_66_percent_of_the_block` (the smallest block
whose 66 % reaches the one-transaction whole keeps one transaction, one gas below splits),
`pq_registration_two_steps_above_the_block_share` (was `pq_registration_two_steps_above_half_the_block`),
`pq_registration_step_that_does_not_fit_refused`, `pq_registration_one_transaction_above_2_24`, `op::tests::bls_multi_register_quote_by_n`.
