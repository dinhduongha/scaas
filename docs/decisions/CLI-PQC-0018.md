<a id="CLI-PQC-0018"></a>
### CLI-PQC-0018 — Public topics on the client: relayed writes by default, local drafts, window sorts and the fold; time and batch views for the next `PqChat` release
- old: — · status: current · owner: yes · date: 2026-11-27 · normative: decisions/CLI-PQC-0018.md#CLI-PQC-0018 · superseded-by: —

**Rule.**
- **(F3) Relayed topic writes by default.** `pqchat-core` sends the six topic records (`PqTopic`, `PqTopicUpdate`,
  `PqTopicWriter`, `PqTopicEntry`, `PqTopicEdit`, `PqTopicVote`) through a gateway over the node's PqChat rows
  ([job-api](../node/job-api.md)) as the default path, a fee of 0 allowed or a `RelayFeeRouter` fee
  ([CTR-MTX-0027](../contracts/metatx.md#CTR-MTX-0027)); the payer's own transaction stays an option
  ([CTR-CHAT-0019](../contracts/pqchat.md#CTR-CHAT-0019)).
- **(F4)** Each record is signed only after the user's confirm ([CLI-SDK-0036](CLI-SDK-0036.md)).
- **(F5) Drafts** are local only, kept in the profile's sealed store ([CLI-UPR-0012](../clients/scaas-sdk.md#CLI-UPR-0012)), never
  synced or sent.
- **(F6) Sorts, pages and the fold.** New (the default, the list read from its end) and Old; Top (`up − down`) and
  Controversial over the newest 256 ids of a list, Best (the Wilson lower bound, z = 1.2816) over the first 256 replies of a
  parent, a longer list labelled "scored among the latest 256"; pages of 16 to 32 ids against a snapshot total (the crate clips
  at 64); an entry with `down − up` of 5 or more folds, never silently: a "hidden by your filter" row stays and reveals it. Hot
  and Active are not offered until entries carry a time.
- **(F1, F2) Contract additions, for the next `PqChat` release** (EVM, where topics are built; a family port takes the same
  views when it is built): `postedAt` (`uint64`, `block.timestamp`) packed into the entry's slot and `editedAt` beside each
  version pointer, no new slot, returned by `entryOf` and `versionAt` (G1); a batched view `entryRows(bytes32[] ids, bytes32
  viewer)` giving per id the entry without its body, the body's length, `up`, `down`, the viewer's vote and the direct reply
  count (G2); the version's `nonce` in `entryOf` and `versionAt`, so a `ref`'s pinned `contentHash` can be checked (G5). The
  layout and gas pins move with their old and new figures; record typehashes and vectors stay.

**Status.** F1, F2 and G5's nonce BUILT in the contract ([CTR-CHAT-0029](../contracts/pqchat.md#CTR-CHAT-0029) to
[CTR-CHAT-0031](../contracts/pqchat.md#CTR-CHAT-0031)). In `pqchat-core` (branch `pqchat-core-confirm`, UNAUDITED): F3 BUILT (the six
topic records relayed by the chain's gateways by default, fee 0, the SDK's `AppCore::relay_app_call`, the node's door A
[NODE-GW-0009](../node/gateway.md#NODE-GW-0009); the payer's own transaction an option), F4 BUILT ([CLI-SDK-0036](CLI-SDK-0036.md)), F6
BUILT (`entry_rows`, `page_newest`, `ranked` and `rank`, the fold at the threshold the caller passes), the pinned `contentHash`
checked (G5); F5 (drafts in the profile's sealed store) is the app's, with user profiles. The client's own calls:
[CLI-PQC-0021](../clients/pqchat-core.md#CLI-PQC-0021).
**Why.** A UA with no gas can post; a page of 16 posts costs about 65 reads today and about 2 with G2; Hot needs a time no
entry carries.
**Cost if wrong.** Posting only for funded UAs; feeds slow enough that clients add an indexer the state rule does not need.
**Source.** Owner ruling 2026-11-27: the recommendations of the owner questions of 2026-11-27 accepted as recommended, F1 yes with the next contract release, F2 yes, F3 yes with a fee of 0 allowed, F4 yes everywhere, F5 local only in the profile's sealed store, F6 as proposed (a 256-id window); [public topics note](../research/2026-11-27-public-topics-ui.md) §6, §7.3, §8, §10.
