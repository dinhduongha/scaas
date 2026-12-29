### CLI-UAL-0031 — Requirement 1: one trusted source per request
- old: — · status: current · owner: yes · date: 2026-11-06 · normative: clients/ua-libraries.md#CLI-UAL-0031 · superseded-by: —

**Why.** Owner decision Q1, 2026-11-06: the holder's own node, a node the holder configured explicitly, or a verifying light client in the reading layer; never an app default or a discovered endpoint. Several untrusted RPCs that must agree still trust their operators.
**Cost if wrong.** The source's residual: CLI-UAL-0038.
**Status.** SPECIFIED; the reference layers take several named `--rpc` (failover by default, `--rpc-agree`: a strict majority),
BUILT in `pqz-read` and `zether-read-balance`.
Change (2026-11-08, owner, ARCH-POS-0015; status: BUILT in the reference readers): several sources allowed, by default failover in
the order given (one source answers the whole read, the next from scratch after a failure, never a mix), with the agreement option
a strict majority of the named sources (⌊n/2⌋ + 1) returning the same complete read at one block, counted per source over the whole
read; named, default (the release's own reviewed list) and discovered endpoints all allowed, a discovered one feeding a decryption
only under the agreement option with at least three sources. The reference readers take named endpoints only (no default list,
no discovery, YAGNI; owner 2026-11-08: confirmed); the default list and discovery come with the wallet and app rounds. Replaces "never an app default or a discovered endpoint".
**Source.** [no-oracle spec](../superpowers/specs/2026-11-06-no-decryption-oracle.md) §3, §4.2, §7; owner 2026-11-08.
