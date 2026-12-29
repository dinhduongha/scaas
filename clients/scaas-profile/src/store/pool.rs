// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Pool records in a profile (CLI-UPR-0019, docs/clients/scaas-sdk.md#pool-manifests): each record a separate sealed item,
//! indexed in a paged tree per pool kind ([`PoolTree`]: Zether, PQZ) instead of part `sdk`'s list. UNAUDITED.
//!
//! - **Records**: sealed as every item (the same `K_name` naming, AD, revision, tombstone and re-seal rules), under the part
//!   label [`PoolTree::label`] (`pool.zether`, `pool.pqz`), so no record shares a file with an ordinary item or another tree's.
//! - **Pages**: items of the reserved part `profile`, named [`PoolTree::page_name`] `pool:<tree>:<id>:<rev mod 2>`; a page's
//!   id is its path in a 16-way trie over the record's file name (64 hex digits), so the root is `""`, a child its parent's
//!   id and one more digit, a walk at most 64 steps deep and no cycle can be written. A leaf holds `(name, rev)` and
//!   tombstones as a manifest does; an internal page `(digit, rev, sha256)` per child, the child's identity, revision and
//!   hash (the first 16 bytes of SHA-256 of its file, as the anchor's). At most 65,536 entries and 16 MiB per page; a leaf
//!   splits before either bound, the root as well.
//! - **Root**: part `sdk`'s manifest names each tree's root page by rev and hash (`"pool":{"pqz":…,"zether":…}`, absent when
//!   none: a manifest without roots is byte-identical); its entries take no slot of the 65,536.
//! - **Writes**, under the store write lock: the record, then every changed page at its next rev into its other slot (so the
//!   tree the manifest names stays whole and readable), then the root by the manifest's compare-and-swap, then the anchor.
//! - **Reads**: a referenced page missing is `ProfileDamaged`; at another rev or hash (an older copy, or another copy's page
//!   of the same identity and rev) `ProfileRollback`; neither is ever an empty subtree. The records follow the item read
//!   rules against their leaf.
use super::*;

/// Re-seal step 3's writer: an item (part label, name, rev, plaintext) sealed into the new generation.
type Put<'a> = dyn Fn(&str, &str, u64, &[u8]) -> Result<(), Error> + 'a;

/// The page's format name.
const PAGE_FORMAT: &str = "scaas.profile-pool-page";
/// A record's key: its file name, 64 hex digits; a page's id is a prefix of it.
const KEY_LEN: usize = 64;
/// Room for both roots in a manifest (at most 2 × 61 bytes and the field's 10).
pub(crate) const POOL_RESERVE: usize = 256;

/// A pool's record tree (CLI-UPR-0019).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolTree {
    Zether,
    Pqz,
}

impl PoolTree {
    pub const ALL: [PoolTree; 2] = [PoolTree::Zether, PoolTree::Pqz];

    /// Its key in part `sdk`'s manifest `pool` and in its pages.
    pub fn name(self) -> &'static str {
        match self {
            PoolTree::Zether => "zether",
            PoolTree::Pqz => "pqz",
        }
    }

    /// The part label its records are sealed and named under.
    pub fn label(self) -> &'static str {
        match self {
            PoolTree::Zether => "pool.zether",
            PoolTree::Pqz => "pool.pqz",
        }
    }

    /// The item name (part `profile`) of page `id` at `rev`: one of two slots, so writing rev + 1 leaves rev readable.
    pub fn page_name(self, id: &str, rev: u64) -> String {
        format!("pool:{}:{}:{}", self.name(), id, rev & 1)
    }
}

/// One page of a tree (pinned format: `{"format":"scaas.profile-pool-page","v":1,"tree":…,"id":…,"rev":N,"items":[…],
/// "tombstones":[…],"children":[[digit,rev,sha256],…]}`): a leaf (`leaf`'s lists, no child) or an internal page (children
/// only). `leaf.rev` is the page's rev. No `Debug`: the names are private.
#[derive(Default, Clone, PartialEq, Eq)]
pub struct PoolPage {
    pub id: String,
    pub leaf: Manifest,
    pub children: BTreeMap<String, Head>,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PageJson {
    format: String,
    v: u64,
    tree: String,
    id: String,
    rev: u64,
    items: Vec<(String, u64)>,
    tombstones: Vec<(String, u64)>,
    children: Vec<(String, u64, String)>,
}

/// A child's or root's reference as stored: a rev from 1 to 2^53, a hash of 32 lower-case hex digits.
pub(super) fn head_ok(h: &Head) -> bool {
    (1..=REV_MAX).contains(&h.rev)
        && h.sha256.len() == 32
        && h.sha256
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn hex_digit(s: &str) -> bool {
    s.len() == 1 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl PoolPage {
    /// The canonical plaintext (lists sorted by the name's UTF-8 bytes, children by digit), in a wiped buffer reserved at its
    /// largest form; above 65,536 entries `ProfilePartFull`. Its size against the 16 MiB bound is the caller's (a split).
    pub fn json(&self, tree: PoolTree) -> Result<Zeroizing<Vec<u8>>, Error> {
        let m = &self.leaf;
        if m.items.len() + m.tombstones.len() > PART_MAX {
            return Err(Error::ProfilePartFull);
        }
        let list = |m: &BTreeMap<String, u64>| m.iter().map(|(n, r)| (n.clone(), *r)).collect();
        let names: usize = [&m.items, &m.tombstones]
            .iter()
            .flat_map(|m| m.keys())
            .map(|n| 6 * n.len() + 32)
            .sum();
        let mut out = Zeroizing::new(Vec::with_capacity(
            256 + self.id.len() + names + 64 * self.children.len(),
        ));
        serde_json::to_writer(
            &mut *out,
            &PageJson {
                format: PAGE_FORMAT.into(),
                v: 1,
                tree: tree.name().into(),
                id: self.id.clone(),
                rev: m.rev,
                items: list(&m.items),
                tombstones: list(&m.tombstones),
                children: self
                    .children
                    .iter()
                    .map(|(c, h)| (c.clone(), h.rev, h.sha256.clone()))
                    .collect(),
            },
        )
        .map_err(|_| Error::Argument)?;
        Ok(out)
    }

    /// The opened plaintext of page `id` of `tree` at rev `rev`: anything else (another tree, id or rev, a leaf with
    /// children, a child not one hex digit or out of order, a child below the key's last digit, a name twice) `VaultFormat`.
    pub fn parse(tree: PoolTree, id: &str, rev: u64, pt: &[u8]) -> Result<PoolPage, Error> {
        if scaas_ua::json::depth_within(pt, 3).is_err() {
            return Err(Error::VaultFormat);
        }
        let j: PageJson = serde_json::from_slice(pt).map_err(|_| Error::VaultFormat)?;
        let digits: Vec<&str> = j.children.iter().map(|(c, ..)| c.as_str()).collect();
        let ok = j.format == PAGE_FORMAT
            && j.v == 1
            && j.tree == tree.name()
            && j.id == id
            && j.rev == rev
            && rev <= REV_MAX
            && (j.children.is_empty() || (j.items.is_empty() && j.tombstones.is_empty()))
            && (j.children.is_empty() || id.len() < KEY_LEN)
            && digits.iter().all(|c| hex_digit(c))
            && digits.windows(2).all(|w| w.first() < w.last())
            && j.children.iter().all(|(_, r, s)| {
                head_ok(&Head {
                    rev: *r,
                    sha256: s.clone(),
                })
            });
        if !ok {
            return Err(Error::VaultFormat);
        }
        let leaf =
            Manifest::from_lists(rev, j.items, j.tombstones).map_err(|_| Error::VaultFormat)?;
        let children = j
            .children
            .into_iter()
            .map(|(c, rev, sha256)| (c, Head { rev, sha256 }))
            .collect();
        Ok(PoolPage {
            id: id.into(),
            leaf,
            children,
        })
    }
}

/// Page `page` of `tree` at its rev (`page.leaf.rev`) written in its slot (sealed, `fsync`ed, renamed), its plaintext
/// `pt` given; its reference returned.
fn write_page(
    gdir: &Path,
    keys: &ProfileKeys,
    tree: PoolTree,
    page: &PoolPage,
    pt: &[u8],
) -> Result<Head, Error> {
    let rev = page.leaf.rev;
    if pt.len() > MAX_BYTES || rev > REV_MAX {
        return Err(Error::Argument);
    }
    let name = tree.page_name(&page.id, rev);
    let sealed = keys.seal_item(PROFILE, &name, rev, pt).map_err(ua)?;
    let bytes = item_json(rev, &sealed)?;
    let p = gdir.join(keys.item_file(PROFILE, &name).map_err(ua)?);
    file::write(gdir, &p, &bytes)?;
    Ok(Head::of(rev, &bytes))
}

/// The subtree at `id` holding `leaf`'s entries, its page at `rev` (`leaf.rev` ignored): one leaf when it fits (65,536
/// entries, 16 MiB), else an internal page over one subtree per next digit of the entries' keys, each new at rev 1.
fn write_subtree(
    gdir: &Path,
    keys: &ProfileKeys,
    tree: PoolTree,
    id: &str,
    rev: u64,
    mut leaf: Manifest,
    max: usize,
) -> Result<Head, Error> {
    leaf.rev = rev;
    let page = PoolPage {
        id: id.into(),
        leaf,
        children: BTreeMap::new(),
    };
    if page.leaf.len() <= PART_MAX {
        let pt = page.json(tree)?;
        if pt.len() <= max {
            return write_page(gdir, keys, tree, &page, &pt);
        }
    }
    // a key has 64 digits: a leaf there holds one name, which always fits
    if id.len() >= KEY_LEN {
        return Err(Error::Argument);
    }
    let mut parts: BTreeMap<String, Manifest> = BTreeMap::new();
    let digit = |n: &str| -> Result<String, Error> {
        let key = keys.item_file(tree.label(), n).map_err(ua)?;
        key.get(id.len()..=id.len())
            .map(str::to_string)
            .ok_or(Error::VaultFormat)
    };
    for (n, r) in page.leaf.items {
        parts.entry(digit(&n)?).or_default().items.insert(n, r);
    }
    for (n, r) in page.leaf.tombstones {
        parts.entry(digit(&n)?).or_default().tombstones.insert(n, r);
    }
    let mut node = PoolPage {
        id: id.into(),
        leaf: Manifest {
            rev,
            ..Manifest::default()
        },
        children: BTreeMap::new(),
    };
    for (c, m) in parts {
        let head = write_subtree(gdir, keys, tree, &format!("{id}{c}"), 1, m, max)?;
        node.children.insert(c, head);
    }
    let pt = node.json(tree)?;
    write_page(gdir, keys, tree, &node, &pt)
}

impl Core {
    /// A page's byte bound: 16 MiB (a test may lower it, feature `test-hooks`).
    fn page_max(&self) -> usize {
        #[cfg(feature = "test-hooks")]
        {
            usize::try_from(self.page_bytes.load(SeqCst)).unwrap_or(MAX_BYTES)
        }
        #[cfg(not(feature = "test-hooks"))]
        {
            MAX_BYTES
        }
    }

    /// Page `id` of `tree` as its parent (or the manifest) references it: missing `ProfileDamaged`, at another rev or hash
    /// `ProfileRollback` (both reported), a file that does not open or parse `VaultFormat`.
    fn page(
        &self,
        g: &Gen,
        keys: &ProfileKeys,
        tree: PoolTree,
        id: &str,
        at: &Head,
    ) -> Result<PoolPage, Error> {
        let name = tree.page_name(id, at.rev);
        let Some((rev, bytes)) = file::read(&g.file(keys, PROFILE, &name)?)? else {
            self.event(ProfileEvent::ProfileDamaged);
            return Err(Error::ProfileDamaged);
        };
        if Head::of(rev, &bytes) != *at {
            self.event(ProfileEvent::ProfileRollback);
            return Err(Error::ProfileRollback);
        }
        let (rev, sealed) = sealed_of(&bytes)?;
        let pt = keys.open_item(PROFILE, &name, rev, &sealed).map_err(ua)?;
        PoolPage::parse(tree, id, rev, &pt)
    }

    /// The pages from `tree`'s root (`m`'s) down to the one that holds or would hold `name`: its leaf, or an internal page
    /// with no child for the name's next digit; empty without a root.
    fn pool_path(
        &self,
        g: &Gen,
        keys: &ProfileKeys,
        tree: PoolTree,
        m: &Manifest,
        name: &str,
    ) -> Result<Vec<PoolPage>, Error> {
        let Some(root) = m.pool.get(tree.name()) else {
            return Ok(vec![]);
        };
        let key = keys.item_file(tree.label(), name).map_err(ua)?;
        let mut path = vec![self.page(g, keys, tree, "", root)?];
        // each step one digit deeper (`PoolPage::parse` refuses children at 64): at most 64 steps
        while let Some(last) = path.last() {
            let d = last.id.len();
            let next = key
                .get(d..=d)
                .and_then(|c| last.children.get(c).map(|h| (c, h)));
            let Some((c, h)) = next else { break };
            let child = self.page(g, keys, tree, &format!("{}{c}", last.id), h)?;
            path.push(child);
        }
        Ok(path)
    }

    /// Every page of `tree`'s tree under `root`, depth first (each checked as [`Core::page`] checks it).
    fn pool_walk(
        &self,
        g: &Gen,
        keys: &ProfileKeys,
        tree: PoolTree,
        id: &str,
        at: &Head,
        f: &mut dyn FnMut(&PoolPage) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let page = self.page(g, keys, tree, id, at)?;
        f(&page)?;
        for (c, h) in &page.children {
            self.pool_walk(g, keys, tree, &format!("{id}{c}"), h, f)?;
        }
        Ok(())
    }

    /// `change` applied to the leaf of `name` (the path's last page, or a new leaf under an internal page that has no child
    /// for it, or a new root), then that subtree (split when it no longer fits) and every page above it written at their
    /// next revs, then the root published in part `sdk`'s manifest by compare-and-swap (its root as read: else
    /// `StoreConflict`), then the anchor. Under the store write lock the caller holds.
    #[allow(clippy::too_many_arguments)]
    fn pool_publish(
        &self,
        g: &Gen,
        keys: &ProfileKeys,
        tree: PoolTree,
        m: &Manifest,
        mut path: Vec<PoolPage>,
        name: &str,
        change: impl FnOnce(&mut Manifest),
    ) -> Result<(), Error> {
        let key = keys.item_file(tree.label(), name).map_err(ua)?;
        let next = |r: u64| {
            r.checked_add(1)
                .filter(|r| *r <= REV_MAX)
                .ok_or(Error::Argument)
        };
        let (mut id, rev, mut leaf) = match path.pop() {
            Some(p) if p.children.is_empty() => (p.id, next(p.leaf.rev)?, p.leaf),
            Some(p) => {
                let id = format!("{}{}", p.id, key.get(p.id.len()..=p.id.len()).unwrap_or(""));
                path.push(p);
                (id, 1, Manifest::default())
            }
            None => (String::new(), 1, Manifest::default()),
        };
        change(&mut leaf);
        let mut head = write_subtree(&g.gdir, keys, tree, &id, rev, leaf, self.page_max())?;
        while let Some(mut parent) = path.pop() {
            let c = id.get(parent.id.len()..).unwrap_or_default().to_string();
            parent.children.insert(c, head);
            parent.leaf.rev = next(parent.leaf.rev)?;
            let pt = parent.json(tree)?;
            head = write_page(&g.gdir, keys, tree, &parent, &pt)?;
            id = parent.id;
        }
        let was = m.pool.get(tree.name());
        let mut moved = false;
        self.update_manifest(g, keys, ProfilePart::Sdk, |m| {
            moved = m.pool.get(tree.name()) != was;
            if !moved {
                m.pool.insert(tree.name().into(), head.clone());
            }
        })?;
        if moved {
            return Err(Error::StoreConflict);
        }
        self.write_anchor(g)
    }

    /// The record `name` of `tree` and the caller's revision (its JSON `rev`), `None` when absent; the item read rules
    /// against its leaf (rolled back: read and reported; a listed record missing `ProfileDamaged`; above its leaf, a crash
    /// before the root's publication, the leaf brought forward). A page missing `ProfileDamaged`, stale or substituted
    /// `ProfileRollback`. Under the store write lock, as every read of a tree: a page is rewritten two writes after its
    /// publication, so a lock-free reader overtaken by two writers would see a stale page. An unprotected profile holds
    /// none: `ProfilePassphraseRequired`.
    pub fn pool_get(&self, tree: PoolTree, name: &str) -> Result<Option<Item>, Error> {
        let _w = self.write_lock()?;
        let g = self.cur();
        let keys = g.keys.as_ref().ok_or(Error::ProfilePassphraseRequired)?;
        let m = self.read_manifest(&g, keys, ProfilePart::Sdk)?.0;
        let path = self.pool_path(&g, keys, tree, &m, name)?;
        let Some((rev, pt, rolled)) = self.item(&g, keys, tree.label(), name, leaf_of(&path))?
        else {
            return Ok(None);
        };
        if !rolled && leaf_of(&path).items.get(name) != Some(&rev) {
            self.pool_publish(&g, keys, tree, &m, path, name, |l| {
                l.tombstones.remove(name);
                let r = l.items.entry(name.to_string()).or_insert(rev);
                *r = (*r).max(rev);
            })?;
        }
        let caller = rev_of(&pt);
        Ok(Some((pt, caller)))
    }

    /// Replaces (or creates) the record `name` of `tree` only when the caller's revision of it is `prev` (`None`: absent),
    /// else `StoreConflict`, nothing written; `bytes` carry their own JSON `rev` (else, or above 16 MiB, `Argument`). The
    /// record first, then its pages and the root (CLI-UPR-0019); part `sdk`'s list is not touched (`ProfilePartFull` never
    /// comes from it). A rolled-back record `ProfileRollback`; an unprotected profile `ProfilePassphraseRequired`.
    pub fn pool_put_if(
        &self,
        tree: PoolTree,
        name: &str,
        prev: Option<u64>,
        bytes: &[u8],
    ) -> Result<(), Error> {
        let caller = rev_of(bytes);
        if bytes.len() > MAX_BYTES || caller == u64::MAX {
            return Err(Error::Argument);
        }
        let _w = self.write_lock()?;
        let g = self.cur();
        let keys = g.keys.as_ref().ok_or(Error::ProfilePassphraseRequired)?;
        let m = self.read_manifest(&g, keys, ProfilePart::Sdk)?.0;
        let path = self.pool_path(&g, keys, tree, &m, name)?;
        let leaf = leaf_of(&path);
        let cur = self.item(&g, keys, tree.label(), name, leaf)?;
        if cur.as_ref().is_some_and(|(_, _, rolled)| *rolled) {
            return Err(Error::ProfileRollback);
        }
        if cur.as_ref().map(|(_, pt, _)| rev_of(pt)) != prev {
            return Err(Error::StoreConflict);
        }
        let base = match &cur {
            Some((rev, pt, _)) => rev.checked_sub(rev_of(pt)).ok_or(Error::VaultFormat)?,
            None => leaf.tombstones.get(name).copied().unwrap_or(0),
        };
        let rev = base.checked_add(caller).ok_or(Error::Argument)?;
        let sealed = keys.seal_item(tree.label(), name, rev, bytes).map_err(ua)?;
        put_file_if(
            &g.gdir,
            &g.file(keys, tree.label(), name)?,
            cur.map(|(r, _, _)| r),
            &item_json(rev, &sealed)?,
        )?;
        self.pool_publish(&g, keys, tree, &m, path, name, |l| {
            l.tombstones.remove(name);
            l.items.insert(name.to_string(), rev);
        })
    }

    /// Deletes the record `name` of `tree`: a tombstone at its last rev (its leaf entry, its tombstone, its file's rev; the
    /// file not opened) in its leaf, published first, then the file. An unprotected profile `ProfilePassphraseRequired`.
    pub fn pool_delete(&self, tree: PoolTree, name: &str) -> Result<(), Error> {
        let _w = self.write_lock()?;
        let g = self.cur();
        let keys = g.keys.as_ref().ok_or(Error::ProfilePassphraseRequired)?;
        let m = self.read_manifest(&g, keys, ProfilePart::Sdk)?.0;
        let path = self.pool_path(&g, keys, tree, &m, name)?;
        let p = g.file(keys, tree.label(), name)?;
        let on_disk = file::read(&p)?
            .map(|(rev, _)| rev)
            .filter(|r| *r < u64::MAX);
        if on_disk.is_some() || leaf_of(&path).items.contains_key(name) {
            self.pool_publish(&g, keys, tree, &m, path, name, |l| {
                let last = [
                    l.items.remove(name),
                    l.tombstones.get(name).copied(),
                    on_disk,
                ]
                .into_iter()
                .flatten()
                .max();
                if let Some(last) = last {
                    l.tombstones.insert(name.to_string(), last);
                }
            })?;
        }
        remove(&p)
    }

    /// Every page of `tree`, depth first from the root, each checked (missing `ProfileDamaged`, stale or substituted
    /// `ProfileRollback`); empty without a root; under the store write lock, as [`Core::pool_get`]. An unprotected profile `ProfilePassphraseRequired`.
    pub fn pool_pages(&self, tree: PoolTree) -> Result<Vec<PoolPage>, Error> {
        let _w = self.write_lock()?;
        let g = self.cur();
        let keys = g.keys.as_ref().ok_or(Error::ProfilePassphraseRequired)?;
        let m = self.read_manifest(&g, keys, ProfilePart::Sdk)?.0;
        let mut pages = vec![];
        if let Some(root) = m.pool.get(tree.name()) {
            self.pool_walk(&g, keys, tree, "", root, &mut |p| {
                pages.push(p.clone());
                Ok(())
            })?;
        }
        Ok(pages)
    }

    /// The live records of `tree`: each name and its stored rev, from [`Core::pool_pages`].
    pub fn pool_list(&self, tree: PoolTree) -> Result<BTreeMap<String, u64>, Error> {
        let mut all = BTreeMap::new();
        for p in self.pool_pages(tree)? {
            all.extend(p.leaf.items);
        }
        Ok(all)
    }

    /// Re-seal step 3 for part `sdk`'s trees (old manifest `m`): every live record opened by the read rules (rolled back
    /// `ProfileRollback`, missing `ProfileDamaged`) and sealed by `put` under the new keys, each tree built again in
    /// `gdir` without tombstones, its root into the new manifest `n` (a tree with no live record: no root).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn reseal_pools(
        &self,
        g: &Gen,
        old: &ProfileKeys,
        m: &Manifest,
        keys: &ProfileKeys,
        gdir: &Path,
        n: &mut Manifest,
        put: &Put<'_>,
    ) -> Result<(), Error> {
        for tree in PoolTree::ALL {
            let Some(root) = m.pool.get(tree.name()) else {
                continue;
            };
            let mut live = Manifest::default();
            self.pool_walk(g, old, tree, "", root, &mut |p| {
                for name in p.leaf.items.keys() {
                    let (rev, pt, rolled) = self
                        .item(g, old, tree.label(), name, &p.leaf)?
                        .ok_or(Error::ProfileDamaged)?;
                    if rolled {
                        return Err(Error::ProfileRollback);
                    }
                    put(tree.label(), name, rev, &pt)?;
                    live.items.insert(name.clone(), rev);
                }
                Ok(())
            })?;
            if !live.items.is_empty() {
                let head = write_subtree(gdir, keys, tree, "", 1, live, self.page_max())?;
                n.pool.insert(tree.name().into(), head);
            }
        }
        Ok(())
    }

    /// Open-time, as for the parts' manifests: a record file at its tombstone's rev (a delete cut between its publication
    /// and its unlink) removed. Best effort over the trees: a page that does not read is left to the reads, which report it.
    pub(super) fn finish_pool_deletes(&self, g: &Gen, keys: &ProfileKeys) -> Result<(), Error> {
        let (m, _) = self.read_manifest(g, keys, ProfilePart::Sdk)?;
        for tree in PoolTree::ALL {
            let Some(root) = m.pool.get(tree.name()) else {
                continue;
            };
            let mut gone = vec![];
            let walked = self.pool_walk(g, keys, tree, "", root, &mut |p| {
                for (name, t) in &p.leaf.tombstones {
                    let f = g.file(keys, tree.label(), name)?;
                    if file::read(&f)?.is_some_and(|(rev, _)| rev == *t) {
                        gone.push(f);
                    }
                }
                Ok(())
            });
            if walked.is_ok() {
                for f in gone {
                    remove(&f)?;
                }
            }
        }
        Ok(())
    }
}

/// The leaf of a path from [`Core::pool_path`]: its last page when a leaf, else no entry (an empty list).
fn leaf_of(path: &[PoolPage]) -> &Manifest {
    static EMPTY: std::sync::OnceLock<Manifest> = std::sync::OnceLock::new();
    match path.last() {
        Some(p) if p.children.is_empty() => &p.leaf,
        _ => EMPTY.get_or_init(Manifest::default),
    }
}

/// Test-only hooks (feature `test-hooks`, never in a release build).
#[cfg(feature = "test-hooks")]
impl Core {
    /// A bulk fixture: `tree` replaced by one built from `items` (each sealed at its JSON `rev`, written without `fsync`)
    /// and `tombstones`, the root published and the anchor written; the production writes stay [`Core::pool_put_if`]'s.
    pub fn pool_seed(
        &self,
        tree: PoolTree,
        items: &[(String, Vec<u8>)],
        tombstones: &[(String, u64)],
    ) -> Result<(), Error> {
        let _w = self.write_lock()?;
        let g = self.cur();
        let keys = g.keys.as_ref().ok_or(Error::ProfilePassphraseRequired)?;
        let mut leaf = Manifest::default();
        for (name, bytes) in items {
            let rev = rev_of(bytes);
            let sealed = keys.seal_item(tree.label(), name, rev, bytes).map_err(ua)?;
            std::fs::write(g.file(keys, tree.label(), name)?, item_json(rev, &sealed)?)
                .map_err(|_| Error::VaultIo)?;
            leaf.items.insert(name.clone(), rev);
        }
        leaf.tombstones.extend(tombstones.iter().cloned());
        let head = write_subtree(&g.gdir, keys, tree, "", 1, leaf, self.page_max())?;
        self.update_manifest(&g, keys, ProfilePart::Sdk, |m| {
            m.pool.insert(tree.name().into(), head.clone());
        })?;
        self.write_anchor(&g)
    }
}
