// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The store's calls by a set's id, for the tests: [`Shelf::of`] of the open set; a seed that is locked (an SDK opened again)
//! or none by the fixture wallet's items, which nothing but a test reads. The checkpoint in clear in place of a handle's seal.
use super::super::pool::open_set;
use super::*;

/// The names found without an index so far: whether each is an index's, or its head's.
static FOUND: std::sync::Mutex<BTreeMap<String, bool>> = std::sync::Mutex::new(BTreeMap::new());

pub(super) fn found(index: &str, head: &str) {
    let mut all = FOUND.lock().unwrap();
    all.extend([(index.to_owned(), true), (head.to_owned(), false)]);
}

pub(crate) fn is_index(name: &str) -> bool {
    FOUND.lock().unwrap().get(name) == Some(&true)
}

/// Whether `name` is an entry's or a record's item.
pub(crate) fn is_item(name: &str) -> bool {
    let of_the_pool = name.len() == 32 && name.bytes().all(|b| b.is_ascii_hexdigit());
    of_the_pool && !FOUND.lock().unwrap().contains_key(name)
}

/// The fixture words `pq_kat`.
fn fixture() -> &'static Wallet {
    static W: std::sync::OnceLock<Wallet> = std::sync::OnceLock::new();
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    W.get_or_init(|| {
        let keys = crate::confidential::pool::rows_tests::load("ua/keys.json");
        let all = keys["mnemonics"].as_array().unwrap();
        let m = all.iter().find(|m| m["id"] == "pq_kat").unwrap();
        Wallet::from_mnemonic(m["words"].as_str().unwrap(), "").unwrap()
    })
}

/// The next revision of `at`'s index with `f` done to it, its head and its ranges, as stored: what another writer would publish.
pub(super) async fn edited(at: &Shelf<'_>, f: impl FnOnce(&mut Index)) -> Vec<(String, Vec<u8>)> {
    let mut o = index(at).await.unwrap();
    f(&mut o.ix);
    let n = next(at, &mut o).unwrap();
    [(at.index.clone(), n.index), (at.head.clone(), n.head)]
        .into_iter()
        .chain(n.fresh)
        .map(|(name, i)| (name, serde_json::to_vec(&i).unwrap()))
        .collect()
}

/// What `at`'s index as stored holds in clear, for a hook that outlives `at`.
pub(crate) fn reader(at: &Shelf<'_>) -> impl Fn(&[u8]) -> Vec<u8> + Send + Sync + 'static {
    let (key, of_ua) = (at.key.clone(), at.of_ua);
    move |stored| {
        let i: Item = serde_json::from_slice(stored).unwrap();
        key.open_index(of_ua, &i.v).unwrap().to_vec()
    }
}

pub(crate) async fn shelf<'a>(sdk: &'a Sdk, id: &str, scope: &Scope) -> Shelf<'a> {
    if let Ok(set) = open_set(sdk, id) {
        return Shelf::of(sdk, id, &set, scope).unwrap();
    }
    if let Ok(e) = sdk.entry(id).await {
        let of = u32::from_str_radix(&e.fingerprint, 16).unwrap();
        assert_eq!(fixture().fingerprint().unwrap(), of.to_be_bytes());
    }
    Shelf::with(sdk, None, fixture(), scope).unwrap()
}

pub(crate) async fn put(
    sdk: &Sdk,
    id: &str,
    scope: &Scope,
    name: &Name,
    sealed: &str,
) -> Result<(), SdkError> {
    super::put(&shelf(sdk, id, scope).await, name, sealed).await
}

pub(crate) async fn get(
    sdk: &Sdk,
    id: &str,
    scope: &Scope,
    name: &Name,
) -> Result<Option<String>, SdkError> {
    super::get(&shelf(sdk, id, scope).await, name).await
}

pub(crate) async fn remove(
    sdk: &Sdk,
    id: &str,
    scope: &Scope,
    name: &Name,
) -> Result<(), SdkError> {
    super::remove(&shelf(sdk, id, scope).await, name).await
}

pub(crate) async fn names(sdk: &Sdk, id: &str, scope: &Scope) -> Result<Vec<Name>, SdkError> {
    super::names(&shelf(sdk, id, scope).await).await
}

pub(crate) async fn select(
    sdk: &Sdk,
    id: &str,
    scope: &Scope,
    positions: &[u64],
    roots: &[u64],
    after: Option<At>,
) -> Result<Selection, SdkError> {
    let at = shelf(sdk, id, scope).await;
    super::select(&stored(&at).await?, positions, roots, after).await
}

pub(crate) async fn kept_pages(
    sdk: &Sdk,
    id: &str,
    scope: &Scope,
    names: &[Name],
    counts: [u64; 3],
) -> Result<Option<Kept>, SdkError> {
    let at = shelf(sdk, id, scope).await;
    super::kept_pages(&stored(&at).await?, names, counts).await
}

pub(crate) async fn checkpoint(
    sdk: &Sdk,
    id: &str,
    scope: &Scope,
    tier: &str,
) -> Result<(Option<Checkpoint>, u64), SdkError> {
    let at = shelf(sdk, id, scope).await;
    let of = stored(&at).await?;
    let c = of
        .checkpoint(tier)
        .map(|t| serde_json::from_str(t).unwrap());
    Ok((c, of.base))
}

/// [`Commit`] with its checkpoint in clear.
pub(crate) struct Clear<'a> {
    pub tier: &'a str,
    pub base: u64,
    pub staged: &'a [(Name, String)],
    pub removed: &'a [Name],
    pub next: Checkpoint,
}

pub(crate) async fn commit(
    sdk: &Sdk,
    id: &str,
    scope: &Scope,
    c: Clear<'_>,
) -> Result<(), SdkError> {
    let next = serde_json::to_string(&c.next).unwrap();
    let c = Commit {
        tier: c.tier,
        base: c.base,
        staged: c.staged,
        removed: c.removed,
        next: &next,
    };
    super::commit(&shelf(sdk, id, scope).await, c).await
}

/// `f` on the items a hidden set's session holds, by name.
pub(crate) fn session<T>(
    sdk: &Sdk,
    id: &str,
    f: impl FnOnce(&mut BTreeMap<String, String>) -> T,
) -> T {
    f(sdk
        .pool_session
        .lock()
        .unwrap()
        .entry(id.to_owned())
        .or_default())
}

impl Kept {
    /// `leaves` and `spends` after these, and what [`Kept::staged`] then keeps and replaces.
    pub(crate) fn extend(
        &mut self,
        leaves: &[W],
        spends: &[[W; 3]],
        deposits: &[[W; 4]],
        names: &[Name],
    ) -> (Vec<(Name, String)>, Vec<Name>) {
        let before = self.counts();
        self.leaves.extend_from_slice(leaves);
        self.spends.extend_from_slice(spends);
        self.deposits.extend_from_slice(deposits);
        self.staged(before, names)
    }
}
