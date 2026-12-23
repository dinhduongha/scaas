// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The store's calls by a set's id, for the tests: [`Shelf::of`] of the open set; a seed that is locked (an SDK opened again)
//! or none by its main items, which nothing but a test reads. The checkpoint in clear in place of a handle's seal.
use super::super::pool::open_set;
use super::*;

pub(crate) async fn shelf<'a>(sdk: &'a Sdk, id: &str, scope: &Scope) -> Shelf<'a> {
    if let Ok(set) = open_set(sdk, id) {
        return Shelf::of(sdk, id, &set, scope).unwrap();
    }
    let mark = match sdk.entry(id).await {
        Ok(e) => u32::from_str_radix(&e.fingerprint, 16).unwrap(),
        Err(_) => 0,
    };
    Shelf {
        sdk,
        hidden: None,
        prefix: format!("{PREFIX}.{}.", scope.key(&mark.to_be_bytes())),
    }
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
) -> Result<(Option<Checkpoint>, Option<u64>), SdkError> {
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
    pub base: Option<u64>,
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
        deposits: &[[W; 2]],
        names: &[Name],
    ) -> (Vec<(Name, String)>, Vec<Name>) {
        let before = self.counts();
        self.leaves.extend_from_slice(leaves);
        self.spends.extend_from_slice(spends);
        self.deposits.extend_from_slice(deposits);
        self.staged(before, names)
    }
}
