// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool's key handles on the web and a view key's transfer between two devices (CLI-SDK-0002 `#pool-web-custody`, §23.10 of
//! the L6 plan's spec): what `src/wasm/js.rs` exports as `pool_*`, and how the list's view-key rows cross there.
//!
//! A pool handle is a text `<family>/<use>/<instance>/<n>`, `<instance>` 16 random bytes drawn once per wasm instance: it is
//! looked up whole, so one of another instance, family or use finds nothing, and the generic copy calls, which take a number,
//! find nothing by it either. A view key's bytes are behind it on both sides and leave wasm only sealed:
//! 1. the watching device starts a receive session (a fresh KEM key of `ua-rs`; the public `kemPk` is shown to the exporter);
//! 2. the exporting device approves one export for one `kemPk` with the user's confirmation, and the approval seals once;
//! 3. the session opens one seal, whatever comes of it; the bytes are behind a handle the import alone takes.
//!
//! What a handle holds carries its pool's [`Family`], Zether != PQZ: the seal's purpose, the bound on its ciphertext and the import
//! that takes the bytes are that family's, never the caller's word.
//!
//! No call opens under another purpose, gives an opened byte back or takes a second try (ARCH-POS-0013). UNAUDITED.
use crate::SdkError;
use scaas_ua::wallet::{seal, KemKeyPair, Sealed, SecretBytes};
use std::any::Any;
use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::Arc;

/// The pool a handle is of.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Family {
    #[cfg(feature = "zether-anon")]
    Zether,
    #[cfg(feature = "pqz")]
    Pqz,
}

impl Family {
    /// The family an app names; `Argument`: none of this build.
    fn of(name: &str) -> Result<Family, SdkError> {
        match name {
            #[cfg(feature = "zether-anon")]
            "zether" => Ok(Family::Zether),
            #[cfg(feature = "pqz")]
            "pqz" => Ok(Family::Pqz),
            _ => Err(SdkError::Argument),
        }
    }

    fn name(self) -> &'static str {
        match self {
            #[cfg(feature = "zether-anon")]
            Family::Zether => "zether",
            #[cfg(feature = "pqz")]
            Family::Pqz => "pqz",
        }
    }

    /// The seal's purpose; its associated data is empty (CLI-SDK-0002).
    fn purpose(self) -> &'static str {
        match self {
            #[cfg(feature = "zether-anon")]
            Family::Zether => "scaas/zether/view-key/v1",
            #[cfg(feature = "pqz")]
            Family::Pqz => "scaas/pqz/view-key/v1",
        }
    }

    /// The most bytes a sealed view key of the family has: its longest export and the tag.
    fn ciphertext_max(self) -> usize {
        let longest = match self {
            #[cfg(feature = "zether-anon")]
            Family::Zether => scaas_ua::wallet::POOL_VIEW_KEY_MAX,
            #[cfg(feature = "pqz")]
            Family::Pqz => scaas_ua::facade::pqz_pool::POOL_VIEW_KEY_MAX,
        };
        longest + 16
    }
}

/// The ML-KEM-1024 ciphertext's bytes.
const MLKEM_CT: usize = 1_568;

/// What a pool handle holds.
enum Held {
    /// a confirmed export: sealed under an approval, or imported on this device
    Export(Arc<SecretBytes>),
    /// what a session opened: imported, nothing else
    Received(Arc<SecretBytes>),
    /// a receive session's KEM key, wiped with it
    Session(KemKeyPair),
    /// the user's word that this export goes to this recipient
    Approval { export: String, kem_pk: Vec<u8> },
    /// an imported view key, an `Arc` of its family's own type
    View(Box<dyn Any>),
}

impl Held {
    fn name(&self) -> &'static str {
        match self {
            Held::Export(_) => "export",
            Held::Received(_) => "received",
            Held::Session(_) => "session",
            Held::Approval { .. } => "approval",
            Held::View(_) => "view",
        }
    }
}

#[derive(Default)]
struct Table {
    instance: String,
    last: u64,
    held: HashMap<String, (Family, Held)>,
}

thread_local! {
    static TABLE: RefCell<Table> = RefCell::default();
}

fn put(family: Family, v: Held) -> Result<String, SdkError> {
    TABLE.with(|t| {
        let mut t = t.borrow_mut();
        if t.instance.is_empty() {
            let mut b = [0u8; 16];
            getrandom::getrandom(&mut b).map_err(|_| SdkError::Internal)?;
            t.instance = crate::text::hex(&b);
        }
        t.last += 1;
        let (family_name, use_name) = (family.name(), v.name());
        let id = format!("{family_name}/{use_name}/{}/{}", t.instance, t.last);
        t.held.insert(id.clone(), (family, v));
        Ok(id)
    })
}

/// Takes `id` out where `is` says it is of the use asked; another handle stays.
fn take(id: &str, is: impl Fn(&Held) -> bool) -> Result<(Family, Held), SdkError> {
    TABLE.with(|t| {
        let mut t = t.borrow_mut();
        if !t.held.get(id).is_some_and(|(_, h)| is(h)) {
            return Err(SdkError::Argument);
        }
        t.held.remove(id).ok_or(SdkError::Argument)
    })
}

/// Ends a receive session without an attempt; whether it was live.
pub(crate) fn end(session: &str) -> bool {
    take(session, |h| matches!(h, Held::Session(_))).is_ok()
}

/// Drops what `id` holds; whether it was held.
pub(crate) fn release(id: &str) -> bool {
    TABLE.with(|t| t.borrow_mut().held.remove(id).is_some())
}

pub(crate) fn put_export(family: Family, bytes: Arc<SecretBytes>) -> Result<String, SdkError> {
    put(family, Held::Export(bytes))
}

pub(crate) fn put_view<T: 'static>(family: Family, v: Arc<T>) -> Result<String, SdkError> {
    put(family, Held::View(Box::new(v)))
}

/// The bytes the import of `family` takes: an export of this instance, or what a session of it opened. `Argument`: another
/// family's.
pub(crate) fn key_bytes(family: Family, id: &str) -> Result<Arc<SecretBytes>, SdkError> {
    TABLE.with(|t| match t.borrow().held.get(id) {
        Some((f, Held::Export(b) | Held::Received(b))) if *f == family => Ok(b.clone()),
        _ => Err(SdkError::Argument),
    })
}

/// The imported view key `id` as its family's own type `T`; `Argument`: another family's.
pub(crate) fn view<T: 'static>(id: &str) -> Result<Arc<T>, SdkError> {
    TABLE
        .with(|t| match t.borrow().held.get(id) {
            Some((_, Held::View(v))) => v.downcast_ref::<Arc<T>>().cloned(),
            _ => None,
        })
        .ok_or(SdkError::Argument)
}

/// The export `id` and its family.
fn export(id: &str) -> Result<(Family, Arc<SecretBytes>), SdkError> {
    TABLE.with(|t| match t.borrow().held.get(id) {
        Some((f, Held::Export(b))) => Ok((*f, b.clone())),
        _ => Err(SdkError::Argument),
    })
}

/// The most bytes of ciphertext the live receive session `session` opens: its family's bound; 0 for one that is not live.
pub(crate) fn ciphertext_max(session: &str) -> usize {
    TABLE.with(|t| match t.borrow().held.get(session) {
        Some((f, Held::Session(_))) => f.ciphertext_max(),
        _ => 0,
    })
}

/// Starts a receive session for the pool `family`: its handle and the `kemPk` the exporting device takes from this screen.
pub(crate) fn receive(family: &str) -> Result<(String, Vec<u8>), SdkError> {
    let family = Family::of(family)?;
    let k = KemKeyPair::generate_ephemeral()?;
    let kem_pk = k.kem_pk();
    Ok((put(family, Held::Session(k))?, kem_pk))
}

/// The user confirmed the disclosure of the export `id` to the recipient shown, `kem_pk`: an approval of this pair, for one seal.
/// Declined (`confirmed` false): `Argument`, nothing made.
pub(crate) fn approve(id: &str, kem_pk: &[u8], confirmed: bool) -> Result<String, SdkError> {
    let (family, _) = export(id)?;
    if !confirmed {
        return Err(SdkError::Argument);
    }
    let approval = Held::Approval {
        export: id.to_owned(),
        kem_pk: kem_pk.to_vec(),
    };
    put(family, approval)
}

/// The export `id` sealed to its approved recipient. The approval is spent whatever comes of it; `Argument`: another export or
/// recipient than it names, or one spent already.
pub(crate) fn seal_export(approval: &str, id: &str, kem_pk: &[u8]) -> Result<Sealed, SdkError> {
    let (_, a) = take(approval, |h| matches!(h, Held::Approval { .. }))?;
    if !matches!(a, Held::Approval { export: e, kem_pk: k } if e == id && k == kem_pk) {
        return Err(SdkError::Argument);
    }
    let (family, bytes) = export(id)?;
    Ok(bytes.with(|b| seal(kem_pk, family.purpose(), &[], b))?)
}

/// Opens one seal on `session`, which is spent and its key wiped before anything is looked at: the handle of the bytes.
/// `Argument`: a spent session, a field of another length, a ciphertext over the family's bound; else the seal's own codes.
pub(crate) fn open(
    session: &str,
    version: u8,
    scheme: u8,
    mlkem_ct: &[u8],
    x25519_eph: &[u8],
    ciphertext: &[u8],
) -> Result<String, SdkError> {
    let (family, Held::Session(key)) = take(session, |h| matches!(h, Held::Session(_)))? else {
        return Err(SdkError::Argument);
    };
    if mlkem_ct.len() != MLKEM_CT || ciphertext.len() > family.ciphertext_max() {
        return Err(SdkError::Argument);
    }
    let sealed = Sealed {
        version,
        scheme,
        mlkem_ct: mlkem_ct.to_vec(),
        x25519_eph: x25519_eph.try_into().map_err(|_| SdkError::Argument)?,
        ciphertext: ciphertext.to_vec(),
    };
    let bytes = SecretBytes::from_zeroizing(key.open(family.purpose(), &[], &sealed)?)?;
    put(family, Held::Received(Arc::new(bytes)))
}
