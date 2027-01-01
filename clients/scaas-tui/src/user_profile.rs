// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The event loop's side of the user profile (CLI-UPR-0002, CLI-UPR-0016, CLI-UPR-0029): the SDK's calls that list, open
//! and protect one, each on its own task with its answer sent to the loop, and what an open one sets of the App (its
//! settings and `tui.toml`: see [`apply`]). No user-profile code of its own: every rule is the SDK's. UNAUDITED.

use crate::app::{App, Cmd};
use crate::config::Added;
use crate::input::secret::Sec;
use crate::vm::user_profile::{Open, Picker, Preview, Row};
use scaas_sdk::user_profile::{
    ConfirmExportProfile, ConfirmMigratedSeeds, EndpointList, ExportTarget, ImportChoices,
    ImportSource, KdfParams, ProfileSdkConfig, ProfileSettings, ProfileUnlock, UserProfile,
    UserProfiles,
};
use scaas_sdk::{ChainProfile, EndpointConfig, Event, Limits, Sdk, SdkError};
use std::sync::Arc;

type R<T> = Result<T, &'static str>;

/// What every open user profile's `Sdk` gets.
#[derive(Clone)]
pub struct Parts {
    pub chain_profiles: Vec<ChainProfile>,
    pub limits: Limits,
    pub handle: tokio::runtime::Handle,
}

/// Which one, and what opens it. Neither has a `Debug`.
pub enum Which {
    Visible {
        id: String,
        passphrase: Option<Sec>,
    },
    Hidden {
        name: Sec,
        passphrase: Sec,
    },
    /// a new hidden one, open once made (plan S9a)
    NewHidden {
        name: Sec,
        passphrase: Sec,
    },
}

/// An open user profile: `sdk` is `None` where its `Sdk` opens only once it is protected.
pub struct Opened {
    pub user_profile: Arc<UserProfile>,
    pub sdk: Option<Arc<Sdk>>,
    pub open: Open,
    pub settings: ProfileSettings,
    /// settings stored in the clear were not sealed with the passphrase
    pub dropped: bool,
}

/// Said once after [`Opened::dropped`].
pub const DROPPED: &str =
    "This user profile's older settings were stored without a passphrase: they are not kept.";

/// A user profile's event in words (CLI-UPR-0022); `None`: another event.
pub fn event_code(e: &Event) -> Option<&'static str> {
    Some(match e {
        Event::ProfileIndexMismatch => {
            "The list of user profiles differed from a user profile's own file."
        }
        Event::ProfileRollback => "The user profile's files are older than it last saw.",
        Event::ProfileDamaged => "The user profile's files are damaged or missing.",
        Event::ProfileKeychainStale => {
            "An old key of this user profile stays in the keychain until its next open."
        }
        _ => return None,
    })
}

/// What a task sends the loop.
pub enum Ctl {
    Listed(R<Vec<Row>>),
    Opened(R<Opened>),
    Protected(R<Opened>),
    Previewed(R<Preview>),
    Made(R<Vec<Row>>),
    Exported(R<()>),
}

fn c(e: SdkError) -> &'static str {
    e.code()
}

pub async fn list(all: Arc<UserProfiles>) -> Ctl {
    Ctl::Listed(all.list().await.map(Picker::rows_of).map_err(c))
}

/// Opens one, then its `Sdk`; whatever fails after the open locks it again.
pub async fn open(all: Arc<UserProfiles>, parts: Parts, which: Which) -> R<Opened> {
    let (user_profile, shown) = match which {
        Which::Visible { id, passphrase } => {
            let mut info = all.list().await.map_err(c)?.into_iter();
            let info = info.find(|i| i.id == id).ok_or("ProfileUnknown")?;
            let unlock = passphrase.map(|p| ProfileUnlock::Passphrase(p.0));
            (all.open(id, unlock).await.map_err(c)?, Open::new(&info))
        }
        Which::Hidden { name, passphrase } => {
            let p = all.open_hidden(name.0, passphrase.0).await.map_err(c)?;
            (p, Open::hidden())
        }
        Which::NewHidden { name, passphrase } => {
            let p = all.create_hidden(name.0, passphrase.0, kdf()).await;
            (p.map_err(c)?, Open::hidden())
        }
    };
    ready(user_profile, parts, shown).await
}

pub const FILE_EXISTS: &str = "a file of that name exists already; nothing was written";
pub const NO_FILE: &str = "there is no file at that path";
pub const WRONG_PASSPHRASE: &str = "that is not the passphrase of this user profile";
pub const WRONG_NAME: &str = "that is not the name of this user profile";

/// Plan S9a's calls, `open` the open user profile; `None`: another command, or an export with none open.
pub async fn made(all: Arc<UserProfiles>, open: Option<Arc<UserProfile>>, c_: Cmd) -> Option<Ctl> {
    let listed = || async { all.list().await.map(Picker::rows_of).map_err(c) };
    Some(match c_ {
        Cmd::ProfileCreate { name } => Ctl::Made(match all.create(name).await {
            Ok(_) => listed().await,
            Err(e) => Err(c(e)),
        }),
        Cmd::ProfilePreview { file, passphrase } => {
            let r = all.import_preview(ImportSource::Path(file), passphrase.0);
            Ctl::Previewed(r.await.map(Preview::new).map_err(|e| match c(e) {
                "Argument" => NO_FILE,
                code => code,
            }))
        }
        Cmd::ProfileImport {
            file,
            confirm,
            passphrase,
            name,
        } => {
            let name = name.map(|n| n.0.with(|b| std::str::from_utf8(b).map(str::to_string)));
            let Ok(name) = name.transpose() else {
                return Some(Ctl::Made(Err("ProfileNameInvalid")));
            };
            let choices = ImportChoices {
                confirm,
                kdf: kdf(),
            };
            let r = all.import(file.review, choices, passphrase.0, name);
            Ctl::Made(match r.await {
                Ok(_) => listed().await,
                Err(e) => Err(c(e)),
            })
        }
        Cmd::ProfileExport {
            name,
            passphrase,
            file_passphrase,
            file,
        } => {
            let name = ConfirmExportProfile { name: name.0 };
            let p = open?;
            // never written over by the SDK (`O_EXCL`): looked at only to name that refusal
            let there = std::path::Path::new(&file).symlink_metadata().is_ok();
            let to = ExportTarget::Path(file);
            let r = p.export(name, passphrase.0, file_passphrase.0, kdf(), to);
            Ctl::Exported(r.await.map_err(|e| match c(e) {
                "Argument" if there => FILE_EXISTS,
                "ProfileOpen" => WRONG_PASSPHRASE,
                "ConfirmationMissing" => WRONG_NAME,
                code => code,
            }))
        }
        _ => return None,
    })
}

/// Protects it under `passphrase` (`seeds`: the migrated count the user was shown), then its `Sdk`. A migrated one keeps the
/// settings moved with it, as the CLI's `--migrated`; any other's stored in the clear are dropped (the SDK's default).
pub async fn protect(
    user_profile: Arc<UserProfile>,
    parts: Parts,
    mut shown: Open,
    passphrase: Sec,
    seeds: Option<u32>,
) -> R<Opened> {
    let mut stored = user_profile.settings().await.map_err(c)?;
    let keep = match seeds {
        Some(_) => Some(stored.json().map_err(|e| c(e.into()))?.to_vec()),
        None => None,
    };
    stored.rev = 0;
    let dropped = keep.is_none() && stored != ProfileSettings::default();
    let migrated = seeds.map(|seeds| ConfirmMigratedSeeds { seeds });
    user_profile
        .set_passphrase(passphrase.0, kdf(), keep, migrated)
        .await
        .map_err(c)?;
    shown.protected = true;
    // protected from here on: a failure below is this open's, never the passphrase's
    let mut o = ready(user_profile, parts, shown).await?;
    o.dropped = dropped;
    Ok(o)
}

/// The SDK's default Argon2id parameters; the test hooks' build takes the test set (never a release: the SDK refuses it).
fn kdf() -> Option<KdfParams> {
    cfg!(feature = "test-hooks").then_some(KdfParams { m_kib: 8192, t: 1 })
}

async fn ready(user_profile: Arc<UserProfile>, parts: Parts, mut open: Open) -> R<Opened> {
    let r = async {
        let settings = user_profile.settings().await?;
        open.migrated = user_profile.migrated_seeds().await?.map(|m| {
            let labels = m.labels.iter().map(|l| crate::ui::text::inert_label(l));
            (m.seeds, labels.collect())
        });
        let sdk = match user_profile.sdk(parts.config()).await {
            Ok(s) => Some(s),
            Err(SdkError::ProfilePassphraseRequired) if !open.protected => None,
            Err(e) => return Err(e),
        };
        open.sealed_first = !open.protected && (sdk.is_none() || open.migrated.is_some());
        Ok((settings, sdk, open))
    }
    .await;
    match r {
        Ok((settings, sdk, open)) => Ok(Opened {
            user_profile,
            sdk,
            open,
            settings,
            dropped: false,
        }),
        Err(e) => {
            user_profile.lock().await;
            Err(c(e))
        }
    }
}

impl Parts {
    fn config(self) -> ProfileSdkConfig {
        ProfileSdkConfig {
            chain_profiles: self.chain_profiles,
            rp_id: None,
            runtime: scaas_sdk::RuntimeChoice::Adopt(self.handle),
            clock: None,
            gas_tables: vec![],
            limits: Some(self.limits),
        }
    }
}

/// What the open user profile's settings set of the App (CLI-UPR-0026). `tui.toml` is a plain file, so beside a protected one it
/// only strengthens: the sealed settings alone turn the clipboard on, and the idle lock is the shorter of the sealed one (none:
/// the default) and the one `tui.toml` names. Beside an unprotected one, whose settings are a plain file too, `tui.toml` holds.
/// A session starts on the user profile's chain profile. The caps in force are the open `Sdk`'s own; its endpoints are drawn as
/// the SDK placed them.
pub fn apply(
    app: &mut App,
    o: &Opened,
    sdk: &Sdk,
    chain_profiles: &[ChainProfile],
    added: &[Added],
) {
    let s = &o.settings;
    app.limits = sdk.limits().clone();
    app.settings.caps = app.limits.clone();
    if o.open.protected {
        let sealed = s.idle_lock_s.filter(|n| *n > 0);
        let mut secs = sealed.unwrap_or(crate::idle::Idle::default().secs);
        if app.settings.idle_named {
            secs = secs.min(app.settings.idle_secs);
        }
        app.idle = crate::idle::Idle::new(secs);
        app.settings.idle_secs = secs;
        app.settings.clipboard = s.clipboard;
    }
    let start = s.default_chain.clone();
    if let Some(k) = start.filter(|k| app.accounts.chains.iter().any(|c| &c.key == k)) {
        app.settings.default_chain_profile = Some(crate::ui::text::inert_name(&k));
        app.accounts.chain = Some(k);
    }
    if s.chains
        .values()
        .all(|c| c.endpoints.is_empty() && !c.strict_majority)
    {
        return;
    }
    let (mut shown, mut added) = (chain_profiles.to_vec(), added.to_vec());
    for (key, set) in &s.chains {
        let Some(p) = shown.iter_mut().find(|p| &p.key == key) else {
            continue;
        };
        if set.strict_majority {
            p.rpc_policy = scaas_rpc::Policy::StrictMajority;
        }
        for (which, list, places) in [
            (EndpointList::Rpc, &mut p.rpc, crate::config::List::Rpc),
            (
                EndpointList::Gateways,
                &mut p.gateways,
                crate::config::List::Gateways,
            ),
        ] {
            let of = |first: bool| -> Vec<EndpointConfig> {
                set.endpoints
                    .iter()
                    .filter(|e| e.list == which && e.first == first)
                    .map(|e| EndpointConfig {
                        url: e.url.clone(),
                        class: scaas_rpc::Class::Named,
                        label: Some(e.label.clone()),
                        auth: None,
                    })
                    .collect()
            };
            let front = of(true);
            for a in added
                .iter_mut()
                .filter(|a| &a.chain_profile == key && a.list == places)
            {
                a.index += front.len();
            }
            list.splice(0..0, front);
            list.extend(of(false));
        }
    }
    app.endpoints = crate::vm::endpoints::Endpoints::of(&shown, &added);
    app.gateways = crate::vm::endpoints::gateway_labels(&shown);
}

/// The chat core over a protected user profile's sealed part `pqchat`, and the Matrix client over its Matrix store, closed first
/// at the user profile's lock (CLI-UPR-0029). `None`: unprotected (the part is sealed only), or locked meanwhile. The store is
/// asked through a weak handle: the client never keeps a locked user profile alive.
#[cfg(feature = "pqchat")]
pub fn chat_of(
    user_profile: &Arc<UserProfile>,
    sdk: &Arc<Sdk>,
    conf: pqchat_core::PqChatConfig,
) -> Option<(Arc<crate::topics::Topics>, Arc<crate::matrix::Matrix>)> {
    let part = user_profile.pqchat_part().ok()?;
    let store = Arc::new(pqchat_core::profile_store::ProfileStore::new(part));
    let topics = Arc::new(crate::topics::Topics::new(sdk, store, conf).ok()?);
    let weak = Arc::downgrade(user_profile);
    let matrix = Arc::new(crate::matrix::Matrix::new(move || {
        weak.upgrade()
            .ok_or(SdkError::ProfileLocked)?
            .matrix_store()
    }));
    let (m, t) = (matrix.clone(), topics.clone());
    user_profile
        .on_lock(async move { m.close(Some(t.pq.as_ref())).await })
        .ok()?;
    Some((topics, matrix))
}
