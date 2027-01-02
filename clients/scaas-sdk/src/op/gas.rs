// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The gas of an operation's quote (owner 2026-11-18, ruling 1; owner 2026-11-19, ruling B and the gas-table rulings, part 3b;
//! spec §13.3). A quote never makes or sends a signature, so its gas comes from tables. Each table splits in two (format v2):
//! base rows keyed by the entry, the domain kind and whether the lane is used for the first time, measured with the reference
//! signer (a native EVM key); verify rows keyed by the signer's kind, what it adds over the reference. The figure is base +
//! verify. The SDK carries no gas figure in code. Base and verify are looked up independently, each in the order: the
//! chain's measured rows ([`crate::ChainProfile::gas`]) → the module tables the chain profile opts in to, in its order → the SCaaS
//! reference table (`gas/reference/`, data beside the SDK) if the chain profile opts in. Without both, the figure the app passes
//! on the call (one total, at most `Limits::max_gas`) → none. The quote names both sources ([`GasSources`]). Without a figure
//! a self-relay is `GasUnquoted`; a relayed (gateway) quote reports the gas as unquoted and is not refused for it. EVM only
//! today; every family follows the same principle with its own row shape (spec §13.3).
pub(crate) use super::row::{Check, GasFrom, Sum};
use crate::config::PAID_LEGS;
use crate::{GasPerItem, GasRows, GasTable, GasVerify, SdkError};

/// A native EVM key's signer kind in the table: the reference signer.
pub const NATIVE_EVM: u16 = 0;

/// The name a chain profile opts in to for the SCaaS reference table.
pub const REFERENCE: &str = "reference";

/// The SCaaS reference table's files, generated from the forge measurement; data, not code. ARCH-POS-0041: `table.json`
/// (the header), then one file per measured contract with its `base` and `verify` rows, in file-name order.
const REFERENCE_FILES: [(&str, &str); 11] = [
    ("table.json", include_str!("../../gas/reference/table.json")),
    (
        "GovernanceRouter.json",
        include_str!("../../gas/reference/GovernanceRouter.json"),
    ),
    (
        "MandateWallet.json",
        include_str!("../../gas/reference/MandateWallet.json"),
    ),
    (
        "PqChat.json",
        include_str!("../../gas/reference/PqChat.json"),
    ),
    (
        "PqzToken.json",
        include_str!("../../gas/reference/PqzToken.json"),
    ),
    (
        "SCaaSDex.json",
        include_str!("../../gas/reference/SCaaSDex.json"),
    ),
    (
        "SmartKeyAccount.json",
        include_str!("../../gas/reference/SmartKeyAccount.json"),
    ),
    ("Token.json", include_str!("../../gas/reference/Token.json")),
    (
        "Transaction.json",
        include_str!("../../gas/reference/Transaction.json"),
    ),
    (
        "UARegistry.json",
        include_str!("../../gas/reference/UARegistry.json"),
    ),
    (
        "ZetherToken.json",
        include_str!("../../gas/reference/ZetherToken.json"),
    ),
];

/// The SCaaS reference table as one document: the header, then each file's rows in [`REFERENCE_FILES`]' order. A file
/// that is not a JSON object of `base` and `verify` row lists only leaves it empty, which [`crate::GasTable::parse`]
/// refuses (`reference_merge_refuses_a_malformed_file`; `reference_files_are_the_directory` and every reference test
/// parse it).
pub(crate) fn reference_file() -> &'static str {
    static TABLE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    TABLE.get_or_init(|| reference_merged(&REFERENCE_FILES).unwrap_or_default())
}

fn reference_merged(all: &[(&str, &str)]) -> Option<String> {
    let ((_, header), files) = all.split_first()?;
    let mut t: serde_json::Map<String, serde_json::Value> = serde_json::from_str(header).ok()?;
    let (mut base, mut verify) = (Vec::new(), Vec::new());
    for (_, text) in files {
        let c: serde_json::Map<String, serde_json::Value> = serde_json::from_str(text).ok()?;
        for (k, v) in c {
            match (k.as_str(), v) {
                ("base", serde_json::Value::Array(r)) => base.extend(r),
                ("verify", serde_json::Value::Array(r)) => verify.extend(r),
                _ => return None, // a row list of another type or another key: refused (review X-9)
            }
        }
    }
    t.insert("base".into(), base.into());
    t.insert("verify".into(), verify.into());
    serde_json::to_string(&t).ok()
}

/// The sources of a quote's figure: its base row's and its verify row's (owner 2026-11-19, part 3b). An app's figure, one
/// total, is `App` for both; a native send's estimate `Estimate` for both.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct GasSources {
    pub base: GasFrom,
    pub verify: GasFrom,
}

impl GasSources {
    pub(crate) fn both(f: GasFrom) -> Self {
        GasSources {
            base: f.clone(),
            verify: f,
        }
    }
}

/// The base row of the transaction's own gas (T26 B2-1, controller call (140); owner 2026-11-19, no gas figure in code): entry
/// `transaction`, kind `evm`, not fresh, `gas` its intrinsic cost and `per_byte` (input `calldata`) the price of a calldata
/// byte; looked up as every part ([`tx_gas`]), so a chain's own rows carry its own figures. Without it no figure.
pub(crate) const TX_ENTRY: &str = "transaction";
pub(crate) const TX_KIND: &str = "evm";
pub(crate) const TX_INPUT: &str = "calldata";

/// The transaction's own gas of a table: its intrinsic cost, a calldata byte's price on the floor and on the standard side, and its
/// source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TxGas {
    pub intrinsic: u64,
    pub per_byte: u64,
    /// the [`TX_STANDARD`] row's of the same table; without that row `per_byte`
    pub standard_byte: u64,
    pub from: GasFrom,
}

impl TxGas {
    /// What the chain counts as the regular gas of a transaction of `n` calldata bytes whose execution's regular gas is `execution`
    /// (EIP-7976; CLI-SDK-0009's Change of 2026-12-27): the larger of its floor and its standard side, no margin on it. Every figure
    /// the SDK holds to the regular cap is made here.
    pub(crate) fn regular(&self, n: u64, execution: u64) -> u64 {
        let side = |byte: u64| self.intrinsic.saturating_add(n.saturating_mul(byte));
        let standard = side(self.standard_byte).saturating_add(execution);
        side(self.per_byte).max(standard)
    }
}

/// The transaction row ([`TX_ENTRY`]) in the lookup order of every part; `None`: no table carries it (unquoted).
pub(crate) fn tx_gas(chain: &GasRows, opt_in: &[String], tables: &[GasTable]) -> Option<TxGas> {
    part(chain, opt_in, tables, |r| {
        let b = r
            .base
            .iter()
            .find(|b| b.key() == (TX_ENTRY, TX_KIND, false))?;
        let byte = |b: &crate::GasBase| {
            let p = b.per_byte.as_ref().filter(|p| p.input == TX_INPUT);
            p.map(|p| p.gas)
        };
        let floor = byte(b)?;
        let mut rows = r.base.iter();
        let standard = rows.find(|b| b.key() == (TX_STANDARD, TX_KIND, false));
        Some((b.gas, floor, standard.and_then(byte).unwrap_or(floor)))
    })
    .map(|((intrinsic, per_byte, standard_byte), from)| TxGas {
        intrinsic,
        per_byte,
        standard_byte,
        from,
    })
}

/// The transaction's other figures, beside [`TX_ENTRY`]'s: `per_byte` (input `calldata`) what a calldata byte costs on the standard
/// side, which EIP-7976's floor is compared with, and `per_item` (`slots`) the state gas of a new storage slot (EIP-8037).
pub(crate) const TX_STANDARD: &str = "transaction.standard";

/// [`TX_STANDARD`]'s state gas of a new slot; `None`: no table carries it.
#[cfg(feature = "pqz")]
pub(crate) fn tx_slot(chain: &GasRows, opt_in: &[String], tables: &[GasTable]) -> Option<u64> {
    part(chain, opt_in, tables, |r| {
        let named = |b: &&crate::GasBase| b.key() == (TX_STANDARD, TX_KIND, false);
        let b = r.base.iter().find(named)?;
        let slot = b.per_item.as_ref().filter(|p| p.item == "slots")?;
        Some(slot.gas)
    })
    .map(|(x, _)| x)
}

/// The execution gas `(regular, regular + state)` of a pool entry's `variant` and its source. `None`: not measured.
#[cfg(feature = "pqz")]
pub(crate) fn variant_gas(
    chain: &GasRows,
    opt_in: &[String],
    tables: &[GasTable],
    (entry, kind): (&str, &str),
    variant: &str,
) -> Option<((u64, u64), GasFrom)> {
    part(chain, opt_in, tables, |r| {
        r.base
            .iter()
            .filter(|b| b.key() == (entry, kind, true))
            .find(|b| b.variant.as_deref() == Some(variant))
            .map(|b| (b.regular.unwrap_or(b.gas), b.gas))
    })
}

/// The variant of a debit's row measured on an `OFFCHAIN` token, whose proof no precompile checks. The row of no variant is a `PRECOMPILE`
/// token's and never answers for it.
pub(crate) const OFFCHAIN: &str = "path=offchain";

/// The same of a debit sent without its proof, which a `HASH` token alone takes; its call and its record are smaller, so neither row answers
/// for the other.
const OFFCHAIN_HASH: &str = "path=offchain,carry=hash";

/// [`OFFCHAIN`] of a token with the sealed opening, whose debit carries its parties' openings: the row of a token without one never prices it.
const OFFCHAIN_OPENING: &str = "path=offchain,opening=1";

/// [`OFFCHAIN_HASH`] of a token with the sealed opening.
const OFFCHAIN_HASH_OPENING: &str = "path=offchain,carry=hash,opening=1";

/// The variant of a debit on an `OFFCHAIN` token; `proof`: the transaction carries it, as every debit this SDK builds does, on a `HASH`
/// token too; `opening`: the token has the sealed opening.
pub(crate) const fn offchain(proof: bool, opening: bool) -> &'static str {
    match (proof, opening) {
        (true, false) => OFFCHAIN,
        (false, false) => OFFCHAIN_HASH,
        (true, true) => OFFCHAIN_OPENING,
        (false, true) => OFFCHAIN_HASH_OPENING,
    }
}

/// The execution gas `(regular, regular + state)` of the row `(entry, kind)` of `variant` and its source, with its `fee_extra`
/// where the envelope's `fee` is above 0 and its `ua_extra` where the debited holder is a `derived` UA, as [`lookup_in`] adds them
/// (whole, to both). `None`: no such row, or one that counts something, which its caller has no count for.
#[cfg(any(feature = "pqz", feature = "zether"))]
pub(crate) fn plain_gas(
    chain: &GasRows,
    opt_in: &[String],
    tables: &[GasTable],
    (entry, kind, variant): (&str, &str, Option<&str>),
    fee: bool,
    derived: bool,
) -> Option<((u64, u64), GasFrom)> {
    part(chain, opt_in, tables, |r| {
        let counts = |b: &&crate::GasBase| b.per_item.is_some() || b.per_item_also.is_some();
        let b = r
            .base
            .iter()
            .find(|b| b.key() == (entry, kind, true) && b.variant.as_deref() == variant)
            .filter(|b| !counts(b))?;
        let fee = b.fee_extra.filter(|_| fee).unwrap_or(0);
        let more = fee.saturating_add(b.ua_extra.filter(|_| derived).unwrap_or(0));
        let of = |g: u64| g.saturating_add(more);
        Some((of(b.regular.unwrap_or(b.gas)), of(b.gas)))
    })
}

/// The transaction row at Ethereum's figures (21,000; EIP-7976's 64 gas a byte), for the crate's tests: data a test owns.
#[cfg(test)]
pub(crate) fn tx_row() -> crate::GasBase {
    crate::GasBase {
        variant: None,
        per_item_also: None,
        entry: TX_ENTRY.into(),
        kind: TX_KIND.into(),
        fresh: false,
        gas: 21_000,
        per_byte: Some(crate::GasPerByte {
            input: TX_INPUT.into(),
            gas: 64,
            regular: None,
            measured_max: None,
        }),
        save: None,
        fee_extra: None,
        ua_extra: None,
        per_item: None,
        regular: None,
    }
}

/// `rows` with [`tx_row`] added, for the crate's tests.
#[cfg(test)]
pub(crate) fn with_tx(mut rows: GasRows) -> GasRows {
    rows.base.push(tx_row());
    rows
}

/// Of two sources, the one further down the lookup order (chain → module → reference → app → estimate): a figure made of
/// both is named by its least local part, so a part not measured on the chain is never reported as the chain's.
pub(crate) fn coarser(a: GasFrom, b: &GasFrom) -> GasFrom {
    let rank = |f: &GasFrom| match f {
        GasFrom::Chain => 0,
        GasFrom::Module(_) => 1,
        GasFrom::Reference => 2,
        GasFrom::App => 3,
        GasFrom::Estimate => 4,
    };
    if rank(b) > rank(&a) {
        b.clone()
    } else {
        a
    }
}

/// The largest count a per-item part is quoted at (owner 2026-11-19, I1: a bounded count); above it the operation is
/// refused as `GasCountUnknown`.
pub(crate) const COUNT_MAX: u64 = 65_536;

/// The contracts' `ROLL_MAX` of each PQZ set (`PqzSet.ROLL_MAX`, `pqz-core/params/sets/<set>/set.toml` `roll_max`), in the
/// order of `scaas_ua::build::PQZ_SETS`; a test holds them equal to each set's generated `PqzSet.sol` (owner 2026-11-19, K1).
const ROLL_MAX: [u64; 4] = [80, 64, 48, 32];

/// This build's set's `ROLL_MAX`; `None` without a `pqz-set-*` feature.
pub(crate) fn roll_max() -> Option<u64> {
    scaas_ua::build::PQZ_SETS
        .iter()
        .zip(ROLL_MAX)
        .find(|(on, _)| **on)
        .map(|(_, m)| m)
}

/// The stated margin: the figure plus half of it.
pub(crate) fn with_margin(g: u64) -> u64 {
    g.saturating_add(g / 2)
}

/// The figure `g` is [`with_margin`] of.
pub(crate) fn without_margin(g: u64) -> u64 {
    g.saturating_sub(g / 3)
}

/// The kinds whose verify gas depends on the data (owner 2026-11-19): ed25519 (its row the forced
/// worst case), FN-DSA-512 / -1024 (the most of 64 salts plus `margin`).
pub(crate) const DATA_DEPENDENT: [u16; 3] = [0x0102, 0x0132, 0x0135];

/// A registry write's base row `kind` (`ua-<kind>`, `kem-<kind>`, `payment-kem-<kind>`, `payment-kem-one-<kind>`,
/// `payment-kem-two-<kind>`) whose measured part holds a data-dependent verify ([`DATA_DEPENDENT`]: the registration's PoP,
/// a KEM record's signature).
fn data_dependent_row(kind: &str) -> bool {
    kind.rsplit_once("-0x")
        .and_then(|(_, h)| u16::from_str_radix(h, 16).ok())
        .is_some_and(|k| DATA_DEPENDENT.contains(&k))
}

/// The software path of the kinds whose registry writes are measured on their precompile, each with a second row on this path: a
/// P-256 kind and ML-DSA-87. ML-DSA-44's and -65's one row is the cached path's, the dearer.
fn twin_path(kind: u16) -> Option<&'static str> {
    match kind {
        0x0100 | 0x0101 => Some(crate::config::GAS_SOLIDITY_PATH),
        0x0134 => Some(CACHE_PATH),
        _ => None,
    }
}

/// The kind of two paths ([`twin_path`]) whose own check a registry write's base row `kind` holds: what a caller of
/// [`registry_gas`] reads the verifier's path for ([`crate::line::precompiled`]).
pub(crate) fn twin_row(kind: &str) -> Option<u16> {
    let k = u16::from_str_radix(kind.rsplit_once("-0x")?.1, 16).ok()?;
    twin_path(k).map(|_| k)
}

/// The name of the base row `(entry, kind)` on its verifier's path: a row that holds a check of a kind of two paths
/// ([`twin_row`]) is, in software, the chain's own `<kind>-<path>`, else the chain's own of no path, as measured there, else a table's
/// `<kind>-<path>`.
fn kind_on_path(chain: &GasRows, entry: &str, kind: &str, precompiled: &[u16]) -> String {
    let own = |kind: &str| chain.base.iter().any(|b| b.key() == (entry, kind, true));
    let Some(k) = twin_row(kind).filter(|k| !precompiled.contains(k)) else {
        return kind.to_owned();
    };
    let soft = format!("{kind}-{}", twin_path(k).unwrap_or_default());
    match own(&soft) || !own(kind) {
        true => soft,
        false => kind.to_owned(),
    }
}

/// One part's figure and source, in the lookup order: the chain's rows → the module tables opted in (chain profile order) → the
/// reference table if opted in; `find` reads the part's row of a table.
fn part<T>(
    chain: &GasRows,
    opt_in: &[String],
    tables: &[GasTable],
    find: impl Fn(&GasRows) -> Option<T>,
) -> Option<(T, GasFrom)> {
    let table = |name: &str| tables.iter().find(|t| t.name == name);
    if let Some(g) = find(chain) {
        return Some((g, GasFrom::Chain));
    }
    for name in opt_in.iter().filter(|n| *n != REFERENCE) {
        if let Some(g) = table(name).and_then(|t| find(&t.rows)) {
            return Some((g, GasFrom::Module(name.clone())));
        }
    }
    if opt_in.iter().any(|n| n == REFERENCE) {
        if let Some(g) = table(REFERENCE).and_then(|t| find(&t.rows)) {
            return Some((g, GasFrom::Reference));
        }
    }
    None
}

/// The signer kinds the SDK accepts (spec §13.3: each UA kind `ua_key` derives that can sign alone, the native key, and
/// `bls12381-multi` `0x0121`, a group of member keys, plan Task 17): the verify rows the reference table carries, and the
/// kinds an attached signature of unknown kind may be (owner 2026-11-19, ruling 4).
pub(crate) const ACCEPTED_SIGNERS: [u16; 16] = [
    NATIVE_EVM, 0x0101, 0x0102, 0x0103, 0x0104, 0x0105, 0x0106, 0x0107, 0x0108, 0x0121, 0x0130,
    0x0131, 0x0132, 0x0133, 0x0134, 0x0135,
];

/// `bls12381-multi`'s member cap (spec 2026-11-19-bls12381-multi §8.3, the registry's `UAKeyData(0x0121)` above it): the count
/// `members` an attached signature of unknown kind is quoted at.
const BLS_MULTI_MAX: u64 = 64;

/// The entry of a group's registration.
const GROUP: &str = "registerBlsMulti";

/// The entry whose inner call the app prices (owner 2026-11-19, ruling 5).
pub(crate) const EXECUTE: &str = "mtxExecute";

/// What a quote reads of the operation besides its key (owner 2026-11-19, ruling B and rulings 1-4).
pub(crate) struct OpGas<'a> {
    /// the length of a per-byte part's input (ruling B); `None`: the operation has none
    pub len: &'a dyn Fn(&str) -> Option<u64>,
    /// the count a per-item part names (I1: [`item_count`]); `None`: the SDK cannot read it from the operation
    pub count: &'a dyn Fn(&str) -> Option<u64>,
    /// the operation saves its `PayMeta` record (ruling 1)
    pub saves: bool,
    /// the operation's fee is > 0 (ruling 3)
    pub fee: bool,
    /// a second signature the operation carries besides its signer's (ruling 4: `mtxPayWithPayeeFee`): `Some(kind)`, or
    /// `Some(None)` when its kind cannot be determined
    pub attached: Option<Option<u16>>,
    /// the kind of every slot an attached `msig` signature carries, as `slots` gives a signer's; empty: another kind's
    pub attached_slots: &'a [u16],
    /// the signer's own statement checked beside its envelope ([`statement`]): its key's check once more, `Some(true)` with its
    /// signature in the unsigned calldata already
    pub statement: Option<bool>,
    /// a third party the entry debits besides its signer and the attached signature's owner (PR A review, finding 4:
    /// [`holder_derived`]) is, or may be, a derived UA
    pub holder: bool,
    /// the registry the operation's contract binds (spec 2026-11-19-registry-verify-only-kinds §12: the chain profile's
    /// `registry`), whose verify rows a table answers first ([`verify_row`]); `None`: no registry's rows
    pub registry: Option<&'a str>,
    /// the kinds whose verifier names a precompile ([`crate::line::precompiled`], per kind, KP-13): any other ML-DSA signer's verify row
    /// is a `cache` row only (review X-1), any other Falcon or P-256 signer's a `solidity` row ([`verify_row`])
    pub precompiled: &'a [u16],
    /// the kind of every slot that signs where an `msig` signs, an inner `msig`'s own slots beside it ([`msig_part`]); empty: another signer
    pub slots: &'a [u16],
    /// a pool entry's variant (PQP-0118, ZAP-0078: `confidential::pool_gas`, `confidential::pqz_pool::gas`)
    pub variant: Option<&'a str>,
    /// the execution where it is a sum of rows its caller made (`tax::fit::execution`), in place of the key's one base row
    pub sum: Option<&'a Sum>,
    /// what the check of its verdict adds, where the entry carries one
    pub check: Check,
}

impl OpGas<'_> {
    /// An operation without a variable-length input, a saved record, a fee or a second signature.
    #[cfg(test)]
    pub(crate) const PLAIN: OpGas<'static> = OpGas {
        variant: None,
        sum: None,
        check: Check::None,
        statement: None,
        len: &|_| Some(0),
        count: &|_| None,
        saves: false,
        fee: false,
        attached: None,
        attached_slots: &[],
        holder: false,
        registry: None,
        precompiled: &crate::line::BY_PRECOMPILE,
        slots: &[],
    };
}

/// [`crate::line::precompiled`] on `chain_profile` for a quote signed by `signer` (an `msig`: by its `slots` too, and by those of an attached `msig` signature) and carrying the attached signature that
/// `extra` and `message` name ([`attached_kind`]; one of unknown kind may be any accepted kind: every PQ verify kind and the P-256 ones read).
pub(crate) async fn precompiled_for(
    sdk: &crate::Sdk,
    chain_profile: &crate::ChainProfile,
    signer: u16,
    slots: &[u16],
    extra: &serde_json::Value,
    message: &serde_json::Value,
) -> Result<Vec<u16>, SdkError> {
    let mut kinds = [&[signer], slots].concat();
    match attached_kind(extra, message) {
        Some(Some(k)) => kinds.push(k),
        Some(None) => kinds.extend([&crate::line::PQ_VERIFY[..], &crate::line::P256].concat()),
        None => {}
    }
    let (_, _, pool) = super::evm(sdk, &chain_profile.key)?;
    Ok(crate::line::precompiled(&pool, chain_profile.registry.as_deref(), &kinds).await)
}

/// The verify row of signer kind `signer` in `rows` for a quote bound to `registry` (spec 2026-11-19-registry-verify-only-kinds
/// §12, CTR-UA-0065): the rows keyed by that registry, the dearest of them (its paths and depths: the fallback worst, fail
/// closed; controller call, owner auto-run 2026-11-19); else the row of no registry, no path and depth 0 (the holder's own
/// check, every row before the line), the dearest where several match (review S-1). A write row (W1) never answers a quote; a row of a path or a depth without a registry
/// (the reference table's line rows) is carried for the reader, never quoted: the SDK does not know a holder's depth.
/// `precompile`: the signer kind's verifier names a precompile ([`crate::line::precompiled`], per kind, KP-13). An ML-DSA
/// signer whose verifier names none (wave-2 review X-1; ARCH-POS-0018: checked in software, on the registry's cached path)
/// takes its `cache` rows only, the row of no registry a `cache` row of depth 0; the reference table's ML-DSA rows of no path
/// assume the precompile (their `stand_in`) and answer only where it is; `own` (the chain profile's own rows, measured on that
/// chain) answers for a kind of two paths by its row of the path read, else by a row of no path, as measured; its row of the
/// other path never answers, so that a table does (review A-1). A P-256 signer whose verifier runs Solidity likewise takes the `solidity`
/// rows only, or a row keyed by `registry`, measured through it. A Falcon signer (A-6): a row's verifier path is read at depth 0 only, `precompile` or
/// `solidity` (a row without one is a `solidity` row); a deeper row's path is the line's, never read as the verifier's. On
/// Solidity it takes no `precompile` row; on a precompile it takes its `precompile` rows where one answers the quote (keyed
/// by `registry` or of no registry), else its `solidity` rows, today's answer. That fall-back is safe only while the
/// precompile costs no more than the Solidity row (2,356,000 and 4,825,000 with margin); a precompile may cost up to the
/// kind's cap (2,500,000 and 5,250,000), and one priced in that band is under-quoted (a self-relay runs out of gas: gas lost,
/// nothing else). No listed chain is in that band; a chain that is gets its measured `precompile` row (KP-14).
pub(crate) fn verify_row<'r>(
    rows: &'r GasRows,
    signer: u16,
    registry: Option<&str>,
    precompile: bool,
    own: bool,
) -> Option<&'r GasVerify> {
    let p256 = crate::line::P256.contains(&signer);
    let falcon = crate::line::FNDSA.contains(&signer);
    let software = match (scaas_ua::mldsa_cache::parts(signer), p256 || falcon) {
        (0, false) => None,
        (0, true) => Some(crate::config::GAS_SOLIDITY_PATH),
        _ => Some(CACHE_PATH),
    };
    let soft = software.filter(|_| !precompile && !own && !falcon);
    // the path the verifier runs, for the chain's own rows
    let read = software.filter(|_| own).map(|s| match precompile {
        true => PRECOMPILE_PATH,
        false => s,
    });
    let bound = |v: &GasVerify| {
        registry.is_some_and(|b| {
            v.line
                .registry
                .as_deref()
                .is_some_and(|r| r.eq_ignore_ascii_case(b))
        })
    };
    let on_pre =
        |v: &GasVerify| v.line.depth == 0 && v.line.path.as_deref() == Some(PRECOMPILE_PATH);
    let all = rows
        .verify
        .iter()
        .filter(|v| v.signer == signer && !v.line.write);
    let want = falcon
        && precompile
        && all
            .clone()
            .any(|v| on_pre(v) && (v.line.registry.is_none() || bound(v)));
    let exact = all.clone().any(|v| {
        let at = v.line.depth == 0 && v.line.path.as_deref() == read;
        at && (v.line.registry.is_none() || bound(v))
    });
    let of = all.filter(move |v| match (read, v.line.path.as_deref()) {
        // `fallback` is a line's at any depth, read of the bound registry's rows only
        (Some(r), p) => {
            v.line.depth > 0 || p == Some(r) || p == Some("fallback") || p.is_none() && !exact
        }
        (None, p) => {
            (soft.is_none() || p == soft || p256 && bound(v))
                && (!falcon || v.line.depth > 0 || on_pre(v) == want)
        }
    });
    let keyed = of
        .clone()
        .filter(|v| bound(v))
        .max_by_key(|v| v.gas.saturating_add(v.margin));
    // of no registry: the dearest matching row too, never the first in file order (review S-1: a Falcon kind's row of no
    // path and its `solidity` row are two rows; the cheaper first under-quoted)
    keyed.or_else(|| {
        of.clone()
            .filter(|v| {
                v.line.registry.is_none()
                    && v.line.depth == 0
                    && match read {
                        Some(_) => v.line.path.as_deref() != Some("fallback"),
                        None => falcon || v.line.path.as_deref() == soft,
                    }
            })
            .max_by_key(|v| v.gas.saturating_add(v.margin))
    })
}

/// A verify row's path of the registry's cached check (an ML-DSA kind without its precompile).
const CACHE_PATH: &str = "cache";
/// A Falcon verify row's path on a precompile (at depth 0: the verifier's; deeper: the line's).
const PRECOMPILE_PATH: &str = "precompile";

/// A verify part of signer kind `signer`: its row's gas and `margin` (owner 2026-11-19, ruling 2 (b) of the sampled check), the
/// bytes its signature adds to a calldata built with an empty one (`sig_bytes`; owner 2026-11-19, ruling 2; an attached signature's
/// are in that calldata already, A3), and its source.
#[allow(clippy::too_many_arguments)]
fn verify_part(
    chain: &GasRows,
    opt_in: &[String],
    tables: &[GasTable],
    signer: u16,
    registry: Option<&str>,
    precompiled: &[u16],
    items: &dyn Fn(&Option<GasPerItem>) -> Option<u64>,
) -> Option<((u64, u64), GasFrom)> {
    part(chain, opt_in, tables, |r| {
        // the chain profile's own rows were measured on that chain (review X-1)
        let pre = precompiled.contains(&signer);
        let v = verify_row(r, signer, registry, pre, std::ptr::eq(r, chain))?;
        let gas = v.gas.saturating_add(v.margin);
        Some((gas.saturating_add(items(&v.per_item)?), v.sig_bytes))
    })
}

/// The `msig` kind: an `msig` signer's verify row (spec §13.3).
pub(crate) const MSIG: u16 = 0x0120;

/// What a slot's signature takes of an `msig`'s calldata beside its own bytes, and the divisor of their squared sum that bounds
/// what the check holds in memory: forge's pins `verify_0x0120_member_bytes` and `verify_0x0120_memory_divisor`.
const MSIG_MEMBER_BYTES: u64 = 192;
const MSIG_MEMORY_DIVISOR: u64 = 32_768;

/// The `sig_bytes` of the verify row [`verify_part`] reads for `signer`.
fn sig_bytes(
    chain: &GasRows,
    opt_in: &[String],
    tables: &[GasTable],
    signer: u16,
    registry: Option<&str>,
    precompiled: &[u16],
) -> Option<u64> {
    part(chain, opt_in, tables, |r| {
        let pre = precompiled.contains(&signer);
        verify_row(r, signer, registry, pre, std::ptr::eq(r, chain)).map(|v| v.sig_bytes)
    })
    .map(|v| v.0)
}

/// The calldata bytes of the signatures of an `msig`'s `slots`, each at its kind's row's `sig_bytes`; `None`: a kind without a
/// row.
fn msig_bytes(
    chain: &GasRows,
    opt_in: &[String],
    tables: &[GasTable],
    slots: &[u16],
    registry: Option<&str>,
    precompiled: &[u16],
) -> Option<u64> {
    slots.iter().try_fold(0u64, |b, k| {
        let k = slot_signer(*k);
        let own = sig_bytes(chain, opt_in, tables, k, registry, precompiled)?;
        Some(b.saturating_add(MSIG_MEMBER_BYTES).saturating_add(own))
    })
}

/// A verify row's signer of an `msig` slot of kind `kind`: an EOA member the native reference (0), any other its kind.
pub(crate) fn slot_signer(kind: u16) -> u16 {
    match kind {
        1 => NATIVE_EVM,
        k => k,
    }
}

/// The verify part of an `msig` whose `slots` sign, and its source (test/gas/SdkGasVerify.t.sol `test_sdkGas_verifyMsigSum_*`):
/// its row at the count of those slots, never of the structure's; each slot's own row (an inner `msig`: this row again at its
/// own slots, which `slots` names beside it); their signatures' bytes squared over [`MSIG_MEMORY_DIVISOR`] for the memory the
/// check holds them in, and beside the gas, with the row's own, as [`verify_part`]'s. A row that counts nothing is a chain's own whole figure
/// and stands alone. `None`: no row for the `msig` or for a slot's kind (a contract wallet, a group); `uncounted`: the slots
/// are not known, or more than the row was measured at.
fn msig_part(
    chain: &GasRows,
    opt_in: &[String],
    tables: &[GasTable],
    slots: &[u16],
    registry: Option<&str>,
    precompiled: &[u16],
    uncounted: &std::cell::Cell<bool>,
) -> Option<((u64, u64), GasFrom)> {
    let all = u64::try_from(slots.len()).unwrap_or(u64::MAX);
    let whole = std::cell::Cell::new(false);
    let one = |kind: u16, items: &dyn Fn(&Option<GasPerItem>) -> Option<u64>| {
        verify_part(chain, opt_in, tables, kind, registry, precompiled, items)
    };
    let row = |n: u64| {
        one(MSIG, &|p| match p {
            None => {
                whole.set(true);
                Some(0)
            }
            Some(p)
                if all > 0 && p.item == "members" && p.measured_max.is_none_or(|m| all <= m) =>
            {
                Some(p.gas.saturating_mul(n))
            }
            Some(_) => {
                uncounted.set(true);
                None
            }
        })
    };
    // every slot counted here, an inner `msig`'s too: its own row below adds what is not a slot's
    let ((mut gas, own), mut from) = row(all)?;
    if whole.get() {
        return Some(((gas, own), from));
    }
    for k in slots {
        let ((g, _), f) = match *k {
            MSIG => row(0)?,
            k => one(slot_signer(k), &|p| p.is_none().then_some(0))?,
        };
        gas = gas.saturating_add(g);
        from = coarser(from, &f);
    }
    let bytes = msig_bytes(chain, opt_in, tables, slots, registry, precompiled)?;
    let memory = bytes.saturating_mul(bytes) / MSIG_MEMORY_DIVISOR;
    let gas = gas.saturating_add(memory);
    Some(((gas, own.saturating_add(bytes)), from))
}

/// The verify part of signer kind `signer` alone, with the bytes of its signature, and its source ([`verify_part`]); `None`: no
/// row, or one that counts something of the signer.
#[cfg(feature = "pqz")]
pub(crate) fn signature_gas(
    chain: &GasRows,
    opt_in: &[String],
    tables: &[GasTable],
    signer: u16,
    registry: Option<&str>,
    precompiled: &[u16],
) -> Option<((u64, u64), GasFrom)> {
    let uncounted = |p: &Option<GasPerItem>| p.is_none().then_some(0);
    verify_part(
        chain,
        opt_in,
        tables,
        signer,
        registry,
        precompiled,
        &uncounted,
    )
}

/// The verify part of an `msig` whose `slots` sign, as [`signature_gas`]'s of one key ([`msig_part`]); `None`: no slot, or no row for
/// one.
#[cfg(feature = "pqz")]
pub(crate) fn msig_gas(
    chain: &GasRows,
    opt_in: &[String],
    tables: &[GasTable],
    slots: &[u16],
    registry: Option<&str>,
    precompiled: &[u16],
) -> Option<((u64, u64), GasFrom)> {
    let uncounted = std::cell::Cell::new(false);
    msig_part(
        chain,
        opt_in,
        tables,
        slots,
        registry,
        precompiled,
        &uncounted,
    )
}

/// The entries that check a statement of the holder beside its envelope's signature, each by the same key (CLI-SDK-0009's second
/// Change of 2026-12-27, read from the contracts: `pqzAuth`): `Some(true)` where the unsigned calldata has the statement's
/// signature already, `Some(false)` where it does not. A row of theirs, a table's or a chain profile's, holds neither check.
pub(crate) fn statement(entry: &str, kind: &str) -> Option<bool> {
    // a taxed payment's kind is its form's (`pqz.<S><F><A>`)
    if kind.split('.').next() != Some("pqz") {
        return None;
    }
    match entry {
        "mtxPoolDepositHidden" => Some(true),
        // on PQZ the holder's `ownerSig` is of its UA's own kind (CLI-SDK-0009's Change of 2026-12-29)
        "mtxRollOverSigned" => Some(false),
        "mtxConfidentialTransfer"
        | "mtxConfidentialTransferCompact"
        | "mtxConfidentialTransferSingle"
        | "mtxConfidentialTransferSingleCompact"
        | "mtxUnshield"
        | "mtxUnshieldUnwrap"
        | "mtxConfidentialPayWithTax"
        | "mtxConfidentialTransferSecondAuditor"
        | "mtxConfidentialPayWithTaxSecondAuditor" => Some(false),
        _ => None,
    }
}

/// What the signer's signatures add, from one check of its key and the bytes of one signature: the envelope's, and its own
/// `statement`'s ([`statement`]). An `msig`'s members sign both once the call is prepared: its unsigned calldata has neither.
pub(crate) fn own_checks(
    signer: u16,
    (gas, bytes): (u64, u64),
    statement: Option<bool>,
) -> (u64, u64) {
    match statement {
        None => (gas, bytes),
        Some(true) if signer != MSIG => (gas.saturating_mul(2), bytes),
        Some(_) => (gas.saturating_mul(2), bytes.saturating_mul(2)),
    }
}

/// The execution of an operation's key as the rows give it ([`lookup_in`]).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Execution {
    /// regular and state gas together
    total: u64,
    /// the bound of its regular part (EIP-8037), at most `total`
    regular: u64,
    /// what the signer's signatures add to the unsigned calldata; 0 for an app's figure
    sig_bytes: u64,
    from: GasSources,
}

/// What a counted part adds, `(whole, regular)`: the regular slope where the row splits its base (`split`); `uncounted` is set
/// where the count is not read.
fn items(
    p: &Option<GasPerItem>,
    split: bool,
    count: &dyn Fn(&str) -> Option<u64>,
    uncounted: &std::cell::Cell<bool>,
) -> Option<(u64, u64)> {
    let Some(p) = p else { return Some((0, 0)) };
    // M18: never above the largest measured count (the line is not extrapolated past its points)
    let n = count(&p.item).filter(|n| *n <= COUNT_MAX && p.measured_max.is_none_or(|m| *n <= m));
    if n.is_none() {
        uncounted.set(true);
    }
    let n = n?;
    let regular = p.regular.filter(|_| split).unwrap_or(p.gas);
    Some((p.gas.saturating_mul(n), regular.saturating_mul(n)))
}

/// The base row of `key` with what `op` adds to it, `(whole, regular)`, and its source ([`lookup_in`]).
fn base_part(
    chain: &GasRows,
    opt_in: &[String],
    tables: &[GasTable],
    key: (&str, &str, u16, bool),
    op: &OpGas,
    uncounted: &std::cell::Cell<bool>,
) -> Option<((u64, u64), GasFrom)> {
    let (entry, kind, signer, fresh) = key;
    let row = |r: &GasRows| {
        let bands = r
            .base
            .iter()
            .filter(|b| b.key() == (entry, kind, fresh) && b.variant.as_deref() == op.variant)
            .collect::<Vec<_>>();
        // a counted row a band of its count, in rising order: the first that reaches the operation's (none: refused below)
        let reaches = |b: &&crate::GasBase| {
            b.per_item.as_ref().is_none_or(|p| {
                (op.count)(&p.item).is_some_and(|n| p.measured_max.is_none_or(|m| n <= m))
            })
        };
        let at = bands.iter().position(reaches).unwrap_or(0);
        let b = *bands.get(at)?;
        // a band's line is not taken below its first point, twice the last of the band before (gas/generate.py holds it)
        let last = |b: &crate::GasBase| b.per_item.as_ref().and_then(|p| p.measured_max);
        let first = at.checked_sub(1).and_then(|i| last(bands.get(i)?));
        let first = first.map_or(0, |n| n.saturating_mul(2).min(last(b).unwrap_or(n)));
        let count = |i: &str| (op.count)(i).map(|n| n.max(first));
        // the parts of both alike
        let mut g = 0u64;
        // the bytes of an input, whole and regular apart where the row splits them (docs: gas-bytes-kept)
        let mut bytes = (0, 0);
        if let Some(p) = &b.per_byte {
            let n = (op.len)(&p.input)?;
            if p.measured_max.is_some_and(|m| n > m) {
                uncounted.set(true);
                return None;
            }
            let part = p.regular.filter(|_| b.regular.is_some()).unwrap_or(p.gas);
            bytes = (p.gas.saturating_mul(n), part.saturating_mul(n));
        }
        if op.saves {
            g = g.saturating_add(b.save?);
        }
        if op.fee {
            g = g.saturating_add(b.fee_extra.unwrap_or(0));
        }
        // G1: any party the entry debits a derived UA, the signer, the attached signature's owner (an attached signature of
        // unknown kind counts as derived: fail closed) or a third party's holder (PR A review, finding 4); added once
        if signer != NATIVE_EVM || op.attached.is_some_and(|k| k != Some(NATIVE_EVM)) || op.holder {
            g = g.saturating_add(b.ua_extra.unwrap_or(0));
        }
        let mut total = b.gas.saturating_add(bytes.0);
        let mut regular = b.regular.unwrap_or(b.gas).saturating_add(bytes.1);
        // a fee paid to every leg, which a row without its figure says nothing of
        let named = |p: &Option<GasPerItem>| p.as_ref().is_some_and(|p| p.item == PAID_LEGS);
        let named = named(&b.per_item) || named(&b.per_item_also);
        if (op.count)(PAID_LEGS).is_some_and(|n| n > 0) && !named {
            uncounted.set(true);
            return None;
        }
        // review B-2: a second count of the same call (a creation's wraps beside its members)
        for (p, n) in [
            (&b.per_item, &count as &dyn Fn(&str) -> Option<u64>),
            (&b.per_item_also, op.count),
        ] {
            let (whole, part) = items(p, b.regular.is_some(), n, uncounted)?;
            total = total.saturating_add(whole);
            regular = regular.saturating_add(part);
        }
        Some((total.saturating_add(g), regular.saturating_add(g)))
    };
    part(chain, opt_in, tables, row)
}

/// The execution of a confidential debit by `key`'s own row with what the account's state adds: `parts`, rows of the taxed payment
/// (`pqz.credit`, `pqz.materialised`, `pqz.epoch`, `pqz.log`, `pqz.version`; a Zether debit has none) as often as the debit has each.
/// Every PQZ debit forms its statement and its record by the functions of the token those rows measure. `shape`: what its message
/// shows before the proof. `None`: no row of the key; `GasUnquoted`: a part it has has none.
#[cfg(any(feature = "pqz", feature = "zether"))]
pub(crate) fn debit_sum(
    (chain, opt_in, tables): (&GasRows, &[String], &[GasTable]),
    key: (&str, &str, u16, bool),
    variant: Option<&str>,
    (shape, fee): (&serde_json::Value, bool),
    parts: &[(&str, u64)],
) -> Result<Option<Sum>, SdkError> {
    let op = OpGas {
        variant,
        sum: None,
        statement: None,
        len: &|_| None,
        count: &|i| item_count(&serde_json::Value::Null, shape, i),
        saves: false,
        fee,
        attached: None,
        attached_slots: &[],
        holder: false,
        registry: None,
        precompiled: &[],
        slots: &[],
        check: Check::None,
    };
    let uncounted = std::cell::Cell::new(false);
    let Some(((mut total, mut regular), mut from)) =
        base_part(chain, opt_in, tables, key, &op, &uncounted)
    else {
        return Ok(None);
    };
    if let Some(((r, t), at)) = debit_parts((chain, opt_in, tables), parts)? {
        regular = regular.saturating_add(r);
        total = total.saturating_add(t);
        from = coarser(from, &at);
    }
    Ok(Some(((regular, total), from)))
}

/// What `parts` add to a PQZ debit's row ([`debit_sum`]), `(regular, regular + state)`; `None`: the debit has none of them;
/// `GasUnquoted`: one it has has no row.
#[cfg(any(feature = "pqz", feature = "zether"))]
pub(crate) fn debit_parts(
    (chain, opt_in, tables): (&GasRows, &[String], &[GasTable]),
    parts: &[(&str, u64)],
) -> Result<Option<Sum>, SdkError> {
    let mut out: Option<Sum> = None;
    for (kind, n) in parts.iter().filter(|p| p.1 > 0) {
        let of = ("mtxConfidentialPayWithTax", *kind, None);
        let ((r, t), at) =
            plain_gas(chain, opt_in, tables, of, false, false).ok_or(SdkError::GasUnquoted)?;
        let (was, from) = out.unwrap_or(((0, 0), at.clone()));
        let add = |was: u64, g: u64| was.saturating_add(g.saturating_mul(*n));
        out = Some(((add(was.0, r), add(was.1, t)), coarser(from, &at)));
    }
    Ok(out)
}

/// The execution gas of the key `(entry, kind, signer, fresh)` and its sources: base + verify, each looked up on its own;
/// without both, the app's figure (one total); `None`: no figure. The base row adds (owner 2026-11-19) its per-byte part
/// times the input's length (ruling B; an input the operation lacks: the row does not answer), its `save` when the operation
/// saves its record (ruling 1; a row without one does not answer: fail closed), its `fee_extra` when the fee is > 0 (ruling
/// 3; a row without one adds nothing: the entry's fee is its own payment), its `ua_extra` once when either party the entry
/// debits is a derived UA, the signer or an attached signature's owner (A1, G1; a row without one adds nothing); the verify
/// part names its `sig_bytes`, which join the calldata (ruling 2); a second signature, the one attached (ruling 4 as A2 reads it), adds its kind's verify gas without its bytes (A3), or when its kind
/// is unknown the most expensive of [`ACCEPTED_SIGNERS`] (a kind without a row: no answer; a row counting `members` at
/// `bls12381-multi`'s cap of 64); the signer's own statement ([`statement`]) adds the signer's verify part once more, its bytes
/// where the unsigned calldata has none of them. `mtxExecute` (ruling 5): the
/// app's figure is its inner call's, added to the rows, never a total; without it, or without the rows, no figure. A base
/// or verify row's `per_item` (I1) adds its gas times the count it names, read by `op.count` (the signer's verify row) and
/// at most [`COUNT_MAX`]; a row read whose count is unknown or above it refuses the operation, `GasCountUnknown` (fail
/// closed: never quoted from a later table or the app's figure instead), an attached signature's verify row with one too
/// (its count is not read).
///
/// The regular part (EIP-8037; controller call, owner auto-run 2026-11-19): the base row's `regular` figure and its `per_item`'s
/// and `per_byte`'s `regular` slope in place of their whole gas where the row has them, every other part (and a row without them, an app's figure)
/// counted whole.
fn lookup_in(
    chain: &GasRows,
    opt_in: &[String],
    tables: &[GasTable],
    app: Option<u64>,
    key: (&str, &str, u16, bool),
    op: &OpGas,
) -> Result<Option<Execution>, SdkError> {
    let (entry, _, signer, _) = key;
    let uncounted = std::cell::Cell::new(false);
    let items = |p: &Option<GasPerItem>, split: bool, count: &dyn Fn(&str) -> Option<u64>| {
        items(p, split, count, &uncounted)
    };
    let own = |p: &Option<GasPerItem>| items(p, false, op.count).map(|x| x.0);
    let attached = |p: &Option<GasPerItem>| items(p, false, &|_| None).map(|x| x.0);
    let base = match op.sum {
        Some(((regular, total), from)) => Some(((*total, *regular), from.clone())),
        None => base_part(chain, opt_in, tables, key, op, &uncounted),
    };
    let verify = match signer {
        MSIG => msig_part(
            chain,
            opt_in,
            tables,
            op.slots,
            op.registry,
            op.precompiled,
            &uncounted,
        ),
        _ => verify_part(
            chain,
            opt_in,
            tables,
            signer,
            op.registry,
            op.precompiled,
            &own,
        ),
    };
    let second = match op.attached {
        None => Some(0),
        // an `msig`'s: by the slots it carries, as a signer's (review A-6)
        Some(Some(MSIG)) => msig_part(
            chain,
            opt_in,
            tables,
            op.attached_slots,
            op.registry,
            op.precompiled,
            &uncounted,
        )
        .map(|v| v.0 .0),
        Some(Some(k)) => verify_part(
            chain,
            opt_in,
            tables,
            k,
            op.registry,
            op.precompiled,
            &attached,
        )
        .map(|v| v.0 .0),
        // an unknown kind may be a group's (0x0121), whose n is not read: its `members` at the kind's cap (controller call,
        // owner auto-run 2026-11-19: a bound of the kind's own rule, as K1's `ROLL_MAX`; a known kind's count stays unread)
        Some(None) => ACCEPTED_SIGNERS
            .iter()
            .map(|k| {
                let capped = |p: &Option<GasPerItem>| {
                    items(p, false, &|i| (i == "members").then_some(BLS_MULTI_MAX)).map(|x| x.0)
                };
                verify_part(
                    chain,
                    opt_in,
                    tables,
                    *k,
                    op.registry,
                    op.precompiled,
                    &capped,
                )
                .map(|v| v.0 .0)
            })
            .try_fold(0, |m, v| v.map(|v| m.max(v))),
    };
    if uncounted.get() {
        return Err(SdkError::GasCountUnknown);
    }
    let checked = match op.check {
        Check::None => Some((0, 0)),
        Check::Unquoted => None,
        Check::Of { gas, bytes } => Some((gas, bytes)),
    };
    let execute = entry == EXECUTE;
    Ok(match (base, verify, second.zip(checked)) {
        (Some(((total, regular), base)), Some(((v, sig_bytes), verify)), Some((s, (g, b)))) => {
            let inner = if execute { app } else { Some(0) };
            inner.map(|inner| {
                let (own, sig_bytes) = own_checks(signer, (v, sig_bytes), op.statement);
                let checks = own.saturating_add(s).saturating_add(inner);
                let (checks, sig_bytes) = (checks.saturating_add(g), sig_bytes.saturating_add(b));
                Execution {
                    total: total.saturating_add(checks),
                    regular: regular.min(total).saturating_add(checks),
                    sig_bytes,
                    from: GasSources { base, verify },
                }
            })
        }
        _ if execute => None,
        _ => app.map(|g| Execution {
            total: g,
            regular: g,
            sig_bytes: 0,
            from: GasSources::both(GasFrom::App),
        }),
    })
}

/// [`lookup_in`]'s whole execution with the signature's bytes at the transaction row's price, and its sources: the rows' parts as
/// one sum, for the tests that hold each part.
#[cfg(test)]
pub(crate) fn lookup_by(
    chain: &GasRows,
    opt_in: &[String],
    tables: &[GasTable],
    app: Option<u64>,
    key: (&str, &str, u16, bool),
    op: &OpGas,
) -> Result<Option<(u64, GasSources)>, SdkError> {
    let x = lookup_in(chain, opt_in, tables, app, key, op)?;
    let byte = tx_gas(chain, opt_in, tables).map_or(0, |t| t.per_byte);
    Ok(x.map(|x| (x.total + x.sig_bytes * byte, x.from)))
}

/// The execution gas of a group registration (`entry`, kind `account`: `registerBlsMulti`, spec 2026-11-19-bls12381-multi
/// §8.4) of `n` members and its source: the base row of the registry's first registration of the kind (`fresh`), its gas
/// plus `per_item × n` when the row counts `members`; no verify part (no signer: the PoP authorizes it) and no other part.
/// `None`: no row; `GasCountUnknown`: a row counting another item, or `n` above [`COUNT_MAX`] (fail closed, as [`lookup_by`]).
/// Returns the figure, its regular part's bound (EIP-8037: the row's `regular` and its slope where it has them, else the
/// figure) and the source.
#[cfg(test)] // the quote reads the row through [`registry_gas`] since owner 2026-11-20
pub(crate) fn registration_gas(
    chain: &GasRows,
    opt_in: &[String],
    tables: &[GasTable],
    entry: &str,
    n: u64,
) -> Result<Option<(u64, u64, GasFrom)>, SdkError> {
    base_gas(chain, opt_in, tables, entry, "account", n)
}

/// [`registration_gas`] of the base row `(entry, kind)` at a fresh lane (a registry write's, controller call, owner auto-run
/// 2026-11-19: the registry's first write of its kind).
pub(crate) fn base_gas(
    chain: &GasRows,
    opt_in: &[String],
    tables: &[GasTable],
    entry: &str,
    kind: &str,
    n: u64,
) -> Result<Option<(u64, u64, GasFrom)>, SdkError> {
    let uncounted = std::cell::Cell::new(false);
    // the figure, or with `regular` its regular bound (the row's `regular` and slope where it has them)
    let find = |regular: bool| {
        part(chain, opt_in, tables, |r| {
            let named = |b: &&crate::GasBase| b.key() == (entry, kind, true) && b.variant.is_none();
            let b = r.base.iter().find(named)?;
            let reg = regular && b.regular.is_some();
            // a registry write reads one count, `members` (review B-2's second count is an app call's)
            if b.per_item_also.is_some() {
                uncounted.set(true);
                return None;
            }
            let per = match &b.per_item {
                None => 0,
                Some(p)
                    if p.item == "members"
                        && n <= COUNT_MAX
                        && p.measured_max.is_none_or(|m| n <= m) =>
                {
                    p.regular.filter(|_| reg).unwrap_or(p.gas).saturating_mul(n)
                }
                Some(_) => {
                    uncounted.set(true);
                    return None;
                }
            };
            Some(
                b.regular
                    .filter(|_| reg)
                    .unwrap_or(b.gas)
                    .saturating_add(per),
            )
        })
    };
    let (found, regular) = (find(false), find(true));
    if uncounted.get() {
        return Err(SdkError::GasCountUnknown);
    }
    Ok(found.map(|(g, from)| (g, regular.map_or(g, |r| r.0.min(g)), from)))
}

/// The quote's figure of a registry write whose calldata is `len` bytes (controller call, owner auto-run 2026-11-19; owner
/// 2026-11-20): the sum of its base rows `rows` (each `(entry, kind)` by [`base_gas`] at `members`) and of each signing
/// slot's verify row (`signers`: its kind's excess over the native reference; the slot's bytes are in the calldata already,
/// a row counting `members` not read: no figure; a kind without a verify row on the chain's path, the
/// regular part of its own registration's row, which holds one check on that path), plus the intrinsic cost and 64 gas a
/// calldata byte. The margin (owner
/// 2026-11-20, approved lowering the registry-write margin): a registry write is measured fixed cost, so a row whose
/// measured part has no data-dependent verify, and the intrinsic cost and the calldata (64 gas a byte, at or above what any
/// transaction pays for it), are quoted as measured; the large margin ([`with_margin`]) stays on the parts whose gas depends
/// on the data: a base row of a [`DATA_DEPENDENT`] kind and a slot's verify row of one (a counted row is quoted only up to
/// its measured count, M18). `None` when any row is missing: the write is then quoted by the node's estimate alone, whole.
/// The regular figure ([`TxGas::regular`]): the base rows' regular parts, a verify row whole, at most the gas; the sources the first row's and the
/// first slot's. `precompiled`: the kinds whose verifier names a precompile, a slot's row and a base row that holds a check read on
/// their own path ([`verify_row`], [`kind_on_path`]).
#[allow(clippy::too_many_arguments)]
pub(crate) fn registry_gas(
    chain: &GasRows,
    opt_in: &[String],
    tables: &[GasTable],
    rows: &[(String, String)],
    members: u64,
    signers: &[u16],
    precompiled: &[u16],
    len: usize,
) -> Result<Option<Figure>, SdkError> {
    // (gas, regular) of the fixed-cost parts [0] and of the data-dependent ones [1]
    let (mut parts, mut base) = ([(0u64, 0u64); 2], None);
    let mut add = |dependent: bool, g: u64, r: u64| {
        // a bool's index is 0 or 1: always a part (`get_mut`: the crate denies indexing)
        if let Some(p) = parts.get_mut(usize::from(dependent)) {
            *p = (p.0.saturating_add(g), p.1.saturating_add(r));
        }
    };
    for (entry, kind) in rows {
        let kind = &kind_on_path(chain, entry, kind, precompiled);
        let Some((x, y, from)) = base_gas(chain, opt_in, tables, entry, kind, members)? else {
            return Ok(None);
        };
        add(data_dependent_row(kind), x, y);
        base.get_or_insert(from);
    }
    let Some(base) = base else { return Ok(None) };
    let mut verify = None;
    for s in signers {
        let uncounted = |p: &Option<GasPerItem>| p.is_none().then_some(0);
        let Some((v, from)) = verify_part(chain, opt_in, tables, *s, None, precompiled, &uncounted)
            .map(|((v, _), from)| (v, from))
            .or_else(|| {
                let kind = format!("ua-{s:#06x}");
                let kind = kind_on_path(chain, "register", &kind, precompiled);
                let row = base_gas(chain, opt_in, tables, "register", &kind, 0);
                row.ok().flatten().map(|(_, regular, from)| (regular, from))
            })
        else {
            return Ok(None);
        };
        add(DATA_DEPENDENT.contains(s), v, v);
        verify.get_or_insert(from);
    }
    let Some(tx) = tx_gas(chain, opt_in, tables) else {
        return Ok(None);
    };
    let base = coarser(base, &tx.from);
    let n = u64::try_from(len).unwrap_or(u64::MAX);
    let [fixed, data] = parts;
    let execution = |f: u64, d: u64| f.saturating_add(with_margin(d));
    let sum = |x: u64| {
        let bytes = n.saturating_mul(tx.per_byte);
        x.saturating_add(tx.intrinsic).saturating_add(bytes)
    };
    let gas = sum(execution(fixed.0, data.0));
    let regular = execution(fixed.1, data.1);
    // a group's registration keeps its own bound (CLI-SDK-0032, owner 2026-11-22): the calldata's floor beside the execution
    let group = rows.iter().any(|(entry, _)| entry == GROUP);
    let regular = match group {
        true => sum(regular),
        false => tx.regular(n, regular),
    };
    Ok(Some(Figure {
        gas,
        whole: gas,
        regular: regular.min(gas),
        bytes: n,
        from: GasSources {
            verify: verify.unwrap_or_else(|| base.clone()),
            base,
        },
    }))
}

/// [`lookup_by`] of an operation without a variable-length input, a saved record, a fee, a second signature or a count
/// (a row with a per-item part: no figure).
#[cfg(test)]
pub(crate) fn lookup(
    chain: &GasRows,
    opt_in: &[String],
    tables: &[GasTable],
    app: Option<u64>,
    key: (&str, &str, u16, bool),
) -> Option<(u64, GasSources)> {
    lookup_by(chain, opt_in, tables, app, key, &OpGas::PLAIN)
        .ok()
        .flatten()
}

/// The verify row of `signer` alone, in the lookup order (chain → module → reference), else the app's figure `app` (owner
/// 2026-11-19, P1: the Zether UA's verify gas a multi-recipient proof adds; the table row wins when present).
#[cfg(feature = "zether")]
pub(crate) fn verify_or(
    chain: &GasRows,
    opt_in: &[String],
    tables: &[GasTable],
    signer: u16,
    app: u64,
) -> (u64, GasFrom) {
    part(chain, opt_in, tables, |r| {
        // the holder's own row (no line columns), as the quote's fallback (the round's merge review A6)
        r.verify
            .iter()
            .find(|v| {
                v.signer == signer
                    && v.line.registry.is_none()
                    && v.line.path.is_none()
                    && v.line.depth == 0
                    && !v.line.write
            })
            // the row's margin too, as every quote counts it (T26 B2-13)
            .map(|v| v.gas.saturating_add(v.margin))
    })
    .unwrap_or((app, GasFrom::App))
}

/// A quote's gas (controller call, owner auto-run 2026-11-19, EIP-8037; CLI-SDK-0009's Change of 2026-12-27): `regular`, the
/// chain's own count of the transaction's regular gas, held to its per-transaction cap (EIP-7825 caps the regular gas only under
/// EIP-8037); `whole`, that and the state gas, held to the total cap; neither with a margin; `gas`, the gas limit asked, at or above
/// `whole`, before it is cut to the total cap ([`super::quote::above_caps`]); and the sources.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Figure {
    pub gas: u64,
    pub whole: u64,
    pub regular: u64,
    /// the calldata it counts, the signatures' bytes among it; 0: it counts none of its own (an estimate, the app's figure)
    pub bytes: u64,
    pub from: GasSources,
}

impl Figure {
    /// A figure whose split is not known (an estimate): the whole of it held to both caps, and the gas limit.
    pub(crate) fn whole(gas: u64, from: GasSources) -> Self {
        Figure {
            gas,
            whole: gas,
            regular: gas,
            bytes: 0,
            from,
        }
    }

    /// A measured figure the app holds, its split known (a PqChat tree row, `PqGas`): the gas (regular + state) × 1.05 as
    /// the tree planner asks (`PqGas::asked`), the regular bound `regular` (owner 2026-12-01, the tree-creation ruling).
    #[cfg(feature = "app-core")]
    pub(crate) fn measured(regular: u64, state: u64) -> Self {
        let t = regular.saturating_add(state);
        let gas = t.saturating_add(t.div_ceil(20));
        Figure {
            gas,
            whole: gas,
            regular,
            bytes: 0,
            from: GasSources::both(GasFrom::App),
        }
    }

    /// The rows' figure against the node's estimate `est` of the same call (ARCH-POS-0033; wave-2 review B-1, E-2): the gas the
    /// larger; where the estimate is above the gas the rows do not describe this call, so what it is over their whole figure, of
    /// unknown kind, joins the regular one (at most the gas) and the base is named `Estimate` (as `bls_multi`'s raise).
    pub(crate) fn with_estimate(self, est: u64) -> Self {
        if est <= self.gas {
            return self;
        }
        let more = est.saturating_sub(self.whole);
        Figure {
            gas: est,
            whole: est,
            regular: self.regular.saturating_add(more).min(est),
            bytes: self.bytes,
            from: GasSources {
                base: GasFrom::Estimate,
                verify: self.from.verify,
            },
        }
    }
}

/// The figure of a transaction of `n` calldata bytes whose execution takes `total` gas, `regular` of it regular: the regular one
/// [`TxGas::regular`]; the whole one with the execution's state gas; the gas limit that and half of it. The base is named by the
/// coarser of its source and the transaction row's ([`coarser`]).
pub(crate) fn with_calldata(
    total: u64,
    regular: u64,
    n: u64,
    tx: &TxGas,
    from: GasSources,
) -> Figure {
    let (regular, whole) = match from.base {
        // an app's figure has no split: its calldata at the floor beside it, all of it held to the regular cap too
        GasFrom::App => {
            let bytes = n.saturating_mul(tx.per_byte);
            let whole = total.saturating_add(tx.intrinsic).saturating_add(bytes);
            (whole, whole)
        }
        _ => {
            let r = tx.regular(n, regular);
            (r, r.saturating_add(total.saturating_sub(regular)))
        }
    };
    Figure {
        gas: with_margin(whole),
        whole,
        regular,
        bytes: n,
        from: GasSources {
            base: coarser(from.base, &tx.from),
            verify: from.verify,
        },
    }
}

/// The calldata a figure counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Calldata {
    /// built with an empty signature: the signer's verify row adds its `sig_bytes`
    Unsigned(usize),
    /// as it is sent
    Signed(usize),
}

impl Calldata {
    fn bytes(self, sig_bytes: u64) -> u64 {
        let n = |len| u64::try_from(len).unwrap_or(u64::MAX);
        match self {
            Calldata::Unsigned(len) => n(len).saturating_add(sig_bytes),
            Calldata::Signed(len) => n(len),
        }
    }
}

/// The quote's gas of a key whose calldata is `len` ([`with_calldata`] of [`lookup_in`]'s execution); `None`: unquoted;
/// `GasCountUnknown` as [`lookup_in`].
pub(crate) fn quoted(
    chain: &GasRows,
    opt_in: &[String],
    tables: &[GasTable],
    app: Option<u64>,
    key: (&str, &str, u16, bool),
    len: Calldata,
    op: &OpGas,
) -> Result<Option<Figure>, SdkError> {
    let Some(x) = lookup_in(chain, opt_in, tables, app, key, op)? else {
        return Ok(None);
    };
    let Some(tx) = tx_gas(chain, opt_in, tables) else {
        return Ok(None);
    };
    let n = len.bytes(x.sig_bytes);
    Ok(Some(with_calldata(x.total, x.regular, n, &tx, x.from)))
}

/// The figure of a key whose unsigned calldata is `len` bytes, as [`quoted`]'s, with the execution `saved` `(regular, state)` less:
/// for a decision before a proof. `None`: the key has no row; `GasUnquoted`: it has one and the signer or the transaction has none,
/// so what is measured is no whole figure; `GasCountUnknown` as [`lookup_in`].
#[cfg(feature = "zether")]
pub(crate) fn measured(
    chain: &GasRows,
    opt_in: &[String],
    tables: &[GasTable],
    key: (&str, &str, u16, bool),
    len: usize,
    op: &OpGas,
    saved: (u64, u64),
) -> Result<Option<Figure>, SdkError> {
    let x = lookup_in(chain, opt_in, tables, None, key, op)?;
    let (Some(x), Some(tx)) = (x, tx_gas(chain, opt_in, tables)) else {
        let (entry, kind, _, fresh) = key;
        let form = self::part(chain, opt_in, tables, |r| {
            let mut rows = r.base.iter();
            rows.any(|b| b.key() == (entry, kind, fresh) && b.variant.as_deref() == op.variant)
                .then_some(())
        });
        return form.map_or(Ok(None), |_| Err(SdkError::GasUnquoted));
    };
    let state = x.total.saturating_sub(x.regular).saturating_sub(saved.1);
    let regular = x.regular.saturating_sub(saved.0);
    let n = Calldata::Unsigned(len).bytes(x.sig_bytes);
    let total = regular.saturating_add(state);
    Ok(Some(with_calldata(total, regular, n, &tx, x.from)))
}

/// [`quoted`] of a key whose rows are told apart by variant (ZAP-0078 "The row's key"): the figure of the one of `variants`,
/// the dearest where several may run (each part by its own largest). The first writes the most: without its row nothing
/// bounds a state the quote does not read, and only the app's figure stands. None: a key without a variant.
#[allow(clippy::too_many_arguments)]
pub(crate) fn quoted_over(
    chain: &GasRows,
    opt_in: &[String],
    tables: &[GasTable],
    app: Option<u64>,
    key: (&str, &str, u16, bool),
    variants: &[String],
    len: Calldata,
    op: &OpGas,
) -> Result<Option<Figure>, SdkError> {
    let at = |v: Option<&str>, app| {
        let op = OpGas { variant: v, ..*op };
        quoted(chain, opt_in, tables, app, key, len, &op)
    };
    let Some((first, rest)) = variants.split_first() else {
        return at(None, app);
    };
    let Some(mut out) = at(Some(first), app)? else {
        return Ok(None);
    };
    for v in rest {
        if let Some(f) = at(Some(v), None)? {
            out.gas = out.gas.max(f.gas);
            out.whole = out.whole.max(f.whole);
            out.regular = out.regular.max(f.regular);
            out.bytes = out.bytes.max(f.bytes);
        }
    }
    Ok(Some(out))
}

/// The calldata bytes a quote of signer kind `signer` counted (owner 2026-11-19, G3): the unsigned calldata (`unsigned`) plus
/// the verify row's `sig_bytes` when the verify part came from a row (looked up in the same order for the same bound
/// `registry`, so from the same row) and what an `msig`'s `slots` add ([`msig_bytes`]), those of its own `statement` too
/// ([`statement`]) and its verdict's (`check`); an app's figure, an estimate or no source counted the unsigned calldata only.
#[allow(clippy::too_many_arguments)]
pub(crate) fn counted_bytes(
    chain: &GasRows,
    opt_in: &[String],
    tables: &[GasTable],
    signer: u16,
    slots: &[u16],
    registry: Option<&str>,
    precompiled: &[u16],
    from: Option<&GasSources>,
    unsigned: usize,
    (statement, check): (Option<bool>, Check),
) -> u64 {
    let unsigned = u64::try_from(unsigned).unwrap_or(u64::MAX);
    let sig = match from.map(|f| &f.verify) {
        Some(GasFrom::Chain | GasFrom::Module(_) | GasFrom::Reference) => {
            let own = sig_bytes(chain, opt_in, tables, signer, registry, precompiled);
            let of = msig_bytes(chain, opt_in, tables, slots, registry, precompiled);
            let one = own.unwrap_or(0).saturating_add(of.unwrap_or(0));
            let verdict = match check {
                Check::Of { bytes, .. } => bytes,
                _ => 0,
            };
            own_checks(signer, (0, one), statement)
                .1
                .saturating_add(verdict)
        }
        _ => 0,
    };
    unsigned.saturating_add(sig)
}

/// The `(regular, whole)` figures of a quoted operation once signed (owner 2026-11-19, G3; CLI-SDK-0009's Change of 2026-12-27) where
/// no row gives them anew: both sides at `signed` bytes in place of the `counted` ones of the quote. Never below the quote's: the
/// growth on the standard side stands beside the quote's regular figure, whichever side bound it, and the floor is taken whole.
/// `split`: the figure is of rows, not an app's.
pub(crate) fn signed_gas(
    (regular, whole): (u64, u64),
    counted: u64,
    signed: usize,
    tx: &TxGas,
    split: bool,
) -> (u64, u64) {
    let signed = u64::try_from(signed).unwrap_or(u64::MAX);
    let more = match signed.saturating_sub(counted) {
        0 => return (regular, whole),
        more => more,
    };
    // no split (an app's figure): its calldata is at the floor's price beside it
    if !split {
        let whole = whole.saturating_add(more.saturating_mul(tx.per_byte));
        return (whole, whole);
    }
    let standard = regular.saturating_add(more.saturating_mul(tx.standard_byte));
    let now = tx.regular(signed, 0).max(standard);
    (now, whole.saturating_add(now.saturating_sub(regular)))
}

/// The length in bytes of an operation's variable-length input a per-byte part names (`extra`, `message`: the prepared
/// operation's unsigned arguments and message): `meta.body`, the `PayMeta` body as the contract receives it (`scaas-ua`'s
/// encoding); `data`, the message's `data` (hex). `None`: the operation has none.
pub(crate) fn input_len(
    extra: &serde_json::Value,
    message: &serde_json::Value,
    input: &str,
) -> Option<u64> {
    let n = match input {
        "meta.body" => scaas_ua::wallet::entries::pay_meta_of(extra.get("meta")?)
            .ok()?
            .body
            .len(),
        "data" => {
            let h = message.get("data")?.as_str()?;
            let h = h.strip_prefix("0x").unwrap_or(h);
            if h.len() % 2 != 0 {
                return None;
            }
            h.len() / 2
        }
        _ => return None,
    };
    u64::try_from(n).ok()
}

/// The count a per-item part names (owner 2026-11-19, I1), read from the operation's signed message (and its `extra`):
/// `legs`, the length of `args.legs` (a Zether or PQZ multi-recipient transfer, `mtxConfidentialTransfer[Compact]`), of a
/// list parameter `legs` (`mtxSetWrapLimits`) or of `extra.config.legs` (`mtxCreateToken`'s `TokenConfig`, K2); `accounts`,
/// the length of `uas` (`mtxRollOverBatch`) or of a list parameter `accounts` (`mtxSetAllowed`, `mtxSetDenied`,
/// `mtxSetCompliance`); `paid_legs`, the first public credits of a transfer whose `args.decoyFee` is above 0, one a leg of `args.legs` and the
/// ledger's pool's, and 0 at a fee of 0; `entries`, a rollover's `n` (PQZ `mtxRollOver`, `mtxRollOverSigned`), any `uint256` held to the
/// set's [`roll_max`] (owner 2026-11-19, K1: the contract's own bound, so an app's huge `n` meaning "all" is quoted at
/// `ROLL_MAX`), plus the length of its `skip` marks where it has them (P1, "approved": min(n, ROLL_MAX) + len(skip));
/// `env_items` (P1, K2), the elements of an env publish's four `Env` arrays (`env.deps`, `env.params`, `env.libs`,
/// `env.libCodeHashes`) together; `orders` (K2), a DEX cancel's orders, 1 for its one `order`; `members` is not read here: it
/// is a `0x0121` signer's n, which the quote reads from the signer's key data (plan Task 17). `None`: the operation has no such
/// count.
pub(crate) fn item_count(
    extra: &serde_json::Value,
    message: &serde_json::Value,
    item: &str,
) -> Option<u64> {
    let len = |v: Option<&serde_json::Value>| v?.as_array().map(Vec::len);
    let n = match item {
        "legs" => len(message.get("args").and_then(|a| a.get("legs")))
            .or_else(|| len(message.get("legs")))
            .or_else(|| len(extra.get("config").and_then(|c| c.get("legs"))))?,
        PAID_LEGS => {
            let args = message.get("args")?;
            // a number or its decimal text, as the encoder takes both; one that is neither counts as paid
            let zero = |f| super::dec(f).is_ok_and(|f| f.is_zero());
            match args.get("decoyFee").is_some_and(|f| !zero(f)) {
                true => len(args.get("legs"))?.checked_add(1)?,
                false => 0,
            }
        }
        "accounts" => len(message.get("uas")).or_else(|| len(message.get("accounts")))?,
        "entries" => {
            let n = super::dec(message.get("n")?).ok()?;
            let n = roll_max().map_or(n, |m| n.min(alloy::primitives::U256::from(m)));
            let skip = match message.get("skip") {
                Some(s) => s.as_array()?.len(),
                None => 0,
            };
            return u64::try_from(n)
                .ok()?
                .checked_add(u64::try_from(skip).ok()?);
        }
        "env_items" => {
            let env = message.get("env")?;
            let mut t = 0;
            for a in ["deps", "params", "libs", "libCodeHashes"] {
                t += len(env.get(a))?;
            }
            t
        }
        "orders" => len(message.get("orders"))
            .or_else(|| message.get("order").filter(|o| o.is_object()).map(|_| 1))?,
        _ => return None,
    };
    u64::try_from(n).ok()
}

/// The kind of the second signature an operation attaches (owner 2026-11-19, ruling 4): `mtxPayWithPayeeFee`'s payer
/// `UASig` (`extra.payerSig`) over the payment (`message.payment`, whose `from` it signs for), or (I3) `mtxSetAuditorUA`'s
/// new auditor's consent (`extra.consent`, signed by `message.newAuditor`; the row is measured without its verify);
/// `None`: the operation attaches none. Within: [`MSIG`] for one that carries slots ([`attached_msig`]); the native key for an empty key data on a native id; else the accepted kind whose id of the key data is
/// the payment's `from`; `None` when it cannot be determined (a stored kind's empty key data, no kind matches).
pub(crate) fn attached_kind(
    extra: &serde_json::Value,
    message: &serde_json::Value,
) -> Option<Option<u16>> {
    let (sig, owner) = attached(extra, message)?;
    let kind = || -> Option<u16> {
        if !sig.get("members")?.as_array()?.is_empty() {
            return Some(MSIG);
        }
        let kd = super::unhex(sig.get("keyData")?.as_str()?).ok()?;
        let from: [u8; 32] = super::unhex(owner?.as_str()?).ok()?.try_into().ok()?;
        if kd.is_empty() {
            return scaas_ua::in_native_space(&from).then_some(NATIVE_EVM);
        }
        ACCEPTED_SIGNERS
            .into_iter()
            .filter(|k| *k != NATIVE_EVM)
            .find(|k| scaas_ua::ua_of(*k, &kd).ok() == Some(from))
    };
    Some(kind())
}

/// The second signature an operation attaches ([`attached_kind`]) and the id it signs for.
fn attached<'a>(
    extra: &'a serde_json::Value,
    message: &'a serde_json::Value,
) -> Option<(&'a serde_json::Value, Option<&'a serde_json::Value>)> {
    match (extra.get("payerSig"), extra.get("consent")) {
        (Some(s), _) => {
            let from = super::prepared::envelope(message).and_then(|e| e.get("from"));
            Some((s, from))
        }
        (None, Some(s)) => Some((s, message.get("newAuditor"))),
        (None, None) => None,
    }
}

/// The attached signature of an `msig` and that `msig`'s id; `None`: none is attached, or another kind's.
pub(crate) fn attached_msig<'a>(
    extra: &'a serde_json::Value,
    message: &'a serde_json::Value,
) -> Option<(&'a serde_json::Value, &'a str)> {
    (attached_kind(extra, message)? == Some(MSIG)).then_some(())?;
    let (sig, owner) = attached(extra, message)?;
    Some((sig, owner?.as_str()?))
}

/// The variant of a debit whose table lacks the row of a part it has ([`debit_sum`]): no row is one of it.
#[cfg(any(feature = "pqz", feature = "zether"))]
pub(crate) const UNMEASURED: &str = "unmeasured";

/// The variant of a direct confidential transfer that carries the auditor's copy: a row of its own, the copy and the auditor's
/// record written (CTR-GOV-0037), which a transfer without one never pays for.
pub(crate) const AUDITED: &str = "audited";

/// Whether the message of a Zether transfer names the auditor of its copy (ABS-0001: `auditorUA`, 0 without one), the UA its
/// prepare took from the read that gave the proof its key. A PQZ transfer's rows hold the copy already; the word of its record
/// is a part ([`debit_sum`]).
pub(crate) fn audited((entry, kind): (&str, &str), message: &serde_json::Value) -> bool {
    let ua = message.get("auditorUA").and_then(|a| a.as_str());
    kind == "zether"
        && entry.starts_with("mtxConfidentialTransfer")
        && ua.is_some_and(|a| a.trim_start_matches("0x").bytes().any(|b| b != b'0'))
}

/// Whether an entry debits a third party besides its signer that is, or may be, a derived UA (PR A review, finding 4; G1's
/// "either debited party" read on the holder): `mtxOperatorTransfer` moves the message's `account` (derived unless a native
/// id); `mtxForceTransfer` the holder of its court-order record, which the message names only by `recordId`, so it counts as
/// derived (fail closed, as an attached signature of unknown kind). No other entry debits a third party: every other debit
/// is the signer's (`from`) or the attached signature's owner (`mtxPayWithPayeeFee`'s payer); `mtxMintToUA` credits.
pub(crate) fn holder_derived(entry: &str, message: &serde_json::Value) -> bool {
    match entry {
        "mtxOperatorTransfer" => {
            let id = message
                .get("account")
                .and_then(|a| a.as_str())
                .and_then(|a| super::unhex(a).ok())
                .and_then(|b| <[u8; 32]>::try_from(b).ok());
            id.is_none_or(|id| !scaas_ua::in_native_space(&id))
        }
        "mtxForceTransfer" => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
    use super::*;
    use crate::{GasBase, GasPerByte, GasPerItem, GasVerify};

    fn rows(base: u64, verify: u64) -> GasRows {
        GasRows {
            base: vec![
                GasBase {
                    variant: None,
                    per_item_also: None,
                    entry: "mtxPay".into(),
                    kind: "token".into(),
                    fresh: false,
                    gas: base,
                    per_byte: None,
                    save: None,
                    fee_extra: None,
                    ua_extra: None,
                    per_item: None,
                    regular: None,
                },
                tx_row(),
            ],
            verify: vec![GasVerify {
                line: Default::default(),
                signer: 0x0101,
                gas: verify,
                sig_bytes: 0,
                margin: 0,
                per_item: None,
            }],
        }
    }
    fn base_only(g: u64) -> GasRows {
        GasRows {
            verify: vec![],
            ..rows(g, 0)
        }
    }
    fn verify_only(g: u64) -> GasRows {
        GasRows {
            base: vec![tx_row()],
            ..rows(0, g)
        }
    }

    /// An `OFFCHAIN` debit sent without its proof, and one of a token with the opening, has a row of its own: none of them, nor a
    /// `PRECOMPILE` token's, answers for another.
    #[cfg(feature = "pqz")]
    #[test]
    fn a_debit_without_its_proof_has_its_own_row() {
        let of = |proof, opening| Some(offchain(proof, opening));
        let all = [
            None,
            of(true, false),
            of(false, false),
            of(true, true),
            of(false, true),
        ];
        let names = [
            "path=offchain",
            "path=offchain,carry=hash",
            "path=offchain,opening=1",
            "path=offchain,carry=hash,opening=1",
        ];
        assert_eq!(all[1..], names.map(Some));
        for has in all {
            let mut r = base_only(7);
            (r.base[0].fresh, r.base[0].variant) = (true, has.map(Into::into));
            for asks in all {
                let of = ("mtxPay", "token", asks);
                let got = plain_gas(&r, &[], &[], of, false, false);
                assert_eq!(got.is_some(), asks == has, "{asks:?} of {has:?}");
            }
        }
    }

    /// Over the compiled table: an `OFFCHAIN` token's transfer to one payee, whole or by its hash, with the sealed opening or without, takes
    /// its own row, by the sum its fit reads and by the quote's own lookup; without that row neither has a figure, whatever the other
    /// three say.
    #[cfg(feature = "pqz")]
    #[test]
    fn an_offchain_debit_takes_its_own_compiled_row() {
        let whole = GasTable::parse_own(reference_file()).unwrap();
        let (chain, opt_in) = (GasRows::default(), all(&[REFERENCE]));
        let shape = serde_json::Value::Null;
        for entry in [
            "mtxConfidentialTransferSingle",
            "mtxConfidentialTransferSingleCompact",
        ] {
            let mut seen = std::collections::BTreeSet::new();
            for (proof, opening) in [(true, false), (false, false), (true, true), (false, true)] {
                let v = offchain(proof, opening);
                let key = (entry, "pqz", NATIVE_EVM, true);
                let of = |b: &GasBase| b.key() == (entry, "pqz", true);
                let own = |b: &GasBase| of(b) && b.variant.as_deref() == Some(v);
                let row = whole.rows.base.iter().find(|b| own(b)).unwrap().gas;
                let mut none = whole.clone();
                none.rows.base.retain(|b| !own(b));
                for (t, want) in [(&whole, Some(row)), (&none, None)] {
                    let t = std::slice::from_ref(t);
                    let sum = debit_sum((&chain, &opt_in, t), key, Some(v), (&shape, false), &[]);
                    assert_eq!(sum.unwrap().map(|s| s.0 .1), want, "{entry} {v}");
                    let (variants, len) = ([v.to_owned()], Calldata::Unsigned(0));
                    let op = OpGas::PLAIN;
                    let f = quoted_over(&chain, &opt_in, t, None, key, &variants, len, &op);
                    let f = f
                        .unwrap()
                        .map(|f| f.whole >= row && f.whole < row + 500_000);
                    assert_eq!(f, want.map(|_| true), "{entry} {v}");
                }
                assert!(seen.insert(row), "{entry} {v}: its own figure");
            }
        }
    }

    fn table(name: &str, rows: GasRows) -> GasTable {
        GasTable {
            name: name.into(),
            family: "evm".into(),
            rows,
        }
    }

    const K: (&str, &str, u16, bool) = ("mtxPay", "token", 0x0101, false);

    /// T26 B2-13: the Zether UA's verify gas for the prover is its row's gas plus `margin`, as every quote counts it; without
    /// a row the app's figure (the control).
    #[cfg(feature = "zether")]
    #[test]
    fn verify_or_counts_the_margin() {
        let mut r = rows(0, 5_000);
        r.verify[0].margin = 700;
        assert_eq!(verify_or(&r, &[], &[], 0x0101, 9), (5_700, GasFrom::Chain));
        assert_eq!(verify_or(&r, &[], &[], 0x0102, 9), (9, GasFrom::App));
    }

    fn all(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }
    fn src(base: GasFrom, verify: GasFrom) -> GasSources {
        GasSources { base, verify }
    }
    fn module(n: &str) -> GasFrom {
        GasFrom::Module(n.into())
    }

    /// Wave-2 review B-2: a base row's second count (`per_item_also`) adds its gas times its own count, beside the first's; a
    /// count of either above its `measured_max` is `GasCountUnknown`; the regular bound takes each count's `regular` slope.
    #[test]
    fn second_count_adds_its_part() {
        let mut r = base_only(1_000);
        let per = |item: &str, gas: u64, regular: u64| {
            Some(GasPerItem {
                item: item.into(),
                gas,
                regular: Some(regular),
                measured_max: Some(4),
            })
        };
        r.base[0].per_item = per("members", 10, 1);
        r.base[0].per_item_also = per("wraps", 100, 2);
        r.base[0].regular = Some(500);
        r.verify = rows(0, 0).verify;
        let count = |m: u64, w: u64| {
            move |i: &str| match i {
                "members" => Some(m),
                "wraps" => Some(w),
                _ => None,
            }
        };
        let at = |m: u64, w: u64, regular: bool| {
            let c = count(m, w);
            let op = OpGas {
                variant: None,
                count: &c,
                ..OpGas::PLAIN
            };
            lookup_in(&r, &[], &[], None, K, &op)
                .map(|f| f.map(|f| if regular { f.regular } else { f.total }))
                .map_err(|e| e.code())
        };
        assert_eq!(at(3, 2, false), Ok(Some(1_000 + 3 * 10 + 2 * 100)));
        assert_eq!(
            at(3, 1, false),
            Ok(Some(1_000 + 3 * 10 + 100)),
            "fewer wraps, less"
        );
        assert_eq!(
            at(3, 2, true),
            Ok(Some(500 + 3 + 2 * 2)),
            "the regular slopes"
        );
        assert_eq!(
            at(3, 5, false),
            Err("GasCountUnknown"),
            "wraps above the measured"
        );
        assert_eq!(
            at(5, 2, false),
            Err("GasCountUnknown"),
            "members above the measured"
        );
    }

    /// Owner 2026-12-01 (review R4-C-2, option (a)): a flat PqChat rekey is quoted from the reference table's `app_3 rekey`
    /// row (derived from forge's pinned rows, `inputs.json#derived`): its regular bound the row's regular part, the member
    /// keys' regular slope and no wrap's, the state on the whole; at 64 member keys (CLI-PQC-0032's bound) the regular part
    /// with the margin under 2^24, the whole with every wrap above it, and 65 refused (never extrapolated).
    #[test]
    fn rekey_quote_takes_the_rows_regular_part() {
        let t = GasTable::parse_own(reference_file()).unwrap();
        let b = t
            .rows
            .base
            .iter()
            .find(|b| b.key() == ("rekey", "app_3", false))
            .unwrap();
        let (m, w) = (
            b.per_item.clone().unwrap(),
            b.per_item_also.clone().unwrap(),
        );
        assert_eq!((m.item.as_str(), w.item.as_str()), ("members", "wraps"));
        let reference = [REFERENCE.to_string()];
        let empty = GasRows {
            base: vec![],
            verify: vec![],
        };
        let at = |members: u64, wraps: u64, regular: bool| {
            let c = move |i: &str| match i {
                "members" => Some(members),
                "wraps" => Some(wraps),
                _ => None,
            };
            let op = OpGas {
                variant: None,
                count: &c,
                ..OpGas::PLAIN
            };
            let key = ("rekey", "app_3", NATIVE_EVM, false);
            lookup_in(&empty, &reference, std::slice::from_ref(&t), None, key, &op)
                .map(|f| f.map(|f| if regular { f.regular } else { f.total }))
                .map_err(|e| e.code())
        };
        // the signer's part (its verify row and signature bytes) beside the row's, the same in both
        let signer = at(0, 0, false).unwrap().unwrap() - b.gas;
        assert_eq!(at(0, 0, true), Ok(Some(b.regular.unwrap() + signer)));
        let reg = b.regular.unwrap() + m.regular.unwrap() * 64 + signer;
        for wraps in [0, 13, 64] {
            assert_eq!(
                at(64, wraps, true),
                Ok(Some(reg)),
                "the regular part, {wraps} wraps"
            );
        }
        assert!(
            with_margin(reg) < 1 << 24,
            "64 member keys: {reg} with the margin"
        );
        let whole = b.gas + m.gas * 64 + w.gas * 64 + signer;
        assert_eq!(at(64, 64, false), Ok(Some(whole)), "the whole");
        assert!(whole > 1 << 24);
        assert_eq!(at(65, 0, true), Err("GasCountUnknown"));
    }

    /// docs/clients/scaas-sdk.md#gas-bytes-kept, point 5: the reference table quotes `storeMessage` (class 3) at each length
    /// forge pins, regular and state apart: never under the pin, the regular part over it by its rounding alone (the row to the
    /// next 1,000, a slope to the next gas a byte), the whole within 10 gas a byte (the steepest slope of the line); the largest message fits a chain whose regular cap is 2^24, which the same row with its
    /// whole slope counted as regular does not (the control); above the largest length measured `GasCountUnknown`.
    #[test]
    fn store_message_quoted_to_its_pins() {
        let mut t = GasTable::parse_own(reference_file()).unwrap();
        let reference = [REFERENCE.to_string()];
        let empty = GasRows::default();
        let pins = sdk_gas_pins();
        let pin = |k: &str| pins[k].as_u64().unwrap_or_else(|| panic!("{k}"));
        let key = ("storeMessage", "app_3", NATIVE_EVM, false);
        let at = |t: &GasTable, n: u64| {
            let len = move |i: &str| (i == "args.env").then_some(n);
            let op = OpGas {
                len: &len,
                ..OpGas::PLAIN
            };
            // the calldata of an envelope of `n` bytes: its selector, four words and the padded bytes
            let data = Calldata::Signed(usize::try_from(4 + 128 + n.div_ceil(32) * 32).unwrap());
            let t = std::slice::from_ref(t);
            let x = lookup_in(&empty, &reference, t, None, key, &op).map_err(|e| e.code())?;
            let f = quoted(&empty, &reference, t, None, key, data, &op).unwrap();
            Ok::<_, &str>((x.unwrap(), f.unwrap()))
        };
        for (n, k) in [
            (64, "app_storeMessage_used_pqchat"),
            (5_100, "app_storeMessage_size5100_pqchat"),
            (24_416, "app_storeMessage_size24416_pqchat"),
        ] {
            let (x, _) = at(&t, n).unwrap();
            let (regular, state) = (pin(&format!("{k}_regular")), pin(&format!("{k}_state")));
            assert_eq!(pin(k), regular + state);
            for (got, pin, over) in [(x.regular, regular, 2), (x.total, regular + state, 10)] {
                assert!(
                    pin <= got && got <= pin + 1_000 + over * n,
                    "{n} B: {got} for the pin {pin}"
                );
            }
        }
        // what a regular cap of 2^24 is compared with (`above_caps`)
        let (_, largest) = at(&t, 24_416).unwrap();
        assert!(largest.regular < 1 << 24 && largest.whole > 1 << 24);
        assert_eq!(at(&t, 24_417).map(|x| x.1), Err("GasCountUnknown"));
        // the control: the whole slope as regular gas
        let row = |b: &&mut crate::GasBase| b.key() == ("storeMessage", "app_3", false);
        let p = t.rows.base.iter_mut().find(row).unwrap();
        let p = p.per_byte.as_mut().unwrap();
        assert_eq!((p.gas, p.measured_max), (1_538, Some(24_416)));
        p.regular = Some(p.gas);
        assert!(at(&t, 24_416).unwrap().1.regular > 1 << 24);
    }

    /// Wave-2 review B-1: the rows' figure against an estimate above it: the gas the estimate's, the excess added to the regular
    /// bound (at most the gas), the base `Estimate`; an estimate at or below the figure changes nothing.
    #[test]
    fn with_estimate_adds_the_excess_to_the_regular_bound() {
        let f = Figure {
            gas: 1_050,
            whole: 700,
            regular: 300,
            bytes: 0,
            from: GasSources::both(GasFrom::Reference),
        };
        let up = f.clone().with_estimate(1_500);
        // the excess over the whole figure, not over the limit
        assert_eq!((up.gas, up.whole, up.regular), (1_500, 1_500, 1_100));
        assert_eq!(up.from, src(GasFrom::Estimate, GasFrom::Reference));
        assert_eq!(f.clone().with_estimate(1_050), f);
        assert_eq!(f.clone().with_estimate(10), f);
        let whole = Figure::whole(1_000, GasSources::both(GasFrom::Chain)).with_estimate(u64::MAX);
        assert_eq!(whole.regular, u64::MAX, "at most the gas");
    }

    /// Each part's order: chain → module (opted in, in the chain profile's order) → reference (opted in); each step only when the
    /// earlier ones have no row of that part, and a table not opted in is never read. The figure is base + verify.
    #[test]
    fn gas_lookup_order_and_opt_in() {
        let tables = vec![
            table("vault", rows(2_000, 20)),
            table("other", rows(3_000, 30)),
            table(REFERENCE, rows(4_000, 40)),
        ];
        let l = |m: &GasRows, o: &[String], app| lookup(m, o, &tables, app, K);
        let none = GasRows::default();
        assert_eq!(
            l(&rows(1_000, 10), &all(&["vault", REFERENCE]), Some(9)),
            Some((1_010, src(GasFrom::Chain, GasFrom::Chain)))
        );
        assert_eq!(
            l(&none, &all(&[REFERENCE, "vault"]), Some(9)),
            Some((2_020, src(module("vault"), module("vault")))),
            "a module before the reference, whatever the list's order"
        );
        assert_eq!(
            l(&none, &all(&["other", "vault"]), None),
            Some((3_030, src(module("other"), module("other")))),
            "modules in the chain profile's order"
        );
        assert_eq!(
            l(&none, &all(&[REFERENCE]), Some(9)),
            Some((4_040, src(GasFrom::Reference, GasFrom::Reference)))
        );
        assert_eq!(
            l(&none, &[], Some(9)),
            Some((9, GasSources::both(GasFrom::App))),
            "nothing opted in: the app's figure"
        );
        assert_eq!(
            l(&none, &[], None),
            None,
            "no opt-in and no app figure: unquoted"
        );
        assert_eq!(
            quoted(
                &rows(1_000, 10),
                &[],
                &tables,
                None,
                K,
                Calldata::Unsigned(10),
                &OpGas::PLAIN
            )
            .unwrap(),
            Some(Figure {
                gas: (1_010 + 21_000 + 640) * 3 / 2,
                whole: 1_010 + 21_000 + 640,
                regular: 1_010 + 21_000 + 640,
                bytes: 10,
                from: src(GasFrom::Chain, GasFrom::Chain)
            })
        );
    }

    /// A figure is read back exactly from its limit, at even and odd values.
    #[test]
    fn without_margin_gives_the_figure_back() {
        for x in (0..1_000).chain([20_000_000, 20_000_001, 1 << 40, (1 << 40) + 1]) {
            assert_eq!(without_margin(with_margin(x)), x, "{x}");
        }
    }

    /// CLI-SDK-0009's Change of 2026-12-27, test 1: the regular figure is the larger of the floor and the standard side, and each
    /// side moved alone moves it only while it is the larger; the state gas is in the whole figure alone; the limit is that and half.
    #[test]
    fn the_regular_figure_is_the_larger_side() {
        let fig = |regular: u64, state: u64, len: usize, floor: u64, standard: u64| {
            let mut r = rows(regular + state, 0);
            r.base[0].regular = Some(regular);
            let mut std = tx_row();
            std.entry = TX_STANDARD.into();
            for (row, byte) in [(1, floor), (2, standard)] {
                if row == 2 {
                    r.base.push(std.clone());
                }
                r.base[row].per_byte.as_mut().unwrap().gas = byte;
            }
            let at = Calldata::Unsigned(len);
            let f = quoted(&r, &[], &[], None, K, at, &OpGas::PLAIN);
            f.unwrap().unwrap()
        };
        // 1,000 bytes: the floor 85,000, the standard side 37,000 and the execution
        for (execution, want, moved) in [
            (10_000, 85_000, [true, false, false]),
            (60_000, 97_000, [false, true, true]),
        ] {
            let f = fig(execution, 7_000, 1_000, 64, 16);
            assert_eq!((f.regular, f.whole), (want, want + 7_000));
            assert_eq!(f.gas, with_margin(want + 7_000));
            let others = [
                fig(execution, 7_000, 1_000, 65, 16),
                fig(execution, 7_000, 1_000, 64, 17),
                fig(execution + 1, 7_000, 1_000, 64, 16),
            ];
            assert_eq!(others.map(|o| o.regular != f.regular), moved);
            assert_eq!(fig(execution, 7_001, 1_000, 64, 16).regular, f.regular);
        }
        // without the standard side's row its bytes are at the floor's price
        let mut r = rows(10_000, 0);
        r.base[0].regular = Some(10_000);
        let f = quoted(
            &r,
            &[],
            &[],
            None,
            K,
            Calldata::Signed(1_000),
            &OpGas::PLAIN,
        );
        assert_eq!(f.unwrap().unwrap().regular, 95_000);
    }

    /// The signed re-quote at `n + k` bytes is the figure of `n + k` bytes, whichever side is the larger before and after.
    #[test]
    fn a_signed_figure_is_the_figure_of_the_signed_bytes() {
        let tx = TxGas {
            intrinsic: 21_000,
            per_byte: 64,
            standard_byte: 16,
            from: GasFrom::Chain,
        };
        let from = GasSources::both(GasFrom::Chain);
        for execution in [0, 5_000, 48_000, 49_000, 500_000] {
            for signed in [1_000, 1_001, 1_500, 5_000] {
                let of = |n| with_calldata(execution + 9_000, execution, n, &tx, from.clone());
                let (q, want) = (of(1_000), of(signed));
                let n = usize::try_from(signed).unwrap();
                let got = signed_gas((q.regular, q.whole), 1_000, n, &tx, true);
                assert_eq!(got, (want.regular, want.whole), "{execution} {signed}");
            }
        }
    }

    /// EIP-8037 (controller call, owner auto-run 2026-11-19): a quote's regular bound takes the base row's `regular` figure and
    /// its `per_item`'s `regular` slope in place of their whole gas, every other part whole, with the intrinsic cost, the
    /// calldata and no margin; a row without them: the whole figure; never above the whole figure.
    #[test]
    fn quoted_regular_bound() {
        let k = ("mtxPay", "token", 0x0101, false);
        let mut r = rows(10_000_000, 10);
        r.base[0].regular = Some(1_000_000);
        r.base[0].per_item = Some(GasPerItem {
            item: "members".into(),
            gas: 100,
            regular: Some(40),
            measured_max: None,
        });
        let op = OpGas {
            variant: None,
            count: &|i| (i == "members").then_some(5),
            ..OpGas::PLAIN
        };
        let total = |g: u64| g + 21_000 + 640;
        let at = Calldata::Unsigned(10);
        let f = quoted(&r, &[], &[], None, k, at, &op).unwrap().unwrap();
        assert_eq!(f.whole, total(10_000_000 + 500 + 10));
        assert_eq!(f.gas, with_margin(f.whole));
        assert_eq!(
            f.regular,
            total(1_000_000 + 200 + 10),
            "the row's regular part and slope"
        );
        r.base[0].fee_extra = Some(7_000);
        let fee = OpGas { fee: true, ..op };
        let f = quoted(&r, &[], &[], None, k, at, &fee).unwrap().unwrap();
        assert_eq!(
            f.regular,
            total(1_000_000 + 200 + 10 + 7_000),
            "another part counted whole"
        );
        r.base[0].regular = None;
        r.base[0].per_item.as_mut().unwrap().regular = None;
        let f = quoted(&r, &[], &[], None, k, at, &op).unwrap().unwrap();
        assert_eq!(f.regular, f.whole, "no split: the whole figure");
        r.base[0].regular = Some(20_000_000);
        r.base[0].per_item.as_mut().unwrap().regular = Some(40);
        let f = quoted(&r, &[], &[], None, k, at, &op).unwrap().unwrap();
        assert_eq!(f.regular, f.whole, "never above the whole figure");
        let app = quoted(&with_tx(GasRows::default()), &[], &[], Some(9), k, at, &op)
            .unwrap()
            .unwrap();
        assert_eq!(app.regular, app.whole, "an app's figure: whole");
    }

    /// Base and verify are looked up independently (owner 2026-11-19, part 3b), each through its own order; `gas_from` names
    /// both sources; the app's figure is one total, used only when a part has no row anywhere, overriding both.
    #[test]
    fn gas_parts_are_looked_up_independently() {
        let ref_only = |t: GasRows| vec![table(REFERENCE, t)];
        let mods = vec![
            table("vault", verify_only(20)),
            table("other", base_only(3_000)),
            table(REFERENCE, rows(4_000, 40)),
        ];
        let opt = all(&["vault", "other", REFERENCE]);
        // the chain's base, a module's verify
        assert_eq!(
            lookup(&base_only(1_000), &opt, &mods, Some(9), K),
            Some((1_020, src(GasFrom::Chain, module("vault"))))
        );
        // the chain's verify, a later module's base (the first module opted in has none)
        assert_eq!(
            lookup(&verify_only(10), &opt, &mods, None, K),
            Some((3_010, src(module("other"), GasFrom::Chain)))
        );
        // a module's base, the reference's verify (no module verify opted in)
        assert_eq!(
            lookup(
                &GasRows::default(),
                &all(&["other", REFERENCE]),
                &mods,
                None,
                K
            ),
            Some((3_040, src(module("other"), GasFrom::Reference)))
        );
        // the reference's base, the chain's verify
        assert_eq!(
            lookup(&verify_only(10), &all(&[REFERENCE]), &mods, None, K),
            Some((4_010, src(GasFrom::Reference, GasFrom::Chain)))
        );
        // a part missing everywhere: the app's total for both, never a part plus the app
        for (chain, tables) in [
            (base_only(1_000), ref_only(base_only(4_000))),
            (verify_only(10), ref_only(verify_only(40))),
        ] {
            assert_eq!(
                lookup(&chain, &all(&[REFERENCE]), &tables, Some(500), K),
                Some((500, GasSources::both(GasFrom::App)))
            );
            assert_eq!(lookup(&chain, &all(&[REFERENCE]), &tables, None, K), None);
        }
        // another key's rows never answer: another entry, kind, lane state or signer kind
        for key in [
            ("mtxBurn", "token", 0x0101, false),
            ("mtxPay", "zether", 0x0101, false),
            ("mtxPay", "token", 0x0101, true),
            ("mtxPay", "token", 0x0131, false),
        ] {
            assert_eq!(
                lookup(&rows(1_000, 10), &[], &[], None, key),
                None,
                "{key:?}"
            );
        }
    }

    fn file(base: &str, verify: &str) -> String {
        format!(
            r#"{{"format":"scaas.gas-table","v":2,"name":"m","family":"evm","assumptions":[],"base":[{base}],"verify":[{verify}]}}"#
        )
    }
    fn b(gas: u64, measured: u64) -> String {
        format!(
            r#"{{"entry":"mtxPay","kind":"token","fresh":false,"gas":{gas},"measured":{measured},"source":"s"}}"#
        )
    }
    fn v(signer: u64, gas: u64, measured: u64) -> String {
        format!(
            r#"{{"signer":{signer},"gas":{gas},"measured":{measured},"source":"s","sig_bytes":0}}"#
        )
    }

    const REG_A: &str = "0x5ca00000000000000000000000000000000000a2";
    const REG_B: &str = "0x5ca00000000000000000000000000000000000b2";

    /// Spec 2026-11-19-registry-verify-only-kinds §12 (CTR-UA-0065): verify rows keyed by registry address and signer kind,
    /// the path (`cache` / `precompile` / `fallback`), the depth and the write path columns; the same signer under several
    /// registries, paths, depths or the write path parses, the same five columns twice is refused; a column out of its
    /// format is refused; control: a row without the columns is the holder's (all absent).
    #[test]
    fn verify_row_keyed_by_registry() {
        let row = |extra: &str| {
            v(257, 1_000, 900).replace(r#""sig_bytes":0"#, &format!(r#""sig_bytes":0{extra}"#))
        };
        let rows = [
            row(""),
            row(&format!(
                r#","registry":"{REG_A}","path":"precompile","depth":1"#
            )),
            row(&format!(
                r#","registry":"{REG_A}","path":"fallback","depth":1"#
            )),
            row(&format!(
                r#","registry":"{REG_B}","path":"precompile","depth":1"#
            )),
            row(r#","path":"precompile","depth":2"#),
            row(r#","path":"precompile","depth":2,"write":true"#),
            row(r#","path":"cache""#),
        ];
        let t = GasTable::parse(&file("", &rows.join(","))).unwrap();
        assert_eq!(t.rows.verify.len(), rows.len());
        assert_eq!(
            t.rows.verify[0].line,
            crate::GasLine::default(),
            "no columns: the holder's"
        );
        assert_eq!(
            t.rows.verify[1].line,
            crate::GasLine {
                registry: Some(REG_A.into()),
                path: Some("precompile".into()),
                depth: 1,
                write: false
            }
        );
        // the registry is compared without its case
        let upper = row(&format!(
            r#","registry":"{}","path":"precompile","depth":1"#,
            REG_A.to_ascii_uppercase().replace("0X", "0x")
        ));
        assert!(
            GasTable::parse(&file("", &[rows[1].clone(), upper].join(","))).is_err(),
            "one key twice"
        );
        for (i, r) in rows.iter().enumerate() {
            assert!(
                GasTable::parse(&file("", &[r.clone(), r.clone()].join(","))).is_err(),
                "row {i} twice"
            );
        }
        for bad in [
            r#","registry":"0x5ca0""#,
            r#","registry":5"#,
            r#","path":"holder""#,
            r#","depth":16"#,
            r#","depth":-1"#,
            r#","write":1"#,
        ] {
            assert!(GasTable::parse(&file("", &row(bad))).is_err(), "{bad}");
        }
        assert_eq!(
            GasTable::parse(&file("", &row(r#","depth":15"#)))
                .unwrap()
                .rows
                .verify[0]
                .line
                .depth,
            15
        );
    }

    /// CTR-UA-0065: the quote takes the verify row of the registry the operation binds (the chain profile's), the dearest of its
    /// rows (the fallback worst); without one, the holder's row (no registry, no path, depth 0); a write row (W1) and a
    /// registry-less line row (the reference's) never answer; in the chain's rows and a table's alike.
    #[test]
    fn quote_takes_bound_registry_row() {
        let vr = |gas: u64, registry: Option<&str>, path: Option<&str>, depth: u8, write: bool| {
            GasVerify {
                line: crate::GasLine {
                    registry: registry.map(str::to_string),
                    path: path.map(str::to_string),
                    depth,
                    write,
                },
                signer: 0x0101,
                gas,
                sig_bytes: 0,
                margin: 0,
                per_item: None,
            }
        };
        let mut r = base_only(1_000);
        r.verify = vec![
            vr(10, None, None, 0, false),
            vr(20, Some(REG_A), Some("precompile"), 1, false),
            vr(30, Some(REG_A), Some("fallback"), 1, false),
            vr(99, Some(REG_A), None, 1, true),
            vr(50, None, Some("fallback"), 4, false),
            vr(40, Some(REG_B), Some("precompile"), 2, false),
        ];
        let at = |r: &GasRows, reg: Option<&'static str>| {
            let op = OpGas {
                variant: None,
                registry: reg,
                ..OpGas::PLAIN
            };
            lookup_by(r, &[], &[], None, K, &op).unwrap().map(|f| f.0)
        };
        assert_eq!(
            at(&r, Some(REG_A)),
            Some(1_030),
            "the bound registry's dearest row, never its write row"
        );
        assert_eq!(
            at(&r, Some("0x5CA00000000000000000000000000000000000A2")),
            Some(1_030),
            "the address's case"
        );
        assert_eq!(at(&r, Some(REG_B)), Some(1_040));
        assert_eq!(
            at(&r, Some("0x5ca00000000000000000000000000000000000c2")),
            Some(1_010),
            "no row of it: the holder's"
        );
        assert_eq!(at(&r, None), Some(1_010), "no registry bound: the holder's");
        // the holder's row absent: a registry-less line row never answers
        r.verify.remove(0);
        assert_eq!(at(&r, None), None);
        assert_eq!(at(&r, Some(REG_A)), Some(1_030));
        // a table's rows the same way, after the chain's
        let t = table(
            "m",
            GasRows {
                base: vec![],
                verify: r.verify.clone(),
            },
        );
        let chain = base_only(1_000);
        let op = OpGas {
            variant: None,
            registry: Some(REG_B),
            ..OpGas::PLAIN
        };
        assert_eq!(
            lookup_by(&chain, &all(&["m"]), &[t], None, K, &op)
                .unwrap()
                .map(|f| (f.0, f.1.verify)),
            Some((1_040, GasFrom::Module("m".into())))
        );
    }

    /// The table file's checks, on base and verify rows alike: the rounding (a multiple of 1,000, at least the measurement and
    /// less than 1,000 above it), the format and version 2, the bounds, no key twice; a base figure positive, a verify figure may be 0 (the
    /// reference signer's); each refusal beside its control.
    #[test]
    fn gas_table_parse_checks() {
        let ok = GasTable::parse(&file(&b(98_000, 97_947), &v(257, 3_000, 2_100))).unwrap();
        let mut want = rows(98_000, 3_000);
        want.base.retain(|b| b.entry != TX_ENTRY);
        assert_eq!(ok.rows, want);
        for good in [
            file(&b(98_000, 98_000), ""), // an exact multiple stays
            file("", &v(0, 0, 0)),        // the reference signer's 0
            file(&b(98_000, 97_947), &v(257, 1_000, 1)),
        ] {
            assert!(GasTable::parse(&good).is_ok(), "{good}");
        }
        let bad_rounding = |g: u64, m: u64| [file(&b(g, m), ""), file("", &v(257, g, m))];
        let mut bad: Vec<String> = [
            (98_000, 98_001), // measured above the table
            (99_000, 97_947), // 1,000 or more above the measurement
            (98_000, 97_000), // exactly 1,000 above
            (98_500, 97_947), // not a multiple of 1,000
        ]
        .into_iter()
        .flat_map(|(g, m)| bad_rounding(g, m))
        .collect();
        bad.extend([
            file(&b(0, 0), ""), // a base figure of zero
            file(&format!("{},{}", b(98_000, 97_947), b(98_000, 97_900)), ""), // one base key twice
            file(
                "",
                &format!("{},{}", v(257, 1_000, 900), v(257, 2_000, 1_900)),
            ), // one signer twice
            file(&b(98_000, 97_947), "").replace("scaas.gas-table", "other"),
            file(&b(98_000, 97_947), "").replace(r#""v":2"#, r#""v":1"#),
            file(&b(98_000, 97_947), "").replace(r#","source":"s""#, ""),
            file("", &v(257, 1_000, 900)).replace(r#","source":"s""#, ""),
            file("", &v(65_536, 1_000, 900)),
            file(&b(98_000, 97_947), "").replace(r#""entry":"mtxPay""#, r#""entry":"a b""#),
            file(&b(98_000, 97_947), "").replace(r#","verify":[]"#, ""),
            file(&b(98_000, 97_947), "").replace(r#""base":["#, r#""rows":["#),
        ]);
        for bad in bad {
            assert!(GasTable::parse(&bad).is_err(), "{bad}");
        }
        // 4,000 distinct base rows and 96 or 97 verify rows: the bound counts both (controls: 4,096 parse, and no bound on the
        // compiled table)
        let many = (0..4_000)
            .map(|i| b(98_000, 97_947).replace("mtxPay", &format!("e{i}")))
            .collect::<Vec<_>>()
            .join(",");
        let verify = |n: u64| {
            (0..n)
                .map(|i| v(i, 1_000, 900))
                .collect::<Vec<_>>()
                .join(",")
        };
        assert!(GasTable::parse(&file(&many, &verify(96))).is_ok());
        let over = file(&many, &verify(97));
        assert!(
            GasTable::parse(&over).is_err(),
            "more than 4,096 rows, base and verify together"
        );
        assert!(GasTable::parse_own(&over).is_ok());
        // a sound table padded to exactly 4 MiB parses; one byte more is refused
        let one = file(&b(98_000, 97_947), "");
        let at = format!("{one}{}", " ".repeat(4 * 1024 * 1024 - one.len()));
        assert!(GasTable::parse(&at).is_ok(), "a table of exactly 4 MiB");
        assert!(GasTable::parse(&format!("{at} ")).is_err(), "above 4 MiB");
    }

    /// Wave-2 review B-2: a base row's second count (`item_also`, `per_item_also`) is read beside a first; alone, with its
    /// `regular` slope missing on a row with a `regular` figure, or on a verify row it is refused; a key outside its part is
    /// `GasFieldUnknown`; `wraps` is an item.
    #[test]
    fn gas_table_second_count_parse() {
        let row = |extra: &str| {
            b(98_000, 97_947).replace(r#","source":"s"}"#, &format!(r#","source":"s"{extra}}}"#))
        };
        let part = |key: &str, item: &str, r: &str| {
            format!(r#","{key}":"{item}","per_{key}":{{"gas":100,"base_count":0,"source":"s"{r}}}"#)
        };
        let first = part("item", "members", "");
        let also = |r: &str| part("item_also", "wraps", r);
        let t = GasTable::parse(&file(&row(&format!("{first}{}", also(""))), "")).unwrap();
        let p = t.rows.base[0].per_item_also.as_ref().unwrap();
        assert_eq!((p.item.as_str(), p.gas), ("wraps", 100));
        assert!(
            GasTable::parse(&file(&row(&also("")), "")).is_err(),
            "a second count alone"
        );
        let reg = r#","regular":{"gas":5000,"measured":4100,"source":"s"}"#;
        let first_r = part("item", "members", r#","regular":4"#);
        assert!(GasTable::parse(&file(
            &row(&format!("{reg}{first_r}{}", also(r#","regular":2"#))),
            ""
        ))
        .is_ok());
        assert!(
            GasTable::parse(&file(&row(&format!("{reg}{first_r}{}", also(""))), "")).is_err(),
            "its regular slope missing"
        );
        assert_eq!(
            GasTable::parse(&file(&row(&format!("{first}{}", also(r#","odd":1"#))), ""))
                .unwrap_err()
                .code(),
            "GasFieldUnknown"
        );
    }

    /// One key twice is refused but as bands of one count, each with a `measured_max` above the one before.
    #[test]
    fn gas_table_bands_parse() {
        let row = |item: &str, max: &str| {
            let p = format!(
                r#","source":"s","item":"{item}","per_item":{{"gas":100,"base_count":0,"source":"s"{max}}}}}"#
            );
            b(98_000, 97_947).replace(r#","source":"s"}"#, &p)
        };
        let max = |n: u8| format!(r#","measured_max":{n}"#);
        let parses = |rows: [String; 2]| GasTable::parse(&file(&rows.join(","), "")).is_ok();
        assert!(parses([row("legs", &max(2)), row("legs", &max(8))]));
        for bad in [
            [row("legs", &max(8)), row("legs", &max(2))],
            [row("legs", &max(8)), row("legs", &max(8))],
            [row("legs", &max(2)), row("members", &max(8))],
            [row("legs", &max(2)), row("legs", "")],
            [row("legs", ""), row("legs", &max(8))],
            [b(98_000, 97_947), row("legs", &max(8))],
        ] {
            assert!(!parses(bad.clone()), "{bad:?}");
        }
    }

    /// EIP-8037: a base row's `regular` (held like a figure) and its `per_item`'s `regular` are read; on a counted row they come
    /// together; never on a verify row; a `regular` part with a key outside the format is `GasFieldUnknown`.
    #[test]
    fn gas_table_regular_parse() {
        let reg = r#","regular":{"gas":5000,"measured":4100,"source":"s"}"#;
        let row = |extra: &str| {
            b(98_000, 97_947).replace(r#","source":"s"}"#, &format!(r#","source":"s"{extra}}}"#))
        };
        let item = |r: &str| {
            format!(r#","item":"members","per_item":{{"gas":100,"base_count":0,"source":"s"{r}}}"#)
        };
        let t = GasTable::parse(&file(
            &row(&format!("{reg}{}", item(r#","regular":40"#))),
            "",
        ))
        .unwrap();
        assert_eq!(t.rows.base[0].regular, Some(5_000));
        assert_eq!(t.rows.base[0].per_item.as_ref().unwrap().regular, Some(40));
        assert_eq!(
            GasTable::parse(&file(&row(reg), "")).unwrap().rows.base[0].regular,
            Some(5_000),
            "an uncounted row"
        );
        for bad in [
            row(&format!("{reg}{}", item(""))), // a counted row's figure without its slope
            row(&item(r#","regular":40"#)),     // a slope without the figure
            row(&reg.replace("5000", "5500")),  // not rounded
            row(&reg.replace("4100", "6000")),  // below its measurement
            file(
                "",
                &v(289, 1_000, 900).replace(
                    r#""sig_bytes":0"#,
                    &format!(r#""sig_bytes":0{}"#, item(r#","regular":40"#)),
                ),
            ),
        ] {
            let bad = if bad.starts_with('{') && !bad.contains("scaas.gas-table") {
                file(&bad, "")
            } else {
                bad
            };
            assert!(GasTable::parse(&bad).is_err(), "{bad}");
        }
        assert!(matches!(
            GasTable::parse(&file(
                &row(&reg.replace(r#""source":"s""#, r#""source":"s","x":1"#)),
                ""
            )),
            Err(SdkError::GasFieldUnknown)
        ));
    }

    /// The SCaaS reference table parses, is named `reference`, and is EVM.
    #[test]
    fn reference_file_parses() {
        let t = GasTable::parse_own(reference_file()).unwrap();
        assert_eq!((t.name.as_str(), t.family.as_str()), (REFERENCE, "evm"));
        assert!(!t.rows.base.is_empty() && !t.rows.verify.is_empty());
    }

    /// ZAP-0054 / PQP-0080 (plan 2026-12-05-pqz-anonymity-l2 Task 25a): the payment KEM record's rows, by name, both families,
    /// both lanes (the first version of a `(ua, family)` and a later one): the Zether L2 plan and the registration split read them.
    #[test]
    fn reference_has_the_payment_kem_rows() {
        let t: serde_json::Value = serde_json::from_str(reference_file()).unwrap();
        let rows = t["base"].as_array().unwrap();
        for kind in ["payment-kem-family1", "payment-kem-family2"] {
            for fresh in [true, false] {
                let n = rows
                    .iter()
                    .filter(|r| {
                        r["entry"] == "setPaymentKemKey" && r["kind"] == kind && r["fresh"] == fresh
                    })
                    .filter(|r| {
                        r["gas"].as_u64().is_some_and(|g| g > 0)
                            && r["regular"]["gas"].as_u64().is_some()
                    })
                    .count();
                assert_eq!(n, 1, "setPaymentKemKey/{kind} fresh={fresh}");
            }
        }
    }

    /// ZAP-0054 (Task 25b): the published payment request's rows, by name, both families, both lanes (the first request of a
    /// `(ua, family, token)` and the next); Task 25d: each the worst of `kemPkHash` zero and set, both measured (`-kemhash`).
    #[test]
    fn reference_has_the_payment_request_rows() {
        let t: serde_json::Value = serde_json::from_str(reference_file()).unwrap();
        let rows = t["base"].as_array().unwrap();
        for kind in ["payment-request-family1", "payment-request-family2"] {
            for fresh in [true, false] {
                let n = rows
                    .iter()
                    .filter(|r| {
                        r["entry"] == "setPaymentRequest"
                            && r["kind"] == kind
                            && r["fresh"] == fresh
                    })
                    .filter(|r| {
                        r["gas"].as_u64().is_some_and(|g| g > 0)
                            && r["regular"]["gas"].as_u64().is_some()
                            && r["source"].as_str().is_some_and(|s| {
                                s.contains("zether-bls12381-kemhash")
                                    && s.contains("mldsa87-kemhash")
                            })
                    })
                    .count();
                assert_eq!(n, 1, "setPaymentRequest/{kind} fresh={fresh}");
            }
        }
    }

    /// Each reference row holds to its source: `source` = `<repo path>#<key>[,<key>…]` of a measurement file (`{key: gas}`),
    /// `measured` the worst of the named keys' execution gas: the value itself, or, for a row naming `calldata_gas` (a pin of
    /// whole transactions), each key's total less 15,000 (the Amsterdam intrinsic cost) and its standard calldata gas. The
    /// reference signer's verify row (signer 0) is 0 by definition (the base rows are measured with it) and names no file.
    /// The two bounds (`measured <= gas`, `gas - measured < 1000`) are held by the parse.
    #[test]
    fn reference_rows_hold_their_sources() {
        let t: serde_json::Value = serde_json::from_str(reference_file()).unwrap();
        let rows = t["base"]
            .as_array()
            .unwrap()
            .iter()
            .chain(t["verify"].as_array().unwrap());
        let native_sig = t["verify"][0]["sig_bytes"].as_u64();
        let inputs: serde_json::Value =
            serde_json::from_str(include_str!("../../gas/inputs.json")).unwrap();
        // a source's file: forge's pins (the name the rows cite, `measurements_source`) the per-contract files merged
        let cited = |path: &str| -> serde_json::Value {
            if path == inputs["measurements_source"] {
                return sdk_gas_pins();
            }
            let file = format!("{}/../../{path}", env!("CARGO_MANIFEST_DIR"));
            serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap()
        };
        let mut line = 0;
        for r in rows {
            // T26 B2-1: the transaction row is the inputs' protocol figures, not a measurement
            if [TX_ENTRY, TX_STANDARD].iter().any(|e| r["entry"] == *e) {
                let tx = &inputs["transaction"];
                let byte = match r["entry"] == TX_STANDARD {
                    true => &tx["standard"]["per_byte"],
                    false => &tx["per_byte"],
                };
                assert_eq!(
                    (&r["gas"], &r["per_byte"]["gas"]),
                    (&tx["gas"], byte),
                    "{r}"
                );
                assert_eq!(
                    r["per_item"]["gas"].is_null(),
                    r["entry"] == TX_ENTRY,
                    "{r}"
                );
                assert_eq!(
                    (&r["kind"], &r["per_byte"]["input"]),
                    (&TX_KIND.into(), &TX_INPUT.into())
                );
                continue;
            }
            // CTR-UA-0065: a line row (a path, a depth or the write path) is the kind's verify delta plus the input list's
            // line figure, named in its source with its forge test, marked `stand_in`, never keyed by a registry
            if r.get("depth").is_some() {
                line += 1;
                let vl = &inputs["verify_line"];
                let m = sdk_gas_pins();
                let sg = r["signer"].as_u64().unwrap();
                let delta = m[format!("verify_0x{sg:04x}_delta")].as_u64().unwrap();
                let d = r["depth"].as_u64().unwrap();
                let i = usize::try_from(d - 1).unwrap();
                let extra = if r["write"] == true {
                    let a: Vec<u64> = vl["write"]["accept"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|x| x.as_u64().unwrap())
                        .collect();
                    assert_eq!(vl["write"]["signer"].as_u64(), Some(sg), "{r}");
                    d * a.windows(2).map(|w| w[1] - w[0]).max().unwrap()
                } else {
                    let k = &vl["kinds"][sg.to_string()];
                    k[r["path"].as_str().unwrap()][i].as_u64().unwrap()
                        - k["holder"].as_u64().unwrap()
                };
                assert_eq!(r["measured"].as_u64(), Some(delta + extra), "{r}");
                let src = r["source"].as_str().unwrap();
                assert!(
                    src.contains("sdk_gas.json#verify_0x") && src.contains("UAVerifyOnlyGas.t.sol"),
                    "{r}"
                );
                assert_eq!(r["stand_in"], vl["stand_in"], "{r}");
                assert!(r.get("registry").is_none(), "{r}");
                assert_eq!(
                    r["sig_bytes"],
                    m[format!("verify_0x{sg:04x}_sig_bytes")],
                    "{r}"
                );
                assert_eq!(
                    &r["margin"],
                    &inputs["margin"][sg.to_string()],
                    "margin {r}"
                );
                continue;
            }
            // gas-bytes-kept: a line over pinned lengths, held point by point in `store_message_quoted_to_its_pins`
            if let Some(k) = r["source"]
                .as_str()
                .unwrap()
                .strip_prefix("clients/scaas-sdk/gas/inputs.json#kept_bytes.")
            {
                let key = |k: &str| r[k].as_str().unwrap().to_string();
                assert_eq!(
                    k.split(' ').next(),
                    Some(&*format!("{}:{}", key("kind"), key("entry")))
                );
                continue;
            }
            // owner 2026-12-01 (R4-C-2): a row derived from forge's pinned rows (the input list's `derived`), its figures
            // checked by the generator against every pinned point (`generate.py`, `test_generate.py`)
            if let Some(k) = r["source"]
                .as_str()
                .unwrap()
                .strip_prefix("clients/scaas-sdk/gas/inputs.json#derived.")
            {
                let k = k.split(' ').next().unwrap();
                let d = &inputs["derived"][k];
                assert_eq!(
                    format!(
                        "{}:{}",
                        r["kind"].as_str().unwrap(),
                        r["entry"].as_str().unwrap()
                    ),
                    k,
                    "{r}"
                );
                assert_eq!(r["stand_in"], d["stand_in"], "{r}");
                assert_eq!(r["per_item"]["measured_max"], d["measured_max"], "{r}");
                continue;
            }
            let Some((path, keys)) = r["source"].as_str().unwrap().split_once('#') else {
                assert_eq!(
                    (&r["signer"], &r["measured"]),
                    (&0.into(), &0.into()),
                    "{r}"
                );
                continue;
            };
            let m = cited(path);
            // `a-b[-c]`: the first key less the others
            let key = |k: &str| {
                let of = |k: &str| m[k].as_u64().unwrap_or_else(|| panic!("{k}"));
                if !m[k].is_null() {
                    return of(k); // a key with a hyphen of its own
                }
                let mut ks = k.split('-');
                let a = of(ks.next().unwrap());
                ks.fold(a, |g, k| g - of(k))
            };
            let worst = keys
                .split(',')
                .map(|k| match r["calldata_gas"][k].as_u64() {
                    Some(cd) => key(k) - 15_000 - cd,
                    None => key(k),
                })
                .max()
                .unwrap();
            assert_eq!(worst, r["measured"].as_u64().unwrap(), "{r}");
            // a row without the check of its holder's signature loses it from both its figures
            if keys.split(',').any(|k| m[k].is_null()) {
                let part = &r["regular"];
                let (_, ks) = part["source"].as_str().unwrap().split_once('#').unwrap();
                assert_eq!(
                    ks.split(',').filter(|k| !counted_at(k)).map(key).max(),
                    part["measured"].as_u64(),
                    "{r}"
                );
                assert!(ks.split(',').all(|k| m[k].is_null()), "{r}");
            }
            // rulings 1 and 3, A1: `save`, `fee_extra` and `ua_extra`, each the worst `a-b[-c]` of its source's items (the
            // first key less the others)
            for f in ["save", "fee_extra", "ua_extra"] {
                let Some(x) = r.get(f) else { continue };
                let (p, pairs) = x["source"].as_str().unwrap().split_once('#').unwrap();
                assert_eq!(p, path, "{r}");
                let worst = pairs.split(',').map(key).max().unwrap();
                assert_eq!(worst, x["measured"].as_u64().unwrap(), "{f} {r}");
            }
            // the sampled check's ruling 2 (b): a verify row's `margin` is the input list's for its kind, and only there
            if let Some(sg) = r.get("signer").and_then(|s| s.as_u64()) {
                assert_eq!(
                    &r["margin"],
                    &inputs["margin"][sg.to_string()],
                    "margin {r}"
                );
            }
            // ruling 2 (A4: every verify row): a verify row's `sig_bytes`, measured beside its delta
            if let Some(n) = r.get("sig_bytes").filter(|_| r.get("signer").is_some()) {
                let k = keys.strip_suffix("_delta").unwrap();
                // one signature on either path: its bytes are measured once
                let path = r["path"]
                    .as_str()
                    .map_or(String::new(), |p| format!("_{p}"));
                let k = k.strip_suffix(&path).unwrap();
                assert_eq!(key(&format!("{k}_sig_bytes")), n.as_u64().unwrap(), "{r}");
                assert_eq!(
                    native_sig,
                    Some(key("verify_native_sig_bytes")),
                    "the reference signer's sig_bytes"
                );
            }
            // a per-byte or per-item part (I1): the worst of its source keys (each a whole-gas slope)
            for p in r.get("per_byte").into_iter().chain(r.get("per_item")) {
                let (path, keys) = p["source"].as_str().unwrap().split_once('#').unwrap();
                let m = cited(path);
                let worst = keys
                    .split(',')
                    .map(|k| m[k].as_u64().unwrap())
                    .max()
                    .unwrap();
                assert_eq!(worst, p["gas"].as_u64().unwrap(), "{r}");
            }
        }
        // the reference carries every line path: per kind of the input list, precompile and fallback at each depth, and W1
        let vl = &inputs["verify_line"];
        let per_kind: usize = vl["kinds"]
            .as_object()
            .unwrap()
            .values()
            .map(|k| {
                k["precompile"].as_array().unwrap().len() + k["fallback"].as_array().unwrap().len()
            })
            .sum();
        assert_eq!(
            line,
            per_kind + vl["write"]["accept"].as_array().unwrap().len()
        );
        assert!(line > 0);
    }

    /// CLI-SDK-0009's second Change of 2026-12-27: no row holds the check of its holder's signature, which the quote adds by the
    /// holder's kind. In both figures the row with the check of the kind it was measured with is never under the measurement, and at most
    /// two roundings over it.
    #[test]
    fn a_debits_row_holds_no_check_of_its_holder() {
        const MEASURED: &str = "verify_0x0131_delta";
        let t: serde_json::Value = serde_json::from_str(reference_file()).unwrap();
        let m = sdk_gas_pins();
        let verify = t["verify"].as_array().unwrap();
        let check = verify
            .iter()
            .find(|v| v["signer"] == 0x0131 && v.get("depth").is_none());
        let check = check.unwrap()["gas"].as_u64().unwrap();
        // beside the entries of a statement, the pool's three and a scoped key's registration with one signature, measured with the same
        // holder
        let one = [
            "mtxPoolDepositPublic",
            "mtxPoolRagequit",
            "mtxPoolPostAspRoot",
            "setPqzScopedKey",
        ];
        let mut entries = std::collections::BTreeSet::new();
        for r in t["base"].as_array().unwrap() {
            let (kind, entry) = (r["kind"].as_str().unwrap(), r["entry"].as_str().unwrap());
            let held = r["source"].as_str().is_some_and(|s| s.contains(MEASURED));
            let checked = kind == "pqz" && one.contains(&entry);
            // a part of a taxed payment has no check, its form has
            let form = kind.strip_prefix("pqz.");
            let part = form.is_some_and(|f| !f.starts_with(['0', '1']));
            let stated = !part && statement(entry, kind).is_some();
            assert_eq!(held, checked || stated, "{r}");
            if !held {
                continue;
            }
            entries.insert(entry.to_owned());
            for part in [r, &r["regular"]] {
                let (_, keys) = part["source"].as_str().unwrap().split_once('#').unwrap();
                let whole = keys.split(',').filter(|k| !counted_at(k)).map(|k| {
                    let (a, b) = k.split_once('-').unwrap();
                    assert_eq!(b, MEASURED, "{r}");
                    m[a].as_u64().unwrap()
                });
                let (sum, was) = (part["gas"].as_u64().unwrap() + check, whole.max().unwrap());
                assert!(sum >= was && sum - was < 2_000, "{sum} for {was}: {r}");
            }
        }
        // every entry of a statement, and the four
        assert_eq!(entries.len(), 11 + one.len(), "{entries:?}");
    }

    /// The counts of a transfer to `legs` that pays them nothing (`decoyFee` 0), as [`item_count`] reads them from its message.
    #[cfg(any(feature = "pqz", feature = "zether"))]
    fn free_legs(item: &str, legs: u64) -> Option<u64> {
        match item {
            "legs" => Some(legs),
            PAID_LEGS => Some(0),
            _ => None,
        }
    }

    /// Whether the pin `k` is a counted entry's at one count (`…_n4_fresh_…`), which its line is at or above, and not the line's own.
    fn counted_at(k: &str) -> bool {
        k.split('_').any(|p| {
            p.strip_prefix('n')
                .is_some_and(|n| n.parse::<u16>().is_ok())
        })
    }

    /// CLI-SDK-0009's second Change, "Rows": the PQZ multi transfers and each form of the taxed payment have their figure in the
    /// reference table, the holder's check twice in it at what its kind costs on the chain's path; a kind without a check there has none,
    /// nor a transfer of more legs than were measured.
    #[cfg(feature = "pqz")]
    #[test]
    fn the_pqz_debits_measured_last_are_quoted() {
        use crate::tax::fit::{execution, TaxForm};
        const MLDSA65: u16 = 0x0131;
        const SOFT: u64 = 19_000_000;
        let tables = [GasTable::parse_own(reference_file()).unwrap()];
        let opt_in = all(&[REFERENCE]);
        let hard = &tables[0].rows.verify;
        let hard = hard
            .iter()
            .find(|v| v.signer == MLDSA65 && v.line.depth == 0);
        let hard = hard.unwrap().gas;
        let mut soft = GasRows::default();
        soft.verify.push(kp(MLDSA65, SOFT, None, 0, None));
        let chains = [(GasRows::default(), vec![MLDSA65]), (soft, vec![])];
        let forms = (0..8u8).map(|n| TaxForm {
            opening: n & 4 != 0,
            offchain: n & 4 != 0,
            hidden_fee: n & 2 != 0,
            audited: n & 1 != 0,
            envelopes: u8::from(n & 4 == 0),
            reference: n & 4 != 0,
            credits: 2,
            ..Default::default()
        });
        let taxed = forms.map(|f| ("mtxConfidentialPayWithTax", Some(f)));
        let multi = ["mtxConfidentialTransfer", "mtxConfidentialTransferCompact"];
        for (entry, form) in taxed.chain(multi.map(|e| (e, None))) {
            let at = |(chain, precompiled): &(GasRows, Vec<u16>), signer, legs| {
                let of = |f| execution(chain, &opt_in, &tables, entry, &TaxForm { signer, ..f });
                let sum = form.and_then(|f| of(f).unwrap());
                let op = OpGas {
                    sum: sum.as_ref(),
                    count: &|i| free_legs(i, legs),
                    statement: statement(entry, "pqz"),
                    precompiled,
                    ..OpGas::PLAIN
                };
                let key = (entry, "pqz", signer, true);
                lookup_in(chain, &opt_in, &tables, None, key, &op)
            };
            let [on, off] = [0, 1].map(|i| at(&chains[i], MLDSA65, 8).unwrap().unwrap());
            assert_eq!(off.total - on.total, 2 * (SOFT - hard), "{entry} {form:?}");
            assert_eq!(off.regular - on.regular, 2 * (SOFT - hard), "{entry}");
            assert!(on.total > on.regular && on.regular > 2 * hard, "{entry}");
            assert_eq!(on.from.base, GasFrom::Reference);
            assert_eq!(at(&chains[0], 0x0777, 8).unwrap(), None, "{entry}");
            let nine = at(&chains[0], MLDSA65, 9);
            let refused = matches!(nine, Err(SdkError::GasCountUnknown));
            assert_eq!(refused, form.is_none(), "{entry}");
        }
    }

    /// ARCH-POS-0018: a multi transfer's figure is its measurement at every count of legs the token takes, in both parts, so a cap refuses
    /// none that fits: two legs of the dearest holder's kind are under 2^24, where one line over the four counts was above it.
    #[cfg(feature = "pqz")]
    #[test]
    fn a_multi_transfers_figure_is_its_measurement_at_each_count() {
        const DEAREST: u16 = 0x0135;
        let tables = [GasTable::parse_own(reference_file()).unwrap()];
        let opt_in = all(&[REFERENCE]);
        let m = sdk_gas_pins();
        let check = m["verify_0x0131_delta"].as_u64().unwrap();
        for entry in ["mtxConfidentialTransfer", "mtxConfidentialTransferCompact"] {
            // 3 legs, between the bands (the token takes 1, 2, 4 and 8): the upper one's first point, not its line below it
            for (legs, band, at) in [(1, 2, 1), (2, 2, 2), (3, 8, 4), (4, 8, 4), (8, 8, 8)] {
                let pin = |part: &str| {
                    let v = ["normal", "normal_reg", "wrapped", "wrapped_reg"];
                    let pre = format!("pqz_{entry}_le{band}_n{at}_fresh");
                    let of = |v| m[format!("{pre}_{v}{part}")].as_u64().unwrap();
                    v.map(of).into_iter().max().unwrap() - check
                };
                let op = OpGas {
                    count: &|i| free_legs(i, legs),
                    statement: statement(entry, "pqz"),
                    ..OpGas::PLAIN
                };
                let key = (entry, "pqz", DEAREST, true);
                let x = lookup_in(&GasRows::default(), &opt_in, &tables, None, key, &op);
                let x = x.unwrap().unwrap();
                let v = tables[0].rows.verify.iter().find(|v| v.signer == DEAREST);
                let checks = v.map(|v| 2 * (v.gas + v.margin)).unwrap();
                for (got, want) in [(x.total, pin("")), (x.regular, pin("_regular"))] {
                    let over = (got - checks).checked_sub(want);
                    assert!(over.is_some_and(|o| o < 2_000), "{entry} {legs}: {over:?}");
                }
                // the calldata's standard side: 80,000 bytes are more than two legs have
                let fits = x.regular + 21_000 + 80_000 * 16 <= 1 << 24;
                assert_eq!(fits, legs <= 2, "{entry} {legs}: {}", x.regular);
            }
        }
    }

    /// The largest pin of `pre` over the token kinds measured, its variants `v`.
    #[cfg(feature = "zether")]
    fn worst(m: &serde_json::Value, pre: &str, v: &[&str], part: &str) -> Option<u64> {
        let of = |v: &&str| m.get(format!("{pre}_{v}{part}")).and_then(|x| x.as_u64());
        v.iter().filter_map(of).max()
    }

    /// A PQZ debit's figure holds its measurement in every state of its account: over no waiting entry, one and the window's sixteen,
    /// received payments all; after a debit before it; with `acc` in state words; naming a listed auditor of a token with a list; on a
    /// token that logs each proof (its part counted at the longest proof, a debit's own being shorter); at key version 1 for the first
    /// time; and an inline transfer on a token whose every transfer is compact, by the compact entry's row.
    /// The parts are the taxed payment's rows: one function of the token forms every debit's statement.
    #[cfg(feature = "pqz")]
    #[test]
    fn a_pqz_debit_is_quoted_by_the_state_of_its_account() {
        let tables = [GasTable::parse_own(reference_file()).unwrap()];
        let opt_in = all(&[REFERENCE]);
        let (chain, m) = (GasRows::default(), sdk_gas_pins());
        let of = (&chain, &opt_in[..], &tables[..]);
        let check = tables[0].rows.verify.iter();
        let mut check = check.filter(|v| v.signer == 0x0131 && v.line.depth == 0);
        let check = check.next().unwrap().gas;
        let shape = serde_json::json!({"args": {"legs": [{}, {}, {}, {}, {}, {}, {}, {}]}});
        let (credit, words, epoch) = ("pqz.credit", "pqz.materialised", "pqz.epoch");
        let mut seen = 0;
        for (entry, listed) in [
            ("mtxConfidentialTransferSingle", true),
            ("mtxConfidentialTransferSingleCompact", true),
            ("mtxConfidentialTransfer", true),
            ("mtxConfidentialTransferCompact", true),
            ("mtxUnshield", false),
            ("mtxUnshieldUnwrap", false),
        ] {
            let states: [(&str, &[(&str, u64)]); 9] = [
                ("n0", &[(credit, 0)]),
                ("n1", &[(credit, 1)]),
                ("n16", &[(credit, 16)]),
                ("blob", &[(credit, 1)]),
                ("words", &[(words, 1)]),
                ("listed", &[(epoch, 1)]),
                ("log", &[("pqz.log", 1)]),
                ("version", &[("pqz.version", 1)]),
                ("hash", &[(credit, 0)]),
            ];
            let measured = |state: &str| match state {
                "listed" => listed,
                "log" | "version" => entry != "mtxUnshieldUnwrap",
                "hash" => listed && !entry.ends_with("Compact"),
                _ => true,
            };
            for (state, parts) in states.iter().filter(|s| measured(s.0)) {
                seen += 1;
                let row = match *state {
                    "hash" => format!("{entry}Compact"),
                    _ => entry.to_owned(),
                };
                let key = (row.as_str(), "pqz", NATIVE_EVM, true);
                let longest = if *state == "log" { 650_000 } else { 0 };
                let sum = debit_sum(of, key, None, (&shape, false), parts).unwrap();
                let ((regular, whole), from) = sum.unwrap();
                assert_eq!(from, GasFrom::Reference);
                let pin = |p: &str| {
                    let k = format!("pqz_{entry}_state_{state}{p}");
                    m[&k].as_u64().unwrap_or_else(|| panic!("{k}"))
                };
                let over = (whole + check).checked_sub(pin(""));
                assert!(
                    over.is_some_and(|o| o < 250_000 + longest),
                    "{entry} {state}: {over:?}"
                );
                // the recipients' check reads the group of each payee, under flag 2 alone, which the SDK names on no PQZ payment:
                // eight payees are more than the row's own excess
                let eight = *state == "listed" && !entry.contains("Single");
                let flag = if eight { 20_000 } else { 0 };
                let over = (regular + check + flag).checked_sub(pin("_regular"));
                assert!(
                    over.is_some_and(|o| o < 45_000 + longest),
                    "{entry} {state}: {over:?}"
                );
            }
        }
        assert_eq!(seen, 6 * 5 + 4 + 5 + 5 + 2);
        // the forms with a second auditor add the same parts to a row of their own
        let second = "mtxConfidentialTransferSecondAuditor";
        for (form, tag) in [
            ("legs-4.audited.inline", "legs4_audited_inline"),
            ("legs-8.no-copy.inline", "legs8_nocopy_inline"),
            ("legs-4.audited.commit", "legs4_audited_commit"),
        ] {
            let states: [(&str, &[(&str, u64)]); 9] = [
                ("n0", &[(credit, 0)]),
                ("n1", &[(credit, 1)]),
                ("n16", &[(credit, 16)]),
                ("blob", &[(credit, 1)]),
                ("words", &[(words, 1)]),
                ("log", &[("pqz.log", 1)]),
                ("version", &[("pqz.version", 1)]),
                ("shared", &[(epoch, 1)]),
                ("listed", &[(epoch, 1)]),
            ];
            let n = match form {
                "legs-4.audited.inline" => 9,
                "legs-8.no-copy.inline" => 7,
                _ => 5,
            };
            for (state, parts) in &states[..n] {
                let key = (second, "pqz", NATIVE_EVM, true);
                let sum = debit_sum(of, key, Some(form), (&shape, false), parts).unwrap();
                let ((regular, whole), _) = sum.unwrap();
                let pin = |p: &str| {
                    let k = format!("pqz_{second}_{tag}_state_{state}{p}");
                    m[&k].as_u64().unwrap_or_else(|| panic!("{k}"))
                };
                // the recipients' check reads the group of each payee, as above
                let flag = if *state == "listed" { 20_000 } else { 0 };
                let over = (whole + check).checked_sub(pin(""));
                let part = (regular + check + flag).checked_sub(pin("_regular"));
                assert!(
                    over.is_some() && part.is_some(),
                    "{form} {state}: {over:?} {part:?}"
                );
            }
        }
        // a part the table has no row of is no figure, and no part at all is the row alone
        let mut none = tables[0].clone();
        none.rows.base.retain(|b| b.kind != credit);
        let none = [none];
        let of = (&chain, &opt_in[..], &none[..]);
        let key = ("mtxUnshield", "pqz", NATIVE_EVM, true);
        let at = |n| debit_sum(of, key, None, (&shape, false), &[(credit, n)]);
        assert!(matches!(at(1), Err(SdkError::GasUnquoted)));
        assert!(matches!(at(0), Ok(Some(_))));
    }

    /// A Zether transfer that names an auditor has a row of its own, at or above its measurement at every count of legs, and one that
    /// names none keeps the row it had. The rows are the figure's own parts; the calldata is taken at the most a row is kept for.
    #[cfg(feature = "zether")]
    #[test]
    fn an_audited_zether_transfer_has_a_row_of_its_own() {
        const BLOCK: u64 = 60_000_000;
        let kinds = ["normal", "normal_reg", "wrapped", "wrapped_reg"];
        let tables = [GasTable::parse_own(reference_file()).unwrap()];
        let opt_in = all(&[REFERENCE]);
        let m = sdk_gas_pins();
        let whole = |entry: &str, audited: bool, legs: u64, bytes: usize| {
            let op = OpGas {
                count: &|i| free_legs(i, legs),
                ..OpGas::PLAIN
            };
            let own = [AUDITED.to_owned()];
            let variants = if audited { &own[..] } else { &[] };
            let key = (entry, "zether", NATIVE_EVM, true);
            let len = Calldata::Unsigned(bytes);
            let f = quoted_over(
                &GasRows::default(),
                &opt_in,
                &tables,
                None,
                key,
                variants,
                len,
                &op,
            );
            let f = f.unwrap().unwrap();
            (f.whole, f.regular)
        };
        let (single, inline, compact) = (
            "mtxConfidentialTransferSingle",
            "mtxConfidentialTransfer",
            "mtxConfidentialTransferCompact",
        );
        for (entry, counts) in [
            (single, &[0][..]),
            (inline, &[1, 2, 4, 8, 16]),
            (compact, &[1, 2, 4, 8, 16]),
        ] {
            for n in counts {
                let at = if *n == 0 {
                    String::new()
                } else {
                    format!("_n{n}")
                };
                let pin = |audited: &str, part: &str| {
                    let pre = format!("zether_{entry}{audited}{at}_fresh");
                    worst(&m, &pre, &kinds, part).unwrap()
                };
                let (got, plain) = (whole(entry, true, *n, 0), whole(entry, false, *n, 0));
                assert!(got.0 >= pin("_audited", "") && got.1 >= pin("_audited", "_regular"));
                assert!(plain.0 >= pin("", "") && plain.1 >= pin("", "_regular"));
                // the control: the plain row is short of the audited payment (the compact one's copy is zero words or points in one
                // blob, so its two rows are close)
                assert!(
                    entry == compact || plain.0 < pin("_audited", ""),
                    "{entry} {n}"
                );
            }
        }
        // the calldata a transfer of `n` legs has at the most (`zether.rs` keeps its row by the same bound, in hex)
        let bytes = |n: u64| usize::try_from((16 + 4 * n) * 1024).unwrap();
        let largest = |entry, audited| {
            let fits = |n: &u64| whole(entry, audited, *n, bytes(*n)).0 <= BLOCK;
            (1..=16).rev().find(fits).unwrap()
        };
        assert_eq!((largest(inline, false), largest(inline, true)), (16, 13));
        assert_eq!((largest(compact, false), largest(compact, true)), (16, 16));
        assert!(
            whole(inline, true, 14, 0).0 > BLOCK,
            "whatever its calldata"
        );
        // on a token whose every transfer is compact the inline entry costs what the compact one does, by whose row it is quoted
        for (audited, tail) in [(false, ""), (true, "_audited")] {
            for n in [1, 16] {
                let pre = format!("zether_{inline}{tail}_state_hash_n{n}");
                let pin = |p: &str| m[format!("{pre}{p}")].as_u64().unwrap();
                let got = whole(compact, audited, n, 0);
                assert!(
                    got.0 >= pin("") && got.1 >= pin("_regular"),
                    "{pre}: {got:?}"
                );
            }
        }
    }

    /// A `decoyFee` above 0 pays every leg's public balance: a multi transfer of either scheme is quoted at or above its measurement with
    /// one, at its row's largest count of legs and at a smaller one, every payee and the ledger's pool holding nothing; at a fee of 0 the
    /// figure is the row's own. A row without a figure of it answers no transfer that pays one.
    #[cfg(all(feature = "pqz", feature = "zether"))]
    #[test]
    fn a_fee_paid_to_every_leg_is_counted() {
        let mut tables = [GasTable::parse_own(reference_file()).unwrap()];
        let opt_in = all(&[REFERENCE]);
        let m = sdk_gas_pins();
        let check = m["verify_0x0131_delta"].as_u64().unwrap();
        type Key<'a> = (&'a str, &'a str);
        let at = |tables: &[GasTable],
                  (kind, entry): Key,
                  variant: Option<&str>,
                  legs: usize,
                  fee: &str| {
            let message = serde_json::json!({"args": {"legs": vec![(); legs], "decoyFee": fee}});
            let none = serde_json::Value::Null;
            let op = OpGas {
                variant,
                count: &|i| item_count(&none, &message, i),
                ..OpGas::PLAIN
            };
            let key = (entry, kind, NATIVE_EVM, true);
            let x = lookup_in(&GasRows::default(), &opt_in, tables, None, key, &op);
            x.map(|x| x.map(|x| (x.total, x.regular)).unwrap())
        };
        let (inline, compact) = ("mtxConfidentialTransfer", "mtxConfidentialTransferCompact");
        let mut seen = 0;
        for entry in [inline, compact] {
            for (kind, variant, tail, points) in [
                ("zether", None, "", [(16, "also"), (1, "m1w")]),
                (
                    "zether",
                    Some(AUDITED),
                    "_audited",
                    [(16, "also"), (1, "m1w")],
                ),
                ("pqz", None, "_le2", [(2, "also"), (1, "m1w")]),
                ("pqz", None, "_le8", [(8, "also"), (4, "m4w")]),
            ] {
                let held = if kind == "pqz" { check } else { 0 };
                for (legs, tag) in points {
                    for (fee, credits) in [("0", 0), ("1", legs + 1)] {
                        let pre = format!("{kind}_{entry}{tail}_{tag}{credits}_fresh");
                        let pin = |p| worst(&m, &pre, &["normal", "wrapped"], p).unwrap() - held;
                        let got = at(&tables, (kind, entry), variant, legs, fee).unwrap();
                        assert!(
                            got.0 >= pin("") && got.1 >= pin("_regular"),
                            "{pre}: {got:?}"
                        );
                        seen += 1;
                        let free = at(&tables, (kind, entry), variant, legs, "0").unwrap();
                        assert_eq!(free.0 < pin(""), fee == "1", "{pre}: the control");
                    }
                }
            }
        }
        assert_eq!(seen, 2 * 4 * 2 * 2);
        // the forms with a second auditor: a row a count of payees, so its one count is the credits'
        let second = "mtxConfidentialTransferSecondAuditor";
        let forms = (2..=16).flat_map(|n| [("zether", n, true), ("zether", n, false)]);
        let pqz = [(2, true), (4, true), (2, false), (4, false), (8, false)];
        let forms = forms.chain(pqz.map(|(n, both)| ("pqz", n, both)));
        for ((kind, legs, both), how) in forms.flat_map(|f| [(f, "inline"), (f, "commit")]) {
            let (copy, tag) = [("no-copy", "nocopy"), ("audited", "audited")][usize::from(both)];
            let variant = format!("legs-{legs}.{copy}.{how}");
            let held = if kind == "pqz" { check } else { 0 };
            let of = |fee| at(&tables, (kind, second), Some(&variant), legs, fee).unwrap();
            for (fee, credits) in [("0", 0), ("1", legs + 1)] {
                let pre = format!("{kind}_{second}_legs{legs}_{tag}_{how}_n{credits}_fresh");
                let of_kind = ["normal", "wrapped", "normal_reg", "wrapped_reg"];
                let pin = |p| worst(&m, &pre, &of_kind, p).unwrap() - held;
                assert!(
                    of(fee).0 >= pin("") && of(fee).1 >= pin("_regular"),
                    "{pre}: {:?}",
                    of(fee)
                );
                assert_eq!(of("0").0 < pin(""), fee == "1", "{pre}: the control");
            }
        }
        for b in &mut tables[0].rows.base {
            b.per_item_also = None;
        }
        let of = ("zether", inline);
        assert_eq!(
            at(&tables, of, None, 2, "1").unwrap_err().code(),
            "GasCountUnknown"
        );
        assert!(at(&tables, of, None, 2, "0").is_ok());
    }

    /// Which row a message takes: the audited one where a Zether transfer names an auditor, on no other entry or domain.
    #[test]
    fn a_transfer_is_audited_by_the_auditor_it_names() {
        let named = |a: &str| serde_json::json!({"auditorUA": a});
        let zero = format!("0x{}", "0".repeat(64));
        let one = format!("0x{}1", "0".repeat(63));
        for entry in [
            "mtxConfidentialTransferSingle",
            "mtxConfidentialTransfer",
            "mtxConfidentialTransferCompact",
        ] {
            assert!(audited((entry, "zether"), &named(&one)));
            assert!(!audited((entry, "zether"), &named(&zero)));
            assert!(!audited((entry, "zether"), &serde_json::json!({})));
            assert!(!audited((entry, "pqz"), &named(&one)));
        }
        assert!(!audited(("mtxUnshield", "zether"), &named(&one)));
    }

    /// Each signature the entry has checked, at this chain's check for its key: a debit's two are its holder's kind's row twice, on
    /// whichever path the chain checks it, in both figures; the bytes of the ones the unsigned calldata has not.
    #[test]
    fn a_statement_is_checked_as_its_envelope_is() {
        const MLDSA65: u16 = 0x0131;
        let mut soft = kp(MLDSA65, 19_000_000, Some("cache"), 0, None);
        let mut hard = kp(MLDSA65, 174_000, None, 0, None);
        (soft.sig_bytes, hard.sig_bytes) = (3_328, 3_328);
        let mut chain = base_only(5_000_000);
        chain.base[0].regular = Some(2_000_000);
        chain.verify.push(kp(NATIVE_EVM, 0, None, 0, None));
        let tables = [table(REFERENCE, {
            let mut r = base_only(1);
            r.base.clear();
            r.verify = vec![soft, hard];
            r
        })];
        let on = |precompiled: &[u16], signer, entry: &str| {
            let mut c = chain.clone();
            (c.base[0].entry, c.base[0].kind) = (entry.into(), "pqz".into());
            let op = OpGas {
                statement: statement(entry, "pqz"),
                precompiled,
                ..OpGas::PLAIN
            };
            let key = (entry, "pqz", signer, false);
            let x = lookup_in(&c, &all(&[REFERENCE]), &tables, None, key, &op);
            let x = x.unwrap().unwrap();
            (x.regular, x.total, x.sig_bytes)
        };
        for (entry, checks, bytes) in [
            // one signature: the envelope's
            ("mtxPay", 1, 1),
            ("mtxPoolDepositPublic", 1, 1),
            // two, the statement's signature in the calldata already
            ("mtxPoolDepositHidden", 2, 1),
            // two, both still to come
            ("mtxConfidentialTransfer", 2, 2),
            ("mtxConfidentialTransferCompact", 2, 2),
            ("mtxConfidentialTransferSingle", 2, 2),
            ("mtxConfidentialTransferSingleCompact", 2, 2),
            ("mtxUnshield", 2, 2),
            ("mtxUnshieldUnwrap", 2, 2),
            ("mtxConfidentialPayWithTax", 2, 2),
        ] {
            let of = |check: u64| {
                (
                    2_000_000 + checks * check,
                    5_000_000 + checks * check,
                    bytes * 3_328,
                )
            };
            assert_eq!(on(&[MLDSA65], MLDSA65, entry), of(174_000), "{entry}");
            assert_eq!(on(&[], MLDSA65, entry), of(19_000_000), "{entry}: software");
            // the reference signer's own check is in no row
            let native = on(&[], NATIVE_EVM, entry);
            assert_eq!(native, (2_000_000, 5_000_000, 0), "{entry}: native");
            // the bytes a submit counts again are the quote's
            let from = GasSources::both(GasFrom::Reference);
            let (opt_in, s) = (all(&[REFERENCE]), statement(entry, "pqz"));
            let n = counted_bytes(
                &chain,
                &opt_in,
                &tables,
                MLDSA65,
                &[],
                None,
                &[],
                Some(&from),
                1_000,
                (s, Check::None),
            );
            assert_eq!(n, 1_000 + bytes * 3_328, "{entry}: counted");
        }
        // an `msig`'s members sign the statement after the call is prepared too
        let two = Some(true);
        assert_eq!(own_checks(MLDSA65, (5, 7), two), (10, 7));
        assert_eq!(own_checks(MSIG, (5, 7), two), (10, 14));
        // a Zether entry of the same name has no such statement
        assert_eq!(statement("mtxConfidentialTransferSingle", "zether"), None);
        assert_eq!(
            statement("mtxConfidentialPayWithTax", "zether.S1F0A0"),
            None
        );
    }

    /// G2 (owner 2026-11-19): a base row's `ua_extra` covers every variant a derived signer can sign. Its own figure
    /// is the worst of the variants measured with the derived reference signer (`reference_rows_hold_their_sources`), the
    /// variants measured without it listed `unmeasured` (theirs is the largest measured on another variant); a row none of
    /// whose variants was measured takes the largest `ua_extra` measured for the same entry and lane state on another kind
    /// (`from_kind`, every variant `unmeasured`), never none; an entry a derived signer cannot sign (`ua_native` of the input
    /// list: its kind or its entry) has none and no derived measurement.
    #[test]
    fn reference_ua_extra_covers_every_variant() {
        use std::collections::BTreeSet;
        let t: serde_json::Value = serde_json::from_str(reference_file()).unwrap();
        let inputs: serde_json::Value =
            serde_json::from_str(include_str!("../../gas/inputs.json")).unwrap();
        let m = sdk_gas_pins();
        let keys: Vec<&str> = m
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .filter(|k| !k.ends_with("_regular") && !k.ends_with("_state"))
            .collect();
        let vars = |pre: &str| -> BTreeSet<String> {
            keys.iter()
                .filter_map(|k| k.strip_prefix(pre))
                .map(str::to_string)
                .collect()
        };
        let native = |list: &str, x: &str| {
            inputs["ua_native"][list]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == x)
        };
        let base = t["base"].as_array().unwrap();
        let tx = |r: &&serde_json::Value| ![TX_ENTRY, TX_STANDARD].iter().any(|e| r["entry"] == *e);
        for r in base.iter().filter(tx) {
            // PQP-0118: a pool entry's row by variant; a derived depositor's debit is not measured, nothing stands for it
            if r.get("variant").is_some() {
                assert!(r.get("ua_extra").is_none(), "{r}");
                continue;
            }
            let (kind, entry) = (r["kind"].as_str().unwrap(), r["entry"].as_str().unwrap());
            // a PQZ taxed payment's row a form, its pins named by it; a part of one, and a form that no lane's envelope signs, has none
            let (kind, tag) = match kind.strip_prefix("pqz.").map(str::as_bytes) {
                Some([s @ b'0'..=b'1', f, a]) if inputs["taxed"][entry]["envelope"] == true => {
                    let [s, f, a] = [s, f, a].map(|c| char::from(*c));
                    ("pqz", format!("S{s}F{f}A{a}_"))
                }
                Some(_) => {
                    assert!(r.get("ua_extra").is_none(), "{r}");
                    continue;
                }
                None => (kind, String::new()),
            };
            // a band's row, its pins named by it
            let bands = inputs["bands"].as_object().unwrap();
            let mut names = bands.iter().filter(|(_, e)| *e == entry).map(|b| b.0);
            let cited = r["source"].as_str().unwrap();
            let named = |b: &&String| kind == "pqz" && cited.contains(&format!("_{b}_"));
            let entry = names.find(named).map_or(entry, String::as_str);
            let fresh = vars(&format!("{kind}_{entry}_fresh_{tag}"));
            let ua = vars(&format!("{kind}_{entry}_ua_{tag}"));
            let x = r.get("ua_extra");
            if native("kinds", kind) || native("entries", entry) {
                assert!(x.is_none() && ua.is_empty(), "native-only {r}");
                continue;
            }
            // ZAP-0078: a pool entry's row by variant; a derived depositor's debit is not measured yet, nothing stands for it
            if inputs["pool_variants"].get(entry).is_some() && kind == "zether" {
                assert!(
                    x.is_none() && ua.is_empty(),
                    "a derived depositor measured: {r}"
                );
                continue;
            }
            let listed: BTreeSet<String> = x
                .and_then(|x| x.get("unmeasured"))
                .map(|u| {
                    u.as_array()
                        .unwrap()
                        .iter()
                        .map(|v| v.as_str().unwrap().to_string())
                        .collect()
                })
                .unwrap_or_default();
            if ua.is_empty() {
                let x = x.unwrap_or_else(|| panic!("no ua_extra and none measured: {r}"));
                let own = |o: &&serde_json::Value| {
                    o["entry"] == r["entry"]
                        && o["fresh"] == r["fresh"]
                        && o["kind"] != r["kind"]
                        && o.get("ua_extra")
                            .is_some_and(|u| u.get("from_kind").is_none())
                };
                let best = base
                    .iter()
                    .filter(own)
                    .map(|o| o["ua_extra"]["measured"].as_u64().unwrap())
                    .max()
                    .unwrap_or_else(|| panic!("no donor: {r}"));
                assert_eq!(
                    x["measured"].as_u64(),
                    Some(best),
                    "the largest on another kind: {r}"
                );
                assert!(
                    base.iter().filter(own).any(|o| o["kind"] == x["from_kind"]
                        && o["ua_extra"]["measured"] == x["measured"]),
                    "from_kind names it: {r}"
                );
                assert_eq!(listed, fresh, "every variant unmeasured: {r}");
            } else {
                // its own: present exactly when a variant's derived run cost more than the native one and its verify row
                let worst = ua
                    .iter()
                    .map(|v| {
                        let k =
                            |w: &str| m[format!("{kind}_{entry}_{w}_{tag}{v}")].as_i64().unwrap();
                        k("ua") - k("fresh") - m["verify_0x0108_delta"].as_i64().unwrap()
                    })
                    .max()
                    .unwrap();
                assert_eq!(
                    x.is_some(),
                    worst > 0,
                    "ua_extra where the derived run costs more: {r}"
                );
                if let Some(x) = x {
                    assert!(x.get("from_kind").is_none(), "{r}");
                    assert_eq!(
                        listed,
                        &fresh - &ua,
                        "the variants without a derived run: {r}"
                    );
                }
            }
        }
    }

    // [`DATA_DEPENDENT`]: each is checked twice, its composition at a signature of its row's worst-case class (both bounds)
    // and many ordinary ones (the lower bound only).

    /// The sampled end-to-end check (spec §13.3; owner 2026-11-19, item 7, A1 and the two rulings on the check): the `token`
    /// entries `SdkGasSample.t.sol` signs end to end on `NormalToken` by the native key, P-256, ed25519 and secp256k1, both
    /// lanes, held to the SDK's own composition (`lookup`: base + verify (with `margin`) + `ua_extra`, the verify part's
    /// calldata bytes left out, the run being execution gas) with the base row at that variant's own figure (the table's is
    /// the worst of the variants, regulated included): measured <= composed < measured + 3,000 (three parts each rounded up
    /// to 1,000; it was 2,000). A data-dependent kind's cell is signed by a signature of its row's worst-case class
    /// (ed25519: every window of `S` and `k` nonzero), and its `_safety` key, the most expensive of 32 ordinary signatures, is
    /// held to the lower bound only; FN-DSA (not forge-signable) is held at its verify row: the delta less the measured extra
    /// plus the 64 further salts' extra (`verify_<kind>_safety_extra`) never above the row with its margin. The sampled
    /// signature's bytes are the verify row's `sig_bytes`.
    /// ARCH-POS-0041: `REFERENCE_FILES` is the directory `gas/reference/`, `table.json` first, then every other file in
    /// name order (a file the generator writes is never left out of the table).
    #[test]
    fn reference_files_are_the_directory() {
        let dir = format!("{}/gas/reference", env!("CARGO_MANIFEST_DIR"));
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| n.ends_with(".json") && n != "table.json")
            .collect();
        names.sort();
        names.insert(0, "table.json".into());
        let ours: Vec<&str> = REFERENCE_FILES.iter().map(|(n, _)| *n).collect();
        assert_eq!(ours, names);
    }

    /// A chain's own table with every form measured, the compiled table's text given from outside, is taken. The bounds of a table's
    /// size and rows hold what comes from outside alone: the compiled table over them opens, and every other check holds it too.
    #[test]
    fn the_compiled_table_is_not_held_to_the_bounds_of_one_from_outside() {
        assert!(GasTable::parse_own(reference_file()).is_ok());
        assert!(GasTable::parse(reference_file()).is_ok());
        let long = format!("{}{}", reference_file(), " ".repeat(4 * 1024 * 1024));
        assert!(GasTable::parse_own(&long).is_ok());
        assert_eq!(GasTable::parse(&long).unwrap_err().code(), "Argument");
        let fault = |edit: &dyn Fn(&mut serde_json::Value)| {
            let mut t: serde_json::Value = serde_json::from_str(reference_file()).unwrap();
            edit(&mut t["base"][0]);
            GasTable::parse_own(&t.to_string()).map_or_else(|e| e.code(), |_| "Ok")
        };
        assert_eq!(fault(&|_| ()), "Ok", "the control");
        assert_eq!(fault(&|r| r["note"] = 1.into()), "GasFieldUnknown");
        let off =
            |r: &mut serde_json::Value| r["gas"] = (r["gas"].as_u64().unwrap() + 1_000).into();
        assert_eq!(fault(&off), "Argument", "not its measurement rounded up");
    }

    /// Review X-9 (ARCH-POS-0041): a contract file holds `base` and `verify` row lists only; a list of another type or any
    /// other key leaves the merged table empty, which `GasTable::parse` refuses (the control: the two lists merge).
    #[test]
    fn reference_merge_refuses_a_malformed_file() {
        let head = ("table.json", r#"{"format":"f","v":2}"#);
        let ok = reference_merged(&[
            head,
            ("A.json", r#"{"base":[1],"verify":[2]}"#),
            ("B.json", r#"{"base":[3]}"#),
        ]);
        assert_eq!(
            ok.as_deref(),
            Some(r#"{"base":[1,3],"format":"f","v":2,"verify":[2]}"#)
        );
        for bad in [
            r#"{"base":{"x":1}}"#,
            r#"{"verify":"x"}"#,
            r#"{"base":[],"rows":[]}"#,
        ] {
            assert_eq!(reference_merged(&[head, ("A.json", bad)]), None, "{bad}");
        }
    }

    /// forge's SDK gas pins: `smartcontracts/evm/test/vectors/sdk_gas/*.json` merged, one file per measured contract
    /// (owner 2026-12-06; a key in one file only).
    fn sdk_gas_pins() -> serde_json::Value {
        let dir = format!(
            "{}/../../smartcontracts/evm/test/vectors/sdk_gas",
            env!("CARGO_MANIFEST_DIR")
        );
        let mut names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|x| x == "json"))
            .collect();
        names.sort();
        let mut m = serde_json::Map::new();
        for p in names {
            let f: serde_json::Map<String, serde_json::Value> =
                serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
            for (k, v) in f {
                assert!(m.insert(k.clone(), v).is_none(), "{k} in two files");
            }
        }
        serde_json::Value::Object(m)
    }

    #[test]
    fn sampled_end_to_end_check() {
        let m = sdk_gas_pins();
        let key = |k: &str| m[k].as_u64().unwrap_or_else(|| panic!("{k}"));
        let t = GasTable::parse_own(reference_file()).unwrap();
        let mut out = vec![];
        for signer in [NATIVE_EVM, 0x0101, 0x0102, 0x0108] {
            let s = format!("sample_{signer:04x}");
            let v = t.rows.verify.iter().find(|v| v.signer == signer).unwrap();
            assert_eq!(key(&format!("{s}_sig_bytes")), v.sig_bytes, "{s}");
            for entry in ["mtxExecuteTransfer", "mtxPay", "mtxCancelNonce", "mtxBurn"] {
                for (fresh, lane) in [(true, "fresh"), (false, "used")] {
                    let mut rows = t.rows.clone();
                    let own = key(&format!("token_{entry}_{lane}_normal")).div_ceil(1_000) * 1_000;
                    for b in rows
                        .base
                        .iter_mut()
                        .filter(|b| b.key() == (entry, "token", fresh))
                    {
                        b.gas = own;
                    }
                    let (g, _) =
                        lookup(&rows, &[], &[], None, (entry, "token", signer, fresh)).unwrap();
                    let composed = g - 64 * v.sig_bytes;
                    let measured = key(&format!("{s}_{entry}_{lane}_normal"));
                    out.push((
                        s.clone(),
                        entry,
                        lane,
                        composed.cast_signed() - measured.cast_signed(),
                    ));
                    if DATA_DEPENDENT.contains(&signer) {
                        let most = key(&format!("{s}_{entry}_{lane}_normal_safety"));
                        assert!(
                            composed >= most,
                            "{s} {entry} {lane}: safety {most} > {composed}"
                        );
                    }
                }
            }
        }
        for (k, path) in [
            (0x0132u16, None),
            (0x0135, None),
            (0x0130, Some(CACHE_PATH)),
            (0x0131, Some(CACHE_PATH)),
            (0x0134, Some(CACHE_PATH)),
        ] {
            let mut of = t.rows.verify.iter().filter(|v| v.signer == k);
            let v = of.find(|v| v.line.path.as_deref() == path).unwrap();
            let h = path.map_or(String::new(), |p| format!("_{p}"));
            let h = format!("verify_{k:#06x}{h}");
            let safe = key(&format!("{h}_delta")) - key(&format!("{h}_varied_extra"))
                + key(&format!("{h}_safety_extra"));
            assert!(
                v.gas + v.margin >= safe,
                "{h}: safety {safe} > {}",
                v.gas + v.margin
            );
        }
        let bad: Vec<_> = out.iter().filter(|x| !(0..3_000).contains(&x.3)).collect();
        assert!(
            bad.is_empty(),
            "measured <= base + verify + ua_extra < measured + 3,000; slack out of bounds: {bad:?}"
        );
    }

    /// Owner 2026-11-19, ruling B: a base row's per-byte part adds its gas times the input's length, the input read from
    /// the operation (`meta.body` encoded by `scaas-ua`, `data` hex); without the input the row does not answer.
    #[test]
    fn gas_per_byte_part_adds_the_inputs_length() {
        let mut r = rows(1_000, 10);
        r.base[0].per_byte = Some(GasPerByte {
            input: "meta.body".into(),
            gas: 9,
            regular: None,
            measured_max: None,
        });
        let by = |n: Option<u64>| {
            let len = move |i: &str| (i == "meta.body").then_some(n).flatten();
            lookup_by(
                &r,
                &[],
                &[],
                None,
                K,
                &OpGas {
                    variant: None,
                    len: &len,
                    ..OpGas::PLAIN
                },
            )
            .unwrap()
        };
        assert_eq!(by(Some(100)).map(|f| f.0), Some(1_000 + 9 * 100 + 10));
        assert_eq!(by(Some(0)).map(|f| f.0), Some(1_010));
        assert_eq!(by(None), None);
        let (empty, msg) = (
            serde_json::json!({}),
            serde_json::json!({"data": "0x0102ab"}),
        );
        assert_eq!(input_len(&empty, &msg, "data"), Some(3));
        assert_eq!(
            input_len(&empty, &serde_json::json!({"data": "0x012"}), "data"),
            None
        );
        assert_eq!(input_len(&empty, &msg, "meta.body"), None);
        assert_eq!(input_len(&empty, &msg, "other"), None);
        let salt = format!("0x{}", "11".repeat(32));
        let meta = |body: serde_json::Value| serde_json::json!({"meta": {"salt": salt, "schema": 1, "body": body}});
        let note = |n: &str| {
            input_len(&meta(serde_json::json!({"note": n})), &empty, "meta.body").unwrap()
        };
        assert_eq!(
            note("abcd") - note("ab"),
            2,
            "the body's encoding grows a byte a character"
        );
        assert!(note("ab") > 0);
    }

    /// docs/clients/scaas-sdk.md#gas-bytes-kept: a per-byte part with its regular figure adds the whole gas of a byte to the
    /// total and its regular part alone to the regular bound; the row answers up to the largest length measured and is
    /// `GasCountUnknown` above it; a part without the split is whole on both sides, as before.
    #[test]
    fn gas_kept_bytes_split_the_regular_bound() {
        let mut r = rows(100_000, 10);
        r.base[0].regular = Some(40_000);
        r.base[0].per_byte = Some(GasPerByte {
            input: "args.env".into(),
            gas: 1_538,
            regular: Some(2),
            measured_max: Some(5_000),
        });
        let at = |r: &GasRows, n: u64| {
            let len = move |i: &str| (i == "args.env").then_some(n);
            let op = OpGas {
                len: &len,
                ..OpGas::PLAIN
            };
            lookup_in(r, &[], &[], None, K, &op)
                .map(|x| x.map(|x| (x.regular, x.total)))
                .map_err(|e| e.code())
        };
        let want = |n: u64| Ok(Some((40_010 + 2 * n, 100_010 + 1_538 * n)));
        assert_eq!(at(&r, 0), want(0));
        assert_eq!(at(&r, 5_000), want(5_000), "at the largest length measured");
        assert_eq!(at(&r, 5_001), Err("GasCountUnknown"), "above it");
        let p = r.base[0].per_byte.as_mut().unwrap();
        (p.gas, p.regular, p.measured_max) = (9, None, None);
        assert_eq!(
            at(&r, 9_000),
            Ok(Some((40_010 + 81_000, 100_010 + 81_000))),
            "a part of one figure: regular whole, no range"
        );
    }

    fn per_item(item: &str, gas: u64) -> Option<GasPerItem> {
        Some(GasPerItem {
            item: item.into(),
            gas,
            regular: None,
            measured_max: None,
        })
    }

    /// Owner 2026-11-19, I1: a base row's and a verify row's `per_item` add their gas times the count each names, read from
    /// the operation (`gas + per_item × count`, the row's figure being at a count of 0), on top of the other parts; a row
    /// without one reads no count and quotes as before; a count the SDK cannot read, or above `COUNT_MAX`, refuses the
    /// operation as `GasCountUnknown`, never a figure from a later table or the app's; an attached signature's row with one
    /// too. Each beside its control.
    #[test]
    fn gas_per_item_adds_gas_times_its_count() {
        let by = |r: &GasRows, counts: &[(&str, u64)], app: Option<u64>, attached| {
            let count = |i: &str| counts.iter().find(|c| c.0 == i).map(|c| c.1);
            lookup_by(
                r,
                &[],
                &[],
                app,
                K,
                &OpGas {
                    variant: None,
                    count: &count,
                    attached,
                    ..OpGas::PLAIN
                },
            )
            .map(|f| f.map(|f| f.0))
            .map_err(|e| e.code())
        };
        let mut r = rows(1_000, 10);
        let both = [("legs", 3), ("members", 5)];
        assert_eq!(
            by(&r, &[], None, None),
            Ok(Some(1_010)),
            "absent: unchanged, no count read"
        );
        assert_eq!(
            by(&r, &both, None, None),
            Ok(Some(1_010)),
            "absent: a count adds nothing"
        );
        r.base[0].per_item = per_item("legs", 30_000);
        r.base[0].save = Some(331_000);
        assert_eq!(
            by(&r, &both, None, None),
            Ok(Some(1_010 + 90_000)),
            "base: gas + per_item × 3"
        );
        assert_eq!(
            by(&r, &[("legs", 0)], None, None),
            Ok(Some(1_010)),
            "a count of 0: the row's figure"
        );
        r.verify[0].per_item = per_item("members", 450);
        assert_eq!(
            by(&r, &both, None, None),
            Ok(Some(1_010 + 90_000 + 2_250)),
            "verify: gas + per_item × 5, on top of the base's"
        );
        for counts in [
            &[("legs", 3)][..],
            &[("members", 5)],
            &[("legs", 3), ("members", COUNT_MAX + 1)],
        ] {
            assert_eq!(
                by(&r, counts, Some(9), None),
                Err("GasCountUnknown"),
                "{counts:?}"
            );
        }
        assert_eq!(
            by(&r, &[("legs", COUNT_MAX), ("members", 0)], None, None),
            Ok(Some(1_010 + 30_000 * COUNT_MAX)),
            "the bound itself"
        );
        // M18: a row measured up to 8 counts: 8 quoted, 9 refused (never a line extrapolated past its points)
        r.base[0].per_item.as_mut().unwrap().measured_max = Some(8);
        assert_eq!(
            by(&r, &[("legs", 8), ("members", 0)], None, None),
            Ok(Some(1_010 + 30_000 * 8)),
            "at the largest measured count"
        );
        assert_eq!(
            by(&r, &[("legs", 9), ("members", 0)], None, None),
            Err("GasCountUnknown"),
            "above it"
        );
        r.base[0].per_item.as_mut().unwrap().measured_max = None;
        // a count unknown on the chain's row refuses, though a later table's row would answer without one (fail closed)
        let mut chain = rows(1_000, 10);
        chain.base[0].per_item = per_item("legs", 30_000);
        let later = vec![table(REFERENCE, rows(4_000, 40))];
        let opt = all(&[REFERENCE]);
        let plain = lookup_by(&chain, &opt, &later, None, K, &OpGas::PLAIN);
        assert_eq!(plain.map_err(|e| e.code()), Err("GasCountUnknown"));
        chain.base[0].per_item = None;
        assert_eq!(
            lookup_by(&chain, &opt, &later, None, K, &OpGas::PLAIN)
                .unwrap()
                .map(|f| f.0),
            Some(1_010),
            "control"
        );
        // overflow-safe: a figure past u64 saturates (2^63 × 2 wraps to 0)
        r.base[0].per_item = per_item("legs", 1 << 63);
        assert_eq!(
            by(&r, &[("legs", 2), ("members", 0)], None, None),
            Ok(Some(u64::MAX))
        );
        // an attached signature's verify row with a per-item part: its count is not read, refused
        let mut r = rows(1_000, 10);
        r.verify.push(GasVerify {
            line: Default::default(),
            signer: 0x0102,
            gas: 5,
            sig_bytes: 0,
            margin: 0,
            per_item: None,
        });
        assert_eq!(by(&r, &both, None, Some(Some(0x0102))), Ok(Some(1_015)));
        r.verify[1].per_item = per_item("members", 450);
        assert_eq!(
            by(&r, &both, None, Some(Some(0x0102))),
            Err("GasCountUnknown")
        );
    }

    /// I1: the counts read from the operation's signed message, each item from its own field; `None` where it has none.
    #[test]
    fn item_count_reads_the_operations_counts() {
        use serde_json::json as j;
        let none = j!({});
        let item_count = |m: &serde_json::Value, i: &str| item_count(&none, m, i);
        let multi = j!({"from": "0x01", "args": {"legs": [{}, {}, {}], "u": [1]}});
        assert_eq!(
            item_count(&multi, "legs"),
            Some(3),
            "a multi-recipient transfer's legs"
        );
        for (fee, paid) in [
            (j!("0"), 0),
            (j!(0), 0),
            (j!("1"), 4),
            (j!(1), 4),
            (j!("0x00"), 4),
        ] {
            let m = j!({"args": {"legs": [{}, {}, {}], "decoyFee": fee}});
            assert_eq!(item_count(&m, PAID_LEGS), Some(paid), "{m}");
        }
        assert_eq!(item_count(&multi, PAID_LEGS), Some(0), "none named");
        assert_eq!(
            item_count(&j!({"legs": [{}, {}]}), "legs"),
            Some(2),
            "mtxSetWrapLimits' legs"
        );
        assert_eq!(
            item_count(&j!({"uas": ["0x01", "0x02"]}), "accounts"),
            Some(2),
            "mtxRollOverBatch"
        );
        assert_eq!(
            item_count(&j!({"accounts": ["0x01"], "flags": [1, 2]}), "accounts"),
            Some(1)
        );
        assert_eq!(
            item_count(&j!({"n": "7"}), "entries"),
            Some(7),
            "a rollover's n, decimal"
        );
        assert_eq!(item_count(&j!({"n": 9}), "entries"), Some(9));
        assert_eq!(item_count(&j!({"legs": []}), "legs"), Some(0));
        // K2: mtxCreateToken's TokenConfig.legs, in the op's extra (the message carries only its hash)
        let cfg = j!({"config": {"name": "W", "legs": [{}, {}, {}, {}]}});
        assert_eq!(
            super::item_count(&cfg, &j!({"initHash": "0x01"}), "legs"),
            Some(4),
            "TokenConfig.legs"
        );
        assert_eq!(
            super::item_count(&j!({"config": {"legs": []}}), &none, "legs"),
            Some(0)
        );
        assert_eq!(
            super::item_count(&cfg, &j!({"legs": [{}]}), "legs"),
            Some(1),
            "the message's own first"
        );
        // P1: a signed rollover's skip marks added to n; none without the field
        assert_eq!(
            item_count(&j!({"n": 3, "skip": [5, 9]}), "entries"),
            Some(5),
            "n + len(skip)"
        );
        assert_eq!(
            item_count(&j!({"n": 0, "skip": [5]}), "entries"),
            Some(1),
            "marks only"
        );
        assert_eq!(
            item_count(&j!({"n": 2, "skip": "x"}), "entries"),
            None,
            "a skip not a list"
        );
        // P1, K2: an env publish's four arrays together
        let env = j!({"env": {"deps": ["0x01"], "params": ["0x02", "0x03"], "libs": ["0x04"], "libCodeHashes": ["0x05"]}});
        assert_eq!(
            item_count(&env, "env_items"),
            Some(5),
            "every element of the four arrays"
        );
        let empty = j!({"env": {"deps": [], "params": [], "libs": [], "libCodeHashes": []}});
        assert_eq!(item_count(&empty, "env_items"), Some(0));
        assert_eq!(
            item_count(&j!({"env": {"deps": []}}), "env_items"),
            None,
            "an array missing"
        );
        // K2: the DEX cancel's one order; a list of them counted
        assert_eq!(
            item_count(&j!({"order": {"nonce": "1"}}), "orders"),
            Some(1),
            "the SDK's one order"
        );
        assert_eq!(item_count(&j!({"orders": [{}, {}]}), "orders"), Some(2));
        assert_eq!(item_count(&j!({"order": "0x01"}), "orders"), None);
        // K1: a rollover's n held to the set's ROLL_MAX (control: n at ROLL_MAX itself); every other count unclamped; a
        // build without a set (no PQZ entry) reads n as given
        let huge = alloy::primitives::U256::MAX.to_string();
        if let Some(m) = roll_max() {
            assert_eq!(item_count(&j!({"n": m.to_string()}), "entries"), Some(m));
            for n in [j!(m + 1), j!(huge), j!(u64::MAX)] {
                assert_eq!(item_count(&j!({"n": n}), "entries"), Some(m), "{n}");
            }
            // P1: n clamped first, then the skip marks added
            assert_eq!(
                item_count(&j!({"n": huge, "skip": [1, 2]}), "entries"),
                Some(m + 2)
            );
        } else {
            assert_eq!(item_count(&j!({"n": 1_000}), "entries"), Some(1_000));
            assert_eq!(item_count(&j!({"n": huge}), "entries"), None);
        }
        let legs = vec![j!({}); (COUNT_MAX + 1) as usize];
        assert_eq!(
            item_count(&j!({"legs": legs}), "legs"),
            Some(COUNT_MAX + 1),
            "not clamped"
        );
        for (m, item) in [
            (j!({"n": "0x07"}), "entries"),
            (j!({"n": "-1"}), "entries"),
            (j!({"uas": "0x01"}), "accounts"),
            (j!({"legs": [{}]}), "accounts"),
            (multi.clone(), "members"),
            (multi.clone(), "u"),
            (j!({}), "legs"),
        ] {
            assert_eq!(item_count(&m, item), None, "{m} {item}");
        }
    }

    /// K1: a rollover whose `n` is far above the contract's bound is quoted at `ROLL_MAX` entries, not refused; a count of
    /// another item above `COUNT_MAX` is still `GasCountUnknown` (each read by `item_count` from the operation's message).
    #[test]
    fn a_huge_rollover_is_quoted_at_roll_max() {
        use serde_json::json as j;
        let quote = |item: &str, message: serde_json::Value| {
            let mut r = rows(1_000, 10);
            r.base[0].per_item = per_item(item, 30_000);
            let count = |i: &str| item_count(&serde_json::Value::Null, &message, i);
            lookup_by(
                &r,
                &[],
                &[],
                None,
                K,
                &OpGas {
                    variant: None,
                    count: &count,
                    ..OpGas::PLAIN
                },
            )
            .map(|f| f.map(|f| f.0))
            .map_err(|e| e.code())
        };
        let huge = j!({"n": alloy::primitives::U256::MAX.to_string()});
        match roll_max() {
            Some(m) => assert_eq!(quote("entries", huge), Ok(Some(1_010 + 30_000 * m))),
            None => assert_eq!(
                quote("entries", huge),
                Err("GasCountUnknown"),
                "no set: no bound to hold it to"
            ),
        }
        assert_eq!(
            quote("entries", j!({"n": 3})),
            Ok(Some(1_010 + 90_000)),
            "control: below the bound"
        );
        let legs = |n: u64| j!({"legs": vec![j!(0); n as usize]});
        assert_eq!(
            quote("legs", legs(COUNT_MAX)),
            Ok(Some(1_010 + 30_000 * COUNT_MAX)),
            "control: the cap"
        );
        assert_eq!(quote("legs", legs(COUNT_MAX + 1)), Err("GasCountUnknown"));
    }

    /// K1: `ROLL_MAX` per set equals the generated `PqzSet.sol` of that set, in the order of `scaas_ua::build::PQZ_SETS`.
    #[test]
    fn roll_max_is_the_sets_own() {
        for (set, want) in [
            "n2048-kmax1024",
            "n2304-kmax4096",
            "n2560-kmax16384",
            "n2816-kmax65536",
        ]
        .iter()
        .zip(ROLL_MAX)
        {
            let path = format!(
                "{}/../../pqz-core/params/sets/{set}/PqzSet.sol",
                env!("CARGO_MANIFEST_DIR")
            );
            let src = std::fs::read_to_string(path).unwrap();
            let line = src
                .lines()
                .find(|l| l.contains("uint256 internal constant ROLL_MAX = "))
                .unwrap();
            let got: u64 = line
                .split("= ")
                .nth(1)
                .unwrap()
                .trim_end_matches(';')
                .trim()
                .parse()
                .unwrap();
            assert_eq!(got, want, "{set}");
        }
        // the build's set picks its own figure
        let pinned = [
            (cfg!(feature = "pqz-set-n2048-kmax1024"), 80),
            (cfg!(feature = "pqz-set-n2304-kmax4096"), 64),
            (cfg!(feature = "pqz-set-n2560-kmax16384"), 48),
            (cfg!(feature = "pqz-set-n2816-kmax65536"), 32),
        ];
        assert_eq!(roll_max(), pinned.iter().find(|p| p.0).map(|p| p.1));
    }

    /// I1, the parse: `item` and `per_item` together on base and verify rows (`GasItemUnpaired` otherwise), `item` one the SDK
    /// reads (`GasItemUnknown` otherwise), `per_item` `{gas 1–2^24, base_count 0, source}` (`Argument` otherwise); a
    /// file without them reads unchanged. Each refusal beside its control.
    #[test]
    fn gas_table_per_item_parse() {
        let part =
            |g: u64, at: u64| format!(r#""per_item":{{"gas":{g},"base_count":{at},"source":"s"}}"#);
        let base = |f: &str| {
            file(
                &b(98_000, 97_947).replace(r#""source":"s""#, &format!(r#""source":"s",{f}"#)),
                "",
            )
        };
        let verify = |f: &str| {
            file(
                "",
                &v(289, 1_000, 900).replace(r#""source":"s""#, &format!(r#""source":"s",{f}"#)),
            )
        };
        let ok = format!(r#""item":"legs",{}"#, part(31_000, 0));
        assert_eq!(
            GasTable::parse(&base(&ok)).unwrap().rows.base[0].per_item,
            per_item("legs", 31_000)
        );
        let members = format!(r#""item":"members",{}"#, part(450, 0));
        assert_eq!(
            GasTable::parse(&verify(&members)).unwrap().rows.verify[0].per_item,
            per_item("members", 450)
        );
        assert_eq!(
            GasTable::parse(&file(&b(98_000, 97_947), ""))
                .unwrap()
                .rows
                .base[0]
                .per_item,
            None,
            "absent"
        );
        assert!(
            GasTable::parse(&base(&format!(r#""item":"entries",{}"#, part(1 << 24, 0)))).is_ok()
        );
        for item in ["env_items", "orders"] {
            let f = format!(r#""item":"{item}",{}"#, part(450, 0));
            assert_eq!(
                GasTable::parse(&base(&f)).unwrap().rows.base[0].per_item,
                per_item(item, 450),
                "{item}"
            );
        }
        for row in [base, verify] {
            for (f, code) in [
                (part(450, 0), "GasItemUnpaired"),
                (r#""item":"legs""#.to_string(), "GasItemUnpaired"),
                (
                    format!(r#""item":"uas",{}"#, part(450, 0)),
                    "GasItemUnknown",
                ),
                (
                    format!(r#""item":"Legs",{}"#, part(450, 0)),
                    "GasItemUnknown",
                ),
                (format!(r#""item":"legs",{}"#, part(450, 1)), "Argument"),
                (format!(r#""item":"legs",{}"#, part(0, 0)), "Argument"),
                (
                    format!(r#""item":"legs",{}"#, part((1 << 24) + 1, 0)),
                    "Argument",
                ),
                (
                    format!(r#""item":"env",{}"#, part(450, 0)),
                    "GasItemUnknown",
                ),
                (
                    format!(
                        r#""item":"legs",{}"#,
                        part(450, 0).replace(r#","source":"s""#, "")
                    ),
                    "Argument",
                ),
                (
                    format!(
                        r#""item":"legs",{}"#,
                        part(450, 0).replace(r#""base_count":0,"#, "")
                    ),
                    "Argument",
                ),
                (format!(r#""item":7,{}"#, part(450, 0)), "Argument"),
                (r#""item":"legs","per_item":450"#.to_string(), "Argument"),
                // the part checked even when unpaired: a broken file stays `Argument`
                (part(0, 0), "Argument"),
            ] {
                assert_eq!(GasTable::parse(&row(&f)).unwrap_err().code(), code, "{f}");
            }
        }
    }

    /// PR A review, finding 1: a key outside the format, at the top, on a base or verify row, or inside a row's `per_byte`,
    /// `per_item`, `save`, `fee_extra`, `ua_extra` or its `second_party`, is refused by name, `GasFieldUnknown`, never dropped
    /// from a quote; every key the format and the generator write is read (control: each part with all its keys, `calldata_gas`
    /// with its source keys, `stand_in`, `assumptions`, and the reference table).
    #[test]
    fn gas_table_unknown_key_refused() {
        let fig = r#"{"gas":1000,"measured":900,"source":"s"}"#;
        let full = format!(
            r#""calldata_gas":{{"k1":10}},"stand_in":"t","per_byte":{{"input":"data","gas":16,"source":"s"}},"save":{fig},"fee_extra":{fig},"ua_extra":{{"gas":1000,"measured":900,"source":"s","second_party":{{"measured":-5,"source":"s"}},"unmeasured":[],"from_kind":"token"}},"item":"legs","per_item":{{"gas":450,"base_count":0,"source":"s"}}"#
        );
        let base = |f: &str| {
            file(
                &b(98_000, 97_947).replace(r#""source":"s""#, &format!(r#""source":"s",{f}"#)),
                "",
            )
        };
        let verify = |f: &str| {
            file(
                "",
                &v(289, 1_000, 900).replace(r#""source":"s""#, &format!(r#""source":"s",{f}"#)),
            )
        };
        let top = |f: &str| file(&b(98_000, 97_947), "").replace(r#""assumptions":[]"#, f);
        let vfull = r#""margin":1000,"stand_in":"t","item":"members","per_item":{"gas":450,"base_count":0,"source":"s"}"#;
        for (t, what) in [
            (base(&full), "base"),
            (verify(vfull), "verify"),
            (top(r#""assumptions":["a"]"#), "top"),
        ] {
            assert!(GasTable::parse(&t).is_ok(), "control: {what}");
        }
        assert!(
            GasTable::parse_own(reference_file()).is_ok(),
            "control: the reference table"
        );
        for t in [
            top(r#""assumptions":[],"comment":"x""#),
            base(&format!(r#"{full},"per_iten":1"#)),
            base(&full.replace(r#""fee_extra""#, r#""fee_xtra""#)),
            base(&full.replace(r#""stand_in""#, r#""ua_extra ""#)),
            base(&full.replace(r#""input":"data""#, r#""input":"data","inptu":1"#)),
            base(&full.replace(r#""base_count":0"#, r#""base_count":0,"slope":1"#)),
            base(&full.replace(r#""save":{"gas":1000"#, r#""save":{"gas":1000,"extra":1"#)),
            base(&full.replace(
                r#""fee_extra":{"gas":1000"#,
                r#""fee_extra":{"gas":1000,"extra":1"#,
            )),
            base(&full.replace(r#""from_kind""#, r#""from_knd""#)),
            base(&full.replace(r#""measured":-5"#, r#""measured":-5,"gas":1"#)),
            verify(&format!(r#"{vfull},"margn":1"#)),
            verify(&vfull.replace(r#""base_count":0"#, r#""base_count":0,"x":1"#)),
            // a part of `ua_extra` only, never of a row
            base(&format!(
                r#"{full},"second_party":{{"measured":1,"source":"s"}}"#
            )),
        ] {
            assert_eq!(
                GasTable::parse(&t).unwrap_err().code(),
                "GasFieldUnknown",
                "{t}"
            );
        }
    }

    /// Owner 2026-11-19, rulings 1-3: a saving operation adds the row's `save` (a row without one does not answer); a fee > 0
    /// adds its `fee_extra` (a row without one adds nothing); the verify part adds 64 gas a byte of `sig_bytes`. Each beside
    /// its control.
    #[test]
    fn gas_save_fee_and_sig_bytes() {
        let mut r = rows(1_000, 10);
        let by = |r: &GasRows, saves: bool, fee: bool| {
            lookup_by(
                r,
                &[],
                &[],
                None,
                K,
                &OpGas {
                    variant: None,
                    saves,
                    fee,
                    ..OpGas::PLAIN
                },
            )
            .unwrap()
            .map(|f| f.0)
        };
        assert_eq!(
            by(&r, false, true),
            Some(1_010),
            "no fee_extra: nothing added"
        );
        assert_eq!(
            by(&r, true, false),
            None,
            "a saving operation on a row without save"
        );
        r.base[0].save = Some(331_000);
        r.base[0].fee_extra = Some(126_000);
        assert_eq!(by(&r, false, false), Some(1_010));
        assert_eq!(by(&r, true, false), Some(1_010 + 331_000));
        assert_eq!(by(&r, false, true), Some(1_010 + 126_000));
        assert_eq!(by(&r, true, true), Some(1_010 + 331_000 + 126_000));
        r.verify[0].sig_bytes = 128;
        assert_eq!(by(&r, false, false), Some(1_010 + 64 * 128));
    }

    /// Owner 2026-11-19 (the sampled check's ruling 2 (b)): a verify row's `margin` is added with its gas, for the signer and
    /// for an attached signature of that kind alike; parsed 1–100,000, absent 0.
    #[test]
    fn gas_verify_margin() {
        let mut r = rows(1_000, 10);
        r.verify[0].margin = 1_000;
        assert_eq!(lookup(&r, &[], &[], None, K).map(|f| f.0), Some(2_010));
        r.verify.push(GasVerify {
            line: Default::default(),
            signer: 0x0102,
            gas: 5,
            sig_bytes: 0,
            margin: 2_000,
            per_item: None,
        });
        let op = OpGas {
            variant: None,
            attached: Some(Some(0x0102)),
            ..OpGas::PLAIN
        };
        assert_eq!(
            lookup_by(&r, &[], &[], None, K, &op).unwrap().map(|f| f.0),
            Some(2_010 + 2_005),
            "the attached kind's margin too"
        );
        let with = |m: &str| {
            file(
                "",
                &v(306, 3_000, 2_100).replace(r#""sig_bytes":0"#, &format!(r#""sig_bytes":0,{m}"#)),
            )
        };
        assert_eq!(
            GasTable::parse(&with(r#""margin":1000"#))
                .unwrap()
                .rows
                .verify[0]
                .margin,
            1_000
        );
        // no `margin`: 0 (the control's filler key `"x"` is refused since the PR A review's finding 1)
        assert_eq!(
            GasTable::parse(&file("", &v(306, 3_000, 2_100)))
                .unwrap()
                .rows
                .verify[0]
                .margin,
            0
        );
        assert_eq!(
            GasTable::parse(&with(r#""x":0"#)).unwrap_err().code(),
            "GasFieldUnknown"
        );
        for bad in [r#""margin":0"#, r#""margin":100001"#, r#""margin":"1000""#] {
            assert!(GasTable::parse(&with(bad)).is_err(), "{bad}");
        }
    }

    /// Owner 2026-11-19, A1 and G1: a derived-UA signer, or an attached signature's derived owner, adds the row's `ua_extra`
    /// once, the native key nothing; a row without one adds nothing. Each beside its control.
    #[test]
    fn gas_ua_extra_for_a_derived_signer() {
        let mut r = rows(1_000, 10);
        r.verify = ACCEPTED_SIGNERS
            .iter()
            .map(|s| GasVerify {
                line: Default::default(),
                signer: *s,
                gas: if *s == 0x0101 { 10 } else { 0 },
                sig_bytes: 0,
                margin: 0,
                per_item: None,
            })
            .collect();
        let by = |r: &GasRows, signer: u16| {
            lookup(r, &[], &[], None, ("mtxPay", "token", signer, false)).map(|f| f.0)
        };
        assert_eq!(by(&r, 0x0101), Some(1_010), "no ua_extra: nothing added");
        r.base[0].ua_extra = Some(14_000);
        assert_eq!(by(&r, 0x0101), Some(1_010 + 14_000), "a derived signer");
        assert_eq!(by(&r, NATIVE_EVM), Some(1_000), "the native key");
        // G1: the attached signature's owner is debited too (`mtxPayWithPayeeFee`'s payer under the signing payee): a derived
        // payer (or one of unknown kind) under a native payee adds it; native both: not; derived both: once
        let with = |signer: u16, attached| {
            let op = OpGas {
                variant: None,
                attached: Some(attached),
                ..OpGas::PLAIN
            };
            lookup_by(&r, &[], &[], None, ("mtxPay", "token", signer, false), &op)
                .unwrap()
                .map(|f| f.0)
        };
        assert_eq!(
            with(NATIVE_EVM, Some(0x0101)),
            Some(1_000 + 10 + 14_000),
            "a derived payer, a native payee"
        );
        assert_eq!(
            with(NATIVE_EVM, None),
            Some(1_000 + 10 + 14_000),
            "a payer of unknown kind (the dearest verify: 0x0101's 10 here)"
        );
        assert_eq!(
            with(NATIVE_EVM, Some(NATIVE_EVM)),
            Some(1_000),
            "native both"
        );
        assert_eq!(
            with(0x0101, Some(0x0101)),
            Some(1_010 + 14_000 + 10),
            "derived both: once"
        );
    }

    /// PR A review, finding 4: an entry that debits a third party adds the row's `ua_extra` when that holder is (or may be) a
    /// derived UA, under a native signer too, once; a native holder adds nothing. `holder_derived` reads it:
    /// `mtxOperatorTransfer`'s `account`, `mtxForceTransfer`'s record holder (not in the message: derived), no other entry.
    #[test]
    fn gas_ua_extra_for_a_derived_holder() {
        let mut r = rows(1_000, 10);
        r.base[0].entry = "mtxOperatorTransfer".into();
        r.base[0].kind = "gov_router".into();
        r.base[0].ua_extra = Some(15_000);
        r.verify.push(GasVerify {
            line: Default::default(),
            signer: NATIVE_EVM,
            gas: 0,
            sig_bytes: 0,
            margin: 0,
            per_item: None,
        });
        let by = |signer: u16, holder: bool| {
            let op = OpGas {
                variant: None,
                holder,
                ..OpGas::PLAIN
            };
            let key = ("mtxOperatorTransfer", "gov_router", signer, false);
            lookup_by(&r, &[], &[], None, key, &op)
                .unwrap()
                .map(|f| f.0)
        };
        assert_eq!(
            by(NATIVE_EVM, false),
            Some(1_000),
            "native signer, native holder"
        );
        assert_eq!(
            by(NATIVE_EVM, true),
            Some(1_000 + 15_000),
            "native signer, derived holder"
        );
        assert_eq!(by(0x0101, true), Some(1_010 + 15_000), "derived both: once");
        let native = format!("0x{}{}", "00".repeat(12), "ab".repeat(20));
        let derived = format!("0x{}", "5c".repeat(32));
        assert!(scaas_ua::in_native_space(
            &super::super::unhex(&native).unwrap().try_into().unwrap()
        ));
        let msg = |a: &str| serde_json::json!({"from": native, "account": a, "to": native});
        assert!(
            !holder_derived("mtxOperatorTransfer", &msg(&native)),
            "a native holder"
        );
        assert!(
            holder_derived("mtxOperatorTransfer", &msg(&derived)),
            "a derived holder"
        );
        assert!(
            holder_derived("mtxOperatorTransfer", &serde_json::json!({})),
            "unreadable: derived"
        );
        assert!(
            holder_derived("mtxForceTransfer", &msg(&native)),
            "the record's holder: derived"
        );
        for e in ["mtxPay", "mtxFreeze", "mtxMintToUA", "mtxGrantRole"] {
            assert!(
                !holder_derived(e, &msg(&derived)),
                "{e}: no third-party debit"
            );
        }
    }

    /// Owner 2026-11-19, ruling 4 (A2: the attached signature): a second signature adds its kind's verify gas, not its
    /// `sig_bytes` (A3: its bytes are in the unsigned calldata already); of an unknown kind, the most expensive of the accepted
    /// kinds, and no answer when one of them has no row.
    #[test]
    fn gas_second_signature() {
        let mut r = rows(1_000, 10);
        r.verify = ACCEPTED_SIGNERS
            .iter()
            .map(|s| GasVerify {
                line: Default::default(),
                signer: *s,
                gas: u64::from(*s),
                sig_bytes: 1,
                margin: 0,
                per_item: None,
            })
            .collect();
        let by = |r: &GasRows, attached| {
            lookup_by(
                r,
                &[],
                &[],
                None,
                K,
                &OpGas {
                    variant: None,
                    attached,
                    ..OpGas::PLAIN
                },
            )
            .unwrap()
            .map(|f| f.0)
        };
        let own = 1_000 + 0x0101 + 64;
        assert_eq!(by(&r, None), Some(own));
        assert_eq!(
            by(&r, Some(Some(0x0102))),
            Some(own + 0x0102),
            "the attached kind's verify gas, not its bytes"
        );
        assert_eq!(by(&r, Some(Some(0))), Some(own));
        assert_eq!(
            by(&r, Some(None)),
            Some(own + 0x0135),
            "unknown: the most expensive"
        );
        r.verify[3].gas = 1_000_000;
        assert_eq!(by(&r, Some(None)), Some(own + 1_000_000));
        assert_eq!(by(&r, Some(Some(0x0120))), None, "a kind without a row");
        r.verify.retain(|v| v.signer != 0x0133);
        assert_eq!(by(&r, Some(None)), None, "an accepted kind without a row");
    }

    /// Owner 2026-11-19, ruling 5: `mtxExecute`'s app figure is its inner call's, added to the rows; without it, or without
    /// the rows, no figure (never the app's as a total); another entry keeps the app figure as one total.
    #[test]
    fn gas_execute_inner_call() {
        let mut r = rows(1_000, 10);
        r.base[0].entry = EXECUTE.into();
        let ex = (EXECUTE, "token", 0x0101, false);
        assert_eq!(
            lookup(&r, &[], &[], Some(500), ex).map(|f| f.0),
            Some(1_510)
        );
        assert_eq!(lookup(&r, &[], &[], None, ex), None);
        assert_eq!(lookup(&GasRows::default(), &[], &[], Some(500), ex), None);
        assert_eq!(
            lookup(&GasRows::default(), &[], &[], Some(500), K),
            Some((500, GasSources::both(GasFrom::App)))
        );
        assert_eq!(
            lookup(&r, &[], &[], Some(500), K),
            Some((500, GasSources::both(GasFrom::App)))
        );
    }

    /// Owner 2026-11-19, G3: a quote counted the unsigned calldata plus its verify row's `sig_bytes` when the verify part
    /// came from a row (the same row, by the same order), the unsigned calldata only for an app's figure, an estimate or no
    /// source; once signed, the bytes beyond that at 64 gas a byte with the margin, never below the quote.
    #[test]
    fn signed_gas_counts_the_real_signature() {
        let mut r = rows(1_000, 10);
        r.verify[0].sig_bytes = 128;
        let mut m = rows(1_000, 10);
        m.verify[0].sig_bytes = 200;
        let tables = vec![table("vault", m)];
        let opt = all(&["vault"]);
        let c = |chain: &GasRows, from: Option<GasSources>| {
            counted_bytes(
                chain,
                &opt,
                &tables,
                0x0101,
                &[],
                None,
                &crate::line::BY_PRECOMPILE,
                from.as_ref(),
                500,
                (None, Check::None),
            )
        };
        assert_eq!(c(&r, Some(GasSources::both(GasFrom::Chain))), 628);
        assert_eq!(
            c(
                &GasRows::default(),
                Some(src(GasFrom::Chain, module("vault")))
            ),
            700,
            "the module's row, as the quote found it"
        );
        for f in [
            Some(GasSources::both(GasFrom::App)),
            Some(GasSources::both(GasFrom::Estimate)),
            None,
        ] {
            assert_eq!(c(&r, f.clone()), 500, "{f:?}");
        }
        let tx = TxGas {
            intrinsic: 21_000,
            per_byte: 64,
            standard_byte: 16,
            from: GasFrom::Chain,
        };
        // (regular, whole) at 628 counted bytes, its standard side the larger: 21,000 + 16 × 628 + 58,952 of execution
        let at = |counted, signed| signed_gas((90_000, 95_000), counted, signed, &tx, true);
        assert_eq!(at(628, 628), (90_000, 95_000));
        assert_eq!(at(628, 600), (90_000, 95_000), "never lowered");
        assert_eq!(at(628, 629), (90_016, 95_016), "the standard side's byte");
        // 1,300 bytes: the floor, 21,000 + 64 × 1,300, is now the larger
        assert_eq!(at(628, 1_300), (104_200, 109_200));
        // an app's figure has no split: the floor's byte
        let app = |signed| signed_gas((95_000, 95_000), 628, signed, &tx, false);
        assert_eq!((app(628), app(629)), ((95_000, 95_000), (95_064, 95_064)));
    }

    /// Ruling 4: the attached signature's kind, read from `payerSig` and the payment's `from`; I3: from `consent` and
    /// `newAuditor`.
    #[test]
    fn attached_signature_kind() {
        let kd = vec![7u8; 64];
        let ua = scaas_ua::ua_of(0x0101, &kd).unwrap();
        let native = format!("0x{}{}", "00".repeat(12), "ab".repeat(20));
        let msg = |from: &str| serde_json::json!({"payment": {"from": from, "batch": "1", "validUntil": "9"}});
        let sig = |kd: &str, members: serde_json::Value| serde_json::json!({"payerSig": {"keyData": kd, "signature": "0x01", "members": members}});
        let none = serde_json::json!([]);
        assert_eq!(attached_kind(&serde_json::json!({}), &msg(&native)), None);
        assert_eq!(
            attached_kind(&sig("0x", none.clone()), &msg(&native)),
            Some(Some(0))
        );
        assert_eq!(
            attached_kind(
                &sig(&super::super::hex(&kd), none.clone()),
                &msg(&super::super::hex(&ua))
            ),
            Some(Some(0x0101))
        );
        assert_eq!(
            attached_kind(&sig("0x", none.clone()), &msg(&super::super::hex(&ua))),
            Some(None),
            "a stored kind's empty key data"
        );
        assert_eq!(
            attached_kind(&sig(&super::super::hex(&kd), none), &msg(&native)),
            Some(None),
            "no kind's id"
        );
        assert_eq!(
            attached_kind(&sig("0x", serde_json::json!([{}])), &msg(&native)),
            Some(Some(MSIG)),
            "members: an `msig`'s"
        );
        // I3: mtxSetAuditorUA's consent, signed by the new auditor (`message.newAuditor`)
        let consent = |kd: &str| serde_json::json!({"consent": {"keyData": kd, "signature": "0x01", "members": []}});
        let aud = |a: &str| serde_json::json!({"from": native, "target": "0x01", "newAuditor": a, "epoch": 1});
        assert_eq!(
            attached_kind(
                &consent(&super::super::hex(&kd)),
                &aud(&super::super::hex(&ua))
            ),
            Some(Some(0x0101)),
            "the auditor's kind"
        );
        assert_eq!(
            attached_kind(&consent("0x"), &aud(&super::super::hex(&ua))),
            Some(None),
            "a stored kind's consent: the worst kind"
        );
        assert_eq!(
            attached_kind(&consent(&super::super::hex(&kd)), &aud(&native)),
            Some(None),
            "the consent's key is not the auditor's"
        );
        assert_eq!(
            attached_kind(&serde_json::json!({}), &aud(&native)),
            None,
            "none attached"
        );
    }

    /// The new optional fields' parse: `save` and `fee_extra` held like a figure and positive, `sig_bytes` bounded.
    #[test]
    fn gas_table_extra_fields_parse() {
        let base = |f: &str| {
            file(
                &b(98_000, 97_947).replace(r#""source":"s""#, &format!(r#""source":"s",{f}"#)),
                "",
            )
        };
        let ok = GasTable::parse(&base(
            r#""save":{"gas":331000,"measured":330657,"source":"s"},"fee_extra":{"gas":126000,"measured":125468,"source":"s"}"#,
        ))
        .unwrap();
        assert_eq!(
            (ok.rows.base[0].save, ok.rows.base[0].fee_extra),
            (Some(331_000), Some(126_000))
        );
        for bad in [
            r#""save":{"gas":330000,"measured":330657,"source":"s"}"#,
            r#""save":{"gas":331500,"measured":330657,"source":"s"}"#,
            r#""save":{"gas":331000,"measured":330657}"#,
            r#""save":{"gas":0,"measured":0,"source":"s"}"#,
            r#""fee_extra":{"gas":127000,"measured":125468,"source":"s"}"#,
            r#""fee_extra":1000"#,
            r#""ua_extra":{"gas":15000,"measured":13475,"source":"s"}"#,
            r#""ua_extra":{"gas":0,"measured":0,"source":"s"}"#,
            r#""ua_extra":14000"#,
        ] {
            assert!(GasTable::parse(&base(bad)).is_err(), "{bad}");
        }
        assert_eq!(
            GasTable::parse(&base(
                r#""ua_extra":{"gas":14000,"measured":13475,"source":"s"}"#
            ))
            .unwrap()
            .rows
            .base[0]
                .ua_extra,
            Some(14_000)
        );
        let verify = |f: &str| {
            file(
                "",
                &v(257, 1_000, 900)
                    .replace(r#","sig_bytes":0"#, "")
                    .replace(r#""source":"s""#, &format!(r#""source":"s",{f}"#)),
            )
        };
        assert_eq!(
            GasTable::parse(&verify(r#""sig_bytes":65536"#))
                .unwrap()
                .rows
                .verify[0]
                .sig_bytes,
            65_536
        );
        for bad in [
            r#""sig_bytes":65537"#,
            r#""sig_bytes":-1"#,
            r#""sig_bytes":"96""#,
        ] {
            assert!(GasTable::parse(&verify(bad)).is_err(), "{bad}");
        }
    }

    /// Owner 2026-11-19, A4: a verify row without `sig_bytes` is refused by name (`GasSigBytesMissing`), the reference
    /// signer's row too; the same file with it parses; a file broken otherwise stays `Argument`.
    #[test]
    fn gas_verify_row_without_sig_bytes_is_refused() {
        let without = |r: String| r.replace(r#","sig_bytes":0"#, "");
        for row in [v(257, 1_000, 900), v(0, 0, 0)] {
            assert!(GasTable::parse(&file("", &row)).is_ok(), "{row}");
            let e = GasTable::parse(&file("", &without(row.clone()))).unwrap_err();
            assert_eq!(e.code(), "GasSigBytesMissing", "{row}");
        }
        let broken = file("", &without(v(257, 1_000, 900))).replace(r#""v":2"#, r#""v":1"#);
        assert_eq!(GasTable::parse(&broken).unwrap_err().code(), "Argument");
    }

    #[test]
    fn gas_table_per_byte_parse() {
        let with = |p: &str| {
            file(
                &b(98_000, 97_947).replace(
                    r#""source":"s""#,
                    &format!(r#""source":"s","per_byte":{p}"#),
                ),
                "",
            )
        };
        let ok = GasTable::parse(&with(r#"{"input":"meta.body","gas":9,"source":"s"}"#)).unwrap();
        assert_eq!(
            ok.rows.base[0].per_byte,
            Some(GasPerByte {
                input: "meta.body".into(),
                gas: 9,
                regular: None,
                measured_max: None,
            })
        );
        assert!(GasTable::parse(&with(r#"{"input":"data","gas":1000,"source":"s"}"#)).is_ok());
        for bad in [
            r#"{"input":"other","gas":9,"source":"s"}"#,
            r#"{"input":"data","gas":0,"source":"s"}"#,
            r#"{"input":"data","gas":1001,"source":"s"}"#,
            r#"{"input":"data","gas":9}"#,
            r#"{"input":"data","gas":9,"source":""}"#,
            r#"{"gas":9,"source":"s"}"#,
        ] {
            assert!(GasTable::parse(&with(bad)).is_err(), "{bad}");
        }
    }

    /// docs/clients/scaas-sdk.md#gas-bytes-kept, points 1, 3 and 4: the regular part a byte 0-1,000, the whole figure then at
    /// or above it and at most a counted item's bound, its range named; the part's regular figure without the row's, and of an
    /// input kept in state either without the other, `GasItemUnpaired`. Each refusal beside its control.
    #[test]
    fn gas_table_kept_bytes_parse() {
        const OWN: &str = r#","regular":{"gas":47000,"measured":46700,"source":"s"}"#;
        let parse = |input: &str, part: &str, own: &str| {
            let row = format!(
                r#""source":"s","per_byte":{{"input":"{input}","source":"s",{part}}}{own}"#
            );
            GasTable::parse(&file(
                &b(98_000, 97_947).replace(r#""source":"s""#, &row),
                "",
            ))
            .map(|t| t.rows.base[0].per_byte.clone().unwrap())
            .map_err(|e| e.code())
        };
        let env = |part: &str, own: &str| parse("args.env", part, own);
        let split = r#""gas":1538,"regular":2,"measured_max":24416"#;
        assert_eq!(
            env(split, OWN),
            Ok(GasPerByte {
                input: "args.env".into(),
                gas: 1_538,
                regular: Some(2),
                measured_max: Some(24_416),
            })
        );
        // the bounds: the regular part's own, the whole figure's
        for (part, ok) in [
            (r#""gas":1538,"regular":1000,"measured_max":1"#, true),
            (r#""gas":1538,"regular":1001,"measured_max":1"#, false),
            (r#""gas":16777216,"regular":2,"measured_max":1"#, true),
            (r#""gas":16777217,"regular":2,"measured_max":1"#, false),
            (r#""gas":2,"regular":2,"measured_max":1"#, true),
            (r#""gas":1,"regular":2,"measured_max":1"#, false),
            (r#""gas":1538,"regular":2,"measured_max":0"#, false),
            (r#""gas":1538,"regular":2"#, false),
            (r#""gas":1538,"regular":"2","measured_max":1"#, false),
        ] {
            let got = env(part, OWN);
            assert_eq!(got.is_ok(), ok, "{part}: {got:?}");
            assert!(ok || got == Err("Argument"), "{part}");
        }
        // one figure keeps its bound
        assert!(parse("data", r#""gas":1000"#, "").is_ok());
        assert_eq!(parse("data", r#""gas":1001"#, ""), Err("Argument"));
        // the two regular figures together, either way
        assert_eq!(env(split, ""), Err("GasItemUnpaired"), "the row's missing");
        assert_eq!(
            env(r#""gas":900"#, OWN),
            Err("GasItemUnpaired"),
            "the part's missing"
        );
        assert_eq!(parse("data", split, ""), Err("GasItemUnpaired"));
        // bytes that are not kept are regular whole: a row may name its own regular figure beside such a part
        assert!(parse("meta.body", r#""gas":9"#, OWN).is_ok());
    }

    /// Owner 2026-11-19 (part 3b, ruling 6): every entry the SDK prepares is either quotable from the reference table (a
    /// base row on both lane states, `QUOTABLE`) or listed as not measured yet (`UNMEASURED`), never both, none missing; the
    /// verify rows cover every accepted signer kind (the native key, 0x0101-0x0108, 0x0130-0x0135), each with its
    /// `sig_bytes` (ruling 2).
    #[test]
    fn reference_table_covers_every_quotable_key() {
        use super::super::prepared::signed_rows;
        use super::super::prepared::{BY_FORM, BY_VARIANT, QUOTABLE, UNMEASURED};
        use scaas_ua::wallet::entries::unsigned_rows;
        let t = GasTable::parse_own(reference_file()).unwrap();
        let mut preparable: Vec<(String, String)> = signed_rows()
            .filter(|r| !r.entry.is_empty()) // a struct without an entry of its own
            .flat_map(|r| r.kinds.iter().map(|k| (r.entry.to_string(), k.to_string())))
            .chain(
                ["token", "zether", "pqz"]
                    .map(|k| ("mtxExecuteTransfer".to_string(), k.to_string())),
            )
            // the pool entries without a typed row
            .chain(
                unsigned_rows()
                    .into_iter()
                    .map(|r| (r.entry.to_string(), r.kind.to_string())),
            )
            .collect();
        preparable.sort();
        preparable.dedup();
        let pairs = |l: &[(&str, &[&str])]| -> Vec<(String, String)> {
            l.iter()
                .flat_map(|(e, ks)| ks.iter().map(|k| (e.to_string(), k.to_string())))
                .collect()
        };
        let (q, u, v) = (pairs(QUOTABLE), pairs(UNMEASURED), pairs(BY_VARIANT));
        let f = pairs(BY_FORM);
        let mut both: Vec<_> = q.iter().chain(&u).chain(&v).chain(&f).cloned().collect();
        both.sort();
        let n = both.len();
        both.dedup();
        assert_eq!(both.len(), n, "a key in both lists or twice");
        assert_eq!(
            both, preparable,
            "the two lists are every entry the SDK prepares"
        );
        for (e, k) in &q {
            for fresh in [true, false] {
                assert!(
                    t.rows
                        .base
                        .iter()
                        .any(|b| b.key() == (e.as_str(), k.as_str(), fresh)),
                    "{e} {k} {fresh}"
                );
            }
        }
        for (e, k) in &v {
            let rows = || t.rows.base.iter().filter(|b| b.entry == *e && b.kind == *k);
            assert!(rows().count() > 0 && rows().all(|b| b.fresh), "{e} {k}");
        }
        for (e, k) in &f {
            for form in 0..8 {
                let kind = format!("{k}.{form:03b}");
                let mut rows = t.rows.base.iter();
                let row = rows.find(|b| b.key() == (e.as_str(), kind.as_str(), true));
                assert!(row.is_some_and(|b| b.variant.is_none()), "{e} {kind}");
            }
        }
        for (e, k) in &u {
            assert!(
                !t.rows.base.iter().any(|b| b.entry == *e && b.kind == *k),
                "{e} {k} measured: move it"
            );
        }
        for s in ACCEPTED_SIGNERS {
            let v = t.rows.verify.iter().find(|v| v.signer == s);
            assert!(
                v.is_some_and(|v| v.sig_bytes > 0),
                "signer {s:#06x}: a row with sig_bytes"
            );
        }
    }

    /// bls-multi Task 16 (spec 2026-11-19-bls12381-multi §8.4, owner ruling R2-Q2 / I1): the reference table's
    /// `registerBlsMulti` base row and signer 289's verify row each quote `gas + per_item × n`, `n` the group's member count
    /// (`members`), and the quote is at or above the forge measurement at n = 2, 16, 32, 64
    /// (`account_registerBlsMulti_n<n>_fresh_registry`, `verify_0x0121_n<n>`); without the count the row refuses
    /// (`GasCountUnknown`), never a figure at a count of 0.
    #[test]
    fn gas_bls_multi_rows_quote_by_members() {
        let t = GasTable::parse_own(reference_file()).unwrap();
        let b = t
            .rows
            .base
            .iter()
            .find(|b| b.key() == ("registerBlsMulti", "account", true))
            .unwrap();
        let v = t.rows.verify.iter().find(|v| v.signer == 0x0121).unwrap();
        let (bp, vp) = (b.per_item.clone().unwrap(), v.per_item.clone().unwrap());
        assert_eq!((bp.item.as_str(), vp.item.as_str()), ("members", "members"));
        let m = sdk_gas_pins();
        let reference = [REFERENCE.to_string()];
        let empty = GasRows {
            base: vec![],
            verify: vec![],
        };
        // M18: the reference row was measured up to 64 members: a group of 65 is refused, never extrapolated
        assert_eq!(bp.measured_max, Some(64));
        assert_eq!(
            registration_gas(
                &empty,
                &reference,
                std::slice::from_ref(&t),
                "registerBlsMulti",
                65
            )
            .map_err(|e| e.code()),
            Err("GasCountUnknown")
        );
        for n in [2u64, 16, 32, 64] {
            let tables = std::slice::from_ref(&t);
            let (g, r, from) = registration_gas(&empty, &reference, tables, "registerBlsMulti", n)
                .unwrap()
                .unwrap();
            assert_eq!(from, GasFrom::Reference);
            assert_eq!(g, b.gas + bp.gas * n, "base: gas + per_item × {n}");
            let measured = m[format!("account_registerBlsMulti_n{n}_fresh_registry")]
                .as_u64()
                .unwrap();
            assert!(g >= measured, "base n {n}: {g} < {measured}");
            // EIP-8037: the regular bound, the row's regular line, at or above the measured regular point
            assert_eq!(
                r,
                b.regular.unwrap() + bp.regular.unwrap() * n,
                "regular: its figure + slope × {n}"
            );
            let measured = m[format!("account_registerBlsMulti_n{n}_fresh_registry_regular")]
                .as_u64()
                .unwrap();
            assert!(r >= measured, "regular n {n}: {r} < {measured}");
            let items = |p: &Option<GasPerItem>| Some(p.as_ref().map_or(0, |p| p.gas * n));
            let ((vg, _), _) = verify_part(
                &empty,
                &reference,
                std::slice::from_ref(&t),
                0x0121,
                None,
                &[],
                &items,
            )
            .unwrap();
            assert_eq!(vg, v.gas + vp.gas * n, "verify: gas + per_item × {n}");
            let measured = m[format!("verify_0x0121_n{n}")].as_u64().unwrap();
            assert!(vg >= measured, "verify n {n}: {vg} < {measured}");
        }
        let tables = std::slice::from_ref(&t);
        assert!(
            matches!(
                registration_gas(
                    &empty,
                    &reference,
                    tables,
                    "registerBlsMulti",
                    COUNT_MAX + 1
                ),
                Err(SdkError::GasCountUnknown)
            ),
            "a count above COUNT_MAX: refused"
        );
        let mut other = t.clone();
        for b in other
            .rows
            .base
            .iter_mut()
            .filter(|b| b.entry == "registerBlsMulti")
        {
            b.per_item.as_mut().unwrap().item = "legs".into();
        }
        assert!(
            matches!(
                registration_gas(&empty, &reference, &[other], "registerBlsMulti", 2),
                Err(SdkError::GasCountUnknown)
            ),
            "a row counting another item: refused"
        );
        assert!(
            registration_gas(&empty, &[], tables, "registerBlsMulti", 2)
                .unwrap()
                .is_none(),
            "the reference not opted in: no figure"
        );
    }

    /// An `msig`'s verify part (test/gas/SdkGasVerify.t.sol `test_sdkGas_verifyMsigSum_*`, by hand here): its row by the slots
    /// that sign, each slot's own row, an inner `msig`'s row beside its slots', the bytes at the calldata's price and squared.
    /// No figure where a slot's kind has no row (a contract wallet) or counts something of its own (a group); refused by name
    /// where the slots are not known or above the row's `measured_max`; a row that counts nothing is the whole figure.
    #[test]
    fn msig_row_adds_its_slots() {
        let m = sdk_gas_pins();
        let pin = |k: &str| m[format!("verify_0x0120_{k}")].as_u64().unwrap();
        assert_eq!(
            (MSIG_MEMBER_BYTES, MSIG_MEMORY_DIVISOR),
            (pin("member_bytes"), pin("memory_divisor"))
        );
        let t = GasTable::parse_own(reference_file()).unwrap();
        let empty = GasRows {
            base: vec![],
            verify: vec![],
        };
        let by = |chain: &GasRows, t: &GasTable, slots: &[u16]| {
            let unknown = std::cell::Cell::new(false);
            let opt_in = [REFERENCE.to_string()];
            let tables = std::slice::from_ref(t);
            let g = msig_part(chain, &opt_in, tables, slots, None, &[0x0134], &unknown);
            (g.map(|g| g.0), unknown.get())
        };
        let row = |k: u16| {
            let v = t.rows.verify.iter().find(|v| v.signer == k).unwrap();
            (v.gas + v.margin, v.sig_bytes)
        };
        let ((own, own_len), (eoa, eoa_len), (slh, slh_len)) =
            (row(MSIG), row(NATIVE_EVM), row(0x0134));
        let each = t.rows.verify.iter().find(|v| v.signer == MSIG);
        let each = each.and_then(|v| v.per_item.as_ref()).unwrap().gas;
        assert_eq!(
            (own, each, own_len, eoa, eoa_len),
            (15_000, 11_443, 32, 0, 96)
        );
        // two EOA members: 2 x (192 + 96) = 576 bytes, 576^2 / 32,768 = 10
        let want = (15_000 + 2 * 11_443 + 10, 32 + 576);
        assert_eq!(by(&empty, &t, &[1, 1]), (Some(want), false));
        // an EOA, a PQ member, an inner msig and its two EOA slots: five slots, two msig rows
        let bytes = 5 * 192 + 3 * eoa_len + slh_len + own_len;
        let gas = 2 * own + 5 * each + slh + bytes * bytes / 32_768;
        let want = (gas, own_len + bytes);
        assert_eq!(
            by(&empty, &t, &[1, 0x0134, MSIG, 1, 1]),
            (Some(want), false)
        );
        // a member off its precompile: its own path's row
        let soft = verify_row(&t.rows, 0x0134, None, false, false).unwrap();
        assert_eq!(soft.line.path.as_deref(), Some(CACHE_PATH));
        let (tables, unknown) = (std::slice::from_ref(&t), std::cell::Cell::new(false));
        let opt_in = [REFERENCE.to_string()];
        let g = msig_part(&empty, &opt_in, tables, &[1, 0x0134], None, &[], &unknown);
        let bytes = 2 * 192 + eoa_len + soft.sig_bytes;
        let gas = own + 2 * each + soft.gas + bytes * bytes / 32_768;
        assert_eq!(g.unwrap().0, (gas, own_len + bytes));
        for no_row in [2, 0x0121] {
            assert_eq!(by(&empty, &t, &[1, no_row]), (None, false), "{no_row:#06x}");
        }
        assert_eq!(by(&empty, &t, &[]), (None, true), "the slots are not known");
        let mut capped = t.clone();
        let v = capped.rows.verify.iter_mut().find(|v| v.signer == MSIG);
        v.unwrap().per_item.as_mut().unwrap().measured_max = Some(2);
        assert!(by(&empty, &capped, &[1, 1]).0.is_some(), "at its bound");
        assert_eq!(by(&empty, &capped, &[1, 1, 1]), (None, true), "above it");
        let mut flat = verify_only(300_000);
        flat.verify[0].signer = MSIG;
        assert_eq!(by(&flat, &t, &[1, 2]), (Some((300_000, 0)), false));
        assert_eq!(by(&flat, &t, &[]), (Some((300_000, 0)), false));
        // attached to another's operation: its bytes are in that calldata already, the memory it is held in is not (A3)
        let (chain, tables) = (base_only(1_000), [t.clone()]);
        let attached = |slots: &[u16]| {
            let op = OpGas {
                attached: Some(Some(MSIG)),
                attached_slots: slots,
                ..OpGas::PLAIN
            };
            let key = ("mtxPay", "token", NATIVE_EVM, false);
            lookup_by(&chain, &[REFERENCE.into()], &tables, None, key, &op)
                .map(|f| f.unwrap().0)
                .map_err(|e| e.code())
        };
        let plain = 1_000 + eoa + 64 * eoa_len;
        assert_eq!(attached(&[1, 1]), Ok(plain + 15_000 + 2 * 11_443 + 10));
        assert_eq!(attached(&[]), Err("GasCountUnknown"));
    }

    /// The bytes a self-relay's quote counted of an `msig`'s signature are its row's and its slots': what the signed calldata
    /// takes above them is added after signing (G3), once.
    #[test]
    fn msig_quote_counts_its_slots_bytes() {
        let t = GasTable::parse_own(reference_file()).unwrap();
        let empty = GasRows {
            base: vec![],
            verify: vec![],
        };
        let of = |signer, slots: &[u16], statement| {
            let (opt_in, tables) = ([REFERENCE.to_string()], std::slice::from_ref(&t));
            let from = GasSources::both(GasFrom::Reference);
            counted_bytes(
                &empty,
                &opt_in,
                tables,
                signer,
                slots,
                None,
                &[],
                Some(&from),
                1_000,
                (statement, Check::None),
            )
        };
        let by = |signer, slots: &[u16]| of(signer, slots, None);
        assert_eq!(by(MSIG, &[1, 1]), 1_000 + 32 + 2 * (192 + 96));
        // a statement is signed by the same slots, after the call is prepared: twice, whatever a single key's calldata has
        let two = 2 * (32 + 2 * (192 + 96));
        assert_eq!(of(MSIG, &[1, 1], Some(false)), 1_000 + two);
        assert_eq!(of(MSIG, &[1, 1], Some(true)), 1_000 + two);
        assert_eq!(by(NATIVE_EVM, &[]), 1_000 + 96, "control: another signer");
        assert_eq!(of(NATIVE_EVM, &[], Some(false)), 1_000 + 2 * 96);
        let signed = of(NATIVE_EVM, &[], Some(true));
        assert_eq!(signed, 1_000 + 96, "control: its statement is signed first");
    }

    /// bls-multi Task 17: an attached signature of unknown kind may be a `bls12381-multi` group's, whose n the SDK does not read:
    /// a row counting `members` is quoted at the kind's cap, 64 (controller call, owner auto-run 2026-11-19), so it may be the
    /// dearest; a known kind's count stays unread (`GasCountUnknown`, I1).
    #[test]
    fn gas_attached_unknown_counts_members_at_the_cap() {
        let mut r = rows(1_000, 10);
        r.verify = ACCEPTED_SIGNERS
            .iter()
            .map(|s| GasVerify {
                line: Default::default(),
                signer: *s,
                gas: if *s == 0x0135 { 5_000 } else { 0 },
                sig_bytes: 0,
                margin: 0,
                per_item: (*s == 0x0121).then(|| GasPerItem {
                    item: "members".into(),
                    gas: 100,
                    regular: None,
                    measured_max: None,
                }),
            })
            .collect();
        let by = |r: &GasRows, attached| {
            lookup_by(
                r,
                &[],
                &[],
                None,
                K,
                &OpGas {
                    variant: None,
                    attached,
                    ..OpGas::PLAIN
                },
            )
            .map(|f| f.map(|f| f.0))
        };
        assert_eq!(
            by(&r, Some(None)).unwrap(),
            Some(1_000 + 100 * 64),
            "the group's row at 64 members, dearer than 0x0135's 5,000"
        );
        assert!(
            matches!(by(&r, Some(Some(0x0121))), Err(SdkError::GasCountUnknown)),
            "a known group kind: its count unread"
        );
        r.verify.retain(|v| v.signer != 0x0121);
        assert_eq!(
            by(&r, Some(None)).unwrap(),
            None,
            "a table without the group's row: no answer"
        );
    }

    /// A verify row of `signer` with the line's columns.
    fn kp(
        signer: u16,
        gas: u64,
        path: Option<&str>,
        depth: u8,
        registry: Option<&str>,
    ) -> GasVerify {
        GasVerify {
            signer,
            gas,
            sig_bytes: 0,
            margin: 0,
            per_item: None,
            line: crate::GasLine {
                registry: registry.map(str::to_string),
                path: path.map(str::to_string),
                depth,
                write: false,
            },
        }
    }

    /// Spec 2026-12-21-pq-kind-path KP-13: the path is per kind. mldsa65 on a precompile-backed verifier, mldsa44 on the
    /// cache: each signer takes its own path's row, an operation holding both takes both, and a failed read of one (that
    /// kind left out of the answer) is the cached side for that kind only.
    #[test]
    fn mldsa_path_per_kind() {
        let reference = GasRows {
            base: vec![],
            verify: vec![
                kp(0x0131, 100_000, None, 0, None),
                kp(0x0131, 900_000, Some("cache"), 0, None),
                kp(0x0130, 80_000, None, 0, None),
                kp(0x0130, 700_000, Some("cache"), 0, None),
            ],
        };
        let tables = vec![table(REFERENCE, reference)];
        let opt = all(&[REFERENCE]);
        let chain = base_only(1_000);
        let quote = |signer: u16, attached: Option<Option<u16>>, pre: &[u16]| {
            let op = OpGas {
                variant: None,
                attached,
                precompiled: pre,
                ..OpGas::PLAIN
            };
            lookup_by(
                &chain,
                &opt,
                &tables,
                None,
                ("mtxPay", "token", signer, false),
                &op,
            )
            .unwrap()
            .map(|f| f.0)
        };
        let pre: &[u16] = &[0x0131];
        assert_eq!(
            quote(0x0131, None, pre),
            Some(1_000 + 100_000),
            "mldsa65: its precompile row"
        );
        assert_eq!(
            quote(0x0130, None, pre),
            Some(1_000 + 700_000),
            "mldsa44: its cache row"
        );
        assert_eq!(
            quote(0x0131, Some(Some(0x0130)), pre),
            Some(1_000 + 100_000 + 700_000),
            "one operation, both kinds: each its own row"
        );
        assert_eq!(
            quote(0x0130, Some(Some(0x0131)), pre),
            Some(1_000 + 700_000 + 100_000),
            "the attached kind on its own path"
        );
        // a failed read of mldsa65's verifier: its cached side; mldsa44 (read) on its precompile keeps its own
        let failed: &[u16] = &[0x0130];
        assert_eq!(
            quote(0x0131, Some(Some(0x0130)), failed),
            Some(1_000 + 900_000 + 80_000),
            "the failed kind alone on the cache"
        );
        // control: every kind on its precompile, the reference rows
        assert_eq!(
            quote(0x0131, Some(Some(0x0130)), &crate::line::PQ_VERIFY),
            Some(1_000 + 100_000 + 80_000)
        );
        // the chain profile's own ML-DSA rows, measured on that chain, as they are (review X-1)
        let own = GasRows {
            verify: vec![kp(0x0130, 55_000, None, 0, None)],
            ..base_only(1_000)
        };
        let op = OpGas {
            variant: None,
            precompiled: &[],
            ..OpGas::PLAIN
        };
        assert_eq!(
            lookup_by(
                &own,
                &opt,
                &tables,
                None,
                ("mtxPay", "token", 0x0130, false),
                &op
            )
            .unwrap()
            .map(|f| f.0),
            Some(1_000 + 55_000)
        );
    }

    /// Spec 2026-12-21-pq-kind-path KP-13, plan Task 16 (A-6): a Falcon row's verifier path (`precompile` or `solidity` at depth
    /// 0, none read as `solidity`) apart from the line's path. fndsa512 on a precompile, fndsa1024 on Solidity: each takes its
    /// own path's row, in a table and in the chain's own rows; a failed read (the kind left out) is the Solidity side; on a
    /// precompile over the reference rows alone (no `precompile` row) the Solidity row (today's answer); a line row of
    /// `0x0132` (`fallback` or `precompile`, depth >= 1) never answers a quote, never read as a verifier-path row.
    #[test]
    fn falcon_path_per_kind() {
        let reg = Some(REG_A);
        let data = GasRows {
            base: vec![],
            verify: vec![
                kp(0x0132, 2_000_000, None, 0, None),
                kp(0x0132, 40_000, Some("precompile"), 0, None),
                kp(0x0135, 4_000_000, Some("solidity"), 0, None),
                kp(0x0135, 60_000, Some("precompile"), 0, None),
                // the line's rows of no registry: carried, never quoted
                kp(0x0132, 9_000_000, Some("fallback"), 1, None),
                kp(0x0132, 10_000, Some("precompile"), 2, None),
            ],
        };
        let row = |rows: &GasRows, signer: u16, registry: Option<&str>, pre: &[u16], own: bool| {
            verify_row(rows, signer, registry, pre.contains(&signer), own).map(|v| v.gas)
        };
        let pre: &[u16] = &[0x0132];
        for own in [false, true] {
            assert_eq!(
                row(&data, 0x0132, None, pre, own),
                Some(40_000),
                "fndsa512 on a precompile"
            );
            assert_eq!(
                row(&data, 0x0135, None, pre, own),
                Some(4_000_000),
                "fndsa1024 on Solidity"
            );
            assert_eq!(
                row(&data, 0x0132, None, &[], own),
                Some(2_000_000),
                "a failed read: Solidity"
            );
            assert_eq!(
                row(&data, 0x0135, None, &[0x0135], own),
                Some(60_000),
                "control"
            );
        }
        // keyed by the bound registry: the registry's rows of the kind's path, the dearest
        let keyed = GasRows {
            base: vec![],
            verify: vec![
                kp(0x0132, 2_100_000, Some("solidity"), 0, reg),
                kp(0x0132, 45_000, Some("precompile"), 0, reg),
                kp(0x0132, 30_000, Some("precompile"), 0, Some(REG_B)),
                kp(0x0132, 2_000_000, None, 0, None),
            ],
        };
        assert_eq!(row(&keyed, 0x0132, reg, pre, false), Some(45_000));
        assert_eq!(row(&keyed, 0x0132, reg, &[], false), Some(2_100_000));
        // only other registries' `precompile` rows: none answers this quote, the Solidity row of no registry does
        let other = Some("0x5ca00000000000000000000000000000000000c3");
        assert_eq!(row(&keyed, 0x0132, other, pre, false), Some(2_000_000));
        // the reference rows alone (no `precompile` row; a line row's `precompile` is not one): on a precompile the
        // Solidity row, as built
        let reference = GasRows {
            base: vec![],
            verify: vec![
                kp(0x0132, 2_000_000, None, 0, None),
                kp(0x0132, 9_000_000, Some("fallback"), 1, None),
                kp(0x0132, 10_000, Some("precompile"), 2, None),
            ],
        };
        assert_eq!(row(&reference, 0x0132, None, pre, false), Some(2_000_000));
        assert_eq!(row(&reference, 0x0132, None, &[], false), Some(2_000_000));
        // a line row alone never answers, whatever the kind's path
        let line = GasRows {
            base: vec![],
            verify: vec![
                kp(0x0132, 9_000_000, Some("fallback"), 1, None),
                kp(0x0132, 10_000, Some("precompile"), 1, None),
            ],
        };
        assert_eq!(
            row(&line, 0x0132, None, pre, false),
            None,
            "a line row on a precompile"
        );
        assert_eq!(
            row(&line, 0x0132, None, &[], false),
            None,
            "a line row on Solidity"
        );
        // review S-1: two Solidity-side rows of no registry (one of no path, one `solidity`): the dearest, in either
        // order (the first in file order under-quoted when the cheaper came first)
        for (a, b) in [(2_000_000, 2_355_000), (2_355_000, 2_000_000)] {
            let both = GasRows {
                base: vec![],
                verify: vec![
                    kp(
                        0x0132,
                        a,
                        if a == 2_000_000 {
                            None
                        } else {
                            Some("solidity")
                        },
                        0,
                        None,
                    ),
                    kp(
                        0x0132,
                        b,
                        if b == 2_000_000 {
                            None
                        } else {
                            Some("solidity")
                        },
                        0,
                        None,
                    ),
                ],
            };
            for own in [false, true] {
                assert_eq!(
                    row(&both, 0x0132, None, &[], own),
                    Some(2_355_000),
                    "{a} then {b}"
                );
            }
        }
        // a quote of both kinds through the tables, each on its own path
        let tables = vec![table(REFERENCE, data.clone())];
        let op = OpGas {
            variant: None,
            attached: Some(Some(0x0135)),
            precompiled: pre,
            ..OpGas::PLAIN
        };
        assert_eq!(
            lookup_by(
                &base_only(1_000),
                &all(&[REFERENCE]),
                &tables,
                None,
                ("mtxPay", "token", 0x0132, false),
                &op
            )
            .unwrap()
            .map(|f| f.0),
            Some(1_000 + 40_000 + 4_000_000)
        );
    }

    /// A P-256 kind whose verifier runs Solidity takes its Solidity row, for a signer and for an `msig` slot, never the precompile's
    /// (the cheaper); a chain's own row of no path and a row keyed by the bound registry answer first, as measured there.
    #[test]
    fn a_p256_check_without_its_precompile_is_quoted_by_its_solidity_row() {
        let t = GasTable::parse_own(reference_file()).unwrap();
        for k in crate::line::P256 {
            let at = |path: Option<&str>| {
                let mut of = t.rows.verify.iter().filter(|v| v.signer == k);
                let is =
                    |v: &&crate::GasVerify| v.line.path.as_deref() == path && v.line.depth == 0;
                of.find(is).unwrap().gas
            };
            let (hard, soft) = (at(None), at(Some("solidity")));
            assert!(soft > hard + 150_000, "{k:#06x}: {hard}, {soft}");
            let on = |pre| verify_row(&t.rows, k, None, pre, false).unwrap().gas;
            assert_eq!((on(true), on(false)), (hard, soft), "{k:#06x}");
            let slot = |by: &[u16]| {
                let (unknown, empty) = (std::cell::Cell::new(false), GasRows::default());
                let (opt_in, t) = ([REFERENCE.to_string()], std::slice::from_ref(&t));
                let g = msig_part(&empty, &opt_in, t, &[1, k], None, by, &unknown);
                g.unwrap().0 .0
            };
            assert_eq!(
                slot(&[]) - slot(&crate::line::P256),
                soft - hard,
                "{k:#06x}"
            );
            let mut own = verify_only(77_000);
            own.verify[0].signer = k;
            assert_eq!(verify_row(&own, k, None, false, true).unwrap().gas, 77_000);
            assert!(verify_row(&own, k, None, false, false).is_none());
            own.verify[0].line.registry = Some(REG_A.into());
            assert_eq!(
                verify_row(&own, k, Some(REG_A), false, false).unwrap().gas,
                77_000
            );
        }
    }

    /// Among the chain's own rows the one of the path its verifier runs answers first, then a row of no path, as measured there; the
    /// other path's never does, and does not keep the reference's from answering. For each class of kinds with two paths, on both, in
    /// either order of the rows, keyed by the bound registry or of none; a deeper row's path stays the line's.
    #[test]
    fn a_chains_own_row_answers_on_the_path_read() {
        let hard = PRECOMPILE_PATH;
        for (k, soft) in [
            (0x0101u16, crate::config::GAS_SOLIDITY_PATH),
            (0x0100, crate::config::GAS_SOLIDITY_PATH),
            (0x0130, CACHE_PATH),
            (0x0134, CACHE_PATH),
            (0x0132, crate::config::GAS_SOLIDITY_PATH),
        ] {
            let reference = GasTable::parse_own(reference_file()).unwrap();
            let of = |own: &GasRows, reg, pre: bool| {
                let on: &[u16] = if pre { &[k] } else { &[] };
                let t = std::slice::from_ref(&reference);
                verify_part(own, &all(&[REFERENCE]), t, k, reg, on, &|_| Some(0)).unwrap()
            };
            for (reg, pre) in [
                (None, true),
                (None, false),
                (Some(REG_A), true),
                (Some(REG_A), false),
            ] {
                let (read, other) = if pre { (hard, soft) } else { (soft, hard) };
                let row = |gas, path| kp(k, gas, path, 0, reg);
                let own = |rows: &[GasVerify]| GasRows {
                    base: vec![],
                    verify: rows.to_vec(),
                };
                let (a, b, c) = (row(11, Some(read)), row(22, None), row(33, Some(other)));
                let first = |rows: &[GasVerify]| {
                    let back: Vec<_> = rows.iter().rev().cloned().collect();
                    let g = of(&own(rows), reg, pre);
                    assert_eq!(
                        g,
                        of(&own(&back), reg, pre),
                        "{k:#06x} {pre}: the rows' order"
                    );
                    ((g.0).0, g.1)
                };
                let what = format!("{k:#06x} {reg:?} precompile {pre}");
                assert_eq!(
                    first(&[a.clone(), b.clone(), c.clone()]),
                    (11, GasFrom::Chain),
                    "{what}"
                );
                assert_eq!(first(&[a, c.clone()]), (11, GasFrom::Chain), "{what}");
                assert_eq!(first(&[b, c.clone()]), (22, GasFrom::Chain), "{what}");
                let none = of(&own(&[]), reg, pre);
                assert_eq!(none.1, GasFrom::Reference);
                assert_eq!(first(&[c]), ((none.0).0, GasFrom::Reference), "{what}");
            }
        }
    }

    /// ARCH-POS-0018: an ML-DSA kind has a row a path, each named: off its precompile the quote takes the registry's cached check,
    /// never the precompile's (the cheaper) and never the `uncached` one, which no registry accepts, not even as the only row left.
    #[test]
    fn a_software_check_is_quoted_by_its_cached_row_alone() {
        let mut rows = GasTable::parse_own(reference_file()).unwrap().rows;
        for k in [0x0130u16, 0x0131, 0x0134] {
            let at = |path: Option<&str>| {
                let mut of = rows.verify.iter().filter(|v| v.signer == k);
                of.find(|v| v.line.path.as_deref() == path).unwrap().gas
            };
            let (hard, soft, whole) = (at(None), at(Some(CACHE_PATH)), at(Some("uncached")));
            assert!(hard < soft && soft < whole, "{k:#06x}");
            let on = |pre| verify_row(&rows, k, None, pre, false).map(|v| v.gas);
            assert_eq!((on(true), on(false)), (Some(hard), Some(soft)), "{k:#06x}");
        }
        let is_cache = |v: &crate::GasVerify| v.line.path.as_deref() == Some(CACHE_PATH);
        rows.verify.retain(|v| !is_cache(v));
        assert!(verify_row(&rows, 0x0131, None, false, false).is_none());
    }

    /// KP-13: the parser reads `solidity` only as a Falcon or a P-256 verifier's path (depth 0, never a write row); `precompile` stays
    /// the line's and the verifier's, told apart by depth.
    #[test]
    fn solidity_path_parses_only_as_a_verifier_path() {
        let row = |signer: u64, extra: &str| {
            v(signer, 1_000, 900).replace(r#""sig_bytes":0"#, &format!(r#""sig_bytes":0{extra}"#))
        };
        for ok in [
            row(0x0132, r#","path":"solidity""#),
            row(0x0100, r#","path":"solidity""#),
            row(0x0101, r#","path":"solidity""#),
            row(
                0x0135,
                r#","path":"solidity","registry":"0x5ca00000000000000000000000000000000000a2""#,
            ),
        ] {
            let t = GasTable::parse(&file("", &ok)).unwrap();
            assert_eq!(t.rows.verify[0].line.path.as_deref(), Some("solidity"));
        }
        for bad in [
            row(0x0131, r#","path":"solidity""#),
            row(0x0102, r#","path":"solidity""#),
            row(0x0101, r#","path":"solidity","depth":1"#),
            row(0x0132, r#","path":"solidity","depth":1"#),
            row(0x0132, r#","path":"solidity","write":true"#),
        ] {
            assert!(GasTable::parse(&file("", &bad)).is_err(), "{bad}");
        }
        // a Solidity row and a row of no path are two rows of the same kind
        let two = [row(0x0132, ""), row(0x0132, r#","path":"solidity""#)].join(",");
        assert_eq!(
            GasTable::parse(&file("", &two)).unwrap().rows.verify.len(),
            2
        );
    }
}
