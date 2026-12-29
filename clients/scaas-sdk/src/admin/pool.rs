// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The create-token request's pool (public-wraps spec §3 "What moves, by layer"; PWR-0001): the request names it
//! `pool: "default" | "custom" | "off"`, and an omitted `pool` is `"default"`, written as `mode = 0` here and nowhere else.
//! The SDK writes `mode` into the config's pool field of the kind's own design (`zetherPool` for kinds 2, 3, 10, 11;
//! `pqzPool` for kinds 4, 5, 12, 13); that field names no `mode` of its own. `"custom"` needs the field's other values in
//! the config; `"default"` and `"off"` fill an omitted field with zeros. A kind of neither design takes no `pool`. The other
//! design's field is the config's as given, an omitted one all zero with `mode = 0`. `AUDITOR_BLIND_TO_POOL` is decided
//! on the request alone: `auditorMode != 0`, the pool `"default"` or omitted, kind 2, 3, 4 or 5; no chain read. UNAUDITED.
use crate::SdkError;
use scaas_ua::wallet::entries::entry_structs;
use serde_json::{json, Map, Value};

/// The named warning a create-token request with an auditor and the default pool carries (spec §3).
pub const AUDITOR_BLIND_TO_POOL: &str = "AUDITOR_BLIND_TO_POOL";
/// What a wallet shows with it, before the creator signs.
pub const AUDITOR_BLIND_TO_POOL_TEXT: &str =
    "where the chain can run the default pool, it leaves the auditor blind to pool \
flows; choose custom with the auditor link, or off";

/// The pool field of the kind's own design.
fn own_field(kind: u64) -> Option<&'static str> {
    match kind {
        2 | 3 | 10 | 11 => Some("zetherPool"),
        4 | 5 | 12 | 13 => Some("pqzPool"),
        _ => None,
    }
}

/// `mode` of the request's pool (ZAP-0001, PQP-0001: 0 `DEFAULT`, 1 `CUSTOM`, 2 `OFF`); omitted is `DEFAULT`.
fn mode_of(pool: Option<&str>) -> Result<u8, SdkError> {
    match pool {
        None | Some("default") => Ok(0),
        Some("custom") => Ok(1),
        Some("off") => Ok(2),
        Some(_) => Err(SdkError::Argument),
    }
}

/// A pool struct with every field zero (empty for a list) and `mode`.
fn zeroed(name: &str, mode: u8) -> Result<Value, SdkError> {
    let (_, fields) = entry_structs()
        .iter()
        .find(|(n, _)| *n == name)
        .ok_or(SdkError::Internal)?;
    let mut o = Map::new();
    for f in fields.split(',') {
        let (ty, k) = f.split_once(' ').ok_or(SdkError::Internal)?;
        let v = match ty {
            _ if ty.ends_with("[]") => json!([]),
            "bool" => json!(false),
            "bytes32" => json!(format!("0x{}", "0".repeat(64))),
            _ if ty.starts_with("uint") => json!(0),
            _ => return Err(SdkError::Internal),
        };
        o.insert(k.into(), v);
    }
    o.insert("mode".into(), json!(mode));
    Ok(Value::Object(o))
}

fn number(v: Option<&Value>) -> Option<u64> {
    let v = v?;
    v.as_u64().or_else(|| v.as_str()?.parse().ok())
}

/// Writes the request's pool into `config` (a `TokenConfig`'s named-field JSON) for a creation of `kind`; returns whether
/// the request carries `AUDITOR_BLIND_TO_POOL`. `Argument`: a pool word other than the three, a `pool` on a kind of
/// neither design, a `mode` in the own field, `"custom"` without the own field, a config without `conf`.
pub(crate) fn apply(kind: u64, pool: Option<&str>, config: &mut Value) -> Result<bool, SdkError> {
    let mode = mode_of(pool)?;
    let own = own_field(kind);
    if own.is_none() && pool.is_some() {
        return Err(SdkError::Argument);
    }
    let conf = config
        .get_mut("conf")
        .and_then(Value::as_object_mut)
        .ok_or(SdkError::Argument)?;
    let auditor = number(conf.get("auditorMode")).ok_or(SdkError::Argument)?;
    for (field, ty) in [
        ("pqzPool", "PqzPoolConfig"),
        ("zetherPool", "ZetherPoolConfig"),
    ] {
        let is_own = own == Some(field);
        match conf.get_mut(field) {
            Some(Value::Object(o)) if is_own => {
                if o.contains_key("mode") {
                    return Err(SdkError::Argument);
                }
                o.insert("mode".into(), json!(mode));
            }
            Some(_) => {}
            None if is_own && mode == 1 => return Err(SdkError::Argument),
            None => {
                let m = if is_own { mode } else { 0 };
                conf.insert(field.into(), zeroed(ty, m)?);
            }
        }
    }
    Ok(mode == 0 && (2..=5).contains(&kind) && auditor != 0)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn config(auditor: u64) -> Value {
        json!({"conf": {"auditorMode": auditor}})
    }

    fn custom_zether(link: bool) -> Value {
        json!({"conf": {"auditorMode": 2, "zetherPool": {"denominations": [], "ragequitMode": 0, "auditorLink": link,
            "associationMode": 0, "aspUA": format!("0x{}", "0".repeat(64)), "depositProofSystem": 0}}})
    }

    #[test]
    fn omitted_pool_builds_mode_zero() {
        for kind in [2, 3, 4, 5, 10, 11, 12, 13] {
            let mut c = config(0);
            assert!(!apply(kind, None, &mut c).unwrap());
            let own = own_field(kind).unwrap();
            assert_eq!(c["conf"][own]["mode"], json!(0), "{kind}");
            let mut d = config(0);
            apply(kind, Some("default"), &mut d).unwrap();
            assert_eq!(c, d, "omitted is default: {kind}");
        }
        let mut c = config(0);
        apply(0, None, &mut c).unwrap();
        assert_eq!(c["conf"]["pqzPool"]["mode"], json!(0));
        assert_eq!(c["conf"]["zetherPool"]["mode"], json!(0));
    }

    #[test]
    fn off_and_custom_write_their_mode_on_the_own_field_only() {
        let mut c = config(0);
        apply(4, Some("off"), &mut c).unwrap();
        assert_eq!(c["conf"]["pqzPool"]["mode"], json!(2));
        assert_eq!(c["conf"]["zetherPool"]["mode"], json!(0));
        let mut c = custom_zether(true);
        apply(3, Some("custom"), &mut c).unwrap();
        assert_eq!(c["conf"]["zetherPool"]["mode"], json!(1));
        assert_eq!(c["conf"]["zetherPool"]["auditorLink"], json!(true));
        assert_eq!(c["conf"]["pqzPool"]["mode"], json!(0));
    }

    #[test]
    fn refusals() {
        // a word other than the three; a pool on a kind of neither design; custom without its fields; a mode in the own field
        assert!(apply(3, Some("on"), &mut config(0)).is_err());
        assert!(apply(0, Some("off"), &mut config(0)).is_err());
        assert!(apply(1, Some("default"), &mut config(0)).is_err());
        assert!(apply(5, Some("custom"), &mut config(0)).is_err());
        let mut c = custom_zether(false);
        c["conf"]["zetherPool"]["mode"] = json!(2);
        assert!(apply(3, Some("off"), &mut c).is_err());
        assert!(apply(3, None, &mut json!({})).is_err());
    }

    /// Spec §10: the warning on an auditor with the default or omitted pool on kinds 2–5, and not with `custom` + link,
    /// `custom` without it, `off`, no auditor, or another kind; decided from the request alone (`apply` takes no chain).
    #[test]
    fn auditor_blind_to_pool_on_the_request_alone() {
        for kind in [2, 3, 4, 5] {
            assert!(apply(kind, None, &mut config(2)).unwrap(), "{kind} omitted");
            assert!(
                apply(kind, Some("default"), &mut config(1)).unwrap(),
                "{kind} default"
            );
        }
        assert!(
            !apply(3, Some("custom"), &mut custom_zether(true)).unwrap(),
            "custom + link"
        );
        assert!(
            !apply(3, Some("custom"), &mut custom_zether(false)).unwrap(),
            "custom"
        );
        assert!(!apply(4, Some("off"), &mut config(2)).unwrap(), "off");
        assert!(!apply(5, None, &mut config(0)).unwrap(), "no auditor");
        for kind in [0, 1, 10, 11, 12, 13] {
            assert!(!apply(kind, None, &mut config(2)).unwrap(), "kind {kind}");
        }
    }

    fn load(p: &str) -> Value {
        let path = format!("{}/../../{p}", env!("CARGO_MANIFEST_DIR"));
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    fn zeroed(v: &Value) -> Value {
        match v {
            Value::Object(m) => {
                Value::Object(m.iter().map(|(k, x)| (k.clone(), zeroed(x))).collect())
            }
            Value::Array(_) => json!([]),
            Value::Bool(_) => json!(false),
            Value::Number(_) => json!(0),
            Value::String(s) if s.starts_with("0x") => {
                json!(format!("0x{}", "0".repeat(s.len() - 2)))
            }
            Value::String(_) => json!("0"),
            Value::Null => Value::Null,
        }
    }

    /// PWR-0016 (public wraps plan B5): a public wrap's config as the SDK's create-token request builds it (no `pool`:
    /// `mode` 0 written on the kind's own pool field, no auditor warning) encodes to each non-empty row of
    /// `public_wrap_config.json`.
    #[test]
    fn public_wrap_config_rows_through_the_request() {
        let kat = load("smartcontracts/vectors/factory/public_wrap_config.json");
        let template =
            zeroed(&load("smartcontracts/vectors/factory/create_config.json")["token"]["config"]);
        let mut checked = 0;
        for r in kat["rows"].as_array().unwrap() {
            let init = r["initArgs"].as_str().unwrap();
            if init == "0x" {
                continue;
            }
            let mut c = template.clone();
            for k in ["name", "symbol"] {
                c[k] = r[k].clone();
            }
            c["decimals"] = r["d"].clone();
            c["features"] = json!("131073");
            c["lockedFeatures"] = json!("131073");
            c["legs"] = json!([{"underlying": r["underlying"], "num": "1", "den": r["den"]}]);
            c["conf"]["auditorKey"] = json!("0x");
            c["conf"]["shieldScale"] = json!("1");
            c["conf"]["maxShielded"] = r["maxShielded"].clone();
            // the request names no `mode` on the kind's own pool field: the SDK writes it
            let kind = r["kind"].as_u64().unwrap();
            c["conf"][own_field(kind).unwrap()]
                .as_object_mut()
                .unwrap()
                .remove("mode");
            assert!(!apply(kind, None, &mut c).unwrap(), "no warning: {r}");
            let x = json!({"config": c, "validUntil": "1800000300"});
            let h = scaas_ua::wallet::entries::init_hash("UACreateToken", "gov_router", &x)
                .unwrap()
                .unwrap();
            let b = alloy::hex::decode(init.trim_start_matches("0x")).unwrap();
            assert_eq!(h, scaas_ua::keccak256(&b), "{r}");
            checked += 1;
        }
        assert!(checked >= 40, "{checked} rows");
    }
}
