// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `UaWallet` (ua-rs-sign T13b, spec §9.2): the QML singleton of the wallet. It gets **public data**, **`seal` to a public key**
//! and **sign requests by handle id**, nothing else: no decapsulation, no open, no raw-digest signature, no `Any` typed data, no
//! export, no key handle (spec §6.2: a KEM handle is a decapsulation oracle, never handed to a script layer). The wallet itself
//! is opened on the C++ side of the app (ua-cxx, `scaas_ua.hpp`), which hands a key to QML as an id (`scaas::ua::registerKey`).
//! Every invokable first runs ua-cxx's load check (`scaas::ua::load`: abi_version and features), clears `lastError`, and on
//! failure sets it to the error code (`UAAbiMismatch`, `UAKeyRevoked`, `UAPolicyRefused`, ...) and returns "" (strings), false
//! or -1. Bytes travel as "0x…" hex, JSON as strings. UNAUDITED.
#[cxx_qt::bridge]
pub mod qobject {
    unsafe extern "C++" {
        include!("cxx-qt-lib/qstring.h");
        type QString = cxx_qt_lib::QString;
        include!("scaas_ua.hpp");
        /// The load check of ua-cxx: the linked core's abi_version and features against the header's.
        #[namespace = "scaas::ua"]
        fn load() -> Result<()>;
    }

    extern "RustQt" {
        #[qobject]
        #[qml_element]
        #[qml_singleton]
        #[qproperty(QString, last_error, cxx_name = "lastError")]
        type UaWallet = super::UaWalletRust;

        /// A UA key's key data, a native key's public key.
        #[qinvokable]
        #[cxx_name = "keyData"]
        fn key_data(self: Pin<&mut Self>, id: i32) -> QString;
        /// A UA key's UA (none for a MuSig2 participant).
        #[qinvokable]
        fn ua(self: Pin<&mut Self>, id: i32) -> QString;
        /// A native key's address (none for a network without one).
        #[qinvokable]
        fn address(self: Pin<&mut Self>, id: i32) -> QString;
        /// A native key's network name ("" for a UA key).
        #[qinvokable]
        fn network(self: Pin<&mut Self>, id: i32) -> QString;
        /// ua-rs-native: a Bitcoin key's witness program, the version byte then the program ("0x…").
        #[qinvokable]
        #[cxx_name = "witnessProgram"]
        fn witness_program(self: Pin<&mut Self>, id: i32) -> QString;
        /// ua-rs-native: a Polkadot key's SS58 address at `prefix` (0 to 16,383, not 46 / 47).
        #[qinvokable]
        #[cxx_name = "ss58Address"]
        fn ss58_address(self: Pin<&mut Self>, id: i32, prefix: i32) -> QString;
        /// A UA key's kind, 0 for a native key, -1 on failure.
        #[qinvokable]
        fn kind(self: Pin<&mut Self>, id: i32) -> i32;
        #[qinvokable]
        #[cxx_name = "isUa"]
        fn is_ua(self: Pin<&mut Self>, id: i32) -> bool;
        #[qinvokable]
        #[cxx_name = "signUa"]
        fn sign_ua(self: Pin<&mut Self>, id: i32, purpose: &QString, digest: &QString) -> QString;
        #[qinvokable]
        #[cxx_name = "signMember"]
        fn sign_member(
            self: Pin<&mut Self>,
            id: i32,
            structure_ua: &QString,
            structure_ua_msg: &QString,
        ) -> QString;
        /// A bls12381-multi member key (0x0121): its partial (128 B) over `ua_msg` for the group `key_data` (d) listing it.
        #[qinvokable]
        #[cxx_name = "signBlsMulti"]
        fn sign_bls_multi(
            self: Pin<&mut Self>,
            id: i32,
            key_data: &QString,
            ua_msg: &QString,
        ) -> QString;
        /// A bls12381-multi member key (0x0121): its PoP part (128 B) for the group `key_data` (d) listing it.
        #[qinvokable]
        #[cxx_name = "signBlsMultiPop"]
        fn sign_bls_multi_pop(self: Pin<&mut Self>, id: i32, key_data: &QString) -> QString;
        /// Typed data through the signing policy: `expect_json` says what the user confirmed (spec §5.4).
        #[qinvokable]
        #[cxx_name = "signTyped"]
        fn sign_typed(
            self: Pin<&mut Self>,
            id: i32,
            typed_data_json: &QString,
            expect_json: &QString,
        ) -> QString;
        /// The raw transaction.
        #[qinvokable]
        #[cxx_name = "signTransaction"]
        fn sign_transaction(self: Pin<&mut Self>, id: i32, tx_json: &QString) -> QString;
        #[qinvokable]
        #[cxx_name = "signKeyProof"]
        fn sign_key_proof(self: Pin<&mut Self>, id: i32, challenge: &QString) -> QString;
        /// The UASig builder: `request_json` as ua-c's `scaas_ua_uasig`, its key positions index `ids_json`, a JSON array of ids.
        #[qinvokable]
        #[cxx_name = "uaSig"]
        fn ua_sig(self: Pin<&mut Self>, request_json: &QString, ids_json: &QString) -> QString;
        /// The Zether pool's commands (zether-pool L3 Task 25): JSON `[{name, doors, fields}]`, ua-rs's list.
        #[qinvokable]
        #[cxx_name = "poolCommands"]
        fn pool_commands(self: Pin<&mut Self>) -> QString;
        /// A free pool command (door 1: builders and digests, tree calls, the payer's checks, the custody check, the ragequit
        /// verifier, the signing calls): `ids_json` the signers' handle ids (a command's `by` names them by position),
        /// `ua_id` a UA key's id or -1. The spend and viewing doors, the payment KEM and Zether handles and the transcript stay
        /// on the C++ side (ua-cxx): no handle and no open in QML.
        #[qinvokable]
        #[cxx_name = "poolCall"]
        fn pool_call(
            self: Pin<&mut Self>,
            cmd: &QString,
            request_json: &QString,
            ids_json: &QString,
            ua_id: i32,
        ) -> QString;
        /// The PQZ pool's commands (pqz-pool L3 Task 23, PQP-0115): JSON `[{name, doors, keys, fields}]`, ua-rs's list.
        #[qinvokable]
        #[cxx_name = "pqzPoolCommands"]
        fn pqz_pool_commands(self: Pin<&mut Self>) -> QString;
        /// A free PQZ pool command (door 1), its arguments as [`pool_call`]'s, apart from the Zether pool's. The spend and
        /// viewing doors and the PQZ, auditor and payment KEM handles stay on the C++ side (ua-cxx).
        #[qinvokable]
        #[cxx_name = "pqzPoolCall"]
        fn pqz_pool_call(
            self: Pin<&mut Self>,
            cmd: &QString,
            request_json: &QString,
            ids_json: &QString,
            ua_id: i32,
        ) -> QString;
        /// A registration's `args` -> `{calldata}` (the registry entry's calldata).
        #[qinvokable]
        #[cxx_name = "registryCalldata"]
        fn registry_calldata(self: Pin<&mut Self>, args_json: &QString) -> QString;
        /// A seal to `kem_pk` (authenticates no sender): JSON `{mlkemCt, x25519Eph, ciphertext}`.
        #[qinvokable]
        fn seal(
            self: Pin<&mut Self>,
            kem_pk: &QString,
            purpose: &QString,
            aad: &QString,
            pt: &QString,
        ) -> QString;
    }
}

use core::pin::Pin;
use cxx_qt_lib::QString;
use scaas_ua::wallet as uw;
use scaas_ua_cxx::wallet::{registered, Key};
use scaas_ua_cxx::UaErr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use zeroize::Zeroizing;

#[derive(Default)]
pub struct UaWalletRust {
    last_error: QString,
}

/// An error code ("UAKeyRevoked"); never an input.
type Res<T> = Result<T, String>;
const ARG: &str = "UAArgument";
/// `uaSig`'s key list: a request names at most 16 slots of at most 16 members (`UaSigRequest::from_json`), so 256 positions;
/// its JSON text (256 ids of 11 characters and their commas) within 4 KiB.
const IDS_MAX: usize = 256;
const IDS_JSON_MAX: usize = 4096;

fn code(e: UaErr) -> String {
    let s = e.to_string();
    s.split(": ").next().unwrap_or(ARG).to_string()
}
fn wallet<T>(r: uw::Result<T>) -> Res<T> {
    r.map_err(|e| code(e.into()))
}
fn hx(b: &[u8]) -> String {
    b.iter()
        .fold(String::from("0x"), |s, x| s + &format!("{x:02x}"))
}
fn bytes(q: &QString) -> Res<Vec<u8>> {
    let t = String::from(q);
    let h = t.strip_prefix("0x").unwrap_or(&t);
    if !h.len().is_multiple_of(2) || !h.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(ARG.into());
    }
    (0..h.len())
        .step_by(2)
        .map(|i| {
            h.get(i..i + 2)
                .and_then(|x| u8::from_str_radix(x, 16).ok())
                .ok_or_else(|| ARG.into())
        })
        .collect()
}
fn fixed<const N: usize>(q: &QString) -> Res<[u8; N]> {
    bytes(q)?.try_into().map_err(|_| ARG.into())
}
fn key(id: i32) -> Res<Key> {
    u64::try_from(id)
        .ok()
        .and_then(registered)
        .ok_or_else(|| ARG.into())
}
/// The keys of a JSON array of handle ids. T21 L78 (CLI-UAL-0003): the ids through the bounded reader (4 KiB, one flat
/// array), at most `IDS_MAX`, before any key.
fn keys_of(ids_json: &QString) -> Res<Vec<Key>> {
    let ids = wallet(uw::bounded::json(
        String::from(ids_json).as_bytes(),
        IDS_JSON_MAX,
        1,
    ))?;
    let ids = ids
        .as_array()
        .filter(|l| l.len() <= IDS_MAX)
        .ok_or_else(|| String::from(ARG))?;
    let id = |v: &serde_json::Value| {
        v.as_i64()
            .and_then(|i| i32::try_from(i).ok())
            .ok_or_else(|| String::from(ARG))
    };
    ids.iter().map(|v| id(v).and_then(key)).collect()
}
fn ua_key(k: &Key) -> Res<&uw::UaKey> {
    k.ua_key().ok_or_else(|| ARG.into())
}
fn native_key(k: &Key) -> Res<&uw::NativeKey> {
    k.native_key().ok_or_else(|| ARG.into())
}

impl qobject::UaWallet {
    /// The load check, then `f` (panic-guarded), `lastError` cleared first and set on failure.
    fn run<T: Default>(mut self: Pin<&mut Self>, f: impl FnOnce() -> Res<T>) -> T {
        self.as_mut().set_last_error(QString::default());
        let r = catch_unwind(AssertUnwindSafe(|| {
            qobject::load().map_err(|e| {
                e.what()
                    .split(": ")
                    .next()
                    .unwrap_or("UAAbiMismatch")
                    .to_string()
            })?;
            f()
        }));
        match r.unwrap_or_else(|_| Err("UAInternal".into())) {
            Ok(v) => v,
            Err(c) => {
                self.set_last_error(QString::from(&c));
                T::default()
            }
        }
    }
    fn text(self: Pin<&mut Self>, f: impl FnOnce() -> Res<String>) -> QString {
        QString::from(&self.run(f))
    }
    fn hex(self: Pin<&mut Self>, f: impl FnOnce() -> Res<Vec<u8>>) -> QString {
        self.text(|| f().map(|b| hx(&b)))
    }

    pub fn key_data(self: Pin<&mut Self>, id: i32) -> QString {
        self.hex(|| {
            let k = key(id)?;
            Ok(k.ua_key().map_or_else(
                || {
                    k.native_key()
                        .map(uw::NativeKey::public_key)
                        .unwrap_or_default()
                },
                uw::UaKey::key_data,
            ))
        })
    }
    pub fn ua(self: Pin<&mut Self>, id: i32) -> QString {
        self.hex(|| {
            ua_key(&key(id)?)?
                .ua()
                .map(|u| u.to_vec())
                .ok_or_else(|| ARG.into())
        })
    }
    pub fn address(self: Pin<&mut Self>, id: i32) -> QString {
        self.text(|| native_key(&key(id)?)?.address().ok_or_else(|| ARG.into()))
    }
    pub fn witness_program(self: Pin<&mut Self>, id: i32) -> QString {
        self.hex(|| {
            native_key(&key(id)?)?
                .witness_program()
                .map(|(v, p)| [&[v][..], &p].concat())
                .ok_or_else(|| ARG.into())
        })
    }
    pub fn ss58_address(self: Pin<&mut Self>, id: i32, prefix: i32) -> QString {
        self.text(|| {
            wallet(
                native_key(&key(id)?)?
                    .ss58_address(u16::try_from(prefix).map_err(|_| ARG.to_string())?),
            )
        })
    }
    pub fn network(self: Pin<&mut Self>, id: i32) -> QString {
        self.text(|| {
            Ok(key(id)?
                .native_key()
                .map(|n| n.network().name().to_string())
                .unwrap_or_default())
        })
    }
    pub fn kind(self: Pin<&mut Self>, id: i32) -> i32 {
        let v = self.run(|| Ok(Some(key(id)?.ua_key().map_or(0, |u| i32::from(u.kind())))));
        v.unwrap_or(-1)
    }
    pub fn is_ua(self: Pin<&mut Self>, id: i32) -> bool {
        self.run(|| Ok(key(id)?.ua_key().is_some()))
    }
    pub fn sign_ua(self: Pin<&mut Self>, id: i32, purpose: &QString, digest: &QString) -> QString {
        self.hex(|| wallet(ua_key(&key(id)?)?.sign_ua(&fixed(purpose)?, &fixed(digest)?)))
    }
    pub fn sign_member(
        self: Pin<&mut Self>,
        id: i32,
        structure_ua: &QString,
        structure_ua_msg: &QString,
    ) -> QString {
        self.hex(|| {
            wallet(ua_key(&key(id)?)?.sign_member(&fixed(structure_ua)?, &fixed(structure_ua_msg)?))
        })
    }
    pub fn sign_bls_multi(
        self: Pin<&mut Self>,
        id: i32,
        key_data: &QString,
        ua_msg: &QString,
    ) -> QString {
        self.hex(|| wallet(ua_key(&key(id)?)?.sign_bls_multi(&bytes(key_data)?, &fixed(ua_msg)?)))
    }
    pub fn sign_bls_multi_pop(self: Pin<&mut Self>, id: i32, key_data: &QString) -> QString {
        self.hex(|| wallet(ua_key(&key(id)?)?.sign_bls_multi_pop(&bytes(key_data)?)))
    }
    pub fn sign_typed(
        self: Pin<&mut Self>,
        id: i32,
        typed_data_json: &QString,
        expect_json: &QString,
    ) -> QString {
        self.hex(|| {
            let k = key(id)?;
            let td = wallet(uw::TypedData::from_json(
                String::from(typed_data_json).as_bytes(),
            ))?;
            let expect = wallet(uw::Expect::from_json(String::from(expect_json).as_bytes()))?;
            if matches!(expect, uw::Expect::Any(_)) {
                return Err("UAPolicyRefused".into()); // the contract above: no `Any` typed data for QML (T21 L51)
            }
            wallet(native_key(&k)?.sign_typed(&td, expect))
        })
    }
    pub fn sign_transaction(self: Pin<&mut Self>, id: i32, tx_json: &QString) -> QString {
        self.hex(|| {
            let k = key(id)?;
            let tx = wallet(uw::EvmTx::from_json(String::from(tx_json).as_bytes()))?;
            Ok(wallet(native_key(&k)?.sign_transaction(&tx))?.raw)
        })
    }
    pub fn sign_key_proof(self: Pin<&mut Self>, id: i32, challenge: &QString) -> QString {
        self.hex(|| wallet(native_key(&key(id)?)?.sign_key_proof(&bytes(challenge)?)))
    }
    pub fn ua_sig(self: Pin<&mut Self>, request_json: &QString, ids_json: &QString) -> QString {
        self.text(|| {
            let keys = keys_of(ids_json)?;
            let req = wallet(uw::UaSigRequest::from_json(
                String::from(request_json).as_bytes(),
            ))?;
            let signers: Vec<&dyn uw::Signer> = keys.iter().map(Key::signer).collect();
            Ok(scaas_ua::json::uasig_json(&wallet(req.sign(&signers))?))
        })
    }
    pub fn seal(
        self: Pin<&mut Self>,
        kem_pk: &QString,
        purpose: &QString,
        aad: &QString,
        pt: &QString,
    ) -> QString {
        self.text(|| {
            let pt = Zeroizing::new(bytes(pt)?);
            let s = wallet(uw::seal(&bytes(kem_pk)?, &String::from(purpose), &bytes(aad)?, &pt))?;
            Ok(serde_json::json!({"mlkemCt": hx(&s.mlkem_ct), "x25519Eph": hx(&s.x25519_eph), "ciphertext": hx(&s.ciphertext)}).to_string())
        })
    }
    pub fn pool_commands(self: Pin<&mut Self>) -> QString {
        self.text(|| Ok(scaas_ua_cxx::wallet::pool_commands()))
    }
    pub fn pool_call(
        self: Pin<&mut Self>,
        cmd: &QString,
        request_json: &QString,
        ids_json: &QString,
        ua_id: i32,
    ) -> QString {
        self.text(|| {
            use scaas_ua::facade::zether_pool::cmd as pool;
            let keys = keys_of(ids_json)?;
            let ua = if ua_id == -1 { None } else { Some(key(ua_id)?) };
            let signers: Vec<&dyn uw::Signer> = keys.iter().map(Key::signer).collect();
            let h = pool::PoolHandles {
                signers: &signers,
                ua: ua.as_ref().map(ua_key).transpose()?,
                zether: None,
                payment_kem: None,
            };
            wallet(pool::pool_call(
                &String::from(cmd),
                String::from(request_json).as_bytes(),
                &h,
            ))
        })
    }
    pub fn pqz_pool_commands(self: Pin<&mut Self>) -> QString {
        self.text(|| Ok(scaas_ua_cxx::wallet::pqz_pool_commands()))
    }
    pub fn pqz_pool_call(
        self: Pin<&mut Self>,
        cmd: &QString,
        request_json: &QString,
        ids_json: &QString,
        ua_id: i32,
    ) -> QString {
        self.text(|| {
            use scaas_ua::facade::pqz_pool as pool;
            let keys = keys_of(ids_json)?;
            let ua = if ua_id == -1 { None } else { Some(key(ua_id)?) };
            let signers: Vec<&dyn uw::Signer> = keys.iter().map(Key::signer).collect();
            let h = pool::PqzPoolHandles {
                signers: &signers,
                ua: ua.as_ref().map(ua_key).transpose()?,
                ..Default::default()
            };
            wallet(pool::pqz_pool_call(
                &String::from(cmd),
                String::from(request_json).as_bytes(),
                &h,
            ))
        })
    }
    pub fn registry_calldata(self: Pin<&mut Self>, args_json: &QString) -> QString {
        self.text(|| {
            scaas_ua::json::registry_call_json(&String::from(args_json)).map_err(|e| code(e.into()))
        })
    }
}
