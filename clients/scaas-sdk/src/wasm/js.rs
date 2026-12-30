// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The wasm-bindgen exports of feature `wasm` (spec §16.4): see the parent module.
#![allow(clippy::too_many_arguments)]
#[cfg(any(feature = "zether-anon", feature = "pqz"))]
use super::custody::{self, Family};
#[cfg(feature = "account")]
#[allow(unused_imports)]
use crate::account::{msig::*, smart::*, *};
#[cfg(all(feature = "admin", any(feature = "zether-anon", feature = "pqz")))]
#[allow(unused_imports)]
use crate::admin::exclusion::*;
#[cfg(all(feature = "admin", feature = "pqz"))]
use crate::admin::pqz_anon::*;
#[cfg(all(feature = "admin", feature = "zether-anon"))]
use crate::admin::zether_anon::*;
#[cfg(feature = "admin")]
#[allow(unused_imports)]
use crate::admin::{delay::*, records::*, *};
#[cfg(any(feature = "zether", feature = "pqz"))]
use crate::confidential::*;
#[cfg(feature = "zether-anon")]
use crate::confidential::{
    pool_audit::*, pool_custody::*, pool_deposit::*, pool_ragequit::*, pool_receive::*,
    pool_tax::*, pool_view::*, pool_withdraw::*,
};
#[cfg(feature = "dex")]
use crate::dex::*;
#[cfg(feature = "evm")]
use crate::op::*;
use crate::platform::*;
#[cfg(any(feature = "pqz", feature = "zether"))]
use crate::tax::invoice::*;
#[cfg(feature = "pqz")]
use crate::tax::seller::*;
use crate::vault::*;
#[cfg(feature = "wallet")]
use crate::wallet::*;
#[cfg(feature = "evm")]
use crate::UaLine;
use crate::{ChainProfile, GasTable, Limits, SdkError};
use async_trait::async_trait;
use js_sys::{Function, Promise, Reflect, Uint8Array};
use scaas_ua::wallet::SecretBytes;
use serde::de::DeserializeOwned;
use serde::Serialize;
#[allow(unused_imports)]
use serde_json::Value;
#[cfg(any(feature = "zether-anon", feature = "pqz"))]
use std::any::TypeId;
use std::future::Future;
use std::marker::PhantomData;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::{future_to_promise, JsFuture};

/// An SDK error as the rejected `Error`: its message is the code.
fn err(e: SdkError) -> JsValue {
    js_sys::Error::new(&e.to_string()).into()
}

fn to_js<T: Serialize + ?Sized>(v: &T) -> Result<JsValue, JsValue> {
    let s = serde_wasm_bindgen::Serializer::new()
        .serialize_large_number_types_as_bigints(true)
        .serialize_maps_as_objects(true);
    v.serialize(&s).map_err(|_| err(SdkError::Internal))
}

/// The deepest a JS value nests (arrays, maps, plain objects) before it is lifted: serde_json's own limit, which the native
/// bindings' JSON text has (review T26 C-6; `serde_wasm_bindgen` recurses without one, and a stack overflow kills the
/// instance).
const JS_DEPTH: usize = 128;

/// Whether `v` nests at most `left` levels; a typed array, a string, a number or a big integer is a leaf.
fn shallow(v: &JsValue, left: usize) -> bool {
    let within = |items: js_sys::Array| left > 0 && items.iter().all(|x| shallow(&x, left - 1));
    if let Some(a) = v.dyn_ref::<js_sys::Array>() {
        within(a.clone())
    } else if let Some(m) = v.dyn_ref::<js_sys::Map>() {
        within(js_sys::Array::from(m.values().as_ref()))
    } else if v.is_object() && !js_sys::ArrayBuffer::is_view(v) && !v.is_function() {
        within(js_sys::Object::values(v.unchecked_ref()))
    } else {
        true
    }
}

/// Whether every key of the JS object `got` is in `known` (the lifted value serialized back) at every depth, `left` levels
/// at most; a key whose value is null or undefined may be absent there (a skipped `None`); only plain objects and arrays are
/// compared (review T26 C-3).
fn keys_known(got: &JsValue, known: &JsValue, left: usize) -> bool {
    let plain = |v: &JsValue| {
        v.is_object()
            && !v.is_function()
            && !js_sys::ArrayBuffer::is_view(v)
            && v.dyn_ref::<js_sys::Map>().is_none()
    };
    if left == 0 || !plain(got) || !plain(known) {
        return true;
    }
    if let (Some(a), Some(b)) = (
        got.dyn_ref::<js_sys::Array>(),
        known.dyn_ref::<js_sys::Array>(),
    ) {
        return a
            .iter()
            .zip(b.iter())
            .all(|(x, y)| keys_known(&x, &y, left - 1));
    }
    js_sys::Object::keys(got.unchecked_ref::<js_sys::Object>())
        .iter()
        .all(|k| {
            let v = Reflect::get(got, &k).unwrap_or(JsValue::UNDEFINED);
            if v.is_null() || v.is_undefined() {
                return true;
            }
            match Reflect::get(known, &k) {
                Ok(kv) if !kv.is_undefined() => keys_known(&v, &kv, left - 1),
                _ => false,
            }
        })
}

/// A JS value as `T`: nested beyond [`JS_DEPTH`] `Argument`, before any lift; a refused opaque-call marker is
/// `OpaqueCallRefused` (as on every binding), by the marker's own flag (review T26 C-12: never by the error's text), any
/// other refusal `Argument`.
fn from_js<T: DeserializeOwned>(v: JsValue) -> Result<T, SdkError> {
    if !shallow(&v, JS_DEPTH) {
        return Err(SdkError::Argument);
    }
    super::OPAQUE_REFUSED.with(|r| r.set(false));
    let out = serde_wasm_bindgen::from_value(v);
    let refused = super::OPAQUE_REFUSED.with(|r| r.replace(false));
    out.map_err(|_| match refused {
        true => SdkError::OpaqueCallRefused,
        false => SdkError::Argument,
    })
}

/// The type a list entry names, for the choice below of how a value of it crosses: an `Arc<T>` (a secret or an object) as a
/// handle, anything else through serde. The choice is method resolution's (autoref): the handle impls take `&W<…>`, the serde
/// ones `&&W<T>`, so a handle type never reaches serde.
pub struct W<T>(PhantomData<T>);

/// The pool whose imported view key `T` is; `None`: another object.
#[cfg(any(feature = "zether-anon", feature = "pqz"))]
fn view_family<T: 'static>() -> Option<Family> {
    let t = TypeId::of::<T>();
    #[cfg(feature = "zether-anon")]
    if t == TypeId::of::<ZetherAnonViewKey>() {
        return Some(Family::Zether);
    }
    #[cfg(feature = "pqz")]
    if t == TypeId::of::<PqzAnonViewKey>() {
        return Some(Family::Pqz);
    }
    None
}

pub trait LiftHandle {
    type Out;
    fn lift(&self, v: JsValue) -> Result<Self::Out, SdkError>;
}
impl<T: 'static> LiftHandle for W<Arc<T>> {
    type Out = Arc<T>;
    fn lift(&self, v: JsValue) -> Result<Arc<T>, SdkError> {
        // an imported view key is a pool handle (custody.rs), every other object a number of the table the copy calls read
        #[cfg(any(feature = "zether-anon", feature = "pqz"))]
        if view_family::<T>().is_some() {
            return custody::view(&from_js::<String>(v)?);
        }
        super::get(from_js::<u32>(v)?).ok_or(SdkError::Argument)
    }
}
pub trait LiftHandleOpt {
    type Out;
    fn lift(&self, v: JsValue) -> Result<Self::Out, SdkError>;
}
impl<T: 'static> LiftHandleOpt for W<Option<Arc<T>>> {
    type Out = Option<Arc<T>>;
    fn lift(&self, v: JsValue) -> Result<Option<Arc<T>>, SdkError> {
        if v.is_null() || v.is_undefined() {
            return Ok(None);
        }
        LiftHandle::lift(&W::<Arc<T>>(PhantomData), v).map(Some)
    }
}
pub trait LiftSerde {
    type Out;
    fn lift(&self, v: JsValue) -> Result<Self::Out, SdkError>;
}
impl<T: DeserializeOwned> LiftSerde for &W<T> {
    type Out = T;
    fn lift(&self, v: JsValue) -> Result<T, SdkError> {
        from_js(v)
    }
}

pub trait LowerHandle {
    type In;
    fn lower(&self, v: Self::In) -> Result<JsValue, JsValue>;
}
impl<T: 'static> LowerHandle for W<Arc<T>> {
    type In = Arc<T>;
    fn lower(&self, v: Arc<T>) -> Result<JsValue, JsValue> {
        #[cfg(any(feature = "zether-anon", feature = "pqz"))]
        if let Some(family) = view_family::<T>() {
            return Ok(custody::put_view(family, v).map_err(err)?.into());
        }
        Ok(super::put(v).into())
    }
}
pub trait LowerHandles {
    type In;
    fn lower(&self, v: Self::In) -> Result<JsValue, JsValue>;
}
impl<T: 'static> LowerHandles for W<Vec<Arc<T>>> {
    type In = Vec<Arc<T>>;
    fn lower(&self, v: Vec<Arc<T>>) -> Result<JsValue, JsValue> {
        to_js(&v.into_iter().map(super::put).collect::<Vec<_>>())
    }
}
pub trait LowerHandleOpt {
    type In;
    fn lower(&self, v: Self::In) -> Result<JsValue, JsValue>;
}
impl<T: 'static> LowerHandleOpt for W<Option<Arc<T>>> {
    type In = Option<Arc<T>>;
    fn lower(&self, v: Option<Arc<T>>) -> Result<JsValue, JsValue> {
        Ok(v.map_or(JsValue::UNDEFINED, |v| super::put(v).into()))
    }
}
pub trait LowerSerde {
    type In;
    fn lower(&self, v: Self::In) -> Result<JsValue, JsValue>;
}
impl<T: Serialize> LowerSerde for &W<T> {
    type In = T;
    fn lower(&self, v: T) -> Result<JsValue, JsValue> {
        to_js(&v)
    }
}

/// The list's names of a view key's bytes, one per pool: here a pool handle of that family (custody.rs), never the number of an
/// ordinary secret, so no copy call takes it (CLI-SDK-0002), and never the other pool's.
#[cfg(any(feature = "zether-anon", feature = "pqz"))]
pub trait PoolKey {
    const FAMILY: Family;
}
#[cfg(feature = "zether-anon")]
pub enum PoolKeyBytes {}
#[cfg(feature = "zether-anon")]
impl PoolKey for PoolKeyBytes {
    const FAMILY: Family = Family::Zether;
}
#[cfg(feature = "pqz")]
pub enum PqzPoolKeyBytes {}
#[cfg(feature = "pqz")]
impl PoolKey for PqzPoolKeyBytes {
    const FAMILY: Family = Family::Pqz;
}
#[cfg(any(feature = "zether-anon", feature = "pqz"))]
pub trait LiftPoolKey {
    fn lift(&self, v: JsValue) -> Result<Arc<SecretBytes>, SdkError>;
}
#[cfg(any(feature = "zether-anon", feature = "pqz"))]
impl<K: PoolKey> LiftPoolKey for W<K> {
    fn lift(&self, v: JsValue) -> Result<Arc<SecretBytes>, SdkError> {
        custody::key_bytes(K::FAMILY, &from_js::<String>(v)?)
    }
}
#[cfg(any(feature = "zether-anon", feature = "pqz"))]
pub trait LowerPoolKey {
    fn lower(&self, v: Arc<SecretBytes>) -> Result<JsValue, JsValue>;
}
#[cfg(any(feature = "zether-anon", feature = "pqz"))]
impl<K: PoolKey> LowerPoolKey for W<K> {
    fn lower(&self, v: Arc<SecretBytes>) -> Result<JsValue, JsValue> {
        Ok(custody::put_export(K::FAMILY, v).map_err(err)?.into())
    }
}

/// The module objects and their calls from the one list: each call a method returning a `Promise` (the page's event loop runs
/// the SDK, spec §14), one `impl` block per call so that its `cfg` applies before wasm-bindgen reads it.
macro_rules! wasm_surface {
    ($(
        $(#[doc = $doc:literal])*
        $(#[cfg($oc:meta)])?
        object $obj:ident = $inner:path {
            $( $(#[$fm:meta])* async $f:ident / $fb:ident ( $($a:ident : $t:ty),* ) -> $r:ty ; )*
        }
    )*) => {
        $(
            $(#[doc = $doc])*
            $(#[cfg($oc)])?
            #[wasm_bindgen]
            pub struct $obj {
                m: Arc<$inner>,
            }

            $(#[cfg($oc)])?
            const _: () = {
            $(
                $(#[$fm])*
                #[wasm_bindgen]
                impl $obj {
                    pub fn $f(&self, $($a: JsValue),*) -> Promise {
                        let m = self.m.clone();
                        future_to_promise(async move {
                            $( let $a = (&W::<$t>(PhantomData)).lift($a).map_err(err)?; )*
                            let r = m.$f($($a),*).await.map_err(err)?;
                            (&W::<$r>(PhantomData)).lower(r)
                        })
                    }
                }
            )*
            };
        )*
    };
}

crate::binding_list::binding_list!(wasm_surface);

/// Free functions over JS values, as `binding.rs` exports them: `fn name(args) -> T = body;` with `body` a `Result<T, SdkError>`.
macro_rules! free {
    ($( $(#[$m:meta])* fn $name:ident ( $($a:ident : $t:ty),* ) -> $r:ty = $body:expr ; )*) => {
        $(
            $(#[$m])*
            #[wasm_bindgen]
            pub fn $name($($a: JsValue),*) -> Result<JsValue, JsValue> {
                $( let $a: $t = (&W::<$t>(PhantomData)).lift($a).map_err(err)?; )*
                let r: Result<$r, SdkError> = $body;
                (&W::<$r>(PhantomData)).lower(r.map_err(err)?)
            }
        )*
    };
}

free! {
    fn api_version() -> u32 = Ok(crate::API_VERSION);
    fn features() -> u64 = Ok(crate::features());
    fn secret_new(len: u32) -> Arc<SecretBytes> =
        usize::try_from(len).map_err(|_| SdkError::Argument).and_then(|l| Ok(Arc::new(SecretBytes::new(l)?)));
    fn secret_id(s: Arc<SecretBytes>) -> u64 = Ok(s.id());
    fn secret_len(s: Arc<SecretBytes>) -> u32 = Ok(u32::try_from(s.len()).unwrap_or(u32::MAX));
    fn limits_default() -> Limits = Ok(Limits::default());
    fn store_policy_default() -> StorePolicy = Ok(StorePolicy::default());
    fn is_uuid4(s: String) -> bool = Ok(keystore::is_uuid4(&s));
    fn label_ok(label: String) -> bool = Ok(keystore::label_ok(&label));
    fn new_label_ok(label: String) -> bool = Ok(keystore::new_label_ok(&label));
    fn accounts_json(rows: Vec<AccountRow>) -> String = Ok(keystore::accounts_json(&rows));
    fn rev_of(bytes: Vec<u8>) -> u64 = Ok(store::rev_of(&bytes));
    fn op_state_is_terminal(state: crate::OpState) -> bool = Ok(state.is_terminal());
    fn gas_table_parse(text: String) -> GasTable = GasTable::parse(&text);
    fn gas_rows_default() -> crate::GasRows = Ok(crate::GasRows::default());
    #[cfg(all(feature = "account", feature = "evm"))]
    fn register_attrs_default() -> RegisterAttrs = Ok(RegisterAttrs::default());
    #[cfg(all(feature = "account", feature = "evm"))]
    fn msig_structure(members: Vec<MsigMemberArgs>, threshold: u16) -> MsigStructureArgs =
        crate::account::msig::msig_structure(members, threshold);
    #[cfg(all(feature = "account", feature = "evm"))]
    fn msig_structure_ua(args: MsigStructureArgs) -> String = args.ua();
    #[cfg(all(feature = "account", feature = "evm"))]
    fn smart_account_address(factory: String, implementation: String, first_key: SubjectKeyArgs, guardian: String) -> String =
        crate::account::smart_account_address(&factory, &implementation, &first_key, &guardian);
    #[cfg(all(feature = "account", feature = "evm"))]
    fn subject_key_args_secp256k1(address: String) -> SubjectKeyArgs = SubjectKeyArgs::secp256k1(&address);
    #[cfg(all(feature = "account", feature = "evm"))]
    fn registration_blob_from_json(text: String) -> RegistrationBlob = RegistrationBlob::from_json(&text);
    #[cfg(all(feature = "account", feature = "evm"))]
    fn registration_blob_to_json(blob: RegistrationBlob) -> String = blob.to_json();
    #[cfg(feature = "wallet")]
    fn signed_op_blob_from_json(text: String) -> SignedOpBlob = SignedOpBlob::from_json(&text);
    #[cfg(feature = "wallet")]
    fn signed_op_blob_to_json(blob: SignedOpBlob) -> String = blob.to_json();
    #[cfg(feature = "evm")]
    fn ua_line_key_target(line: crate::UaLine) -> String = Ok(line.key_target());
    #[cfg(feature = "evm")]
    fn ua_line_pqz_target(line: crate::UaLine) -> String = line.pqz_target();
}

// the objects other than the module objects, by handle: `<object>_<method>(handle)`, as `binding.rs`'s methods
free! {
    #[cfg(feature = "evm")]
    fn prepared_id(p: Arc<Prepared>) -> String = Ok(p.id());
    #[cfg(feature = "evm")]
    fn prepared_chain(p: Arc<Prepared>) -> String = Ok(p.chain());
    #[cfg(feature = "evm")]
    fn prepared_entry(p: Arc<Prepared>) -> String = Ok(p.entry());
    #[cfg(feature = "evm")]
    fn prepared_review(p: Arc<Prepared>) -> Vec<ReviewField> = Ok(p.review());
    #[cfg(feature = "evm")]
    fn prepared_opaque(p: Arc<Prepared>) -> bool = Ok(p.opaque());
    #[cfg(feature = "evm")]
    fn prepared_signer(p: Arc<Prepared>) -> KeyRef = Ok(p.signer());
    #[cfg(feature = "evm")]
    fn prepared_expires_at(p: Arc<Prepared>) -> u64 = Ok(p.expires_at());
    #[cfg(feature = "dex")]
    fn prepared_order_id(p: Arc<PreparedOrder>) -> String = Ok(p.id());
    #[cfg(feature = "dex")]
    fn prepared_order_chain(p: Arc<PreparedOrder>) -> String = Ok(p.chain());
    #[cfg(feature = "dex")]
    fn prepared_order_review(p: Arc<PreparedOrder>) -> Vec<ReviewField> = Ok(p.review());
    #[cfg(feature = "dex")]
    fn prepared_order_signer(p: Arc<PreparedOrder>) -> KeyRef = Ok(p.signer());
    #[cfg(all(feature = "account", feature = "evm"))]
    fn unsigned_registration_chain(r: Arc<UnsignedRegistration>) -> String = Ok(r.chain());
    #[cfg(all(feature = "account", feature = "evm"))]
    fn unsigned_registration_ua(r: Arc<UnsignedRegistration>) -> String = Ok(r.ua());
    #[cfg(all(feature = "account", feature = "evm"))]
    fn unsigned_registration_writes(r: Arc<UnsignedRegistration>) -> Vec<UnsignedWrite> = Ok(r.writes());
    #[cfg(all(feature = "account", feature = "evm"))]
    fn unsigned_registration_families_left_out(r: Arc<UnsignedRegistration>) -> Vec<u8> = Ok(r.families_left_out());
    #[cfg(all(feature = "account", feature = "evm"))]
    fn registry_write_id(w: Arc<RegistryWrite>) -> String = Ok(w.id());
    #[cfg(all(feature = "account", feature = "evm"))]
    fn registry_write_chain(w: Arc<RegistryWrite>) -> String = Ok(w.chain());
    #[cfg(all(feature = "account", feature = "evm"))]
    fn registry_write_entry(w: Arc<RegistryWrite>) -> String = Ok(w.entry());
    #[cfg(all(feature = "account", feature = "evm"))]
    fn registry_write_ua(w: Arc<RegistryWrite>) -> String = Ok(w.ua());
    #[cfg(all(feature = "account", feature = "evm"))]
    fn registry_write_review(w: Arc<RegistryWrite>) -> Vec<ReviewField> = Ok(w.review());
    #[cfg(all(feature = "account", feature = "evm"))]
    fn registry_write_calldata(w: Arc<RegistryWrite>) -> String = Ok(w.calldata());
    #[cfg(all(feature = "account", feature = "evm"))]
    fn registry_write_payer(w: Arc<RegistryWrite>) -> KeyRef = Ok(w.payer());
    #[cfg(all(feature = "account", feature = "evm"))]
    fn registry_write_registration_gas(w: Arc<RegistryWrite>) -> Option<RegistrationGas> = Ok(w.registration_gas());
    #[cfg(any(feature = "zether-anon", feature = "pqz"))]
    fn anon_receive_group(p: Arc<AnonReceive>) -> String = Ok(p.group());
    #[cfg(any(feature = "zether-anon", feature = "pqz"))]
    fn anon_receive_call(p: Arc<AnonReceive>) -> AnonReceiveCall = Ok(p.call());
    #[cfg(any(feature = "zether-anon", feature = "pqz"))]
    fn anon_receive_steps(p: Arc<AnonReceive>) -> Vec<AnonReceiveStep> = Ok(p.steps());
    #[cfg(any(feature = "zether-anon", feature = "pqz"))]
    fn anon_receive_terms(p: Arc<AnonReceive>) -> Vec<AnonReceiveTerm> = Ok(p.terms());
    #[cfg(any(feature = "zether-anon", feature = "pqz"))]
    fn anon_receive_review(p: Arc<AnonReceive>) -> Vec<ReviewField> = Ok(p.review());
    #[cfg(feature = "zether-anon")]
    fn zether_anon_view_key_scope(v: Arc<ZetherAnonViewKey>) -> ZetherAnonViewScope = Ok(v.scope());
    #[cfg(feature = "zether-anon")]
    fn zether_anon_view_key_shown(v: Arc<ZetherAnonViewKey>) -> ZetherAnonViewImport = Ok(v.shown());
    #[cfg(feature = "pqz")]
    fn pqz_anon_view_key_scope(v: Arc<PqzAnonViewKey>) -> PqzAnonViewScope = Ok(v.scope());
    #[cfg(feature = "pqz")]
    fn pqz_anon_view_key_shown(v: Arc<PqzAnonViewKey>) -> PqzAnonViewImport = Ok(v.shown());
    #[cfg(feature = "pqz")]
    fn pqz_anon_tax_review_fields(r: Arc<PqzAnonTaxReview>) -> Vec<ReviewField> = Ok(r.fields());
    #[cfg(feature = "pqz")]
    fn pqz_anon_tax_review_one_deposit(r: Arc<PqzAnonTaxReview>) -> bool = Ok(r.one_deposit());
    #[cfg(feature = "pqz")]
    fn pqz_anon_link_review_fields(r: Arc<PqzAnonLinkReview>) -> Vec<ReviewField> = Ok(r.fields());
    fn seed_backup_reveal(b: Arc<SeedBackup>) -> Arc<SecretBytes> = b.reveal();
    fn seed_backup_challenge(b: Arc<SeedBackup>) -> Vec<u32> = b.challenge();
    fn seed_backup_verify(b: Arc<SeedBackup>, answers: Arc<SecretBytes>) -> bool = b.verify(answers);
}

/// The new proof of the link under the review `r`, as an export of one item for `pqz_anon_audit_import`; sent nowhere.
#[cfg(feature = "pqz")]
#[wasm_bindgen]
pub fn pqz_anon_link_review_prove(r: JsValue) -> Promise {
    future_to_promise(async move {
        let r = (&W::<Arc<PqzAnonLinkReview>>(PhantomData))
            .lift(r)
            .map_err(err)?;
        (&W::<Vec<u8>>(PhantomData)).lower(r.prove().await.map_err(err)?)
    })
}

/// Drops the binding's reference of a handle, a pool's among them (a secret's last one zeroes it); whether it was held.
#[wasm_bindgen]
pub fn release(handle: JsValue) -> bool {
    #[cfg(any(feature = "zether-anon", feature = "pqz"))]
    if let Some(id) = handle.as_string() {
        return custody::release(&id);
    }
    from_js::<u32>(handle).is_ok_and(super::release_handle)
}

/// A JS object of `fields`; bytes are a `Uint8Array` of its own, never a view of the wasm memory.
#[cfg(any(feature = "zether-anon", feature = "pqz"))]
fn record<const N: usize>(fields: [(&str, JsValue); N]) -> Result<JsValue, JsValue> {
    let o = js_sys::Object::new();
    for (k, v) in fields {
        Reflect::set(&o, &JsValue::from_str(k), &v)?;
    }
    Ok(o.into())
}

/// Starts a single-use receive session for the view key of the pool `family` (`zether` or `pqz`): `{ session, kemPk }`, the public
/// key for the exporting device to take from this device's screen (CLI-SDK-0002).
#[cfg(any(feature = "zether-anon", feature = "pqz"))]
#[wasm_bindgen]
pub fn pool_receive_start(family: &str) -> Result<JsValue, JsValue> {
    let (session, kem_pk) = custody::receive(family).map_err(err)?;
    let kem_pk = Uint8Array::from(kem_pk.as_slice());
    record([("session", session.into()), ("kemPk", kem_pk.into())])
}

/// The user confirmed (`confirmed`) that the export `key` goes to the recipient `kem_pk` shown: the approval of one
/// [`pool_seal`] of this pair. Declined: `Argument`.
#[cfg(any(feature = "zether-anon", feature = "pqz"))]
#[wasm_bindgen]
pub fn pool_export_approve(key: &str, kem_pk: &[u8], confirmed: bool) -> Result<String, JsValue> {
    custody::approve(key, kem_pk, confirmed).map_err(err)
}

/// The export `key` sealed to `kem_pk` under `approval`, spent by this call: `{ version, scheme, mlkemCt, x25519Eph,
/// ciphertext }`, all that is delivered. `Argument`: another export or recipient than the approval's, or a spent one.
#[cfg(any(feature = "zether-anon", feature = "pqz"))]
#[wasm_bindgen]
pub fn pool_seal(approval: &str, key: &str, kem_pk: &[u8]) -> Result<JsValue, JsValue> {
    let s = custody::seal_export(approval, key, kem_pk).map_err(err)?;
    let bytes = |b: &[u8]| JsValue::from(Uint8Array::from(b));
    record([
        ("version", s.version.into()),
        ("scheme", s.scheme.into()),
        ("mlkemCt", bytes(&s.mlkem_ct)),
        ("x25519Eph", bytes(&s.x25519_eph)),
        ("ciphertext", bytes(&s.ciphertext)),
    ])
}

/// The most bytes of ciphertext the live receive session `session` opens, its pool's longest sealed view key; 0: not live.
#[cfg(any(feature = "zether-anon", feature = "pqz"))]
#[wasm_bindgen]
pub fn pool_ciphertext_max(session: &str) -> u32 {
    u32::try_from(custody::ciphertext_max(session)).unwrap_or(0)
}

/// Opens a seal on `session`, spent by this call: the handle the view-key import takes. The package's entry
/// (bindings/js/web/index.js) puts its own call of this name, which checks every length before the glue copies a field, in
/// front of this one.
#[cfg(any(feature = "zether-anon", feature = "pqz"))]
#[wasm_bindgen]
pub fn pool_receive_open(
    session: &str,
    version: u8,
    scheme: u8,
    mlkem_ct: &[u8],
    x25519_eph: &[u8],
    ciphertext: &[u8],
) -> Result<String, JsValue> {
    custody::open(session, version, scheme, mlkem_ct, x25519_eph, ciphertext).map_err(err)
}

/// Ends a receive session without an attempt; whether it was live.
#[cfg(any(feature = "zether-anon", feature = "pqz"))]
#[wasm_bindgen]
pub fn pool_receive_end(session: &str) -> bool {
    custody::end(session)
}

/// The copy call in (spec §5, §16.4): `bytes` into secret `handle` (its length exactly), then `bytes` zeroed; `Argument`
/// otherwise.
#[wasm_bindgen]
pub fn secret_write(handle: u32, bytes: &mut [u8]) -> Result<(), JsValue> {
    let s = super::get::<SecretBytes>(handle).ok_or_else(|| err(SdkError::Argument));
    let r =
        s.and_then(|s| scaas_ua::wallet::secret_write(s.id(), bytes).map_err(|e| err(e.into())));
    bytes.fill(0);
    r
}

/// The copy call out: secret `handle` into the caller's `into` (at least its length; the caller zeroes it once done); its
/// length. One copy straight into the JS array from a buffer of the SDK's own that is zeroed on drop, so no plaintext stays
/// in freed wasm memory (review B3; a `&mut [u8]` argument would leave wasm-bindgen's unzeroed temporary behind).
#[wasm_bindgen]
pub fn secret_read(handle: u32, into: &Uint8Array) -> Result<u32, JsValue> {
    let s = super::get::<SecretBytes>(handle).ok_or_else(|| err(SdkError::Argument))?;
    let mut buf = zeroize::Zeroizing::new(vec![0u8; s.len()]);
    let n = scaas_ua::wallet::secret_read(s.id(), &mut buf).map_err(|e| err(e.into()))?;
    let n32 = u32::try_from(n).map_err(|_| err(SdkError::Internal))?;
    if into.length() < n32 {
        return Err(err(SdkError::Argument));
    }
    into.subarray(0, n32)
        .copy_from(buf.get(..n).ok_or_else(|| err(SdkError::Internal))?);
    Ok(n32)
}

#[wasm_bindgen]
impl Sdk {
    /// The seed module (spec §6).
    pub fn vault(&self) -> Vault {
        Vault { m: self.m.vault() }
    }
    /// The account module (spec §7).
    #[cfg(feature = "account")]
    pub fn account(&self) -> Account {
        Account {
            m: self.m.account(),
        }
    }
    /// The wallet module (spec §8).
    #[cfg(feature = "wallet")]
    pub fn wallet(&self) -> Wallet {
        Wallet { m: self.m.wallet() }
    }
    /// The operations module (spec §13).
    #[cfg(feature = "evm")]
    pub fn op(&self) -> Op {
        Op { m: self.m.op() }
    }
    /// The confidential module (spec §9).
    #[cfg(any(feature = "zether", feature = "pqz"))]
    pub fn confidential(&self) -> Confidential {
        Confidential {
            m: self.m.confidential(),
        }
    }
    /// The DEX module (spec §10).
    #[cfg(feature = "dex")]
    pub fn dex(&self) -> Dex {
        Dex { m: self.m.dex() }
    }
    /// The admin module (spec §11).
    #[cfg(feature = "admin")]
    pub fn admin(&self) -> Admin {
        Admin { m: self.m.admin() }
    }
    /// A subscription to the SDK's events (spec §14).
    pub fn subscribe(&self) -> Subscription {
        Subscription {
            m: self.m.subscribe(),
        }
    }
    /// The limits in force.
    pub fn limits(&self) -> Result<JsValue, JsValue> {
        to_js(self.m.limits())
    }
}

#[cfg(feature = "evm")]
#[wasm_bindgen]
impl Op {
    /// Ends a preview that is not submitted, a refused one too: the watch reads again (`Op::end_preview`).
    pub fn end_preview(&self) {
        self.m.end_preview();
    }
}

/// A subscription to the SDK's events (spec §14): a bounded queue, `Lagged { missed }` for a slow reader.
#[wasm_bindgen]
pub struct Subscription {
    m: Arc<crate::Subscription>,
}

#[wasm_bindgen]
impl Subscription {
    /// The next event, or `undefined` within `timeout_ms`.
    pub fn next(&self, timeout_ms: u32) -> Promise {
        let m = self.m.clone();
        future_to_promise(async move {
            match m.next(u64::from(timeout_ms)).await {
                Some(e) => to_js(&e),
                None => Ok(JsValue::UNDEFINED),
            }
        })
    }
}

#[wasm_bindgen]
impl Vault {
    /// Locks `seed`: the ids of the hidden sets abandoned with it.
    pub fn lock(&self, seed: String) -> Promise {
        let m = self.m.clone();
        future_to_promise(async move { to_js(&m.lock(seed).await) })
    }
    /// Locks every seed.
    pub fn lock_all(&self) -> Promise {
        let m = self.m.clone();
        future_to_promise(async move { to_js(&m.lock_all().await) })
    }
    /// The memory protection of an unlocked seed's arena.
    pub fn memory_protection(&self, seed: String) -> Result<JsValue, JsValue> {
        let p = self.m.memory_protection(seed).map_err(err)?;
        let n = |v: usize| u64::try_from(v).unwrap_or(u64::MAX);
        to_js(
            &serde_json::json!({ "chunks": n(p.chunks), "locked": n(p.locked), "no_dump": n(p.no_dump) }),
        )
    }
    /// Whether a word (a secret, by handle) is on the BIP-39 list.
    pub fn word_in_list(&self, word: u32) -> Result<bool, JsValue> {
        let w = super::get::<SecretBytes>(word).ok_or_else(|| err(SdkError::Argument))?;
        Ok(self.m.word_in_list(w))
    }
    /// Root (c)'s typed data for the account `account_hex` and set `set` (spec §6.6).
    #[cfg(feature = "classical-roots")]
    pub fn key_derivation_typed_data(
        &self,
        account_hex: String,
        set: u32,
    ) -> Result<String, JsValue> {
        self.m
            .key_derivation_typed_data(account_hex, set)
            .map_err(err)
    }
    /// A 65-byte signature from its compact form (a secret in, a secret out; handles).
    #[cfg(feature = "classical-roots")]
    pub fn signature_from_compact(&self, sig: u32) -> Result<u32, JsValue> {
        let s = super::get::<SecretBytes>(sig).ok_or_else(|| err(SdkError::Argument))?;
        Ok(super::put(self.m.signature_from_compact(s).map_err(err)?))
    }
}

#[cfg(feature = "evm")]
#[wasm_bindgen]
impl Op {
    /// Whether `part` is a valid partial of the prepared operation `prepared` (a handle) of its group (spec §5.4).
    pub fn bls_multi_part_ok(&self, prepared: u32, part: JsValue) -> Result<bool, JsValue> {
        let p = super::get::<Prepared>(prepared).ok_or_else(|| err(SdkError::Argument))?;
        Ok(self.m.bls_multi_part_ok(&p, &from_js(part).map_err(err)?))
    }
    /// Member `member`'s PoP part for its group's registration.
    pub fn bls_multi_pop_part(&self, member: JsValue) -> Result<JsValue, JsValue> {
        to_js(
            &self
                .m
                .bls_multi_pop_part(from_js(member).map_err(err)?)
                .map_err(err)?,
        )
    }
    /// Whether `part` is a valid PoP part of the group `key_data` (`0x` hex).
    pub fn bls_multi_pop_part_ok(&self, key_data: String, part: JsValue) -> Result<bool, JsValue> {
        Ok(self
            .m
            .bls_multi_pop_part_ok(&key_data, &from_js(part).map_err(err)?))
    }
}

/// An invoice's carrier (CLI-SDK-0043 to CLI-SDK-0045): none of these asks a node or opens a key.
#[cfg(any(feature = "zether", feature = "pqz"))]
#[wasm_bindgen]
impl Confidential {
    /// The invoice a scanned text or a chat's payment request holds; it says whether a signature is there, never that it is good.
    pub fn tax_invoice_read(&self, chain: String, carrier: JsValue) -> Result<JsValue, JsValue> {
        let carrier = from_js::<InvoiceCarrier>(carrier).map_err(err)?;
        to_js(&self.m.tax_invoice_read(chain, carrier).map_err(err)?)
    }
    /// The carrier of an issued invoice, in each form the format has for it.
    pub fn tax_invoice_carrier(&self, chain: String, invoice: JsValue) -> Result<JsValue, JsValue> {
        let invoice = from_js::<IssuedInvoice>(invoice).map_err(err)?;
        to_js(&self.m.tax_invoice_carrier(chain, invoice).map_err(err)?)
    }
    /// The carrier of a payment request nobody signed.
    pub fn tax_invoice_request(&self, chain: String, invoice: JsValue) -> Result<JsValue, JsValue> {
        let invoice = from_js::<TaxInvoice>(invoice).map_err(err)?;
        to_js(&self.m.tax_invoice_request(chain, invoice).map_err(err)?)
    }
}

#[cfg(feature = "zether-anon")]
#[wasm_bindgen]
impl Confidential {
    pub fn zether_anon_ready(&self) -> bool {
        self.m.zether_anon_ready()
    }
    /// The size of the reference string `chain`'s pool proofs are made with, and how much of it a load has received so far.
    pub fn zether_anon_reference(&self, chain: String) -> Result<JsValue, JsValue> {
        to_js(&self.m.zether_anon_reference(chain).map_err(err)?)
    }
    /// What the nodes learn from the import of `scope`'s key, for the user to be told first.
    pub fn zether_anon_view_key_import_notice(&self, scope: JsValue) -> Result<String, JsValue> {
        let scope = from_js::<ZetherAnonViewScope>(scope).map_err(err)?;
        self.m
            .zether_anon_view_key_import_notice(scope)
            .map_err(err)
    }
}

#[cfg(feature = "pqz")]
#[wasm_bindgen]
impl Confidential {
    /// What the nodes learn from the import of `scope`'s key, for the user to be told first.
    pub fn pqz_anon_view_key_import_notice(&self, scope: JsValue) -> Result<String, JsValue> {
        let scope = from_js::<PqzAnonViewScope>(scope).map_err(err)?;
        self.m.pqz_anon_view_key_import_notice(scope).map_err(err)
    }
}

/// The user's word that both devices show the same `check`; `view` is the view key's handle.
#[cfg(feature = "zether-anon")]
#[wasm_bindgen]
impl Confidential {
    pub fn zether_anon_view_key_check_confirm(
        &self,
        view: JsValue,
        check: String,
    ) -> Result<(), JsValue> {
        let v = (&W::<Arc<ZetherAnonViewKey>>(PhantomData)).lift(view);
        v.and_then(|v| self.m.zether_anon_view_key_check_confirm(v, check))
            .map_err(err)
    }
}

#[cfg(feature = "admin")]
#[wasm_bindgen]
impl Admin {
    /// A creation's CREATE3 addresses (`scaas-ua` `create3_address`).
    pub fn create3_address(
        &self,
        factory: String,
        creator_id: String,
        contract_class: u16,
        kind: u16,
        salt: String,
    ) -> Result<JsValue, JsValue> {
        to_js(
            &self
                .m
                .create3_address(factory, creator_id, contract_class, kind, salt)
                .map_err(err)?,
        )
    }
}

/// `f` as a `Send` future: the page has one thread (wasm threads are refused by the parent module), so a JS value never
/// crosses one.
struct Local<F>(F);
// SAFETY: wasm32 without atomics runs one thread; nothing of `F` can be reached from another.
#[allow(unsafe_code)]
unsafe impl<F> Send for Local<F> {}
impl<F: Future> Future for Local<F> {
    type Output = F::Output;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<F::Output> {
        // SAFETY: `Local` is a transparent wrapper; `F` is never moved out of the pinned `Local`.
        #[allow(unsafe_code)]
        let f = unsafe { self.map_unchecked_mut(|l| &mut l.0) };
        f.poll(cx)
    }
}

/// A JS object of the app: its methods called by name.
#[derive(Clone)]
struct JsObj(JsValue);
// SAFETY: as `Local`: one thread.
#[allow(unsafe_code)]
unsafe impl Send for JsObj {}
#[allow(unsafe_code)]
unsafe impl Sync for JsObj {}

impl JsObj {
    /// `this.<name>(...args)`, its value or the value its promise resolves to; the thrown or rejected value as `Err`.
    async fn call(&self, name: &str, args: &[JsValue]) -> Result<JsValue, JsValue> {
        let f: Function = Reflect::get(&self.0, &JsValue::from_str(name))?.dyn_into()?;
        let argv = js_sys::Array::new();
        for a in args {
            argv.push(a);
        }
        let r = f.apply(&self.0, &argv)?;
        JsFuture::from(Promise::resolve(&r)).await
    }
}

/// The code a JS store or authenticator rejected with: an `Error`'s `message`, or a thrown string.
fn code(e: &JsValue) -> String {
    e.as_string()
        .or_else(|| {
            Reflect::get(e, &JsValue::from_str("message"))
                .ok()
                .and_then(|m| m.as_string())
        })
        .unwrap_or_default()
}

fn store_err(e: JsValue) -> StoreError {
    match code(&e).as_str() {
        "Conflict" => StoreError::Conflict,
        "Io" => StoreError::Io,
        "Unavailable" => StoreError::Unavailable,
        "VaultFormat" => StoreError::VaultFormat,
        "ProfileLocked" => StoreError::ProfileLocked,
        "ProfilePassphraseRequired" => StoreError::ProfilePassphraseRequired,
        "ProfileRollback" => StoreError::ProfileRollback,
        "ProfileDamaged" => StoreError::ProfileDamaged,
        "ProfileBusy" => StoreError::ProfileBusy,
        "ProfilePartFull" => StoreError::ProfilePartFull,
        _ => StoreError::Unexpected,
    }
}

fn auth_err(e: JsValue) -> AuthError {
    match code(&e).as_str() {
        "Refused" => AuthError::Refused,
        "Cancelled" => AuthError::Cancelled,
        "Unavailable" => AuthError::Unavailable,
        _ => AuthError::Unexpected,
    }
}

/// The app's JS store (spec §6.9, §16.4): `get(name, reason)`, `put_if(name, prev_rev, bytes, policy)`, `delete(name)`,
/// `lock(name)`, `unlock(token)`, each returning a value or a promise; a rejection with `Conflict`, `Io` or `Unavailable` is
/// that error, anything else `Unexpected`.
struct JsStore(JsObj);

/// The store's lock: released when the SDK drops it, on the page's event loop.
struct Release(JsValue, JsObj);
// SAFETY: as `Local`: one thread.
#[allow(unsafe_code)]
unsafe impl Send for Release {}
#[allow(unsafe_code)]
unsafe impl Sync for Release {}
impl Drop for Release {
    fn drop(&mut self) {
        let (token, store) = (self.0.clone(), self.1.clone());
        wasm_bindgen_futures::spawn_local(async move {
            let _ = store.call("unlock", &[token]).await;
        });
    }
}

#[async_trait]
impl SecureStore for JsStore {
    async fn get(&self, name: String, reason: String) -> Result<Option<StoredItem>, StoreError> {
        Local(async move {
            let v = self
                .0
                .call("get", &[name.into(), reason.into()])
                .await
                .map_err(store_err)?;
            if v.is_null() || v.is_undefined() {
                return Ok(None);
            }
            from_js(v).map(Some).map_err(|_| StoreError::Unexpected)
        })
        .await
    }
    async fn put_if(
        &self,
        name: String,
        prev_rev: Option<u64>,
        bytes: Vec<u8>,
        policy: StorePolicy,
    ) -> Result<(), StoreError> {
        Local(async move {
            let rev = to_js(&prev_rev).map_err(|_| StoreError::Unexpected)?;
            let policy = to_js(&policy).map_err(|_| StoreError::Unexpected)?;
            let bytes: JsValue = Uint8Array::from(bytes.as_slice()).into();
            self.0
                .call("put_if", &[name.into(), rev, bytes, policy])
                .await
                .map_err(store_err)?;
            Ok(())
        })
        .await
    }
    async fn delete(&self, name: String) -> Result<(), StoreError> {
        Local(async move {
            self.0
                .call("delete", &[name.into()])
                .await
                .map_err(store_err)?;
            Ok(())
        })
        .await
    }
    async fn lock(&self, name: String) -> Result<Arc<StoreLock>, StoreError> {
        Local(async move {
            let token = self
                .0
                .call("lock", &[name.into()])
                .await
                .map_err(store_err)?;
            Ok(StoreLock::new(Box::new(Release(token, self.0.clone()))))
        })
        .await
    }
}

/// The app's JS authenticator (spec §6.10, §16.4): `create_passkey(rp_id, user_name, exclude)`, `get_assertion(req, prf_out)`,
/// `platform_secret(handle, salt, reason, policy, out)`, `p256_generate(policy)`, `p256_sign(handle, ua_msg, reason)`; a PRF
/// output or platform secret is written by `secret_write` into the secret handle it is given (`prf_out`, `out`), released after
/// the call. A rejection with `Refused`, `Cancelled` or `Unavailable` is that error, anything else `Unexpected`.
struct JsAuth(JsObj);

impl JsAuth {
    async fn call<T: DeserializeOwned>(
        &self,
        name: &str,
        args: &[JsValue],
    ) -> Result<T, AuthError> {
        from_js(self.0.call(name, args).await.map_err(auth_err)?).map_err(|_| AuthError::Unexpected)
    }
}

/// A secret lent to the app's authenticator by handle for one call: released when the call ends, returns early or is dropped
/// (review B4).
struct Held(u32);

impl Held {
    fn new(s: Arc<SecretBytes>) -> Held {
        Held(super::put(s))
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        super::release_handle(self.0);
    }
}

fn arg<T: Serialize>(v: &T) -> Result<JsValue, AuthError> {
    to_js(v).map_err(|_| AuthError::Unexpected)
}

#[async_trait]
impl Authenticator for JsAuth {
    async fn create_passkey(
        &self,
        rp_id: String,
        user_name: String,
        exclude: Vec<Vec<u8>>,
    ) -> Result<PasskeyCreated, AuthError> {
        Local(async move {
            self.call(
                "create_passkey",
                &[rp_id.into(), user_name.into(), arg(&exclude)?],
            )
            .await
        })
        .await
    }
    async fn get_assertion(
        &self,
        req: AssertionRequest,
        prf_out: Arc<SecretBytes>,
    ) -> Result<Assertion, AuthError> {
        Local(async move {
            let req = arg(&req)?;
            let h = Held::new(prf_out);
            self.call("get_assertion", &[req, h.0.into()]).await
        })
        .await
    }
    async fn platform_secret(
        &self,
        handle: String,
        salt: Vec<u8>,
        reason: String,
        policy: Option<KeyPolicy>,
        out: Arc<SecretBytes>,
    ) -> Result<(), AuthError> {
        Local(async move {
            let (salt, policy) = (arg(&salt)?, arg(&policy)?);
            let h = Held::new(out);
            self.0
                .call(
                    "platform_secret",
                    &[handle.into(), salt, reason.into(), policy, h.0.into()],
                )
                .await
                .map(|_| ())
                .map_err(auth_err)
        })
        .await
    }
    async fn p256_generate(&self, policy: KeyPolicy) -> Result<SePublic, AuthError> {
        Local(async move { self.call("p256_generate", &[arg(&policy)?]).await }).await
    }
    async fn p256_sign(
        &self,
        handle: String,
        ua_msg: Vec<u8>,
        reason: String,
    ) -> Result<Vec<u8>, AuthError> {
        Local(async move {
            self.call("p256_sign", &[handle.into(), arg(&ua_msg)?, reason.into()])
                .await
        })
        .await
    }
}

/// A binding's configuration (spec §4), as `binding.rs`'s: the load check's `expect_api` and `need_features` (spec §16.3), the
/// chain profiles, the passkey RP ID, the limits, the module gas tables.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct BindingConfig {
    expect_api: u32,
    need_features: u64,
    chain_profiles: Vec<ChainProfile>,
    rp_id: Option<String>,
    limits: Limits,
    gas_tables: Vec<GasTable>,
}

/// Opens the SDK (spec §4) over the app's JS store and authenticator (`undefined`: none), on the page's event loop.
#[wasm_bindgen]
pub fn open(config: JsValue, store: JsValue, authenticator: JsValue) -> Promise {
    future_to_promise(async move {
        let c: BindingConfig = from_js(config.clone()).map_err(err)?;
        // review T26 C-3: `serde_wasm_bindgen` reads a record's own fields by name and never sees another key, so
        // `deny_unknown_fields` cannot refuse one: the configuration (no handle in it) is serialized back and every key of
        // the app's object must be in it, at every depth (a misspelt `pinnedReads` would take its default)
        if !keys_known(&config, &to_js(&c)?, JS_DEPTH) {
            return Err(err(SdkError::Argument));
        }
        crate::load_check(c.expect_api, c.need_features).map_err(err)?;
        let authenticator = (!authenticator.is_undefined() && !authenticator.is_null())
            .then(|| Arc::new(JsAuth(JsObj(authenticator))) as Arc<dyn Authenticator>);
        let config = crate::SdkConfig {
            chain_profiles: c.chain_profiles,
            store: Arc::new(JsStore(JsObj(store))),
            authenticator,
            rp_id: c.rp_id,
            runtime: crate::RuntimeChoice::Own,
            limits: c.limits,
            clock: None,
            gas_tables: c.gas_tables,
        };
        let sdk = crate::Sdk::open(config).await.map_err(err)?;
        Ok(Sdk { m: sdk }.into())
    })
}
