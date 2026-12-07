//! `webauthn-p256` (spec §3 row 1). Key data `x ‖ y ‖ rpIdHash` (96); `sig` = `abi.encode(bytes authenticatorData,
//! bytes clientDataJSON, bytes32 r, bytes32 s)` (the EVM encoding). The clientDataJSON grammar is EVM's
//! `WebAuthnClientData.parse` (NET-ALL-0004) plus "no `topOrigin`" (NET-SOR-0013), shared with `SmartKeyAccount` in
//! `scaas_ua_common`; **no origin compare** here (accounts.md "Passkey id without origin").
pub use scaas_ua_common::b64url32;
use scaas_ua_common::webauthn_client_data_origin;
use soroban_sdk::{crypto::Hash, panic_with_error, Bytes, BytesN, Env};

use crate::{
    abi::{bytes_at, padded, put_bytes, put_word},
    Error,
};

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
// ponytail: clientDataJSON over 1 KiB is refused (browsers send ~100-250 B); raise if an authenticator needs more.
const MAX_CLIENT_DATA: usize = 1024;

/// The `webauthn-p256` check of `sig` over `ua_msg`; panics on failure (the caller's `e` for the contract's own checks, a
/// host error for the P-256 verify, which also refuses high `s`, CAP-51).
pub fn check(env: &Env, key_data: &Bytes, ua_msg: &Hash<32>, sig: &Bytes, e: Error) {
    if key_data.len() != 96 {
        panic_with_error!(env, Error::KeyData);
    }
    if sig.len() < 128 {
        panic_with_error!(env, e);
    }
    let auth_data = bytes_at(env, sig, 0, 0, e);
    let client_data = bytes_at(env, sig, 0, 32, e);
    let rs: BytesN<64> = sig
        .slice(64..128)
        .try_into()
        .unwrap_or_else(|_| panic_with_error!(env, e));
    // Canonical encoding only (owner 2026-10-30): re-encode and compare, so `pop` bytes (and `pop_hash`) are unique.
    let mut enc = Bytes::new(env);
    put_word(&mut enc, 128);
    put_word(&mut enc, 128 + 32 + padded(auth_data.len()));
    enc.append(&rs.clone().into());
    put_bytes(&mut enc, &auth_data);
    put_bytes(&mut enc, &client_data);
    if enc != *sig {
        panic_with_error!(env, e);
    }
    let n = client_data.len() as usize;
    if auth_data.len() < 37
        || auth_data.slice(0..32) != key_data.slice(64..96)
        || n > MAX_CLIENT_DATA
    {
        panic_with_error!(env, e);
    }
    if auth_data.get_unchecked(32) & (FLAG_UP | FLAG_UV) != FLAG_UP | FLAG_UV {
        panic_with_error!(env, e);
    }
    let mut buf = [0u8; MAX_CLIENT_DATA];
    client_data.copy_into_slice(&mut buf[..n]);
    if webauthn_client_data_origin(&buf[..n], &ua_msg.to_array()).is_none() {
        panic_with_error!(env, e);
    }
    let mut key = Bytes::from_array(env, &[4u8]);
    key.append(&key_data.slice(0..64));
    let key: BytesN<65> = key
        .try_into()
        .unwrap_or_else(|_| panic_with_error!(env, Error::KeyData));
    let mut signed = auth_data;
    signed.append(&env.crypto().sha256(&client_data).into());
    env.crypto()
        .secp256r1_verify(&key, &env.crypto().sha256(&signed), &rs);
}
