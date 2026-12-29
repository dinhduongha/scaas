// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The verdict key behind one signing seam ([`VerdictSigner`]). Its kind is named by the configuration (VS-0014): a
//! post-quantum key (`mldsa65` by default, `mldsa44`) is `ua-rs`'s per-key ML-DSA signer built from the keystore's 32 bytes
//! (the seed ξ), with no signing code here; `secp256k1` (owner 2026-11-28, CTR-PQZ-0028 Change), the control, signs with
//! k256 0.14 (crypto-bigint 0.7, RUSTSEC-2026-0387 fixed), never through alloy's `PrivateKeySigner` (k256 0.13,
//! crypto-bigint 0.5.5). UNAUDITED.
//! The secret is read raw from the encrypted JSON keystore (eth-keystore's v3 format and decoder, alloy's own reader), from
//! one read of the file whose size and KDF parameters are bounded here, held in `Zeroizing` only until the key is built, and never logged or put in an
//! error; no error carries the password or the file's content. Signing is RFC 6979, deterministic, low s, v in {27, 28}:
//! byte-identical to the alloy path for every prehash below n, so for every keccak256 digest (tests/verdict_key.rs). A
//! prehash >= n (probability about 2^-128 for a digest) gets another valid signature: k256 0.13 fed it unreduced to
//! RFC 6979, k256 0.14 reduces it as the RFC says.

use std::path::Path;

use alloy::primitives::{keccak256, Address, Bytes, B256};
use alloy::sol_types::Eip712Domain;
use k256::ecdsa::SigningKey;
use scaas_ua::wallet::MlDsaSigner;
use zeroize::Zeroizing;

use crate::msig::{member_auth_digest, purpose_member};
use crate::WireSig;

/// `secp256k1` (`UAKinds.SECP256K1`): today's native verdict key, the control (VS-0014).
pub const SECP256K1: u16 = 0x0108;
/// `mldsa44` (`UAKinds.MLDSA44`).
pub const MLDSA44: u16 = 0x0130;
/// `mldsa65` (`UAKinds.MLDSA65`): the default kind of a verifier UA (VS-0014).
pub const MLDSA65: u16 = 0x0131;

/// The service's one signing seam (VS-0014): the verifier UA, its kind and the `UASig` of a `PqzVerdict` digest. The native
/// `secp256k1` key ([`VerdictKey`]) signs the registry's `UAAuth` digest; a post-quantum key ([`PqVerdictKey`]) signs through
/// `ua-rs` (`uaMessage(kind, PURPOSE_PQZ_VERDICT, digest)`), with no signing code here. An error is a fault of the key:
/// nothing is signed and nothing else signs in its place.
pub trait VerdictSigner: Send + Sync {
    /// The verifier UA: a native id for `secp256k1`, `uaOf(kind, pk)` for a derived kind.
    fn ua(&self) -> B256;
    /// The UA kind (`0x0108`, `0x0130`, `0x0131`).
    fn kind(&self) -> u16;
    /// The key the registry stores for a derived kind (`keyOf`); empty for a native key.
    fn key_data(&self) -> Vec<u8> {
        Vec::new()
    }
    /// The `UASig` of the `PqzVerdict` digest `digest` (the token's domain), `registry` the registry's `UAAuth` domain.
    fn sign_verdict(&self, registry: &Eip712Domain, digest: B256) -> anyhow::Result<WireSig>;
    /// The signature of the member digest `md` under `PURPOSE_MEMBER` (VS-0051), `registry` the domain of the registry that holds the
    /// `msig`.
    fn sign_member(&self, _registry: &Eip712Domain, _md: B256) -> anyhow::Result<Bytes> {
        anyhow::bail!("the verifier key: no key of an msig member (nothing signed)")
    }
}

impl VerdictSigner for Box<dyn VerdictSigner> {
    fn ua(&self) -> B256 {
        (**self).ua()
    }
    fn kind(&self) -> u16 {
        (**self).kind()
    }
    fn key_data(&self) -> Vec<u8> {
        (**self).key_data()
    }
    fn sign_verdict(&self, registry: &Eip712Domain, digest: B256) -> anyhow::Result<WireSig> {
        (**self).sign_verdict(registry, digest)
    }
    fn sign_member(&self, registry: &Eip712Domain, md: B256) -> anyhow::Result<Bytes> {
        (**self).sign_member(registry, md)
    }
}

impl VerdictSigner for VerdictKey {
    fn ua(&self) -> B256 {
        self.address.into_word()
    }
    fn kind(&self) -> u16 {
        SECP256K1
    }
    /// The 65-byte signature of the registry's `uaAuthDigest(ua, PURPOSE_PQZ_VERDICT, digest)`, built locally; `signature`
    /// only (a native EOA).
    fn sign_verdict(&self, registry: &Eip712Domain, digest: B256) -> anyhow::Result<WireSig> {
        let auth = crate::verdict_auth_digest(registry, self.ua(), digest);
        Ok(WireSig {
            key_data: Bytes::new(),
            signature: self.sign_hash(&auth).to_vec().into(),
            members: vec![],
        })
    }
    /// A native member's: over its own `UAAuth` of `md`.
    fn sign_member(&self, registry: &Eip712Domain, md: B256) -> anyhow::Result<Bytes> {
        let auth = member_auth_digest(registry, self.ua(), md);
        Ok(self.sign_hash(&auth).to_vec().into())
    }
}

/// What the key signs: a verdict, and a member's part of one.
fn purposes() -> [[u8; 32]; 2] {
    [crate::purpose_pqz_verdict().0, purpose_member().0]
}

/// A post-quantum verdict key (VS-0014): one ML-DSA key in `ua-rs`'s per-key signer, built for [`purposes`] alone.
pub struct PqVerdictKey(MlDsaSigner);

impl PqVerdictKey {
    /// The key of ML-DSA kind `kind` (`mldsa44`, `mldsa65`) from its 32-byte seed ξ, dropped (zeroed) before this returns;
    /// another kind or length is a named error without the bytes.
    pub fn from_secret(kind: u16, secret: Zeroizing<Vec<u8>>) -> anyhow::Result<Self> {
        anyhow::ensure!(
            matches!(kind, MLDSA44 | MLDSA65),
            "the verifier key: kind {kind:#06x} is not mldsa44 or mldsa65"
        );
        let k = MlDsaSigner::from_seed(kind, &secret, &purposes())
            .map_err(|_| anyhow::anyhow!("the verifier key: not a 32-byte ML-DSA seed"))?;
        drop(secret);
        Ok(Self(k))
    }

    /// The public key (FIPS 204 `pkEncode`), the registry's stored key.
    pub fn key_data(&self) -> Vec<u8> {
        self.0.key_data()
    }
}

impl VerdictSigner for PqVerdictKey {
    fn ua(&self) -> B256 {
        self.0.ua().into()
    }
    fn kind(&self) -> u16 {
        self.0.kind()
    }
    fn key_data(&self) -> Vec<u8> {
        self.0.key_data()
    }
    /// The ML-DSA signature of `uaMessage(kind, PURPOSE_PQZ_VERDICT, digest)` by `ua-rs`; `keyData` empty (the registry
    /// holds the key), no `members`.
    fn sign_verdict(&self, _registry: &Eip712Domain, digest: B256) -> anyhow::Result<WireSig> {
        let sig = self
            .0
            .sign_ua(&crate::purpose_pqz_verdict().0, &digest.0)
            .map_err(|e| anyhow::anyhow!("the verifier key: {e} (nothing signed)"))?;
        Ok(WireSig {
            key_data: Bytes::new(),
            signature: sig.into(),
            members: vec![],
        })
    }
    /// A derived member's: over `uaMessage(kind, PURPOSE_MEMBER, md)`, which no registry's domain enters.
    fn sign_member(&self, _registry: &Eip712Domain, md: B256) -> anyhow::Result<Bytes> {
        let sig = self.0.sign_ua(&purpose_member().0, &md.0);
        let sig = sig.map_err(|e| anyhow::anyhow!("the verifier key: {e} (nothing signed)"))?;
        Ok(sig.into())
    }
}

/// The verdict key from a BIP-39 seed of 24 words in the secret file at `path` (VS-0014 key source (b)): read by
/// [`read_secret_file`] (`what` names it in every refusal), UTF-8, exactly 24 words (the service's own count; `ua-rs` takes
/// 12 to 24), each in the BIP-39 English list, its checksum `ua-rs`'s; the key `ua-rs` derives at `kind` / `account` /
/// `index` by the UA PQ rule with an empty BIP-39 passphrase, into its per-key signer (the source wallet dropped there).
/// Refusals name the reason and a word's position, never a word. Post-quantum kinds only (`mldsa65`, `mldsa44`).
pub fn load_mnemonic_file(
    path: &Path,
    what: &str,
    kind: u16,
    account: u32,
    index: u32,
) -> anyhow::Result<Box<dyn VerdictSigner>> {
    if !matches!(kind, MLDSA44 | MLDSA65) {
        anyhow::bail!(
            "kind {kind:#06x}: no signer from a seed in this service (VS-0014: mldsa65, mldsa44)"
        );
    }
    load_mnemonic(&read_secret_file(path, what)?, what, kind, account, index)
}

/// [`load_mnemonic_file`]'s checks and derivation on the seed's bytes `raw` (the file's, or a plain variable's under the
/// local-test setting).
pub fn load_mnemonic(
    raw: &[u8],
    what: &str,
    kind: u16,
    account: u32,
    index: u32,
) -> anyhow::Result<Box<dyn VerdictSigner>> {
    if !matches!(kind, MLDSA44 | MLDSA65) {
        anyhow::bail!(
            "kind {kind:#06x}: no signer from a seed in this service (VS-0014: mldsa65, mldsa44)"
        );
    }
    // review CX-8: a hardened path step is below 2^31; named here, so ua-rs's `Argument` below is the checksum alone
    for (name, v) in [("account", account), ("index", index)] {
        if v >= 1 << 31 {
            anyhow::bail!("{name} {v}: at most 2^31 - 1 (a hardened path step)");
        }
    }
    let text = std::str::from_utf8(raw).map_err(|_| anyhow::anyhow!("{what}: not UTF-8"))?;
    let n = text.split_whitespace().count();
    if n != 24 {
        anyhow::bail!("{what}: {n} words, want 24");
    }
    if let Some(i) = text
        .split_whitespace()
        .position(|w| !scaas_ua::wallet::bip39_word_in_list(w))
    {
        anyhow::bail!("{what}: word {} is not in the BIP-39 English list", i + 1);
    }
    let signer = MlDsaSigner::from_mnemonic(text, "", kind, account, index, &purposes()).map_err(
        |e| match e {
            // 24 words of the list: ua-rs's only refusal left is the checksum
            scaas_ua::wallet::Error::Argument => anyhow::anyhow!("{what}: bad checksum (BIP-39)"),
            e => anyhow::anyhow!("{what}: no key derived ({e:?})"),
        },
    )?;
    Ok(Box::new(PqVerdictKey(signer)))
}

/// The verdict key of kind `kind` from the keystore at `path` (the same v3 file and bounds for every kind; its 32 bytes are
/// a `secp256k1` scalar or an ML-DSA seed ξ, the configuration naming which, CTR-PQZ-0028's Change of 2026-12-16). A kind
/// this service has no signer for is a named error.
pub fn load_keystore(
    path: impl AsRef<Path>,
    password: impl AsRef<[u8]>,
    kind: u16,
) -> anyhow::Result<Box<dyn VerdictSigner>> {
    Ok(match kind {
        SECP256K1 => Box::new(VerdictKey::decrypt_keystore(path, password)?),
        MLDSA44 | MLDSA65 => Box::new(PqVerdictKey::from_secret(
            kind,
            keystore_secret(path.as_ref(), password)?,
        )?),
        _ => anyhow::bail!("the verifier key: kind {kind:#06x} has no signer in this service"),
    })
}

/// A secp256k1 signing key and its native address (the verifier UA). k256's `SigningKey` zeroes its scalar on drop.
pub struct VerdictKey {
    key: SigningKey,
    address: Address,
}

/// The keystore password, from one of two forms (owner ruling 3 of the Docker plan, P19): the bytes of the environment
/// variable `name` (any bytes, UTF-8 or not), or the bytes of the file the variable `<name>_FILE` names, exactly (nothing
/// trimmed; read by [`read_secret_file`]). Both set is a refusal, never a preference. Errors name the variables only,
/// never a value or a byte of the file (verifier-k256 review VK-1). The process environment keeps its own copy of the env
/// form for the life of the process; the returned copy is zeroed on drop.
pub fn password_from_env(name: &str) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let file_var = format!("{name}_FILE");
    // review CX-6: the value's copy zeroed on every path, a refusal's too
    let value = std::env::var_os(name).map(|v| Zeroizing::new(v.into_encoded_bytes()));
    match (value, std::env::var_os(&file_var)) {
        (Some(_), Some(_)) => anyhow::bail!(
            "the keystore password: env {name} and {file_var} both set (one source only)"
        ),
        (Some(v), None) => Ok(v),
        (None, Some(f)) => read_secret_file(
            Path::new(&f),
            &format!("the keystore password file (env {file_var})"),
        ),
        (None, None) => anyhow::bail!("the keystore password: env {name} is not set"),
    }
}

/// The largest secret file read: a password or a 24-word seed (`ua-rs` takes a mnemonic of at most 1 KiB).
pub const SECRET_FILE_MAX: usize = 1024;

/// A secret file's bytes, exactly (the one reader of the keystore password file and the seed file, P19, P20): the path
/// must be a regular file with no group or other permission bit (checked before the file is opened for the read), of
/// 1 to [`SECRET_FILE_MAX`] bytes (checked before anything is allocated for it, and the read itself bounded). `what`
/// names the file in every refusal; no refusal carries a byte of the file.
pub fn read_secret_file(path: &Path, what: &str) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let bail = |why: String| anyhow::anyhow!("{what}: {why}");
    let check = |m: &std::fs::Metadata| -> anyhow::Result<()> {
        if !m.file_type().is_file() {
            return Err(bail("not a regular file".into()));
        }
        let mode = m.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(bail(format!(
                "group or other permission bits set (mode {mode:04o}; chmod 0400)"
            )));
        }
        if m.len() == 0 {
            return Err(bail("empty".into()));
        }
        if m.len() > SECRET_FILE_MAX as u64 {
            return Err(bail(format!("above {SECRET_FILE_MAX} bytes")));
        }
        Ok(())
    };
    let m = std::fs::metadata(path).map_err(|e| bail(format!("cannot open ({})", e.kind())))?;
    check(&m)?;
    let f = open_read(path).map_err(|e| bail(format!("cannot open ({})", e.kind())))?;
    // the file opened is the one checked: a swap between the two is refused, never read
    let m2 = f
        .metadata()
        .map_err(|e| bail(format!("cannot read ({})", e.kind())))?;
    if (m2.dev(), m2.ino()) != (m.dev(), m.ino()) {
        return Err(bail("changed while opened".into()));
    }
    check(&m2)?;
    // one allocation, never grown (a grown Vec would leave an unzeroed copy)
    let mut buf = Zeroizing::new(Vec::with_capacity(SECRET_FILE_MAX + 1));
    f.take(SECRET_FILE_MAX as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| bail(format!("cannot read ({})", e.kind())))?;
    if buf.is_empty() {
        return Err(bail("empty".into()));
    }
    if buf.len() > SECRET_FILE_MAX {
        return Err(bail(format!("above {SECRET_FILE_MAX} bytes")));
    }
    Ok(buf)
}

/// `path` opened for reading, `O_NONBLOCK` (review CX-7: a FIFO swapped in after the path's check is opened at once, and
/// the descriptor's check refuses it; a regular file ignores the flag). A symbolic link is followed, here as in the path's
/// check: what is checked and read is its target.
fn open_read(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
}

/// The largest keystore file read (a v3 keystore is under 1 KiB).
const KEYSTORE_MAX: u64 = 64 * 1024;
/// scrypt bounds before eth-keystore runs (VK-8): n a power of two up to 2^18 (geth's standard), r <= 8, p <= 4, so at
/// most 128 * n * r = 256 MiB; PBKDF2 c <= 2^22.
const SCRYPT_N_MAX: u64 = 1 << 18;
const SCRYPT_R_MAX: u64 = 8;
const SCRYPT_P_MAX: u64 = 4;
const PBKDF2_C_MAX: u64 = 1 << 22;

/// The file's size and the fields eth-keystore 0.5.0 would trust unchecked (`dklen` < 32 or a short `iv` panic there,
/// a huge scrypt `n` exhausts memory, `cipher` and `kdf` are ignored), refused by name; no error quotes the file. The file
/// is a regular one, opened without blocking (re-review FR1-3, CX-7's class), and read once (review CX-2): the snapshot
/// checked here is the one decrypted, decoded from its bytes as eth-keystore's own `EthKeystore` (re-review RR1-B-1: a
/// field twice refused, as its reader does), `version` 3, its `kdfparams` of the declared `kdf`'s shape (review CX-1: the
/// crate decodes an untagged shape and runs whichever matched, never the declared name).
fn check_keystore(path: &Path) -> anyhow::Result<eth_keystore::EthKeystore> {
    use std::io::Read;
    let bail = |why: &str| anyhow::anyhow!("the keystore: {why}");
    let f = open_read(path).map_err(|e| bail(&format!("cannot open ({})", e.kind())))?;
    let m = f
        .metadata()
        .map_err(|e| bail(&format!("cannot read ({})", e.kind())))?;
    if !m.file_type().is_file() {
        return Err(bail("not a regular file"));
    }
    let mut raw = Vec::new();
    f.take(KEYSTORE_MAX + 1)
        .read_to_end(&mut raw)
        .map_err(|e| bail(&format!("cannot read ({})", e.kind())))?;
    if raw.len() as u64 > KEYSTORE_MAX {
        return Err(bail("file larger than 64 KiB"));
    }
    let v: serde_json::Value =
        serde_json::from_slice(&raw).map_err(|_| bail("not a keystore JSON"))?;
    let c = v
        .get("crypto")
        .filter(|c| c.is_object())
        .ok_or_else(|| bail("not a keystore JSON"))?;
    let hex_len = |x: Option<&serde_json::Value>| {
        x.and_then(|x| x.as_str())
            .and_then(|h| alloy::primitives::hex::decode(h).ok())
            .map(|b| b.len())
    };
    let num = |x: &serde_json::Value, k: &str| x.get(k).and_then(|n| n.as_u64());
    if c.get("cipher").and_then(|x| x.as_str()) != Some("aes-128-ctr") {
        return Err(bail("cipher not aes-128-ctr"));
    }
    if hex_len(c.get("cipherparams").and_then(|p| p.get("iv"))) != Some(16) {
        return Err(bail("iv not 16 bytes"));
    }
    if hex_len(c.get("ciphertext")) != Some(32) {
        return Err(bail("ciphertext not 32 bytes"));
    }
    if hex_len(c.get("mac")) != Some(32) {
        return Err(bail("mac not 32 bytes"));
    }
    let p = c
        .get("kdfparams")
        .filter(|p| p.is_object())
        .ok_or_else(|| bail("no kdfparams"))?;
    if !matches!(num(p, "dklen"), Some(32..=64)) {
        return Err(bail("kdf dklen not in 32..=64"));
    }
    let scrypt = match c.get("kdf").and_then(|x| x.as_str()) {
        Some("scrypt") => {
            if !num(p, "n").is_some_and(|n| (2..=SCRYPT_N_MAX).contains(&n) && n.is_power_of_two())
            {
                return Err(bail("scrypt n not a power of two in 2..=2^18"));
            }
            if !num(p, "r").is_some_and(|r| (1..=SCRYPT_R_MAX).contains(&r)) {
                return Err(bail("scrypt r not in 1..=8"));
            }
            if !num(p, "p").is_some_and(|x| (1..=SCRYPT_P_MAX).contains(&x)) {
                return Err(bail("scrypt p not in 1..=4"));
            }
            true
        }
        Some("pbkdf2") => {
            if !num(p, "c").is_some_and(|c| (1..=PBKDF2_C_MAX).contains(&c)) {
                return Err(bail("pbkdf2 c not in 1..=2^22"));
            }
            if p.get("prf").and_then(|x| x.as_str()) != Some("hmac-sha256") {
                return Err(bail("pbkdf2 prf not hmac-sha256"));
            }
            false
        }
        _ => return Err(bail("kdf not scrypt or pbkdf2")),
    };
    // the bytes again, not `v`: a `Value` keeps the last of a field given twice, the struct's decoder refuses it
    let ks: eth_keystore::EthKeystore = serde_json::from_slice(&raw)
        .map_err(|_| bail("a field missing, twice or of another type"))?;
    if ks.version != 3 {
        return Err(bail("version not 3"));
    }
    // the parameters bounded above are the decoded variant's own fields only when its shape is the declared kdf's
    if matches!(
        ks.crypto.kdfparams,
        eth_keystore::KdfparamsType::Scrypt { .. }
    ) != scrypt
    {
        return Err(bail(if scrypt {
            "kdfparams not of kdf scrypt"
        } else {
            "kdfparams not of kdf pbkdf2"
        }));
    }
    Ok(ks)
}

/// The keystore's 32 secret bytes from the one snapshot `check_keystore` bounded and decoded, by the v3 scheme exactly as
/// eth-keystore 0.5.0's `decrypt_key` (scrypt or PBKDF2-HMAC-SHA256 into `dklen` bytes, MAC `keccak256(dk[16..32] ‖
/// ciphertext)`, AES-128-CTR under `dk[..16]` and the iv); the derived key and the plaintext held in `Zeroizing`.
fn keystore_secret(path: &Path, password: impl AsRef<[u8]>) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    use ctr::cipher::{KeyIvInit, StreamCipher};
    let ks = check_keystore(path)?;
    let c = &ks.crypto;
    let fail = || anyhow::anyhow!("the keystore: not decryptable");
    let dk = match &c.kdfparams {
        eth_keystore::KdfparamsType::Pbkdf2 { c, dklen, salt, .. } => {
            let mut dk = Zeroizing::new(vec![0u8; usize::from(*dklen)]);
            pbkdf2::pbkdf2_hmac::<sha2::Sha256>(password.as_ref(), salt, *c, &mut dk);
            dk
        }
        eth_keystore::KdfparamsType::Scrypt {
            dklen,
            n,
            p,
            r,
            salt,
        } => {
            let mut dk = Zeroizing::new(vec![0u8; usize::from(*dklen)]);
            // n a power of two (checked): its log2
            let params =
                scrypt::Params::new(n.trailing_zeros() as u8, *r, *p).map_err(|_| fail())?;
            scrypt::scrypt(password.as_ref(), salt, &params, &mut dk).map_err(|_| fail())?;
            dk
        }
    };
    let macced = Zeroizing::new([&dk[16..32], &c.ciphertext[..]].concat());
    if keccak256(&macced[..]).as_slice() != c.mac.as_slice() {
        return Err(anyhow::anyhow!(
            "the keystore: MAC mismatch (wrong password or a damaged file)"
        ));
    }
    let mut secret = Zeroizing::new(c.ciphertext.clone());
    ctr::Ctr128BE::<aes::Aes128>::new_from_slices(&dk[..16], &c.cipherparams.iv)
        .map_err(|_| fail())?
        .apply_keystream(&mut secret);
    Ok(secret)
}

impl VerdictKey {
    /// From the 32 secret bytes, dropped (zeroed) before this returns; another length or an invalid scalar (0, >= n) is a
    /// named error without the bytes.
    pub fn from_secret(secret: Zeroizing<Vec<u8>>) -> anyhow::Result<Self> {
        // exactly 32 bytes: k256's `from_slice` would left-pad a shorter slice (24 bytes or more)
        anyhow::ensure!(secret.len() == 32, "the verifier key: not 32 bytes");
        let key = SigningKey::from_slice(&secret)
            .map_err(|_| anyhow::anyhow!("the verifier key: not a secp256k1 secret key"))?;
        drop(secret);
        let point = key.verifying_key().to_sec1_point(false);
        let address = Address::from_slice(&keccak256(&point.as_bytes()[1..])[12..]);
        Ok(Self { key, address })
    }

    /// From the encrypted JSON keystore at `path` (scrypt or PBKDF2, AES-128-CTR, as alloy's `decrypt_keystore`), read once,
    /// its size and KDF parameters bounded first (`check_keystore`).
    pub fn decrypt_keystore(
        path: impl AsRef<Path>,
        password: impl AsRef<[u8]>,
    ) -> anyhow::Result<Self> {
        Self::from_secret(keystore_secret(path.as_ref(), password)?)
    }

    pub fn address(&self) -> Address {
        self.address
    }

    /// The 65-byte signature of the 32-byte `hash`: r ‖ s ‖ v (alloy's `Signature::as_bytes`), RFC 6979 with no extra
    /// data; k256 normalises to low s and flips the recovery id with it.
    pub fn sign_hash(&self, hash: &B256) -> [u8; 65] {
        let (sig, rec) = self.key.sign_prehash_recoverable(hash.as_slice());
        let mut out = [0u8; 65];
        out[..64].copy_from_slice(&sig.to_bytes());
        out[64] = v_byte(rec);
        out
    }
}

/// v = 27 + the y parity only, so 27 or 28 by construction (alloy's `From<(Signature, RecoveryId)>`); the x-reduced bit
/// (r's x overflowed n, about 2^-128) never makes 29 / 30 (VK-5).
fn v_byte(rec: k256::ecdsa::RecoveryId) -> u8 {
    27 + u8::from(rec.is_y_odd())
}

#[cfg(test)]
mod tests {
    use k256::ecdsa::RecoveryId;

    /// Review CX-7 / F-2: a FIFO put at a secret file's path after its check is opened without waiting for a writer (the
    /// descriptor's check then refuses it), never a start that hangs.
    #[test]
    fn a_fifo_is_opened_without_blocking() {
        let d =
            std::env::temp_dir().join(format!("scaas-pqz-verifier-fifo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let fifo = d.join("seed");
        assert!(std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success());
        let (tx, rx) = std::sync::mpsc::channel();
        let f = fifo.clone();
        std::thread::spawn(move || tx.send(super::open_read(&f).is_ok()).unwrap());
        assert_eq!(
            rx.recv_timeout(std::time::Duration::from_secs(10)),
            Ok(true),
            "the open of a FIFO with no writer returned"
        );
        let m = super::open_read(&fifo).unwrap().metadata().unwrap();
        assert!(!m.file_type().is_file());
    }

    #[test]
    fn v_is_27_or_28_for_every_recovery_id() {
        for (odd, reduced, v) in [
            (false, false, 27),
            (true, false, 28),
            (false, true, 27),
            (true, true, 28),
        ] {
            assert_eq!(
                super::v_byte(RecoveryId::new(odd, reduced)),
                v,
                "y odd {odd}, x reduced {reduced}"
            );
        }
    }
}
