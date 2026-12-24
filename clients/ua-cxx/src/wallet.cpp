// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// Implements the wallet part of include/scaas_ua.hpp (ua-rs-sign T13a) over the cxx bridge of src/wallet.rs: the load check,
// Secret, the handle classes and their calls; translates rust::Error into scaas::ua::Error.
#include <stdexcept>
#include <vector>

#include "rust/cxx.h"
#include "scaas-ua-cxx/src/wallet.rs.h"
#include "scaas_ua.hpp"

namespace scaas::ua {
namespace detail {
uint32_t (*reportedAbiVersion)() = &ffi::abi_version;
uint64_t (*reportedFeatures)() = &ffi::features;
void drop(ffi::Wallet *p) noexcept { rust::Box<ffi::Wallet>::from_raw(p); }
void drop(ffi::Key *p) noexcept { rust::Box<ffi::Key>::from_raw(p); }
void drop(ffi::KemKey *p) noexcept { rust::Box<ffi::KemKey>::from_raw(p); }
void drop(ffi::LinkSession *p) noexcept { rust::Box<ffi::LinkSession>::from_raw(p); }
void drop(ffi::SeedBackup *p) noexcept { rust::Box<ffi::SeedBackup>::from_raw(p); }
void drop(ffi::ZetherKey *p) noexcept { rust::Box<ffi::ZetherKey>::from_raw(p); }
void drop(ffi::PqzKey *p) noexcept { rust::Box<ffi::PqzKey>::from_raw(p); }
void drop(ffi::PoolSpend *p) noexcept { rust::Box<ffi::PoolSpend>::from_raw(p); }
void drop(ffi::PoolView *p) noexcept { rust::Box<ffi::PoolView>::from_raw(p); }
void drop(ffi::PaymentKemKey *p) noexcept { rust::Box<ffi::PaymentKemKey>::from_raw(p); }
void drop(ffi::PqzPoolSpend *p) noexcept { rust::Box<ffi::PqzPoolSpend>::from_raw(p); }
void drop(ffi::PqzPoolView *p) noexcept { rust::Box<ffi::PqzPoolView>::from_raw(p); }
void drop(ffi::PqzScopedKey *p) noexcept { rust::Box<ffi::PqzScopedKey>::from_raw(p); }
} // namespace detail

namespace {
// Overwrites `n` bytes at `p` with zeros through a volatile pointer (the compiler may not drop it).
void zero(uint8_t *p, size_t n) noexcept {
    volatile uint8_t *v = p;
    for (size_t i = 0; i < n; ++i)
        v[i] = 0;
}
template <class F> auto call(F &&f) -> decltype(f()) {
    try {
        return f();
    } catch (const rust::Error &e) {
        std::string m = e.what();
        auto p = m.find(": ");
        throw p == std::string::npos ? Error(m, "") : Error(m.substr(0, p), m.substr(p + 2));
    } catch (const std::invalid_argument &) { // a string argument that is not UTF-8
        throw Error("UAArgument", "");
    }
}
rust::Slice<const uint8_t> sl(const Bytes &b) { return {b.data(), b.size()}; }
rust::Slice<uint8_t> sec(Secret &s) { return {s.data(), s.size()}; }
rust::Str str(const std::string &s) { return rust::Str(s.data(), s.size()); }
Bytes bytes(const rust::Vec<uint8_t> &v) { return Bytes(v.begin(), v.end()); }
// A secret output: copied into a Secret, the bridge's buffer wiped before it is freed.
Secret secret(rust::Vec<uint8_t> &&v) {
    Secret s(Bytes(v.begin(), v.end()));
    zero(v.data(), v.size());
    return s;
}
template <class H, class T> H adopt(rust::Box<T> &&b) { return H(b.into_raw()); }
std::optional<Wallet> restored(rust::Box<ffi::Restored> &&r) {
    if (!ffi::restored_installed(*r))
        return std::nullopt;
    return adopt<Wallet>(ffi::restored_take(*r));
}
} // namespace

void Secret::wipe() noexcept { zero(b_.data(), b_.size()); }

void load() {
    if (detail::reportedAbiVersion() != kAbiVersion)
        throw Error("UAAbiMismatch", "abi_version");
    uint64_t f = detail::reportedFeatures();
    if ((f & kRequiredFeatures) != kRequiredFeatures || (f & feature::kVectors))
        throw Error("UAAbiMismatch", "features");
}
uint64_t features() { return ffi::features(); }
int64_t liveHandles() { return ffi::live_handles(); }

// --- Wallet ----------------------------------------------------------------------------------------------------------------

std::pair<Wallet, SeedBackup> Wallet::generate() {
    load();
    return call([&] {
        ffi::Generated g = ffi::wallet_generate();
        return std::pair<Wallet, SeedBackup>(adopt<Wallet>(std::move(g.wallet)),
                                             adopt<SeedBackup>(std::move(g.backup)));
    });
}
Wallet Wallet::fromMnemonic(Secret &words, Secret &bip39Passphrase) {
    load();
    return call([&] { return adopt<Wallet>(ffi::wallet_from_mnemonic(sec(words), sec(bip39Passphrase))); });
}
Wallet Wallet::openVault(const std::string &vaultJson, Secret &vaultPassphrase, Secret &prf32,
                         Secret &bip39Passphrase) {
    load();
    return call([&] {
        return adopt<Wallet>(
            ffi::wallet_open_vault(str(vaultJson), sec(vaultPassphrase), sec(prf32), sec(bip39Passphrase)));
    });
}
std::optional<Wallet> Wallet::restoreBackup(const KemKey &kk, const std::string &containerJson,
                                            const std::string &expectJson, const std::string &membersJson,
                                            const std::string &acceptedJson, const std::string &currentJson,
                                            Secret &bip39Passphrase) {
    load();
    return call([&] {
        return restored(ffi::wallet_restore_backup(kk.ffi(), str(containerJson), str(expectJson), str(membersJson),
                                                   str(acceptedJson), str(currentJson), sec(bip39Passphrase)));
    });
}
std::optional<Wallet> Wallet::restoreBackupOver(const KemKey &kk, const std::string &containerJson,
                                                const std::string &expectJson, const std::string &membersJson,
                                                const std::string &acceptedJson, const std::string &currentJson,
                                                Secret &bip39Passphrase) const {
    return call([&] {
        return restored(ffi::wallet_restore_backup_over(kk.ffi(), str(containerJson), str(expectJson), str(membersJson),
                                                        str(acceptedJson), str(currentJson), ffi(),
                                                        sec(bip39Passphrase)));
    });
}
std::optional<Wallet> Wallet::restoreBackupRollback(const KemKey &kk, const std::string &containerJson,
                                                    const std::string &expectJson, const std::string &membersJson,
                                                    const std::string &acceptedJson, const std::string &currentJson,
                                                    Secret &bip39Passphrase) const {
    return call([&] {
        return restored(ffi::wallet_restore_backup_rollback(kk.ffi(), str(containerJson), str(expectJson),
                                                            str(membersJson), str(acceptedJson), str(currentJson),
                                                            ffi(), sec(bip39Passphrase)));
    });
}
Wallet Wallet::fromLink(const LinkSession &s, const std::string &containerJson, const std::string &expectJson,
                        const std::string &membersJson, const std::string &acceptedJson, const std::string &currentJson,
                        Secret &bip39Passphrase) {
    load();
    return call([&] {
        return adopt<Wallet>(ffi::wallet_from_link(s.ffi(), str(containerJson), str(expectJson), str(membersJson),
                                                   str(acceptedJson), str(currentJson), sec(bip39Passphrase)));
    });
}
void Wallet::unlock(const std::string &vaultJson, Secret &vaultPassphrase, Secret &prf32,
                    Secret &bip39Passphrase) const {
    call([&] { ffi::wallet_unlock(ffi(), str(vaultJson), sec(vaultPassphrase), sec(prf32), sec(bip39Passphrase)); });
}
std::string Wallet::sealVault(Secret &vaultPassphrase) const {
    return call([&] { return std::string(ffi::wallet_seal_vault(ffi(), sec(vaultPassphrase))); });
}
void Wallet::lock() const { ffi::wallet_lock(ffi()); }
MemoryProtection Wallet::memoryProtection() const {
    auto m = ffi::wallet_memory_protection(ffi());
    return {m.chunks, m.locked, m.no_dump};
}
Key Wallet::uaKey(uint16_t kind, uint32_t account, uint32_t index) const {
    return call([&] { return adopt<Key>(ffi::wallet_ua_key(ffi(), kind, account, index)); });
}
Key Wallet::nativeKey(const std::string &network, uint32_t index, uint32_t coinType) const {
    return call([&] { return adopt<Key>(ffi::wallet_native_key(ffi(), str(network), index, coinType)); });
}
Key Wallet::bitcoinKey(const std::string &network, uint32_t coinType, uint32_t change, uint32_t index) const {
    return call([&] { return adopt<Key>(ffi::wallet_bitcoin_key(ffi(), str(network), coinType, change, index)); });
}
Key Wallet::polkadotKey(const std::string &path) const {
    return call([&] { return adopt<Key>(ffi::wallet_polkadot_key(ffi(), str(path))); });
}
Key Wallet::importNativeKey(const std::string &network, Secret &secret) const {
    return call([&] { return adopt<Key>(ffi::wallet_import_native_key(ffi(), str(network), sec(secret))); });
}
Key Wallet::importedKey(const std::string &network, uint32_t n) const {
    return call([&] { return adopt<Key>(ffi::wallet_imported_key(ffi(), str(network), n)); });
}
Key Wallet::importedUaKey(const std::string &network, uint32_t n, uint16_t kind) const {
    return call([&] { return adopt<Key>(ffi::wallet_imported_ua_key(ffi(), str(network), n, kind)); });
}
std::string Wallet::sealLabelVault(const std::string &label, Secret &vaultPassphrase) const {
    return call([&] { return std::string(ffi::wallet_seal_label_vault(ffi(), str(label), sec(vaultPassphrase))); });
}
void Wallet::openLabelVault(const std::string &vaultJson, Secret &vaultPassphrase, Secret &prf32) const {
    call([&] { ffi::wallet_open_label_vault(ffi(), str(vaultJson), sec(vaultPassphrase), sec(prf32)); });
}
std::string Wallet::manifestJson() const { return std::string(ffi::wallet_manifest_json(ffi())); }
std::string Wallet::discoverCandidates(uint16_t kind, uint32_t account, uint32_t gap) const {
    return call([&] { return std::string(ffi::wallet_discover_candidates(ffi(), kind, account, gap)); });
}
std::vector<std::string> Wallet::backupSeal(const Key &sender, const std::vector<Recipient> &recipients) const {
    return call([&] {
        std::vector<ffi::Recipient> rs;
        for (auto &r : recipients) {
            rust::Vec<uint8_t> kd, pk;
            for (auto b : r.keyData)
                kd.push_back(b);
            for (auto b : r.kemPk)
                pk.push_back(b);
            rs.push_back(ffi::Recipient{r.kind, std::move(kd), r.version, std::move(pk), r.ephemeral});
        }
        std::vector<std::string> out;
        for (auto &c :
             ffi::wallet_backup_seal(ffi(), sender.ffi(), rust::Slice<const ffi::Recipient>{rs.data(), rs.size()}))
            out.emplace_back(c);
        return out;
    });
}
std::string Wallet::linkSeal(const Key &sender, const Bytes &sessionKemPk, const std::string &shortCode) const {
    return call(
        [&] { return std::string(ffi::wallet_link_seal(ffi(), sender.ffi(), sl(sessionKemPk), str(shortCode))); });
}
ZetherKey Wallet::zetherKey(uint32_t coin, uint32_t account, uint32_t keyUse) const {
    return call([&] { return adopt<ZetherKey>(ffi::wallet_zether_key(ffi(), coin, account, keyUse)); });
}
std::string Wallet::sealPqKey(uint32_t account, uint32_t index, uint64_t version, Secret &vaultPassphrase) const {
    return call(
        [&] { return std::string(ffi::wallet_seal_pq_key(ffi(), account, index, version, sec(vaultPassphrase))); });
}
PqzKey pqzOpenLeaf(const std::string &vaultJson, Secret &vaultPassphrase, Secret &prf32, uint32_t account,
                   uint32_t index, uint64_t version) {
    return call([&] {
        return adopt<PqzKey>(
            ffi::pqz_open_leaf(str(vaultJson), sec(vaultPassphrase), sec(prf32), account, index, version));
    });
}
PqzKey Wallet::pqzKey(uint32_t account, uint32_t index, uint64_t version) const {
    return call([&] { return adopt<PqzKey>(ffi::wallet_pqz_key_version(ffi(), account, index, version)); });
}
Secret Wallet::exportPqzLeafRaw(uint32_t account, uint32_t index, uint64_t version) const {
    return call([&] { return secret(ffi::wallet_export_pqz_leaf_raw_version(ffi(), account, index, version)); });
}

// --- SeedBackup ------------------------------------------------------------------------------------------------------------

Secret SeedBackup::reveal() const {
    return call([&] { return secret(ffi::seed_backup_reveal(ffi())); });
}
std::vector<uint32_t> SeedBackup::challenge() const {
    return call([&] {
        auto v = ffi::seed_backup_challenge(ffi());
        return std::vector<uint32_t>(v.begin(), v.end());
    });
}
bool SeedBackup::verify(Secret &word1, Secret &word2, Secret &word3) const {
    return call([&] { return ffi::seed_backup_verify(ffi(), sec(word1), sec(word2), sec(word3)); });
}
Secret SeedBackup::take() const {
    return call([&] { return secret(ffi::seed_backup_take(ffi())); });
}

// --- Key -------------------------------------------------------------------------------------------------------------------

bool Key::isUa() const { return ffi::key_is_ua(ffi()); }
uint16_t Key::kind() const { return ffi::key_kind(ffi()); }
Bytes Key::keyData() const { return bytes(ffi::key_data(ffi())); }
Bytes Key::ua() const {
    return call([&] { return bytes(ffi::key_ua(ffi())); });
}
std::string Key::network() const { return std::string(ffi::key_network(ffi())); }
std::string Key::address() const {
    return call([&] { return std::string(ffi::key_address(ffi())); });
}
Bytes Key::signUa(const Bytes &purposeTag, const Bytes &digest) const {
    return call([&] { return bytes(ffi::sign_ua(ffi(), sl(purposeTag), sl(digest))); });
}
Bytes Key::signMember(const Bytes &structureUa, const Bytes &structureUaMsg) const {
    return call([&] { return bytes(ffi::sign_member(ffi(), sl(structureUa), sl(structureUaMsg))); });
}
Bytes Key::signBlsMulti(const Bytes &keyData, const Bytes &uaMsg) const {
    return call([&] { return bytes(ffi::sign_bls_multi(ffi(), sl(keyData), sl(uaMsg))); });
}
Bytes Key::signBlsMultiPop(const Bytes &keyData) const {
    return call([&] { return bytes(ffi::sign_bls_multi_pop(ffi(), sl(keyData))); });
}
Bytes Key::signTyped(const std::string &typedDataJson, const std::string &expectJson) const {
    return call([&] { return bytes(ffi::sign_typed(ffi(), str(typedDataJson), str(expectJson))); });
}
Bytes Key::signTypedAny(const std::string &typedDataJson) const {
    return call([&] { return bytes(ffi::sign_typed_any(ffi(), str(typedDataJson))); });
}
Bytes Key::signTransaction(const std::string &txJson) const {
    return call([&] { return bytes(ffi::sign_transaction(ffi(), str(txJson))); });
}
Bytes Key::signKeyProof(const Bytes &challenge) const {
    return call([&] { return bytes(ffi::sign_key_proof(ffi(), sl(challenge))); });
}
Bytes Key::signDigestRaw(const Bytes &digest) const {
    return call([&] { return bytes(ffi::sign_digest_raw(ffi(), sl(digest))); });
}
Bytes Key::signMessageRaw(const Bytes &message) const {
    return call([&] { return bytes(ffi::sign_message_raw(ffi(), sl(message))); });
}
Bytes Key::signNearTransaction(const Bytes &txBorsh) const {
    return call([&] { return bytes(ffi::sign_near_transaction(ffi(), sl(txBorsh))); });
}
Bytes Key::signSuiTransaction(const Bytes &txBcs) const {
    return call([&] { return bytes(ffi::sign_sui_transaction(ffi(), sl(txBcs))); });
}
Bytes Key::signStellarTransaction(const Bytes &networkId32, const Bytes &txXdr) const {
    return call([&] { return bytes(ffi::sign_stellar_transaction(ffi(), sl(networkId32), sl(txXdr))); });
}
Bytes Key::signHederaTransaction(const Bytes &bodyBytes) const {
    return call([&] { return bytes(ffi::sign_hedera_transaction(ffi(), sl(bodyBytes))); });
}
std::string Key::ss58Address(uint16_t prefix) const {
    return call([&] { return std::string(ffi::key_ss58_address(ffi(), prefix)); });
}
Bytes Key::witnessProgram() const {
    return call([&] { return bytes(ffi::key_witness_program(ffi())); });
}
std::vector<std::string> networks() {
    load();
    std::vector<std::string> out;
    for (auto &s : ffi::native_networks())
        out.emplace_back(std::string(s));
    return out;
}
KemKey Key::kemKey(uint64_t version) const {
    return call([&] { return adopt<KemKey>(ffi::kem_key(ffi(), version)); });
}
std::string uaSig(const std::string &requestJson, const std::vector<const Key *> &keys) {
    load();
    return call([&] {
        auto l = ffi::key_list_new();
        for (auto k : keys) {
            if (!k)
                throw Error("UAArgument", "");
            ffi::key_list_push(*l, k->ffi());
        }
        return std::string(ffi::uasig(str(requestJson), *l));
    });
}

uint64_t registerKey(const Key &k) { return ffi::key_register(k.ffi()); }
bool releaseKey(uint64_t id) { return ffi::key_release(id); }

// --- KEM, seal / open, link ------------------------------------------------------------------------------------------------

KemKey KemKey::ephemeral() {
    load();
    return call([&] { return adopt<KemKey>(ffi::kem_ephemeral()); });
}
Bytes KemKey::kemPk() const { return bytes(ffi::kem_pk(ffi())); }
Secret KemKey::decaps(const Bytes &mlkemCt, const Bytes &x25519Eph) const {
    return call([&] { return secret(ffi::kem_decaps(ffi(), sl(mlkemCt), sl(x25519Eph))); });
}
Secret KemKey::open(const std::string &purpose, const Bytes &aad, const Sealed &s) const {
    return call([&] {
        return secret(ffi::open(ffi(), str(purpose), sl(aad), sl(s.mlkemCt), sl(s.x25519Eph), sl(s.ciphertext)));
    });
}
Secret KemKey::openContainer(const std::string &containerJson, const std::string &expectJson,
                             const std::string &membersJson, const std::string &acceptedJson,
                             const std::string &currentJson) const {
    return call([&] {
        return secret(ffi::open_container(ffi(), str(containerJson), str(expectJson), str(membersJson),
                                          str(acceptedJson), str(currentJson)));
    });
}
Encapsulated kemEncaps(const Bytes &kemPk) {
    load();
    return call([&] {
        auto e = ffi::kem_encaps(sl(kemPk));
        return Encapsulated{bytes(e.mlkem_ct), bytes(e.x25519_eph), secret(std::move(e.ss))};
    });
}
Sealed seal(const Bytes &kemPk, const std::string &purpose, const Bytes &aad, const Bytes &pt) {
    load();
    return call([&] {
        auto s = ffi::seal(sl(kemPk), str(purpose), sl(aad), sl(pt));
        return Sealed{bytes(s.mlkem_ct), bytes(s.x25519_eph), bytes(s.ciphertext)};
    });
}
LinkSession LinkSession::create() {
    load();
    return call([&] { return adopt<LinkSession>(ffi::link_session_new()); });
}
Bytes LinkSession::kemPk() const {
    return call([&] { return bytes(ffi::link_session_kem_pk(ffi())); });
}
std::string LinkSession::shortCode() const {
    return call([&] { return std::string(ffi::link_session_short_code(ffi())); });
}

// --- vault, AEAD, HKDF, HMAC, WebAuthn -------------------------------------------------------------------------------------

namespace vault {
bool needsRewrap(const std::string &vaultJson) {
    load();
    return call([&] { return ffi::vault_needs_rewrap(str(vaultJson)); });
}
std::string rewrapPin(const std::string &vaultJson, Secret &oldPassphrase, Secret &newPassphrase) {
    load();
    return call(
        [&] { return std::string(ffi::vault_rewrap_pin(str(vaultJson), sec(oldPassphrase), sec(newPassphrase))); });
}
std::string enablePrf(const std::string &vaultJson, Secret &vaultPassphrase, Secret &prf32,
                      const std::string &credentialId, const Bytes &salt) {
    load();
    return call([&] {
        return std::string(
            ffi::vault_enable_prf(str(vaultJson), sec(vaultPassphrase), sec(prf32), str(credentialId), sl(salt)));
    });
}
} // namespace vault

Bytes aeadSeal(uint32_t alg, const Bytes &key, const Bytes &nonce, const Bytes &aad, const Bytes &data) {
    load();
    return call([&] { return bytes(ffi::aead_seal(alg, sl(key), sl(nonce), sl(aad), sl(data))); });
}
Secret aeadOpen(uint32_t alg, const Bytes &key, const Bytes &nonce, const Bytes &aad, const Bytes &data) {
    load();
    return call([&] { return secret(ffi::aead_open(alg, sl(key), sl(nonce), sl(aad), sl(data))); });
}
Secret hkdfSha256(const Bytes &ikm, const Bytes &salt, const Bytes &info, size_t len) {
    load();
    return call([&] { return secret(ffi::hkdf_sha256(sl(ikm), sl(salt), sl(info), len)); });
}
Bytes hmacSha256(const Bytes &key, const Bytes &data) {
    load();
    return bytes(ffi::hmac_sha256(sl(key), sl(data)));
}
Bytes webauthnChallenge(const Bytes &purposeTag, const Bytes &digest) {
    load();
    return call([&] { return bytes(ffi::webauthn_challenge(sl(purposeTag), sl(digest))); });
}
Bytes webauthnAssertion(const Bytes &keyData, const Bytes &expectedChallenge, const Bytes &authData,
                        const Bytes &clientDataJson, const Bytes &r, const Bytes &s) {
    load();
    return call([&] {
        return bytes(ffi::webauthn_assertion(sl(keyData), sl(expectedChallenge), sl(authData), sl(clientDataJson),
                                             sl(r), sl(s)));
    });
}

// --- facades ---------------------------------------------------------------------------------------------------------------

Bytes ZetherKey::y() const { return bytes(ffi::zether_y(ffi())); }
Bytes ZetherKey::ua() const { return bytes(ffi::zether_ua(ffi())); }
std::string ZetherKey::call(const std::string &cmd, const std::string &requestJson) const {
    return scaas::ua::call([&] { return std::string(ffi::zether_call(ffi(), str(cmd), str(requestJson))); });
}
std::string ZetherKey::sealBalanceCache(const Bytes &entriesJson) const {
    return scaas::ua::call([&] { return std::string(ffi::zether_seal_balance_cache(ffi(), sl(entriesJson))); });
}
Secret ZetherKey::openBalanceCache(const std::string &boxJson) const {
    return scaas::ua::call([&] { return secret(ffi::zether_open_balance_cache(ffi(), str(boxJson))); });
}
Bytes PqzKey::pk() const { return bytes(ffi::pqz_pk(ffi())); }
std::string PqzKey::call(const std::string &cmd, const std::string &requestJson) const {
    return scaas::ua::call([&] { return std::string(ffi::pqz_call(ffi(), str(cmd), str(requestJson))); });
}
std::string PqzKey::sealBalanceCache(const Bytes &entries) const {
    return scaas::ua::call([&] { return std::string(ffi::pqz_seal_balance_cache(ffi(), sl(entries))); });
}
Secret PqzKey::openBalanceCache(const std::string &boxJson) const {
    return scaas::ua::call([&] { return secret(ffi::pqz_open_balance_cache(ffi(), str(boxJson))); });
}
std::string pqzSet() {
    load();
    return std::string(ffi::pqz_set());
}
std::string pqzCheck(const std::string &requestJson) {
    load();
    return call([&] { return std::string(ffi::pqz_check(str(requestJson))); });
}
void pqzCheckSet(const std::string &deployedJson) {
    load();
    call([&] { ffi::pqz_check_set(str(deployedJson)); });
}

// --- the Zether pool ----------------------------------------------------------------------------------------------------

namespace {
rust::Box<ffi::KeyList> signerList(const std::vector<const Key *> &signers) {
    auto l = ffi::key_list_new();
    for (auto k : signers) {
        if (!k)
            throw Error("UAArgument", "");
        ffi::key_list_push(*l, k->ffi());
    }
    return l;
}
// The bridge's arguments of `h` (the signers in a key list, each other handle or null), then `f` on them.
template <class F> std::string withHandles(const PoolHandles &h, F &&f) {
    return call([&] {
        auto l = signerList(h.signers);
        const ffi::Key *u = h.uaKey ? &h.uaKey->ffi() : nullptr;
        const ffi::ZetherKey *z = h.zetherKey ? &h.zetherKey->ffi() : nullptr;
        const ffi::PaymentKemKey *p = h.paymentKemKey ? &h.paymentKemKey->ffi() : nullptr;
        return std::string(f(*l, u, z, p));
    });
}
} // namespace

PoolSpend Wallet::poolSpend(const Bytes &ua32, const Bytes &chainUid32, const Bytes &token20) const {
    return call([&] { return adopt<PoolSpend>(ffi::wallet_pool_spend(ffi(), sl(ua32), sl(chainUid32), sl(token20))); });
}
PaymentKemKey Wallet::paymentKemKey(const Bytes &ua32, uint8_t family, uint64_t version) const {
    return call([&] { return adopt<PaymentKemKey>(ffi::wallet_payment_kem_key(ffi(), sl(ua32), family, version)); });
}
void poolKeysLoad(const Bytes &transcript) {
    load();
    call([&] { ffi::pool_keys_load(sl(transcript)); });
}
std::string poolCommands() {
    load();
    return std::string(ffi::pool_commands());
}
std::string poolCall(const std::string &cmd, const std::string &requestJson, const PoolHandles &h) {
    load();
    return withHandles(
        h, [&](auto &l, auto u, auto z, auto p) { return ffi::pool_call(str(cmd), str(requestJson), l, u, z, p); });
}
std::string registryCalldata(const std::string &argsJson) {
    load();
    return call([&] { return std::string(ffi::registry_calldata(str(argsJson))); });
}
std::string PoolSpend::call(const std::string &cmd, const std::string &requestJson, const PoolHandles &h) const {
    return withHandles(h, [&](auto &l, auto u, auto z, auto p) {
        return ffi::pool_spend_call(ffi(), str(cmd), str(requestJson), l, u, z, p);
    });
}
std::string PoolView::call(const std::string &cmd, const std::string &requestJson, const PoolHandles &h) const {
    return withHandles(h, [&](auto &l, auto u, auto z, auto p) {
        return ffi::pool_view_call(ffi(), str(cmd), str(requestJson), l, u, z, p);
    });
}
Secret PoolSpend::viewKeyExport(const std::string &requestJson) const {
    return ua::call([&] { return secret(ffi::pool_spend_view_key_export(ffi(), str(requestJson))); });
}
Secret PoolView::viewKeyExport(const std::string &requestJson) const {
    return ua::call([&] { return secret(ffi::pool_view_view_key_export(ffi(), str(requestJson))); });
}
std::pair<PoolView, std::string> poolViewImport(Secret &key, const std::string &requestJson) {
    load();
    return call([&] {
        auto r = ffi::pool_view_import(sec(key), str(requestJson));
        return std::pair<PoolView, std::string>(adopt<PoolView>(std::move(r.view)), std::string(r.json));
    });
}
Bytes PaymentKemKey::kemPk() const { return bytes(ffi::payment_kem_pk(ffi())); }
Bytes PaymentKemKey::kemPkHash() const { return bytes(ffi::payment_kem_pk_hash(ffi())); }

// --- the PQZ pool -------------------------------------------------------------------------------------------------------

namespace {
template <class F> std::string withPqzHandles(const PqzPoolHandles &h, F &&f) {
    return call([&] {
        auto l = signerList(h.signers);
        ffi::PqzPoolRefs r{h.uaKey ? &h.uaKey->ffi() : nullptr, h.pqzKey ? &h.pqzKey->ffi() : nullptr,
                           h.auditorKey ? &h.auditorKey->ffi() : nullptr,
                           h.paymentKemKey ? &h.paymentKemKey->ffi() : nullptr};
        return std::string(f(*l, r));
    });
}
} // namespace

PqzPoolSpend Wallet::pqzPoolSpend(const Bytes &ua32) const {
    return call([&] { return adopt<PqzPoolSpend>(ffi::wallet_pqz_pool_spend(ffi(), sl(ua32))); });
}
PqzScopedKey Wallet::pqzScopedKey(uint32_t account, uint32_t index, const Bytes &ua32, uint16_t kind,
                                  const Bytes &chainUid32, const Bytes &token20, uint64_t version) const {
    return call([&] {
        return adopt<PqzScopedKey>(
            ffi::wallet_pqz_scoped_key(ffi(), account, index, sl(ua32), kind, sl(chainUid32), sl(token20), version));
    });
}
std::pair<PqzPoolView, std::string> Wallet::pqzPoolViewImport(Secret &key, const std::string &requestJson) const {
    return call([&] {
        auto r = ffi::wallet_pqz_pool_view_import(ffi(), sec(key), str(requestJson));
        return std::pair<PqzPoolView, std::string>(adopt<PqzPoolView>(std::move(r.view)), std::string(r.json));
    });
}
std::string pqzPoolCommands() {
    load();
    return std::string(ffi::pqz_pool_commands());
}
std::string pqzPoolCall(const std::string &cmd, const std::string &requestJson, const PqzPoolHandles &h) {
    load();
    return withPqzHandles(h, [&](auto &l, auto &r) { return ffi::pqz_pool_call(str(cmd), str(requestJson), l, r); });
}
std::string PqzPoolSpend::call(const std::string &cmd, const std::string &requestJson, const PqzPoolHandles &h) const {
    return withPqzHandles(
        h, [&](auto &l, auto &r) { return ffi::pqz_pool_spend_call(ffi(), str(cmd), str(requestJson), l, r); });
}
std::string PqzPoolView::call(const std::string &cmd, const std::string &requestJson, const PqzPoolHandles &h) const {
    return withPqzHandles(
        h, [&](auto &l, auto &r) { return ffi::pqz_pool_view_call(ffi(), str(cmd), str(requestJson), l, r); });
}
Secret PqzPoolSpend::viewKeyExport(const std::string &requestJson) const {
    return ua::call([&] { return secret(ffi::pqz_pool_spend_view_key_export(ffi(), str(requestJson))); });
}
Secret PqzPoolView::viewKeyExport(const std::string &requestJson) const {
    return ua::call([&] { return secret(ffi::pqz_pool_view_view_key_export(ffi(), str(requestJson))); });
}
Bytes PqzScopedKey::pk() const { return bytes(ffi::pqz_scoped_pk(ffi())); }

} // namespace scaas::ua
