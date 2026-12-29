// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// Implements include/scaas_ua.hpp over the cxx-generated bridge; translates rust::Error into scaas::ua::Error.
#include "scaas_ua.hpp"

#include <stdexcept>

#include "rust/cxx.h" // rust::Error
#include "scaas-ua-cxx/src/lib.rs.h"

namespace scaas::ua {
namespace {
Error translate(const rust::Error &e) {
    std::string m = e.what();
    auto p = m.find(": ");
    return p == std::string::npos ? Error(m, "") : Error(m.substr(0, p), m.substr(p + 2));
}
template <class F> auto call(F &&f) -> decltype(f()) {
    try {
        return f();
    } catch (const rust::Error &e) {
        throw translate(e);
    }
}
template <class F> auto argCall(F &&f) -> decltype(f()) { // a string argument that is not UTF-8: UAArgument
    try {
        return call(f);
    } catch (const std::invalid_argument &) {
        throw Error("UAArgument", "");
    }
}
template <class F> std::string jsonCall(F &&f) {
    try {
        return call([&] { return std::string(f()); });
    } catch (const std::invalid_argument &) { // input that is not UTF-8
        throw Error("UAArgument", "");
    }
}
Bytes bytes(const rust::Vec<uint8_t> &v) { return Bytes(v.begin(), v.end()); }
rust::Slice<const uint8_t> sl(const Bytes &b) { return {b.data(), b.size()}; }
std::optional<Bytes> opt(const rust::Vec<uint8_t> &v) {
    if (v.empty())
        return std::nullopt;
    return bytes(v);
}
KindInfo conv(const ffi::KindInfo &k) {
    return {k.kind, std::string(k.name), k.native, std::vector<size_t>(k.lengths.begin(), k.lengths.end()),
            k.has_group ? std::optional<std::string>(std::string(k.group)) : std::nullopt};
}
ffi::Member conv(const Member &m) {
    rust::Vec<uint8_t> id;
    for (auto b : m.id)
        id.push_back(b);
    return {m.kind, std::move(id), m.weight};
}
} // namespace

KindInfo kindInfo(uint16_t k) {
    return call([&] { return conv(ffi::kind_info(k)); });
}
std::vector<KindInfo> kinds() {
    std::vector<KindInfo> out;
    for (size_t i = 0, n = ffi::kind_count(); i < n; ++i)
        out.push_back(conv(ffi::kind_at(i)));
    return out;
}
Bytes tag(uint16_t k) {
    return call([&] { return bytes(ffi::tag(k)); });
}
std::string kindTagString(uint16_t k) {
    return call([&] { return std::string(ffi::kind_tag_string(k)); });
}
std::string governanceBit(uint8_t bit) {
    return call([&] { return std::string(ffi::governance_bit(bit)); });
}
// Non-UTF-8 text is not a known group / purpose / id: std::invalid_argument from rust::Str becomes the matching code.
std::optional<Bytes> groupTag(const std::string &g) {
    try {
        return opt(ffi::group_tag(g));
    } catch (const std::invalid_argument &) {
        return std::nullopt;
    }
}
std::optional<std::string> groupTagString(const std::string &g) {
    try {
        std::string s(ffi::group_tag_string(g));
        if (s.empty())
            return std::nullopt;
        return s;
    } catch (const std::invalid_argument &) {
        return std::nullopt;
    }
}
Bytes msgTag() { return bytes(ffi::msg_tag()); }
Bytes purposeTag(const std::string &p, uint32_t version) {
    try {
        return call([&] { return bytes(ffi::purpose_tag_v(p, version)); });
    } catch (const std::invalid_argument &) {
        throw Error("UAPurposeUnknown", "");
    }
}
Bytes uaOf(uint16_t k, const Bytes &d) {
    return call([&] { return bytes(ffi::ua_of(k, sl(d))); });
}
Bytes deriveUA(uint16_t k, const Bytes &d, bool h) {
    return call([&] { return bytes(ffi::derive_ua(k, sl(d), h)); });
}
Bytes nativeId(uint16_t k, const Bytes &r) {
    return call([&] { return bytes(ffi::native_id(k, sl(r))); });
}
std::optional<Bytes> keyHashOf(uint16_t k, const Bytes &d) {
    return call([&] { return opt(ffi::key_hash_of(k, sl(d))); });
}
void validateKeyData(uint16_t k, const Bytes &d, bool h) {
    call([&] { ffi::validate_key_data(k, sl(d), h); });
}
bool inNativeSpace(const Bytes &id) {
    return call([&] { return ffi::in_native_space(sl(id)); });
}
bool isNative(uint16_t k) { return ffi::is_native(k); }
bool isZether(uint16_t k) { return ffi::is_zether(k); }
bool isPqzHolder(uint16_t k) { return ffi::is_pqz_holder(k); }
bool msigPqzEligible(const Bytes &d) {
    return call([&] { return ffi::msig_pqz_eligible(sl(d)); });
}
bool msigPqzEligibleWith(const Bytes &d, const std::string &inner) {
    return argCall([&] { return ffi::msig_pqz_eligible_with(sl(d), inner); });
}
bool isSigning(uint16_t k) { return ffi::is_signing(k); }
bool isMember(uint16_t k, bool h) { return ffi::is_member(k, h); }
Bytes uaMessage(uint16_t k, const Bytes &p, const Bytes &d) {
    return call([&] { return bytes(ffi::ua_message(k, sl(p), sl(d))); });
}
Bytes chainKeyHash(uint64_t c) { return bytes(ffi::chain_key_hash(c)); }
Bytes keccak256(const Bytes &d) { return bytes(ffi::keccak256(sl(d))); }
Bytes portableDomainSeparator() { return bytes(ffi::portable_domain_separator()); }
Bytes kemRecordHash(const Bytes &ua, uint64_t version, const Bytes &kemPk) {
    return call([&] { return bytes(ffi::kem_record_hash(sl(ua), version, sl(kemPk))); });
}
Bytes portableRecordDigest(const Bytes &ua, uint16_t kind, const Bytes &pqzKeyHash, const Bytes &kemRecordHash) {
    return call([&] { return bytes(ffi::portable_record_digest(sl(ua), kind, sl(pqzKeyHash), sl(kemRecordHash))); });
}
Bytes registrationDigest(const Bytes &ua, uint16_t kind, const Bytes &pqzKeyHash, const Bytes &kemRecordHash,
                         const Bytes &pqzPopHash) {
    return call([&] {
        return bytes(ffi::registration_digest(sl(ua), kind, sl(pqzKeyHash), sl(kemRecordHash), sl(pqzPopHash)));
    });
}
Bytes kemRecordDigest(const Bytes &ua, uint64_t version, const Bytes &kemPk) {
    return call([&] { return bytes(ffi::kem_record_digest(sl(ua), version, sl(kemPk))); });
}
Bytes kemRecordMessage(uint16_t kind, const Bytes &ua, uint64_t version, const Bytes &kemPk) {
    return call([&] { return bytes(ffi::kem_record_message(kind, sl(ua), version, sl(kemPk))); });
}
namespace {
const Bytes kNone;
const Bytes &orNone(const std::optional<Bytes> &b) { return b ? *b : kNone; }
std::optional<Bytes> memberOf(bool has, const rust::Vec<uint8_t> &v) {
    return has ? std::optional<Bytes>(bytes(v)) : std::nullopt;
}
} // namespace
HolderPop holderPopMessage(uint16_t kind, const Bytes &ua, const Bytes &keyData, const std::optional<Bytes> &pqzKey,
                           const std::optional<Bytes> &pqzPop, const std::optional<Bytes> &pqzPopHash,
                           const std::optional<Bytes> &kemPk) {
    return holderPopMessageWith(kind, ua, keyData, "", pqzKey, pqzPop, pqzPopHash, kemPk);
}
HolderPop holderPopMessageWith(uint16_t kind, const Bytes &ua, const Bytes &keyData, const std::string &inner,
                               const std::optional<Bytes> &pqzKey, const std::optional<Bytes> &pqzPop,
                               const std::optional<Bytes> &pqzPopHash, const std::optional<Bytes> &kemPk) {
    return argCall([&] {
        auto r = ffi::holder_pop_message_with(kind, sl(ua), sl(keyData), sl(orNone(pqzKey)), sl(orNone(pqzPop)),
                                              sl(orNone(pqzPopHash)), sl(orNone(kemPk)), inner);
        return HolderPop{bytes(r.pqz_key_hash),
                         bytes(r.pqz_pop_hash),
                         bytes(r.kem_record_hash),
                         bytes(r.portable_record_digest),
                         bytes(r.registration_digest),
                         bytes(r.message),
                         memberOf(r.has_member_digest, r.member_digest)};
    });
}
Bytes pqzRegMessage(uint16_t kind, const Bytes &ua, const Bytes &key, const std::optional<Bytes> &kemPk) {
    return call([&] { return bytes(ffi::pqz_reg_message(kind, sl(ua), sl(key), sl(orNone(kemPk)))); });
}
Bytes pqzKeyDigest(const Bytes &ua, const Bytes &pqzKeyHash) {
    return call([&] { return bytes(ffi::pqz_key_digest(sl(ua), sl(pqzKeyHash))); });
}
Bytes membershipDigest(const Bytes &ua, const Bytes &member) {
    return call([&] { return bytes(ffi::membership_digest(sl(ua), sl(member))); });
}
Bytes pqzKeyRecordDigest(const Bytes &ua, const Bytes &pqzKeyHash, const Bytes &pqzPopHash) {
    return call([&] { return bytes(ffi::pqz_key_record_digest(sl(ua), sl(pqzKeyHash), sl(pqzPopHash))); });
}
PqzKeyRecord pqzKeyRecordMessage(uint16_t kind, const Bytes &ua, const Bytes &keyData, const Bytes &pqzKey,
                                 const std::optional<Bytes> &pqzPop, const std::optional<Bytes> &pqzPopHash,
                                 bool alreadySet) {
    return pqzKeyRecordMessageWith(kind, ua, keyData, "", pqzKey, pqzPop, pqzPopHash, alreadySet);
}
PqzKeyRecord pqzKeyRecordMessageWith(uint16_t kind, const Bytes &ua, const Bytes &keyData, const std::string &inner,
                                     const Bytes &pqzKey, const std::optional<Bytes> &pqzPop,
                                     const std::optional<Bytes> &pqzPopHash, bool alreadySet) {
    return argCall([&] {
        auto r = ffi::pqz_key_record_message_with(kind, sl(ua), sl(keyData), sl(pqzKey), sl(orNone(pqzPop)),
                                                  sl(orNone(pqzPopHash)), alreadySet, inner);
        return PqzKeyRecord{bytes(r.pqz_key_hash),
                            bytes(r.pqz_pop_hash),
                            bytes(r.pqz_key_digest),
                            bytes(r.record_digest),
                            bytes(r.message),
                            bytes(r.pqz_reg_message),
                            memberOf(r.has_member_digest, r.member_digest)};
    });
}
std::string replayedMemberSig(const Bytes &keyData, uint16_t index, const Bytes &stored) {
    return call([&] { return std::string(ffi::replayed_member_sig(sl(keyData), index, sl(stored))); });
}
bool isPortablePurpose(const Bytes &tag) {
    return call([&] { return ffi::is_portable_purpose(sl(tag)); });
}
Bytes uaAuthDomainSeparator(const Domain &d) {
    return call(
        [&] { return bytes(ffi::ua_auth_domain_separator(d.generation, d.chainId, sl(d.registry), sl(d.chainUid))); });
}
Bytes uaAuthDigest(const Domain &d, const Bytes &ua, const Bytes &p, const Bytes &dg) {
    return call([&] {
        return bytes(
            ffi::ua_auth_digest(d.generation, d.chainId, sl(d.registry), sl(d.chainUid), sl(ua), sl(p), sl(dg)));
    });
}
Bytes memberDigest(const Bytes &s, const Bytes &m) {
    return call([&] { return bytes(ffi::member_digest(sl(s), sl(m))); });
}
std::string canonicalId(const std::string &t) {
    try {
        return call([&] { return std::string(ffi::canonical_id(t)); });
    } catch (const std::invalid_argument &) {
        throw Error("UAIdFormat", "");
    }
}
std::string idDisplay(const std::string &id, uint16_t kind) {
    try {
        return call([&] { return std::string(ffi::id_display(id, kind)); });
    } catch (const std::invalid_argument &) {
        throw Error("UAIdFormat", "");
    }
}
std::string registrationArgs(const std::string &input) {
    return jsonCall([&] { return ffi::registration_args(input); });
}
std::string setKemKeyArgs(const std::string &input) {
    return jsonCall([&] { return ffi::set_kem_key_args(input); });
}
std::string setPqzKeyArgs(const std::string &input) {
    return jsonCall([&] { return ffi::set_pqz_key_args(input); });
}
std::string msigUpdate(const std::string &input) {
    return jsonCall([&] { return ffi::msig_update(input); });
}
std::string payDigest(const std::string &input) {
    return jsonCall([&] { return ffi::pay_digest(input); });
}
std::string metaPayId(const std::string &input) {
    return jsonCall([&] { return ffi::meta_pay_id(input); });
}
std::string servicePull(const std::string &input) {
    return jsonCall([&] { return ffi::service_pull(input); });
}
Bytes publicWrapAddress(const Bytes &factory, const Bytes &underlying, uint8_t wrapKind, uint8_t d) {
    return call([&] { return bytes(ffi::public_wrap_address(sl(factory), sl(underlying), wrapKind, d)); });
}
Bytes createPublicWrapsCalldata(const Bytes &underlying, uint8_t wrapKind) {
    return call([&] { return bytes(ffi::create_public_wraps_calldata(sl(underlying), wrapKind)); });
}
namespace {
PublicWrapPlaces placesAt(const Bytes &b, size_t at) {
    auto p = b.begin() + at;
    return {Bytes(p, p + 20), Bytes(p + 20, p + 40), Bytes(p + 40, p + 60)};
}
} // namespace
PublicWraps decodePublicWraps(const Bytes &ret) {
    Bytes b = call([&] { return bytes(ffi::decode_public_wraps(sl(ret))); });
    return {placesAt(b, 0), placesAt(b, 60)};
}
PublicWrapPlaces decodeCreatedPublicWraps(const Bytes &ret) {
    return placesAt(call([&] { return bytes(ffi::decode_created_public_wraps(sl(ret))); }), 0);
}
Bytes encodeMsig(uint16_t th, const std::vector<Member> &ms) {
    std::vector<ffi::Member> v;
    for (auto &m : ms)
        v.push_back(conv(m));
    return call([&] { return bytes(ffi::encode_msig(th, {v.data(), v.size()})); });
}

} // namespace scaas::ua
