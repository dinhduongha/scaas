// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// zether-pool L3 Task 25 (ZAP-0076, ZAP-0079): the pool's command doors through this binding. `pool_test <name>`.
// The rows whose expected value is a public output go through the product bridge; the rows that need fixed randomness, the
// test string or a secret's value go through ua-c's test-only library (controller call 25d: clients/ua-c/target/vectors/debug,
// or SCAAS_UA_C_VECTORS_LIB), opened by dlopen beside the binding, never by it (load() refuses its feature bits). A missing
// test-only library is a failure, never a skip. Each list's count is asserted; each refusal's exact code is read. ctest runs
// each test in its own process, so the proving keys' refusals run before any load. UNAUDITED.
#include <dlfcn.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <functional>
#include <map>
#include <nlohmann/json.hpp>
#include <regex>
#include <set>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include "scaas_ua.hpp"

using nlohmann::json;
using namespace scaas::ua;

static int failures = 0;
// got and want compared as JSON; the message names both (a mutant's kill text reads it)
static void eq_(const json &got, const json &want, const json &ctx, int line) {
    if (got != want) {
        std::string c = ctx.is_string() ? ctx.get<std::string>() : ctx.dump();
        std::fprintf(stderr, "pool_test.cpp:%d: %s: got %s, want %s\n", line, c.c_str(), got.dump().c_str(),
                     want.dump().c_str());
        ++failures;
    }
}
#define EQ(got, want, ctx) eq_(json(got), json(want), json(ctx), __LINE__)
#define FAIL(ctx)                                                                                                      \
    do {                                                                                                               \
        std::fprintf(stderr, "pool_test.cpp:%d: %s\n", __LINE__, std::string(ctx).c_str());                            \
        ++failures;                                                                                                    \
    } while (0)

static std::string repo(const std::string &rel) { return std::string(SCAAS_REPO_DIR) + "/" + rel; }
static std::string read_file(const std::string &path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) {
        std::fprintf(stderr, "cannot open %s\n", path.c_str());
        std::exit(2);
    }
    std::ostringstream s;
    s << f.rdbuf();
    return s.str();
}
static json vec(const std::string &rel) { return json::parse(read_file(repo("smartcontracts/vectors/" + rel))); }
static json pvec(const std::string &name) { return vec("zether-pool/" + name); }
static Bytes bytes(const json &v) {
    std::string h = v.get<std::string>();
    if (h.rfind("0x", 0) == 0)
        h = h.substr(2);
    Bytes out;
    for (size_t i = 0; i + 1 < h.size(); i += 2)
        out.push_back(uint8_t(std::stoi(h.substr(i, 2), nullptr, 16)));
    return out;
}
static std::string hx(const Bytes &b) {
    static const char *d = "0123456789abcdef";
    std::string s = "0x";
    for (auto c : b) {
        s += d[c >> 4];
        s += d[c & 15];
    }
    return s;
}
static Bytes kk(const std::string &s) { return keccak256(Bytes(s.begin(), s.end())); }
static std::string zeros(int n) { return "0x" + std::string(2 * n, '0'); }
static std::string code_of(const std::function<void()> &f) {
    try {
        f();
    } catch (const Error &e) {
        return e.code();
    }
    return "";
}
// (the status name, "" for ok; the decoded answer or null)
using Out = std::pair<std::string, json>;
static Out pj(const std::function<std::string()> &f) {
    try {
        return {"", json::parse(f())};
    } catch (const Error &e) {
        return {e.code(), nullptr};
    }
}
static std::string outcome_of(const std::string &st) { return st.empty() ? "accept" : st.substr(2); }
// a JSON number or a decimal string as its digits, the rows' two forms of one value
static std::string num(const json &v) { return v.is_string() ? v.get<std::string>() : v.dump(); }
static int bit(const json &v) {
    return (v.is_boolean() && v.get<bool>()) || (!v.is_boolean() && num(v) == "1") ? 1 : 0;
}
static uint64_t u64(const json &v) { return v.is_string() ? std::stoull(v.get<std::string>()) : v.get<uint64_t>(); }
static json pick(const json &r, std::initializer_list<const char *> keys) {
    json x = json::object();
    for (auto k : keys)
        x[k] = r.contains(k) ? r[k] : json(nullptr);
    return x;
}
static json merge(json a, const json &b) {
    for (auto &[k, v] : b.items())
        a[k] = v;
    return a;
}

// --- 256-bit words (r, ctx = digest mod r) ---
struct U256 {
    uint64_t w[4] = {0, 0, 0, 0}; // big-endian limbs
    static U256 of(const Bytes &b) {
        U256 x;
        for (int i = 0; i < 32; ++i)
            x.w[i / 8] = (x.w[i / 8] << 8) | b[i];
        return x;
    }
    bool ge(const U256 &o) const {
        for (int i = 0; i < 4; ++i)
            if (w[i] != o.w[i])
                return w[i] > o.w[i];
        return true;
    }
    void sub(const U256 &o) {
        unsigned __int128 borrow = 0;
        for (int i = 3; i >= 0; --i) {
            unsigned __int128 d = (unsigned __int128)w[i] - o.w[i] - borrow;
            w[i] = uint64_t(d);
            borrow = (d >> 64) ? 1 : 0;
        }
    }
    std::string dec() const {
        U256 x = *this;
        std::string s;
        while (x.w[0] | x.w[1] | x.w[2] | x.w[3]) {
            unsigned __int128 rem = 0;
            for (int i = 0; i < 4; ++i) {
                unsigned __int128 cur = (rem << 64) | x.w[i];
                x.w[i] = uint64_t(cur / 10);
                rem = cur % 10;
            }
            s.insert(s.begin(), char('0' + int(rem)));
        }
        return s.empty() ? "0" : s;
    }
    Bytes be() const {
        Bytes b(32);
        for (int i = 0; i < 32; ++i)
            b[i] = uint8_t(w[i / 8] >> (8 * (7 - i % 8)));
        return b;
    }
};
static const std::string R_HEX = "0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001";
static const std::string R_MINUS_1 = "0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000000";
static U256 mod_r(U256 x) {
    U256 r = U256::of(bytes(R_HEX));
    while (x.ge(r))
        x.sub(r);
    return x;
}

// --- the wallets, ua-c's test-only library ---

static json KEYS = vec("ua/keys.json");
static json mnemonic(const std::string &id) {
    for (auto &m : KEYS["mnemonics"])
        if (m["id"] == id)
            return m;
    std::fprintf(stderr, "no mnemonic %s\n", id.c_str());
    std::exit(2);
}
static const Wallet &W(const std::string &id) {
    static std::map<std::string, Wallet> cache;
    auto it = cache.find(id);
    if (it == cache.end()) {
        auto m = mnemonic(id);
        Secret w(m["words"].get<std::string>()), p(m["passphrase"].get<std::string>());
        it = cache.emplace(id, Wallet::fromMnemonic(w, p)).first;
    }
    return it->second;
}
static json D = pvec("derivations.json");

// ua-c's test-only library (its own C ABI, dlopen RTLD_LOCAL: its symbols stay apart from this binding's)
struct TestDoor {
    void *lib = nullptr;
    uint64_t (*features)() = nullptr;
    const char *(*status_name)(int32_t) = nullptr;
    int32_t (*from_mnemonic)(const char *, const char *, void **) = nullptr;
    void (*wallet_free)(void *) = nullptr;
    int32_t (*pool_spend)(const void *, const uint8_t *, const uint8_t *, const uint8_t *, void **) = nullptr;
    void (*spend_free)(void *) = nullptr;
    int32_t (*call)(const void *, const void *, const char *, const char *, char *, size_t *) = nullptr;
    std::vector<std::pair<void (*)(void *), void *>> owned;
    ~TestDoor() {
        for (auto &[f, h] : owned)
            f(h);
    }
};
static TestDoor &V() {
    static TestDoor *t = [] {
        auto *d = new TestDoor;
        const char *env = std::getenv("SCAAS_UA_C_VECTORS_LIB");
        std::string p = env && *env ? env : repo("clients/ua-c/target/vectors/debug/libscaas_ua_c.so");
        d->lib = dlopen(p.c_str(), RTLD_NOW | RTLD_LOCAL);
        if (!d->lib) {
            std::fprintf(stderr, "testdoor: %s\n", dlerror());
            std::exit(1);
        }
        auto sym = [&](const char *n) {
            void *s = dlsym(d->lib, n);
            if (!s) {
                std::fprintf(stderr, "testdoor: no %s\n", n);
                std::exit(1);
            }
            return s;
        };
        d->features = reinterpret_cast<decltype(d->features)>(sym("scaas_ua_features"));
        d->status_name = reinterpret_cast<decltype(d->status_name)>(sym("scaas_ua_status_name"));
        d->from_mnemonic = reinterpret_cast<decltype(d->from_mnemonic)>(sym("scaas_ua_wallet_from_mnemonic"));
        d->wallet_free = reinterpret_cast<decltype(d->wallet_free)>(sym("scaas_ua_wallet_free"));
        d->pool_spend = reinterpret_cast<decltype(d->pool_spend)>(sym("scaas_ua_wallet_pool_spend"));
        d->spend_free = reinterpret_cast<decltype(d->spend_free)>(sym("scaas_ua_pool_spend_free"));
        d->call = reinterpret_cast<decltype(d->call)>(sym("scaas_ua_vectors_pool_call"));
        if (!(d->features() & feature::kVectors)) {
            std::fprintf(stderr, "testdoor: the test-only library is not a vectors build\n");
            std::exit(1);
        }
        return d;
    }();
    static bool unlocked = [] {
        size_t n = 64;
        char buf[64];
        if (int32_t st = t->call(nullptr, nullptr, "unlock", "{}", buf, &n); st != 0) {
            std::fprintf(stderr, "testdoor: unlock %s\n", t->status_name(st));
            std::exit(1);
        }
        return true;
    }();
    (void)unlocked;
    return *t;
}
static void *vwallet(const std::string &id) {
    auto m = mnemonic(id);
    void *w = nullptr;
    if (int32_t st =
            V().from_mnemonic(m["words"].get<std::string>().c_str(), m["passphrase"].get<std::string>().c_str(), &w)) {
        std::fprintf(stderr, "testdoor wallet: %s\n", V().status_name(st));
        std::exit(1);
    }
    V().owned.emplace_back(V().wallet_free, w);
    return w;
}
static void *vspend(const json &r, void *w = nullptr) {
    if (!w)
        w = vwallet(r["id"].get<std::string>());
    Bytes ua = bytes(r["ua"]), c = bytes(r["chainUid"]), t = bytes(r["token"]);
    void *s = nullptr;
    if (int32_t st = V().pool_spend(w, ua.data(), c.data(), t.data(), &s)) {
        std::fprintf(stderr, "testdoor spend: %s\n", V().status_name(st));
        std::exit(1);
    }
    V().owned.emplace_back(V().spend_free, s);
    return s;
}
static Out vcall(const std::string &cmd, const json &body, void *w = nullptr, void *s = nullptr) {
    std::string req = body.dump();
    std::vector<char> buf(1 << 20);
    size_t n = buf.size();
    int32_t st = V().call(w, s, cmd.c_str(), req.c_str(), buf.data(), &n);
    if (st == 9) { // SCAAS_UA_ERR_BUFFER: n is the size it needs
        buf.resize(n);
        st = V().call(w, s, cmd.c_str(), req.c_str(), buf.data(), &n);
    }
    if (st != 0)
        return {V().status_name(st), nullptr};
    return {"", json::parse(std::string(buf.data(), n - 1))};
}
static json vok(const std::string &cmd, const json &body, void *w = nullptr, void *s = nullptr) {
    auto [st, r] = vcall(cmd, body, w, s);
    if (!st.empty()) {
        std::fprintf(stderr, "%s: %s\n", cmd.c_str(), st.c_str());
        std::exit(1);
    }
    return r.is_null() ? json::object() : r;
}

// --- this binding's doors ---

static PoolSpend pspend(const json &r, const Wallet *w = nullptr) {
    const Wallet &ww = w ? *w : W(r["id"].get<std::string>());
    return ww.poolSpend(bytes(r["ua"]), bytes(r["chainUid"]), bytes(r["token"]));
}
static Out spend_cmd(const PoolSpend &s, const std::string &cmd, const json &body, const PoolHandles &h = {}) {
    return pj([&] { return s.call(cmd, body.dump(), h); });
}
static Out free_call(const std::string &cmd, const json &body) {
    return pj([&] { return poolCall(cmd, body.dump()); });
}
static std::string seed_of(const json &ua) {
    for (auto &r : D["seeds"])
        if (r["ua"] == ua)
            return r["id"].get<std::string>();
    std::exit(2);
}
static std::string purpose_hex(const std::string &name) { return hx(purposeTag(name)); }

// --- the surface and the door ---

static void binding_refuses_the_test_only_library() {
    uint64_t vf = V().features();
    auto feat = detail::reportedFeatures;
    static uint64_t reported;
    detail::reportedFeatures = [] { return reported; };
    reported = vf;
    EQ(code_of([] { load(); }), "UAAbiMismatch", "the test-only library's features");
    reported = (vf & ~feature::kVectors) | kRequiredFeatures; // positive control: the same bits without `vectors`
    EQ(code_of([] { load(); }), "", "control");
    detail::reportedFeatures = feat;
    EQ(bool(features() & feature::kVectors), false, "the product bridge is a vectors build");
}

static void commands_are_the_facade_list() {
    // surface_is_full: the binding's list is ua-rs's POOL_COMMANDS, read from its source, not written here
    std::string src = read_file(repo("clients/ua-rs/src/facade/zether_pool/cmd.rs"));
    std::string block = src.substr(src.find("pub const POOL_COMMANDS"));
    block = block.substr(0, block.find("\n];"));
    std::vector<std::string> names;
    std::regex re(R"re(\bc\(\s*"([A-Za-z]+)",)re");
    for (auto it = std::sregex_iterator(block.begin(), block.end(), re); it != std::sregex_iterator(); ++it)
        names.push_back((*it)[1]);
    std::vector<std::string> got;
    for (auto &c : json::parse(poolCommands())) {
        got.push_back(c["name"].get<std::string>());
        int d = c["doors"].get<int>();
        if (d == 0 || (d & ~15))
            FAIL("doors " + c.dump());
    }
    EQ(got, names, "the list");
    EQ(names.size(), 53, "count");
}

static void refusals_at_the_door() {
    EQ(free_call("poolTypeString", {{"name", "ZetherPoolRagequit"}}).first, "", "control");
    for (auto k : {"transcript", "key"})
        EQ(free_call("poolTypeString", {{"name", "ZetherPoolRagequit"}, {k, json::object()}}),
           Out("UAArgument", nullptr), k);
    json deep = "x";
    for (int i = 0; i < 9; ++i)
        deep = json::array({deep});
    EQ(free_call("poolTypeString", {{"name", deep}}).first, "UAArgument", "deep");
    EQ(pj([] { return poolCall("poolTypeString", "{\"name\":\"" + std::string(1 << 20, 'a') + "\"}"); }).first,
       "UAArgument", "big");
    EQ(free_call("poolNoSuchCommand", json::object()).first, "UAArgument", "unknown");
    EQ(free_call("poolAddress", {{"version", 1}, {"k", 1}}).first, "UAArgument", "a spend command on the free door");
    auto s = pspend(D["seeds"][0]);
    EQ(spend_cmd(s, "poolAddress", {{"version", 1}, {"k", 1}, {"transcript", json::object()}}).first, "UAArgument",
       "transcript field");
}

static std::string transcript() { return read_file(repo("smartcontracts/vectors/zether-pool/srs/eip4844-2p15.json")); }

static void keys_through_the_abi() {
    // the transcript is a byte input of the binding, never a command field: one byte changed and one byte long refused
    std::string t = transcript();
    Bytes changed(t.begin(), t.end());
    changed[changed.size() / 2] ^= 1;
    EQ(code_of([&] { poolKeysLoad(changed); }), "UAPoolTranscript", "changed");
    Bytes longer(t.begin(), t.end());
    longer.push_back(0);
    EQ(code_of([&] { poolKeysLoad(longer); }), "UAPoolTranscript", "long");
}

// --- derivations.json ---

static void derivation_rows() {
    int n = 0;
    for (auto &r : D["seeds"]) {
        auto s = pspend(r);
        EQ(spend_cmd(s, "poolAddress", {{"version", 0}, {"k", 0}}), Out("", {{"address", r["a0"]}}), r["id"]);
        for (auto &ver : r["versions"])
            for (auto &a : ver["addresses"]) {
                EQ(spend_cmd(s, "poolAddress", {{"version", ver["version"]}, {"k", a["k"]}}),
                   Out("", {{"address", a["a"]}}), r["id"].dump() + " " + ver["version"].dump());
                ++n;
            }
    }
    EQ(n, 8, "addresses");
    n = 0;
    for (auto &r : D["paymentKem"]) {
        const Wallet &w = W(seed_of(r["ua"]));
        for (auto &ver : r["versions"]) {
            auto k = w.paymentKemKey(bytes(r["ua"]), uint8_t(r["family"].get<int>()), u64(ver["version"]));
            EQ(json::array({hx(k.kemPk()), hx(k.kemPkHash())}), json::array({ver["kemPk"], ver["kemPkHash"]}),
               ver["version"].dump());
            ++n;
        }
    }
    EQ(n, 4, "payment KEM keys");
}

static void view_key_rows() {
    auto s = pspend(D["seeds"][0]);
    EQ(D["viewKeys"].size(), 8, "count");
    for (auto &r : D["viewKeys"]) {
        std::string name = r["name"].get<std::string>();
        json body = {{"tier", r["tier"]}, {"dedications", r["dedications"]}};
        if (r["scope"].get<int>() == 1)
            body["version"] = r["version"];
        if (r.contains("knownVersions"))
            body["knownVersions"] = r["knownVersions"];
        auto [st, shown] = spend_cmd(s, "poolViewKeyExport", body);
        EQ(json::array({st, shown.contains("bytes"), shown["terms"]["check"]}), json::array({"", false, r["check"]}),
           name);
        json confirmed = merge(body, {{"confirmed", r["check"]}});
        auto [st2, got] = spend_cmd(s, "poolViewKeyExport", confirmed);
        EQ(json::array({st2, got.contains("bytes")}), json::array({"", false}), name); // review cx-F-7: never in JSON
        Secret key = s.viewKeyExport(confirmed.dump());
        EQ(hx(key.copy()), r["bytes"].get<std::string>(), name);
        std::string c = r["check"].get<std::string>();
        c.back() = c.back() == '0' ? '1' : '0';
        EQ(code_of([&] { s.viewKeyExport(merge(body, {{"confirmed", c}}).dump()); }), "UAPolicyRefused", name);
    }
    auto ints = [](const json &v) { // each version by its digits (the answer's numbers, the rows' strings)
        if (v.is_null())
            return json(nullptr);
        json out = json::array();
        for (auto &x : v)
            out.push_back(num(x));
        return out;
    };
    int refused = 0;
    EQ(D["viewKeyImport"].size(), 16, "imports");
    for (auto &r : D["viewKeyImport"]) {
        std::string name = r["name"].get<std::string>();
        std::string st;
        std::string out;
        bool have = false;
        try {
            Secret key(bytes(r["bytes"]));
            auto [v, o] = poolViewImport(key, pick(r, {"named", "kemRecords"}).dump());
            if (!key.empty() && key.view() != std::string(key.size(), '\0'))
                FAIL(name + ": the key not wiped by the call");
            have = bool(v);
            out = o;
            if (name == "genuine/full") { // the view handle's export: terms by JSON, the bytes apart
                json q = {{"dedications", json::array()}, {"knownVersions", json::array({"1"})}};
                json sh = json::parse(v.call("poolViewKeyExport", q.dump()));
                EQ(sh.contains("bytes"), false, "view door");
                Secret k2 = v.viewKeyExport(merge(q, {{"confirmed", sh["terms"]["check"]}}).dump());
                EQ(hx(Bytes(k2.data(), k2.data() + 2)), std::string("0x0100"), "view key head");
            }
        } catch (const Error &e) {
            st = e.code();
        }
        if (r.contains("error")) {
            EQ(json::array({st, have}), json::array({"UA" + r["error"].get<std::string>(), false}), name);
            ++refused;
            continue;
        }
        EQ(st, "", name);
        json got = json::parse(out);
        EQ(got["check"], r["check"], name);
        for (auto k : {"rebuilt", "outside", "knownVersions"})
            EQ(ints(got.value(k, json(nullptr))), ints(r.value(k, json(nullptr))), name + " " + k);
        if (r.contains("genuineCheck") && got["check"] == r["genuineCheck"])
            FAIL(name + ": the genuine check");
    }
    EQ(refused, 11, "refused");
}

static void derivation_secret_rows() {
    // the test-only library: fs, seeds, rho / change / memo key, KEM seeds, box and record keys, malformed view keys
    EQ(D["fs"].size(), 2, "fs");
    for (auto &r : D["fs"]) {
        json body = {{"s", r["s"]}, {"info", r["info"]}, {"injectedFirstZero", r.value("injectedFirstZero", false)}};
        EQ(vok("fs", body)["out"], r["out"], r["name"]);
    }
    EQ(D["seeds"].size(), 2, "seeds");
    for (auto &r : D["seeds"]) {
        void *w = vwallet(r["id"].get<std::string>());
        EQ(vok("seed", json::object(), w)["bip39Seed"], r["bip39Seed"], r["id"]);
        void *s = vspend(r, w);
        json c = vok("chain", json::object(), nullptr, s);
        for (auto k : {"poolSeed", "fvkSeed", "ivkSeed", "ask", "nk", "ak", "o", "d0"})
            EQ(c[k], r[k], r["id"].get<std::string>() + " " + k);
        for (auto &ver : r["versions"]) {
            EQ(vok("ivkSeedV", {{"version", ver["version"]}}, nullptr, s)["ivkSeedV"], ver["ivkSeedV"], ver["version"]);
            for (auto &a : ver["addresses"])
                EQ(vok("diversifier", {{"version", ver["version"]}, {"k", a["k"]}}, nullptr, s)["d"], a["d"],
                   r["id"].dump() + ver["version"].dump() + a["k"].dump());
        }
    }
    void *s = vspend(D["seeds"][0]);
    EQ(D["rho"].size(), 3, "rho");
    for (auto &r : D["rho"])
        EQ(vok("rho", pick(r, {"source", "nonce", "salt", "owner"}), nullptr, s)["rho"], r["rho"], r["name"]);
    json ch = D["change"];
    EQ(vok("rhoChange", {{"nf", ch["nf"]}}, nullptr, s)["rho"], ch["lineage"], "lineage");
    EQ(ch["free"].size(), 2, "free");
    for (auto &x : ch["free"])
        EQ(vok("rhoChange", {{"nf", ch["nf"]}, {"owner2", x["owner2"]}}, nullptr, s)["rho"], x["rho"], "free");
    json m = D["creatorMemoKey"];
    EQ(vok("creatorMemoKey", {{"leaf", m["leaf"]}}, nullptr, s)["key"], m["key"], "memo key");
    // a word >= r refused, r - 1 the accept twin
    EQ(vcall("creatorMemoKey", {{"leaf", R_HEX}}, nullptr, s).first, "UAArgument", "r");
    EQ(vcall("creatorMemoKey", {{"leaf", R_MINUS_1}}, nullptr, s).first, "", "r - 1");
    int n = 0;
    for (auto &r : D["paymentKem"]) {
        void *w = vwallet(seed_of(r["ua"]));
        json vs = json::array();
        for (auto &ver : r["versions"])
            vs.push_back(ver["version"]);
        json got = vok("paymentKemRoot", {{"ua", r["ua"]}, {"family", r["family"]}, {"versions", vs}}, w);
        EQ(got["root"], r["root"], "root");
        for (size_t i = 0; i < r["versions"].size(); ++i, ++n)
            EQ(got["seeds"][i], r["versions"][i]["seed"], r["versions"][i]["version"]);
    }
    EQ(n, 4, "KEM seeds");
    json bx = D["box"], h0 = bx["handles"][0];
    EQ(h0["name"], "spend", "spend");
    json got = vok("boxKeyAad", json::object(), nullptr, s);
    EQ(json::array({got["key"], got["aad"]}), json::array({h0["key"], h0["aad"]}), "box");
    json brows = bx["handles"];
    for (auto &x : bx["changed"]["rows"])
        brows.push_back(x);
    EQ(brows.size(), 10, "box rows");
    for (auto &r : brows) {
        json g = vok("boxKeyAad", pick(r, {"branchSeed", "ua", "chainUid", "token", "tier", "scope", "version"}));
        EQ(json::array({g["key"], g["aad"]}), json::array({r["key"], r["aad"]}), r.dump());
    }
    json rec = D["record"];
    for (int i = 0; i < 2; ++i) {
        json r = rec["handles"][i];
        json g = vok("recordKeyAad", {{"type", r["type"]}, {"uaScope", i == 1}}, nullptr, s);
        EQ(json::array({g["key"], g["aad"]}), json::array({r["key"], r["aad"]}), r["name"]);
    }
    json rrows = rec["handles"];
    for (auto &x : rec["changed"]["rows"])
        rrows.push_back(x);
    EQ(rrows.size(), 5, "record rows");
    for (auto &r : rrows) {
        json g = vok("recordKeyAad", pick(r, {"branchSeed", "ua", "chainUid", "token", "tier", "scope", "version",
                                              "type", "recordScope", "label"}));
        EQ(json::array({g["key"], g["aad"]}), json::array({r["key"], r["aad"]}), r.dump());
    }
    int accepted = 0;
    EQ(D["viewKeyMalformed"].size(), 61, "malformed");
    for (auto &r : D["viewKeyMalformed"]) {
        Out o = vcall("viewKeyParse", {{"bytes", r["bytes"]}});
        if (r.contains("accept")) {
            EQ(o, Out("", json::object()), r["name"]);
            ++accepted;
        } else {
            EQ(o, Out("UA" + r["error"].get<std::string>(), nullptr), r["name"]);
        }
    }
    EQ(accepted, 10, "accepted");
}

// --- delivery.json `sealing` (`rows` has no ua-rs reader: controller call 25e) ---

// Review C-6 (RFP-0004): trees.json asp.rows through the free door's poolAspTree, the count and the exact code.
static void asp_rows() {
    json rows = pvec("trees.json")["asp"]["rows"];
    EQ(rows.size(), 6, "asp rows");
    for (auto &r : rows) {
        json body = {{"list", r["list"]}};
        if (r.contains("label"))
            body["label"] = r["label"];
        auto [st, got] = free_call("poolAspTree", body);
        EQ(outcome_of(st), r["outcome"], r["name"]);
        if (st.empty())
            EQ(json::array({got["root"], got["path"]}), json::array({r["root"], r["path"]}), r["name"]);
        else if (!got.is_null())
            FAIL(r["name"].get<std::string>() + ": an answer beside a refusal");
    }
}

static void delivery_rows() {
    json sl = pvec("delivery.json")["sealing"];
    EQ(sl["requests"].size(), 30, "requests");
    for (auto &r : sl["requests"]) {
        json p = r["paying"];
        auto [st, got] = free_call("poolRequestCheck",
                                   {{"request", r["fields"]}, {"chainUid", p["chainUid"]}, {"token", p["token"]}});
        EQ(outcome_of(st), r["outcome"], r["name"]);
        if (st.empty())
            EQ(json::array({num(got["kemVersion"]), got["k"], got["aK"]}),
               json::array({num(r["kemVersion"]), r["k"], r["aK"]}), r["name"]);
        else if (!got.is_null())
            FAIL(r["name"].get<std::string>() + ": an answer beside a refusal");
    }
    EQ(sl["resends"].size(), 14, "resends");
    for (auto &r : sl["resends"]) {
        auto [st, got] = free_call("poolResendCheck", {{"resend", r["fields"]}});
        EQ(outcome_of(st), r["outcome"], r["name"]);
        if (st.empty())
            EQ(json::array({num(got["leafIndex"]), num(got["kemVersion"])}),
               json::array({num(r["leafIndex"]), num(r["kemVersion"])}), r["name"]);
        else if (!got.is_null())
            FAIL(r["name"].get<std::string>() + ": an answer beside a refusal");
    }
    json c = sl["control"], q = c["request"];
    auto [st, got] =
        free_call("poolRequestCheck", {{"request", q}, {"chainUid", q["chainUid"]}, {"token", q["token"]}});
    EQ(json::array({st, got["kemVersion"], got["k"]}), json::array({"", 1, 1}), "control");
    auto s = pspend(D["seeds"][0]);
    json body = {
        {"version", 1}, {"leafIndex", 41}, {"leaf", c["leaf"]}, {"kemCt", c["kemCt"]}, {"sealedNote", c["sealedNote"]}};
    auto [st2, g] = spend_cmd(s, "poolOpenDelivery", body);
    json n = c["opened"];
    EQ(json::array({st2, g["position"], num(g["v"]), g["label"]}), json::array({"", 41, num(n["v"]), n["label"]}),
       "open");
    EQ(json::array({bit(g["passed"]), num(g["k"])}), json::array({bit(n["passed"]), num(n["k"])}), "open");
    if (g.contains("rho") || g.dump().find(n["rho"].get<std::string>().substr(2)) != std::string::npos)
        FAIL("the note's rho in the answer");
}

static void delivery_secret_rows() {
    json sl = pvec("delivery.json")["sealing"];
    EQ(sl["sealed"].size(), 3, "sealed");
    for (auto &r : sl["sealed"]) {
        json got = vok("sealTo", pick(r, {"kemSeed", "m", "e", "chainUid", "token", "note", "owner"}));
        for (auto k : {"kemPkHash", "kemCt", "sealedNote", "leaf", "aad"})
            EQ(got[k], r[k], r["name"].get<std::string>() + " " + k);
        json key = vok("deliveryKey", {{"kemSecret", r["kemSecret"]},
                                       {"chainUid", r["chainUid"]},
                                       {"token", r["token"]},
                                       {"anchor", got["leaf"]}});
        EQ(json::array({key["key"], key["aad"]}), json::array({r["key"], r["aad"]}), r["name"]);
        if (r.contains("creatorMemo") && r["creatorMemo"].is_object()) {
            json m = r["creatorMemo"];
            json body = {{"fvkSeed", m["fvkSeed"]}, {"chainUid", r["chainUid"]}, {"token", r["token"]},
                         {"leaf", got["leaf"]},     {"owner", r["owner"]},       {"passed", r["note"]["passed"]}};
            EQ(vok("creatorMemoSeal", body)["memo"], m["memo"], r["name"]);
        }
    }
    EQ(sl["openings"].size(), 26, "openings");
    for (auto &r : sl["openings"]) {
        std::string mode = r["mode"].get<std::string>(), name = r["name"].get<std::string>();
        if (mode == "delivery") {
            auto [st, got] =
                vcall("openWith", pick(r, {"kemSeed", "kemCt", "sealedNote", "chainUid", "token", "leaf", "owner"}));
            EQ(outcome_of(st), r["outcome"], name);
            if (st.empty()) {
                json n = r["note"];
                EQ(json::array({num(got["v"]), got["label"], got["rho"], bit(got["passed"]), num(got["k"])}),
                   json::array({num(n["v"]), n["label"], n["rho"], bit(n["passed"]), num(n["k"])}), name);
            } else if (!got.is_null()) {
                FAIL(name + ": an answer beside a refusal");
            }
        } else if (mode == "aead") {
            json k = vok("deliveryKey", {{"kemSecret", zeros(32)},
                                         {"chainUid", r["chainUid"]},
                                         {"token", r["token"]},
                                         {"anchor", r["anchor"]}});
            EQ(k["aad"] == r["aad"], r["family"].get<int>() == 1, name);
            std::string st;
            Bytes pt;
            try {
                pt = aeadOpen(kAeadAes256GcmSiv, bytes(r["key"]), Bytes(12), bytes(r["aad"]), bytes(r["sealedNote"]))
                         .copy();
            } catch (const Error &e) {
                st = e.code();
            }
            EQ(outcome_of(st), r["outcome"], name);
            if (st.empty())
                EQ(hx(pt), r["plaintext"], name);
        } else if (mode == "creatorMemo") {
            auto [st, got] = vcall("creatorMemoOpen", pick(r, {"fvkSeed", "chainUid", "token", "leaf", "memo"}));
            EQ(outcome_of(st), r["outcome"], name);
            if (st.empty())
                EQ(json::array({got["owner"], bit(got["passed"])}), json::array({r["owner"], bit(r["passed"])}), name);
        } else {
            FAIL(name + ": mode " + mode);
        }
    }
    json c = sl["control"], fx = sl["sealed"][0];
    void *s = vspend(D["seeds"][0]);
    json body = {{"request", c["request"]},
                 {"note", merge(c["note"], {{"passed", 0}})},
                 {"m", fx["m"]},
                 {"e", fx["e"]},
                 {"creator", false}};
    json got = vok("sealDelivery", body, nullptr, s);
    EQ(pick(got, {"leaf", "kemCt", "sealedNote"}), pick(c, {"leaf", "kemCt", "sealedNote"}), "control sealed");
}

// --- typed.json (typed_ops.json's exclusion row), through the builders ---

// typed.json's inputs rebuilt from the generator's word stream (keccak256(tag)), as zether_pool_typed.rs does
namespace gen {
static std::string w(const std::string &tag) { return hx(kk(tag)); }
static std::string by(const std::string &tag, size_t n) {
    Bytes out;
    for (int j = 0; out.size() < n; ++j) {
        Bytes h = kk(tag + "/" + std::to_string(j));
        out.insert(out.end(), h.begin(), h.end());
    }
    out.resize(n);
    return hx(out);
}
static json g1(const std::string &tag) {
    return {{"x0", w(tag + ".x0")}, {"x1", w(tag + ".x1")}, {"y0", w(tag + ".y0")}, {"y1", w(tag + ".y1")}};
}
static json o() { return {{"x0", zeros(32)}, {"x1", zeros(32)}, {"y0", zeros(32)}, {"y1", zeros(32)}}; }
static std::string scalar(const std::string &tag) { return hx(mod_r(U256::of(kk(tag))).be()); }
static json pok(const std::string &tag) {
    return {{"a", g1(tag + ".a")},
            {"zV", scalar(tag + ".zV")},
            {"zR0", scalar(tag + ".zR0")},
            {"zR1", scalar(tag + ".zR1")}};
}
static json delivery(bool populated) {
    if (populated)
        return {{"kemScheme", 1},
                {"kemCt", by("kemCt", 1600)},
                {"sealedNote", by("sealedNote", 93)},
                {"creatorMemo", by("memo", 49)}};
    return {{"kemScheme", 0}, {"kemCt", "0x"}, {"sealedNote", "0x"}, {"creatorMemo", "0x"}};
}
static json link(bool on) {
    json d = json::object();
    for (auto k : {"cA", "dA", "cCp", "a1", "a2", "a3"})
        d[k] = on ? g1(std::string("link.") + k) : o();
    for (auto k : {"zL", "zT", "zR0", "zR1"})
        d[k] = on ? json(scalar(std::string("link.") + k)) : json("0");
    d["pok"] = on ? pok("link.pok") : json{{"a", o()}, {"zV", "0"}, {"zR0", "0"}, {"zR1", "0"}};
    return d;
}
static json deposit_hidden(bool populated) {
    json tr = {
        {"accSeq", 7},
        {"sendCounter", 3},
        {"validUntilBlock", "1000000"},
        {"salt", by("t.salt", 16)},
        {"beneficiaryUA", w("t.beneficiaryUA")},
        {"decoyFee", "0"},
        {"yFrom", g1("t.yFrom")},
        {"dOut", g1("t.dOut")},
        {"cDeb", g1("t.cDeb")},
        {"legs",
         json::array({{{"yTo", g1("hPool")}, {"cOut", g1("t.cOut")}, {"cAud", g1("t.cAud")}, {"dAud", g1("t.dAud")}}})},
        {"sealedMemo", by("t.sealedMemo", 77)}};
    json sigma = {{"cCp", g1("sigma.cCp")}, {"a1", g1("sigma.a1")}, {"a2", g1("sigma.a2")}, {"pok", pok("sigma.pok")}};
    for (auto k : {"zV", "zS", "zR0", "zR1"})
        sigma[k] = scalar(std::string("sigma.") + k);
    return {{"depositor", w("depositor")},
            {"transfer", tr},
            {"leaf", w("leaf")},
            {"label", w("label")},
            {"delivery", delivery(populated)},
            {"validUntilBlock", 999000},
            {"transferProof", by("transferProof", 1312)},
            {"sigma", sigma},
            {"depositProof", by("depositProof", 384)}};
}
static json deposit_public() {
    return {{"depositor", w("pub.depositor")},
            {"denomination", 1000000},
            {"rightPair", w("pub.rightPair")},
            {"salt", by("pub.salt", 16)},
            {"nonce", 4},
            {"delivery", delivery(true)},
            {"validUntilBlock", 998000}};
}
static json withdraw(int leg, bool on, bool populated) {
    json x = {{"leg", leg},  {"recipient", w("w.recipient")}, {"amount", 250000}, {"relayer", w("w.relayer")},
              {"fee", 1500}, {"validUntilBlock", 997000}};
    for (auto k : {"root", "aspRoot", "nullifier", "changeLeaf"})
        x[k] = w(std::string("w.") + k);
    return {{"w", x}, {"delivery", delivery(populated)}, {"link", link(on)}, {"linkOn", on}};
}
static json withdraw_hidden(bool on, bool populated) {
    json x = {{"fee", 900}, {"validUntilBlock", 996000}};
    for (auto k : {"root", "aspRoot", "nullifier", "changeLeaf", "recipient", "wMemo", "relayer"})
        x[k] = w(std::string("wh.") + k);
    json credit = {{"cW", g1("c.cW")}, {"dW", g1("c.dW")}, {"cWa", o()}, {"dWa", o()}, {"cCpW", g1("c.cCpW")}};
    if (on) {
        credit["cWa"] = g1("c.cWa");
        credit["dWa"] = g1("c.dWa");
    }
    return {{"w", x}, {"credit", credit}, {"delivery", delivery(populated)}, {"link", link(on)}, {"linkOn", on}};
}
static json ragequit() {
    return {{"label", w("rq.label")},         {"leafIndex", 41},           {"amount", 500000},
            {"nullifier", w("rq.nullifier")}, {"validUntilBlock", 995000}, {"proof", by("rq.proof", 512)}};
}
static json asp_root() { return {{"root", w("asp.root")}, {"seq", 12}, {"validUntilBlock", 994000}}; }
// (the builder command, the named fields) of a typed.json row
static std::pair<std::string, json> row(const std::string &name) {
    if (name == "depositHidden/delivery")
        return {"poolTypedDepositHidden", deposit_hidden(true)};
    if (name == "depositHidden/self")
        return {"poolTypedDepositHidden", deposit_hidden(false)};
    if (name == "depositPublic")
        return {"poolTypedDepositPublic", deposit_public()};
    if (name == "withdraw/public/link")
        return {"poolTypedWithdraw", withdraw(1, true, true)};
    if (name == "withdraw/zether/nolink")
        return {"poolTypedWithdraw", withdraw(2, false, false)};
    if (name == "withdrawHidden/link")
        return {"poolTypedWithdrawHidden", withdraw_hidden(true, true)};
    if (name == "withdrawHidden/nolink")
        return {"poolTypedWithdrawHidden", withdraw_hidden(false, false)};
    if (name == "ragequit")
        return {"poolTypedRagequit", ragequit()};
    if (name == "aspRoot")
        return {"poolTypedAspRoot", asp_root()};
    std::fprintf(stderr, "no row %s\n", name.c_str());
    std::exit(2);
}
} // namespace gen

static json typed_dom(const json &tv) {
    json d = tv["domain"];
    return {{"contract", d["verifyingContract"]}, {"chainId", d["chainId"]}, {"chainUid", d["salt"]}};
}
static std::pair<std::string, std::string> type_string(const std::string &name) {
    auto [st, got] = free_call("poolTypeString", {{"name", name}});
    std::string ts = st.empty() ? got["typeString"].get<std::string>() : "";
    return {st, ts};
}

static void typed_rows() {
    json tv = pvec("typed.json"), dom = typed_dom(tv);
    std::string zp = purpose_hex("zether-pool");
    EQ(tv["structs"].size(), 10, "structs");
    for (auto &r : tv["structs"]) {
        auto [st, ts] = type_string(r["name"].get<std::string>());
        EQ(json::array({st, ts, hx(kk(ts))}), json::array({"", r["typeString"], r["typehash"]}), r["name"]);
    }
    EQ(free_call("poolTypeString", {{"name", "UAZetherPoolExclude"}}), Out("UAArgument", nullptr), "exclude");
    EQ(tv["rows"].size(), 9, "rows");
    for (auto &r : tv["rows"]) {
        std::string name = r["name"].get<std::string>();
        auto [cmd, fields] = gen::row(name);
        auto [st, x] = free_call(cmd, {{"domain", dom}, {"fields", fields}});
        EQ(st, "", name);
        if (r.contains("statementDigest")) {
            EQ(x["statementDigest"], r["statementDigest"], name);
            std::string ctx = U256::of(bytes(x["ctx"])).dec();
            EQ(ctx, num(r["ctx"]), name);
            EQ(ctx, mod_r(U256::of(bytes(r["statementDigest"]))).dec(), name);
        } else {
            EQ(json::array({x.value("statementDigest", json(nullptr)), x.value("ctx", json(nullptr))}),
               json::array({nullptr, nullptr}), name);
        }
        if (r.contains("signedDigest"))
            EQ(json::array({x["signedDigest"], x["purpose"]}), json::array({r["signedDigest"], zp}), name);
        else
            EQ(json::array({x.value("signedDigest", json(nullptr)), x.value("purpose", json(nullptr))}),
               json::array({nullptr, nullptr}), name);
        // no caller-supplied hash: a hash field or chainUid among the named fields refused
        for (auto k : {"deliveryHash", "sigmaHash", "creditHash", "auditorLinkHash", "transferProofHash",
                       "depositProofHash", "proofHash", "chainUid"})
            EQ(free_call(cmd, {{"domain", dom}, {"fields", merge(fields, {{k, "0x" + std::string(64, '1')}})}}),
               Out("UAArgument", nullptr), name + " " + k);
    }
    // the exclusion row: an unbound relayer and fee recipient zeroed
    json op = vec("typed/typed_ops.json")["ops"]["UAZetherPoolExclude"];
    json dm = op["domains"]["gov_router"], dd = dm["domain"];
    json body = {{"router", dd["verifyingContract"]},
                 {"chainId", dd["chainId"]},
                 {"chainUid", dd["salt"]},
                 {"message", op["message"]}};
    auto [st, got] = free_call("poolTypedExclude", body);
    EQ(json::array({st, got["signedDigest"], got["purpose"]}), json::array({"", dm["digest"], purpose_hex("metatx")}),
       "exclusion");
    EQ(op["message"]["mode"], 0, "mode");
    json m = merge(op["message"], {{"relayer", "0x" + std::string(38, '0') + "aa"},
                                   {"feeRecipient", "0x" + std::string(38, '0') + "bb"}});
    auto [st2, got2] = free_call("poolTypedExclude", merge(body, {{"message", m}}));
    EQ(json::array({st2, got2["signedDigest"], got2["signed"]["message"]["relayer"]}),
       json::array({"", dm["digest"], zeros(20)}), "unbound");
}

static void custody_rows() {
    json tv = pvec("typed.json"), dom = typed_dom(tv), c = tv["custody"];
    std::string zp = purpose_hex("zether-pool");
    auto custody_deposit = [&](const json &payee, const json &msig, const json &member) {
        auto [st, got] = free_call("poolTypedCustodyDeposit", {{"msig", msig},
                                                               {"member", member},
                                                               {"domain", dom},
                                                               {"deposit", gen::deposit_public()},
                                                               {"payee", payee}});
        EQ(st, "", "custody deposit");
        return got;
    };
    std::string m1 = "0x", m2 = "0x";
    for (int i = 0; i < 32; ++i) {
        m1 += "01";
        m2 += "02";
    }
    auto [st, ts] = type_string("ZetherPoolCustody");
    EQ(json::array({st, ts, hx(kk(ts))}), json::array({"", c["typeString"], c["typehash"]}), "custody");
    json dep = free_call("poolTypedDepositPublic", {{"domain", dom}, {"fields", gen::deposit_public()}}).second;
    EQ(c["rows"].size(), 6, "custody rows");
    for (auto &r : c["rows"]) {
        json m = r["message"], dg;
        std::string name = r["name"].get<std::string>();
        if (m["role"].get<int>() == 1) {
            json dr = r["depositRecord"];
            EQ(dep["signedDigest"], dr["depositDigest"], name);
            json x = custody_deposit(dr["payee"], m["msig"], m["member"]);
            dg = x["signedDigest"];
            EQ(json::array({x["purpose"], x["signed"]["message"]["recordDigest"]}),
               json::array({zp, m["recordDigest"]}), name);
        } else {
            auto [st, got] = free_call("poolTypedCustody", pick(m, {"msig", "member", "role", "recordDigest"}));
            EQ(st, "", name);
            dg = got["digest"];
        }
        EQ(dg, r["typedDigest"], name);
        if (r.contains("uaMessage"))
            EQ(hx(uaMessage(uint16_t(r["memberKind"].get<int>()), purposeTag("zether-pool"), bytes(dg))),
               r["uaMessage"], name);
    }
    EQ(free_call("poolTypedCustodyDeposit",
                 {{"msig", m1}, {"member", m2}, {"domain", dom}, {"deposit", gen::asp_root()}, {"payee", nullptr}}),
       Out("UAArgument", nullptr), "not a deposit");
    json rec = c["depositRecord"];
    auto [st2, ts2] = type_string("ZetherPoolCustodyDeposit");
    EQ(json::array({st2, ts2, hx(kk(ts2))}), json::array({"", rec["typeString"], rec["typehash"]}), "deposit record");
    EQ(rec["rows"].size(), 7, "deposit record rows");
    for (auto &r : rec["rows"]) {
        json payee = r["name"] == "self" ? json(nullptr) : pick(r, {"recipient", "kemVersion", "kemPkHash", "k", "aK"});
        json x = custody_deposit(payee, m1, m2);
        EQ(x["signed"]["message"]["recordDigest"], r["recordDigest"], r["name"]);
        if (r["recordDigest"] == r["depositDigest"])
            FAIL(r["name"].get<std::string>() + ": the record's digest is the deposit's");
    }
    // the cosigner's check, 25 rows; review E-5: the msig's first structure and its current ones (the row's, none: the
    // first); the members as read (the row's `membersRead` when it names them) give key data only
    json sc = c["scenario"];
    EQ(c["checks"].size(), 25, "checks");
    for (auto &r : c["checks"]) {
        json members = json::array();
        for (auto &m : r.contains("membersRead") ? r["membersRead"] : sc["members"])
            members.push_back(pick(m, {"kind", "id", "keyData"}));
        json structures = r.contains("structures") ? r["structures"] : json::array();
        json a = r["attestation"];
        json att = merge(a["message"], {{"signature", a["signature"]}});
        json asked;
        int role = r["role"].get<int>();
        if (role == 1) {
            asked = {{"deposit", {{"digest", r["asked"]}, {"payee", r["payee"]}}}};
        } else if (role == 2) {
            asked = {{"kemRecord", {{"digest", r["asked"]}}}};
        } else {
            json req = nullptr;
            for (auto &[k, q] : sc["requests"].items())
                if (free_call("poolPaymentRequestRecord", {{"record", q}}).second["digest"] == r["asked"])
                    req = q;
            json kept = nullptr;
            if (r.contains("kept") && r["kept"].is_object())
                kept = merge(r["kept"]["message"], {{"signature", r["kept"]["signature"]}});
            asked = {{"request", {{"record", req}, {"kept", kept}, {"registered", r["registeredKemPkHash"]}}}};
        }
        Out o = free_call("poolCustodyCheck", {{"msig", sc["msig"]},
                                               {"first", sc["first"]},
                                               {"structures", structures},
                                               {"members", members},
                                               {"asked", asked},
                                               {"attestation", att}});
        std::string out = r["outcome"].get<std::string>();
        if (out == "verified")
            EQ(o, Out("", {{"verified", r["member"]}}), r["name"]);
        else if (out == "notVerified")
            EQ(o, Out("", "notVerified"), r["name"]);
        else
            EQ(o, Out("UA" + out, nullptr), r["name"]);
    }
}

static void custody_attest_rows() {
    // typed.json `attesting` (7) on seed A's handle for the scenario's msig, signed by member A (its native key imported,
    // keccak256("custody.key.A")) through the spend door: the own three each the cosigner row's; another seed's refused
    json tv = pvec("typed.json"), c = tv["custody"], sc = c["scenario"];
    const Wallet &w = W(sc["seeds"]["A"].get<std::string>());
    Secret ka(kk("custody.key.A"));
    Key a = w.importNativeKey("evm", ka);
    auto s = w.poolSpend(bytes(sc["msig"]), bytes(sc["chainUid"]), bytes(sc["token"]));
    PoolHandles h;
    h.signers = {&a};
    std::string reg = hx(keccak256(bytes(sc["kemRecords"]["A1"]["kemPk"])));
    EQ(c["attesting"].size(), 7, "attesting");
    for (auto &r : c["attesting"]) {
        int role = r["role"].get<int>();
        std::string name = r["name"].get<std::string>();
        json twin;
        for (auto &x : c["checks"])
            if (x["name"] == "role" + std::to_string(role) + "/native")
                twin = x;
        json rec;
        if (role == 1)
            rec = {{"deposit",
                    {{"domain", typed_dom(r)},
                     {"deposit", r["deposit"]},
                     {"payee", nullptr},
                     {"delivery", r["delivery"]}}}};
        else if (role == 2)
            rec = {{"kemRecord", merge(r["record"], {{"kemPkHash", hx(keccak256(bytes(r["record"]["kemPk"])))}})}};
        else
            rec = {{"request", {{"record", r["record"]}, {"registered", reg}}}};
        json ta = twin["attestation"];
        json shown = {{"msig", sc["msig"]}, {"member", ta["message"]["member"]}, {"role", role}};
        // the decoded record first (shown without its record signs nothing), then the attestation over it (Codex P4-3)
        Out o = spend_cmd(s, "poolCustodyAttest", {{"record", rec}, {"shown", shown}}, h);
        if (o.first == "") {
            shown["record"] = o.second["record"];
            o = spend_cmd(s, "poolCustodyAttest", {{"record", rec}, {"shown", shown}}, h);
        }
        if (r["outcome"] == "Argument") {
            EQ(o, Out("UAArgument", nullptr), name);
            continue;
        }
        EQ(json::array({o.first, o.second["attestation"]}),
           json::array({"", merge(ta["message"], {{"signature", ta["signature"]}})}), name);
        EQ(json::array({o.second["attestation"]["recordDigest"], o.second["record"]["role"]}),
           json::array({r["recordDigest"], role}), name);
    }
}

// --- the registration call, the class (b) routes, the payment records ---

static void registration_calldata_rows() {
    json rc = vec("ua/portable.json")["registrationCalldata"];
    std::set<std::string> seen;
    for (auto &r : rc["rows"]) {
        int n = r["paymentKemCount"].get<int>();
        EQ(r["args"]["attrs"]["paymentKems"].size(), n, "count");
        std::string cd = json::parse(registryCalldata(r["args"].dump()))["calldata"].get<std::string>();
        EQ(json::array({cd, cd.substr(0, 10)}), json::array({r["calldata"], r["selector"]}),
           r["entry"].dump() + std::to_string(n));
        seen.insert(r["entry"].dump() + std::to_string(n));
    }
    EQ(seen.size(), 18, "six entries x 0, 1, 2");
    json reg = rc["uaRegistered"];
    EQ(hx(kk(reg["signature"].get<std::string>())), reg["topic0"], "topic0");
    json a0 = rc["rows"][0]["args"];
    EQ(code_of([&] { registryCalldata(merge(a0, {{"entry", "setKemKey"}}).dump()); }), "UAArgument", "another entry");
    EQ(code_of([&] { registryCalldata(merge(a0, {{"extra", 1}}).dump()); }), "UAArgument", "an extra field");
}

static void class_b_routes_refuse_the_pool_purpose() {
    // the binding's msig route (uaSig with `msig`) takes no record: the record half of R4-1 has no export here
    Bytes zp = purposeTag("zether-pool"), mt = purposeTag("metatx"), digest(32, 7);
    Key k = W("pq_kat").uaKey(0x0108, 0, 0);
    EQ(code_of([&] { k.signUa(zp, digest); }), "UAArgument", "sign_ua");
    EQ(code_of([&] { k.signUa(mt, digest); }), "", "sign_ua control");
    EQ(code_of([&] { uaSig(json{{"purpose", hx(zp)}, {"digest", hx(digest)}, {"key", 0}}.dump(), {&k}); }),
       "UAArgument", "uasig key");
    EQ(code_of([&] { uaSig(json{{"purpose", hx(mt)}, {"digest", hx(digest)}, {"key", 0}}.dump(), {&k}); }), "",
       "uasig key control");
    EQ(code_of([&] { webauthnChallenge(zp, digest); }), "UAArgument", "webauthn");
    EQ(code_of([&] { webauthnChallenge(mt, digest); }), "", "webauthn control");
    json r;
    json sign = vec("ua/sign.json");
    for (auto &x : sign["msig"])
        if (!x.contains("refused")) {
            r = x;
            break;
        }
    std::vector<Key> keys;
    keys.reserve(64);
    auto pos = [&](const json &x) {
        json kj = x["key"];
        keys.push_back(
            W(kj["mnemonic"].get<std::string>())
                .uaKey(uint16_t(kj["kind"].get<int>()), kj["account"].get<uint32_t>(), kj["index"].get<uint32_t>()));
        return int(keys.size() - 1);
    };
    json slots = json::array();
    for (auto &s : r["slots"]) {
        if (s.contains("members")) {
            json inner = json::array();
            for (auto &x : s["members"])
                inner.push_back({{"index", x["index"]}, {"key", pos(x)}});
            slots.push_back({{"index", s["index"]}, {"members", inner}});
        } else {
            slots.push_back({{"index", s["index"]}, {"key", pos(s)}});
        }
    }
    json m = {{"keyData", r["keyData"]}, {"slots", slots}};
    if (r.contains("inner"))
        m["inner"] = r["inner"];
    std::vector<const Key *> kp;
    for (auto &k : keys)
        kp.push_back(&k);
    EQ(code_of([&] { uaSig(json{{"purpose", hx(zp)}, {"digest", r["digest"]}, {"msig", m}}.dump(), kp); }),
       "UAArgument", "uasig msig");
    EQ(code_of([&] { uaSig(json{{"purpose", r["purposeTag"]}, {"digest", r["digest"]}, {"msig", m}}.dump(), kp); }), "",
       "uasig msig control");
}

static void payment_rows() {
    json p = vec("ua/payment_request.json");
    EQ(json::array({p["rows"].size(), p["kemRecords"].size()}), json::array({4, 2}), "counts");
    for (auto &r : p["rows"]) {
        auto [st, got] = free_call("poolPaymentRequestRecord", {{"record", r["record"]}});
        EQ(json::array({st, got["hash"], got["digest"]}), json::array({"", r["hashStruct"], r["digest"]}),
           "request record");
    }
    for (auto &r : p["kemRecords"]) {
        json rec = merge(r["record"], {{"kemPkHash", hx(keccak256(bytes(r["record"]["kemPk"])))}});
        auto [st, got] = free_call("poolPaymentKemRecord", {{"record", rec}});
        EQ(json::array({st, got["digest"]}), json::array({"", r["digest"]}), "KEM record");
    }
    json s = vec("ua/payment_request_state.json");
    json aK = D["seeds"][0]["versions"][0]["addresses"][0]["a"];
    json pk = D["paymentKem"][0]["versions"];
    std::string hashes[2] = {hx(keccak256(bytes(pk[0]["kemPk"]))), hx(keccak256(bytes(pk[1]["kemPk"])))};
    EQ(s["rows"].size(), 23, "published rows");
    for (auto &r : s["rows"]) {
        std::string name = r["name"].get<std::string>();
        json body = merge(pick(r, {"words", "code", "payee", "seq", "agreed"}),
                          {{"chainUid", s["chainUid"]}, {"token", s["token"]}});
        auto [st, got] = free_call("poolPublishedRequestCheck", body);
        EQ(st.empty() ? std::string("built") : st.substr(2), r["outcome"], name);
        if (st.empty()) {
            bool b = name.size() >= 9 && name.compare(name.size() - 9, 9, "/B-record") == 0;
            EQ(got,
               json({{"recipient", r["payee"]},
                     {"kemVersion", 1},
                     {"kemPkHash", hashes[b ? 1 : 0]},
                     {"k", 1},
                     {"aK", aK}}),
               name);
        } else if (!got.is_null()) {
            FAIL(name + ": an answer beside a refusal");
        }
    }
}

// --- the entry rows (the test-only library) ---

static json committed(const json &e) {
    json c = pick(e, {"circuitId", "w", "deliveryHash", "digest", "ctx", "proof"});
    for (auto k : {"link", "sigma"})
        if (e.contains(k) && e[k].is_object())
            c[k] = merge(e[k], {{"pok", e[k]["pok"]["bytes"]}});
    for (auto k : {"credit", "keyEpoch"})
        if (e.contains(k))
            c[k] = e[k];
    return c;
}

static void entry_rows() {
    auto pair = [](const std::string &f) {
        json fix = pvec(f + "-fixture.json")["rows"][0], ent = pvec(f + "-entries.json")["rows"][0];
        EQ(fix["name"], ent["name"], f);
        return std::make_pair(fix, ent);
    };
    json fix = pvec("entries-fixture.json")["rows"][0], e = pvec("entries.json")["rows"][0];
    EQ(json::array({fix["name"], e["seed"]}), json::array({e["name"], 100}), "the deposit row");
    json empty = {{"kemScheme", 0}, {"kemCt", "0x"}, {"sealedNote", "0x"}, {"creatorMemo", "0x"}};
    json got = vok("depositHiddenRow", {{"row", fix}, {"delivery", empty}, {"seed", 100}});
    for (auto k :
         {"D", "statement", "memo", "transferProof", "label", "leaf", "entryRef", "depositor", "cCp", "depositProof"})
        EQ(got[k], e[k], k);
    EQ(got["D"], fix["D"], "D");
    json sg = e["sigma"];
    EQ(got["sigma"], merge(pick(sg, {"a1", "a2", "zV", "zS", "zR0", "zR1"}), {{"pok", sg["pok"]["bytes"]}}), "sigma");
    for (auto f : {"withdraw", "link", "hidden", "asp", "exclude", "integrated"}) {
        auto [fx, en] = pair(f);
        EQ(vok("withdrawRow", {{"row", fx}}), committed(en), f);
    }
    for (auto f : {"ragequit", "exclude-ragequit"}) {
        auto [fx, en] = pair(f);
        json g = vok("ragequitRow", {{"row", fx}});
        json pub = g["public"], fl = g["fields"];
        EQ(json::array({g["circuitId"], pub[0], pub[4], pub[6], fl["nullifier"], fl["proof"], g["digest"]}),
           json::array(
               {en["circuitId"], en["leaf"], en["nullifier"], en["ctx"], en["nullifier"], en["proof"], en["digest"]}),
           f);
    }
}

// --- every page set of state.json (review C-10) ---

static Bytes be32(uint64_t i) {
    Bytes b(32);
    for (int j = 0; j < 8; ++j)
        b[31 - j] = uint8_t(i >> (8 * j));
    return b;
}
static uint64_t be_int(const Bytes &b, size_t from, size_t to) {
    uint64_t x = 0;
    for (size_t i = from; i < to; ++i)
        x = (x << 8) | b[i];
    return x;
}

static void state_read() {
    // ZAP-0079: every page set read at the pinned layout (namespaces.json zetherPool) and scanned by each handle its
    // expect names: the answer is the page set's expect (the notes the forge writer stored from the prover's sealed
    // notes, each nullifier the page set published), the counts asserted. Read page by page as the door takes a run (one
    // page of `page` leaves and its records), each call handed the box the one before returned (controller call 1:
    // many_imports does not fit one command).
    const uint64_t page = 100;
    json st = pvec("state.json");
    Bytes root =
        bytes(json::parse(read_file(repo("smartcontracts/evm/test/v2/layout/namespaces.json")))["zetherPool"]["root"]);
    auto field = [&](uint8_t n) {
        Bytes f(root.begin(), root.begin() + 31);
        f.push_back(n);
        return f;
    };
    auto at = [](uint64_t i, const Bytes &slot) {
        Bytes b = be32(i);
        b.insert(b.end(), slot.begin(), slot.end());
        return keccak256(b);
    };
    size_t sets = 0, handles = 0, notes = 0;
    for (auto &h : st["histories"]) {
        for (auto &ps : h["pageSets"]) {
            std::map<std::string, std::string> words;
            std::map<std::string, json> code;
            for (auto &w : ps["words"])
                words[w[0].get<std::string>()] = w[1].get<std::string>();
            for (auto &c : ps["code"]) {
                std::string a = c[0].get<std::string>();
                for (auto &ch : a)
                    ch = char(std::tolower(ch));
                code[a] = c[1];
            }
            auto word = [&](const Bytes &slot) {
                auto it = words.find(hx(slot));
                return it == words.end() ? Bytes(32) : bytes(json(it->second));
            };
            uint64_t next = ps["nextIndex"].get<uint64_t>();
            json leaves = json::array();
            for (uint64_t i = 0; i < next; ++i)
                leaves.push_back(hx(word(at(i, field(68)))));
            json records = json::array();
            for (uint64_t i = ps["deliveryFirst"].get<uint64_t>(); i < ps["deliveryEnd"].get<uint64_t>(); ++i) {
                Bytes w = word(at(i, field(75)));
                records.push_back(
                    {{"leafIndex", be_int(w, 28, 32)}, {"code", code[hx(Bytes(w.begin() + 8, w.begin() + 28))]}});
            }
            for (auto &e : ps["expect"]) {
                std::string ctx = h["name"].get<std::string>() + "/" + ps["name"].get<std::string>() + " " +
                                  e["seed"].get<std::string>() + " " + e["ua"].get<std::string>();
                auto s =
                    W(e["seed"].get<std::string>()).poolSpend(bytes(e["ua"]), bytes(h["chainUid"]), bytes(h["token"]));
                json got = json::array(), kept = json::array();
                for (uint64_t start = 0; start < next; start += page) {
                    json d = json::array();
                    for (auto &r : records)
                        if (r["leafIndex"].get<uint64_t>() >= start && r["leafIndex"].get<uint64_t>() < start + page)
                            d.push_back(r);
                    json part(leaves.begin() + long(start), leaves.begin() + long(std::min(start + page, next)));
                    json body = {
                        {"versions", {1}},
                        {"creator", h["creator"]},
                        {"entries", kept},
                        {"run",
                         {{"start", start}, {"pages", json::array({part})}, {"nextIndex", next}, {"deliveries", d}}}};
                    auto [st1, out] = spend_cmd(s, "poolScan", body);
                    EQ(json::array({st1, out["stale"]}), json::array({"", json::array()}),
                       ctx + " page " + std::to_string(start));
                    for (auto &n : out["notes"])
                        got.push_back(n);
                    kept = out["kept"];
                }
                const json &want = e["notes"];
                EQ(got.size(), want.size(), ctx + ": the notes");
                for (size_t i = 0; i < std::min(got.size(), want.size()); ++i) {
                    const json &n = got[i], &x = want[i];
                    json g = {{"position", n["position"]},
                              {"v", n["v"]},
                              {"label", n["label"]},
                              {"k", n["k"]},
                              {"kemVersion", n["kemVersion"]},
                              {"passed", n["passed"]},
                              {"nullifier", x["nullifier"].is_null() ? json(nullptr) : n["nullifier"]}};
                    EQ(g, x, ctx);
                }
                EQ(kept.size(), got.size(), ctx + ": one kept entry per note");
                ++handles;
                notes += want.size();
            }
            ++sets;
        }
    }
    EQ(json::array({st["histories"].size(), sets, handles, notes}), json::array({17, 28, 118, 1061}), "counts");
}

// --- the proving keys (each ctest test is its own process: keys_through_the_abi's refusals see an empty slot) ---

static void load_release() {
    std::string t = transcript();
    Bytes b(t.begin(), t.end());
    poolKeysLoad(b);
    poolKeysLoad(b); // a second load changes nothing
}

static void release_proofs() {
    load_release();
    int n = 0;
    json keys = json::parse(read_file(repo("smartcontracts/vectors/zether-pool/keys-release.json")));
    for (auto &r : keys) {
        auto [st, got] = free_call("poolKeyDigest", {{"circuitId", r["circuitId"]}});
        if (st.empty()) {
            EQ(got["digest"], r["digest"], r["circuitId"]);
            ++n;
        }
    }
    EQ(n, keys.size(), "key digests"); // review B-9: every row's digest, none skipped
    json pr = pvec("proofs-release.json")["rows"];
    auto verify = [](int c, const json &r) {
        std::string pub = "0x";
        for (auto &x : r["public"])
            pub += x.get<std::string>().substr(2);
        return free_call("poolVerifyRagequit", {{"circuitId", c}, {"public", pub}, {"proof", r["proof"]}});
    };
    for (int c : {16, 17}) {
        auto [st, got] = verify(c, pr[c]);
        EQ(json::array({pr[c]["circuitId"], st, got}), json::array({c, "", {{"verified", true}}}), std::to_string(c));
    }
    EQ(pr[0]["circuitId"], 0, "withdraw row");
    EQ(verify(0, pr[0]).first, "UAPoolCircuit", "own circuit");
    EQ(verify(16, pr[0]).first, "UAPoolProof", "as a ragequit");
    for (int c : {15, 18, 19, 20})
        EQ(verify(c, pr[0]).first, "UAPoolCircuit", std::to_string(c));
}

static void proving_end_to_end() {
    // seed 0's public deposit, then its ragequit (circuit 16) proved on the handle and verified by poolVerifyRagequit
    load_release();
    json r = D["seeds"][0];
    auto s = pspend(r);
    json dom = {{"contract", r["token"]}, {"chainId", 22779}, {"chainUid", r["chainUid"]}};
    json shown = {{"amount", 1000},      {"fee", 0}, {"auditor", false}, {"payee", nullptr}, {"groupTerms", false},
                  {"attesting", nullptr}};
    json dep = {{"domain", dom},        {"denomination", 1000}, {"payee", nullptr}, {"nonce", 3},
                {"validUntilBlock", 1}, {"creator", false},     {"dummy", false}};
    auto [st, d] = spend_cmd(s, "poolDepositPublic", {{"args", dep}, {"shown", shown}});
    EQ(st, "", "deposit");
    json opening = {{"v", 1000}, {"label", d["label"]}, {"source", 2}, {"nonce", 3}, {"salt", d["fields"]["salt"]}};
    json args = {{"domain", dom},
                 {"creator", false},
                 {"index", 0},
                 {"pages", {{d["leaf"]}}},
                 {"opening", {{"deposit", opening}}},
                 {"record", {{"depositor", r["ua"]}, {"source", 2}, {"nonce", 3}}},
                 {"validUntilBlock", 1}};
    json rq = {{"depositor", r["ua"]}, {"value", 1000}};
    auto [st2, q] = spend_cmd(s, "poolRagequit", {{"args", args}, {"shown", rq}});
    EQ(json::array({st2, q["circuitId"]}), json::array({"", 16}), "ragequit");
    EQ(free_call("poolVerifyRagequit", {{"circuitId", 16}, {"public", q["public"]}, {"proof", q["fields"]["proof"]}}),
       Out("", {{"verified", true}}), "verified");
    json bad = merge(args, {{"opening", {{"deposit", merge(opening, {{"v", 999}})}}}});
    if (spend_cmd(s, "poolRagequit", {{"args", bad}, {"shown", rq}}).first.empty())
        FAIL("a changed opening proved");
}

#include "pqz_pool_rows.hpp"

int main(int argc, char **argv) {
    std::map<std::string, void (*)()> tests{
        {"binding_refuses_the_test_only_library", binding_refuses_the_test_only_library},
        {"commands_are_the_facade_list", commands_are_the_facade_list},
        {"refusals_at_the_door", refusals_at_the_door},
        {"keys_through_the_abi", keys_through_the_abi},
        {"derivation_rows", derivation_rows},
        {"view_key_rows", view_key_rows},
        {"derivation_secret_rows", derivation_secret_rows},
        {"asp_rows", asp_rows},
        {"delivery_rows", delivery_rows},
        {"delivery_secret_rows", delivery_secret_rows},
        {"typed_rows", typed_rows},
        {"custody_rows", custody_rows},
        {"custody_attest_rows", custody_attest_rows},
        {"registration_calldata_rows", registration_calldata_rows},
        {"class_b_routes_refuse_the_pool_purpose", class_b_routes_refuse_the_pool_purpose},
        {"payment_rows", payment_rows},
        {"entry_rows", entry_rows},
        {"state_read", state_read},
        {"release_proofs", release_proofs},
        {"proving_end_to_end", proving_end_to_end},
        {"pqz_surface_is_full", pqz_surface_is_full},
        {"pqz_door_refusals", pqz_door_refusals},
        {"pqz_pool_purposes_refused_on_the_digest_door", pqz_pool_purposes_refused_on_the_digest_door},
        {"pqz_typed_rows", pqz_typed_rows},
        {"pqz_typed_ops_and_payment_rows", pqz_typed_ops_and_payment_rows},
        {"pqz_derivation_rows", pqz_derivation_rows},
        {"pqz_view_key_rows", pqz_view_key_rows},
        {"pqz_wire_rows", pqz_wire_rows},
        {"pqz_published_request_rows", pqz_published_request_rows},
        {"pqz_asp_rows", pqz_asp_rows},
        {"pqz_delivery_rows", pqz_delivery_rows},
        {"pqz_key_handles_in_their_slots", pqz_key_handles_in_their_slots},
        {"pqz_proves_and_reads", pqz_proves_and_reads}};
    if (argc != 2 || !tests.count(argv[1])) {
        std::fprintf(stderr, "usage: pool_test <name>\n");
        return 2;
    }
    try {
        tests[argv[1]]();
    } catch (const std::exception &e) {
        std::fprintf(stderr, "exception: %s\n", e.what());
        return 1;
    }
    return failures ? 1 : 0;
}
