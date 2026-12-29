// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// pqz-pool L3 Task 23 (PQP-0115, PQP-0119, RFP-0004): the PQZ pool's rows through this binding, on pool_test.cpp's helpers (it
// includes this file; ua-qt builds the same readers over its own build). Every row of a list is read, its count asserted and
// its outcome compared by code; a refusal gives nothing. Rows that need a secret or fixed randomness go through ua-c's
// test-only library; a missing one is a failure, never a skip. UNAUDITED.
#pragma once

static const char *PQZ_SET = "n2304-kmax4096";
// the taxed step B (PPX-0041): counted apart, a set has rows of it for the forms it admits
static const char *PAY_WITH_TAX = "PqzPoolPayWithTax";
static std::string rep(const std::string &s, int n) {
    std::string o;
    while (n-- > 0)
        o += s;
    return o;
}
static const std::string PQZ_CHAIN = "0x" + rep("07", 32);
static json qvec(const std::string &name) { return vec("pqz-pool/" + std::string(PQZ_SET) + "/" + name); }
static std::string want_(const json &r) { return r.value("error", "accept"); }
static json message_(const json &r) { return r.contains("message") ? r["message"] : r["value"]; }

// a call's outcome (accept, else the code) and its answer
static Out got_(const std::function<std::string()> &f) {
    auto [st, r] = pj(f);
    return {outcome_of(st), r};
}
static Out qfree(const std::string &cmd, const json &body) {
    return got_([&] { return pqzPoolCall(cmd, body.dump()); });
}
static json accepted(const std::string &ctx, const Out &x) {
    if (x.first != "accept") {
        std::fprintf(stderr, "%s: %s\n", ctx.c_str(), x.first.c_str());
        std::exit(1);
    }
    return x.second;
}
static json qok(const std::string &cmd, const json &body) { return accepted(cmd, qfree(cmd, body)); }
static json ptoken(const json &x = json::object()) {
    static const json psid = qvec("entries-fixture.json")["tokens"][0]["poolPsid"];
    return merge({{"chainUid", PQZ_CHAIN},
                  {"token", "0x" + rep("11", 20)},
                  {"set", PQZ_SET},
                  {"hashMatrix", 0},
                  {"poolPsid", psid}},
                 x);
}
static Out pqz_import(const json &bytes_, const json &ua, const std::string &chain, std::vector<PqzPoolView> &to) {
    static const json records = vec("pqz-pool/viewkeys.json")["kemRecords"];
    return got_([&] {
        Secret k(bytes(bytes_));
        json body = {{"ua", ua}, {"chainUid", chain}, {"records", records}, {"readsAgreed", true}};
        auto [v, a] = W("pq_kat").pqzPoolViewImport(k, body.dump());
        for (auto c : k.copy())
            if (c)
                throw Error("UAnot wiped", "");
        to.push_back(std::move(v));
        return a;
    });
}
static std::vector<PqzPoolView> pqz_view(const std::string &name, const std::string &chain) {
    json v = vec("pqz-pool/viewkeys.json");
    std::vector<PqzPoolView> h;
    for (auto &r : v["viewKeys"])
        if (r["name"] == name)
            EQ(accepted(name, pqz_import(r["bytes"], v["ua"], chain, h))["check"], r["check"], name);
    return h;
}

// the PQZ pool's test door on the test-only library's wallet of pq_kat
static void *qsym(const char *n) {
    void *s = dlsym(V().lib, n);
    if (!s) {
        std::fprintf(stderr, "testdoor: no %s\n", n);
        std::exit(1);
    }
    return s;
}
static void *qwallet() {
    static void *w = vwallet("pq_kat");
    return w;
}
static void *qvspend(const json &ua) {
    auto f =
        reinterpret_cast<int32_t (*)(const void *, const uint8_t *, void **)>(qsym("scaas_ua_wallet_pqz_pool_spend"));
    Bytes u = bytes(ua);
    void *s = nullptr;
    if (int32_t st = f(qwallet(), u.data(), &s)) {
        std::fprintf(stderr, "testdoor spend: %s\n", V().status_name(st));
        std::exit(1);
    }
    V().owned.emplace_back(reinterpret_cast<void (*)(void *)>(qsym("scaas_ua_pqz_pool_spend_free")), s);
    return s;
}
static Out qdoor(const std::string &cmd, const json &body, void *s = nullptr) {
    static auto f = reinterpret_cast<decltype(V().call)>(qsym("scaas_ua_vectors_pqz_pool_call"));
    std::string req = body.dump();
    std::vector<char> buf(kPqzOutMax);
    size_t n = buf.size();
    if (int32_t st = f(qwallet(), s, cmd.c_str(), req.c_str(), buf.data(), &n))
        return {outcome_of(V().status_name(st)), nullptr};
    return {"accept", json::parse(std::string(buf.data(), n - 1))};
}

// --- the surface and the door ---

static void pqz_surface_is_full() {
    std::string src = read_file(repo("clients/ua-rs/src/facade/pqz_pool/cmd.rs"));
    std::string block = src.substr(src.find("pub const PQZ_POOL_COMMANDS"));
    block = block.substr(0, block.find("\n];"));
    std::vector<std::string> names, got;
    std::regex re(R"re(\bc\(\s*"([A-Za-z]+)",)re");
    for (auto it = std::sregex_iterator(block.begin(), block.end(), re); it != std::sregex_iterator(); ++it)
        names.push_back((*it)[1]);
    for (auto &c : json::parse(pqzPoolCommands()))
        got.push_back(c["name"].get<std::string>());
    EQ(got, names, "the list");
    EQ(names.size(), 58, "count");
}

static void pqz_door_refusals() {
    json body = {{"token", ptoken()}, {"depositNo", 7}};
    qok("poolLabel", body);
    for (auto k : {"seed", "ask", "nk", "rho", "note"}) {
        EQ(qfree("poolLabel", merge(body, {{k, "0x01"}})).first, "Argument", k);
        EQ(qfree("poolLabel", merge(body, {{"token", ptoken({{k, "0x01"}})}})).first, "Argument", k);
    }
    // a viewing handle has no proving, signing or link command; its control: the address both handles answer
    auto view = pqz_view("full/default", PQZ_CHAIN);
    auto spend = W("pq_kat").pqzPoolSpend(bytes(qvec("delivery.json")["payee"]));
    for (auto c : {"poolWithdraw", "poolLink", "poolDepositPublic", "poolRagequit"})
        EQ(got_([&] { return view[0].call(c, "{}"); }).first, "Argument", c);
    std::string at = json{{"token", ptoken()}, {"version", 1}, {"k", 1}}.dump();
    EQ(view[0].call("poolAddress", at), spend.call("poolAddress", at), "address");
    // a key handle a command does not take, a null signer
    auto key = W("pq_kat").pqzKey(0, 0);
    PqzPoolHandles h, null;
    h.pqzKey = &key;
    null.signers = {nullptr};
    for (auto *x : {&h, &null})
        EQ(got_([&] { return pqzPoolCall("poolLabel", body.dump(), *x); }).first, "Argument", "a handle not taken");
}

static json typed_(const json &r) {
    return qok("poolTypedData", {{"struct", r["struct"]}, {"domain", r["domain"]}, {"message", message_(r)}});
}

static void pqz_pool_purposes_refused_on_the_digest_door() {
    json s = qvec("typed-signer.json"), shown = typed_(s["poolSigned"][0]),
         meta = typed_(qvec("typed.json")["signed"][0]);
    auto k = W("pq_kat").uaKey(0x0108, 0, 0);
    for (auto &tag : {shown["purpose"], s["verifyRequests"][0]["purposeTag"]})
        EQ(code_of([&] { k.signUa(bytes(tag), bytes(shown["digest"])); }), "UAPurposeUnknown", tag);
    EQ(code_of([&] { k.signUa(bytes(meta["purpose"]), bytes(meta["digest"])); }), "", "the control");
}

// --- the typed rows ---

static void pqz_typed_rows() {
    json s = qvec("typed-signer.json");
    int n = 0, signs = 0;
    for (auto &l : {qvec("typed.json")["signed"], qvec("auth.json")["signed"], s["poolSigned"]})
        for (auto &r : l) {
            json q = {{"struct", r["struct"]}, {"domain", r["domain"]}, {"message", message_(r)}};
            EQ(qok("poolTypedData", q)["digest"], r["digest"], r["struct"]);
            for (auto &x : r.value("signs", json::array())) {
                json o = qok("poolTypedData", merge(q, {{"kind", x["kind"]}}));
                EQ(json::array({o["message"], o["purpose"]}), json::array({x["message"], r["purposeTag"]}),
                   r["struct"]);
                ++signs;
            }
            ++n;
        }
    EQ(json::array({n, signs}), json::array({8, 6}), "typed rows");
    json ty = qvec("typed.json"), th = json::object();
    for (auto &r : ty["typehashes"])
        th[r["name"].get<std::string>()] = r["typehash"];
    int built = 0, tax = 0;
    for (auto &r : ty["ctx"]) {
        json q = {{"struct", r["struct"]}, {"domain", ty["signed"][0]["domain"]}, {"message", r["value"]}};
        ++(r["struct"] == PAY_WITH_TAX ? tax : built);
        json o = qok("poolTypedData", q);
        EQ(json::array({o["structHash"], o["typehash"]}), json::array({r["ctx"], th[r["struct"].get<std::string>()]}),
           r["struct"]);
    }
    EQ(json::array({built, tax >= 10, th.size()}), json::array({62, true, 12}), "ctx rows");
    for (auto &r : s["custody"]) {
        json o = qok("poolTypedCustody", r["value"]);
        EQ(json::array({o["digest"], o["structHash"]}), json::array({r["digest"], r["hashStruct"]}), r["name"]);
    }
    int role1 = 0; // role 1's record over the deposit's digest and its payee, null for a self-deposit
    for (auto &r : s["custody"]) {
        const json &c = r["record"];
        if (!c.contains("deposit"))
            continue;
        json o = qok("poolTypedCustodyDeposit", {{"depositDigest", c["digest"]}, {"payee", c["payee"]}});
        EQ(json::array({o["structHash"], o["typed"]["message"]}),
           json::array({c["deposit"]["hashStruct"], c["deposit"]["value"]}), r["name"]);
        ++role1;
    }
    EQ(role1, 8, "role-1 custody rows");
    std::map<std::string, json> base;
    for (auto &r : s["verifyRequests"]) {
        base[r["name"].get<std::string>()] = r;
        EQ(qok("poolRequestId", pick(r, {"request"}))["requestId"], r["requestId"], r["name"]);
        EQ(qok("poolTypedVerifyRequest", pick(r, {"domain", "class", "requestId", "request"}))["digest"], r["digest"],
           r["name"]);
    }
    for (auto &r : s["verifyRefusals"]) {
        auto [st, o] =
            qfree("poolTypedVerifyRequest", merge(pick(base[r["of"].get<std::string>()], {"domain", "request"}),
                                                  pick(r, {"class", "requestId"})));
        EQ(json::array({st, o.is_null() ? json() : o["digest"]}), json::array({want_(r), r.value("digest", json())}),
           r["name"]);
    }
    for (auto &r : s["verifyIds"]) {
        json q = base[r["of"].get<std::string>()]["request"];
        q[r["field"].get<std::string>()] = r["value"];
        EQ(qok("poolRequestId", {{"request", q}})["requestId"], r["requestId"], r["field"]);
    }
    for (auto &r : s["verifyWire"])
        EQ(qok("poolRequestId", pick(r, {"request"}))["requestId"], r["requestId"], r["name"]);
    EQ(json::array({s["custody"].size(), base.size(), s["verifyRefusals"].size(), s["verifyIds"].size(),
                    s["verifyWire"].size()}),
       json::array({14, 9, 3, 11, 18}), "counts");
}

static void pqz_typed_ops_and_payment_rows() {
    json ops = vec("typed/typed_ops.json")["ops"];
    auto same = [](const json &o, const json &d, const json &r) {
        EQ(json::array({o["digest"], o["structHash"], o["typehash"]}),
           json::array({d["digest"], r["structHash"], r["typehash"]}), r["typehash"]);
    };
    json r = ops["UAPqzPoolExclude"], d = r["domains"]["gov_router"], dom = d["domain"];
    same(qok("poolTypedExclude", {{"router", dom["verifyingContract"]},
                                  {"chainId", u64(dom["chainId"])},
                                  {"chainUid", dom["salt"]},
                                  {"message", r["message"]}}),
         d, r);
    r = ops["UAPqzPoolDepositHidden"], d = r["domains"]["pqz"], dom = d["domain"];
    json at = {{"contract", dom["verifyingContract"]}, {"chainId", u64(dom["chainId"])}, {"chainUid", dom["salt"]}};
    same(qok("poolTypedData", {{"struct", "UAPqzPoolDepositHidden"}, {"domain", at}, {"message", r["message"]}}), d, r);
    json p = vec("ua/payment_request.json");
    for (auto &x : p["rows"]) {
        json o = qok("poolPaymentRequestRecord", pick(x, {"record"}));
        EQ(json::array({o["hash"], o["digest"]}), json::array({x["hashStruct"], x["digest"]}), "request record");
    }
    for (auto &x : p["kemRecords"])
        EQ(qok("poolPaymentKemRecord", pick(x, {"record"}))["digest"], x["digest"], "KEM record");
    EQ(json::array({p["rows"].size(), p["kemRecords"].size()}), json::array({4, 2}), "counts");
}

// --- the derivation rows ---

static void pqz_derivation_rows() {
    json d = qvec("derive.json"), s = qvec("seeds.json");
    std::map<int, json> psid;
    json fx = qvec("entries-fixture.json");
    for (auto &t : fx["tokens"])
        psid[t["poolConfig"]["hashMatrix"].get<int>()] = t["poolPsid"];
    for (auto &r : d["labels"]) {
        int m = r["matrix"] == "p2";
        json t = ptoken({{"chainUid", r["chainUid"]}, {"token", r["token"]}, {"hashMatrix", m}, {"poolPsid", psid[m]}});
        Bytes e;
        for (auto &w : r["label"])
            for (int i = 7; i >= 0; --i)
                e.push_back(uint8_t(u64(w) >> (8 * i)));
        EQ(qok("poolLabel", {{"token", t}, {"depositNo", r["depositNo"]}})["label"], hx(e), r["depositNo"]);
    }
    EQ(d["labels"].size(), 6, "labels");
    int n = 0;
    for (auto &u : s["ua"]) {
        for (auto &r : u["lines"]) {
            EQ(accepted("line", qdoor("line", {{"set", PQZ_SET}, {"ua", u["ua"]}, {"row", r}}))["out"], r["out"],
               r["line"]);
            ++n;
        }
        json vs = json::array(), seeds = json::array();
        for (auto &k : u["kem"]["versions"])
            vs.push_back(k["version"]), seeds.push_back(k["seed"]);
        EQ(accepted("paymentKem", qdoor("paymentKem", {{"ua", u["ua"]}, {"versions", vs}})),
           json({{"root", u["kem"]["root"]}, {"seeds", seeds}}), "payment KEM");
    }
    EQ(n, 48, "lines");
    n = 0;
    for (auto &x : s["chainNotes"]) // a note's key chain: ak, o and the payee's a_k
        for (size_t i = 0; i < x["d_k"].size(); ++i, ++n) {
            json body = {
                {"set", PQZ_SET}, {"matrix", x["matrix"]}, {"ask", x["ask"]}, {"nk", x["nk"]}, {"d", x["d_k"][i]}};
            EQ(accepted("chain", qdoor("chain", body)), json({{"ak", x["ak"]}, {"o", x["o"]}, {"a", x["a_k"][i]}}),
               x["matrix"]);
        }
    EQ(n, 4, "chain notes");
}

static void pqz_view_key_rows() {
    json v = vec("pqz-pool/viewkeys.json");
    for (auto &r : v["viewKeyMalformed"]) {
        std::vector<PqzPoolView> h;
        auto [st, a] = pqz_import(r["bytes"], r["ua"], PQZ_CHAIN, h);
        EQ(st, want_(r), r["name"]);
        EQ(h.size(), st == "accept" ? 1 : 0, "a handle beside a refusal");
    }
    auto s = W("pq_kat").pqzPoolSpend(bytes(v["ua"]));
    auto exported = [&](const json &body) { return code_of([&] { s.viewKeyExport(body.dump()); }); };
    for (auto &r : v["viewKeys"]) {
        json body = json::object();
        for (auto k : {"tier", "dedications", "version", "knownVersions"})
            if (r.contains(k) && !r[k].is_null())
                body[k] = r[k];
        json shown = accepted("shown", got_([&] { return s.call("poolViewKeyExport", body.dump()); }));
        EQ(json::array({shown.size(), shown["terms"]["check"]}), json::array({1, r["check"]}), r["name"]);
        EQ(exported(body), "UAArgument", "unconfirmed");
        EQ(hx(s.viewKeyExport(merge(body, {{"confirmed", shown["terms"]}}).dump()).copy()), r["bytes"], r["name"]);
        json other = merge(shown["terms"], {{"publishStep", "another line"}});
        EQ(exported(merge(body, {{"confirmed", other}})), "UAPolicyRefused", "other terms");
    }
    EQ(json::array({v["viewKeyMalformed"].size(), v["viewKeys"].size()}), json::array({32, 6}), "counts");
}

// --- the delivery rows ---

static void pqz_wire_rows() {
    json q = qvec("requests.json");
    for (auto &r : q["requests"]) {
        auto [st, o] = qfree("poolRequestRead", {{"request", r["fields"]}, {"origin", r["origin"]}});
        EQ(st, want_(r), r["name"]);
        if (!o.is_null())
            EQ(json::array({o["kemVersion"], o["k"]}), json::array({num(r["kemVersion"]), r["k"]}), r["name"]);
    }
    for (auto &r : q["resends"]) {
        auto [st, o] = qfree("poolResendRead", {{"resend", r["fields"]}});
        EQ(st, want_(r), r["name"]);
        if (!o.is_null())
            EQ(json::array({o["depositNo"], o["leafIndex"]}), json::array({num(r["depositNo"]), r["leafIndex"]}),
               r["name"]);
    }
    EQ(json::array({q["requests"].size(), q["resends"].size()}), json::array({57, 19}), "counts");
}

// the registry's storage words of payment KEM family 2: each outcome; a built request is the payee's own, at the record's k
// and aK (requests.json's published rows at the set the generator read, each below every set's q)
static void pqz_published_request_rows() {
    json s = vec("ua/payment_request_state_family2.json"), q = vec("pqz-pool/n2048-kmax1024/requests.json");
    std::map<std::string, json> ak;
    for (auto &r : q["requests"])
        ak[r["name"].get<std::string>()] = r["fields"].value("aK", json());
    json token = ptoken({{"chainUid", s["chainUid"]}, {"token", s["token"]}});
    for (auto &r : s["rows"]) {
        json body = {{"token", token}};
        for (auto k : {"words", "code", "payee", "seq", "agreed"})
            body[k] = r[k];
        auto [st, o] = qfree("poolPublishedRequest", body);
        EQ(st == "accept" ? "built" : st, r["outcome"], r["name"]);
        if (o.is_null())
            continue;
        json got = o["request"];
        bool top = r["name"] == "secp256k1/k-max";
        EQ(json::array({got["recipient"], got["kemVersion"], got["k"], got["aK"]}),
           json::array({r["payee"], "0x0000000000000001", top ? "0xffffffff" : "0x00000001",
                        ak[top ? "published/k-max" : "published/genuine"]}),
           r["name"]);
    }
    EQ(s["rows"].size(), 25, "published");
}

// an ASP's list on both hash instances: the root and the followed path, or the refusal
static void pqz_asp_rows() {
    json d = qvec("trees.json"), fx = qvec("entries-fixture.json");
    std::map<int, json> psid;
    for (auto &t : fx["tokens"])
        psid[t["poolConfig"]["hashMatrix"].get<int>()] = t["poolPsid"];
    auto elem = [](const json &v) {
        Bytes e;
        for (auto &w : v)
            for (int i = 7; i >= 0; --i)
                e.push_back(uint8_t(u64(w) >> (8 * i)));
        return hx(e);
    };
    for (auto &r : d["asp"]) {
        int m = r["matrix"] == "p2";
        json list = json::array(), path;
        for (auto &x : r["list"])
            list.push_back({{"position", x["position"]}, {"label", elem(x["label"])}});
        json body = {
            {"token",
             ptoken({{"chainUid", d["chainUid"]}, {"token", d["token"]}, {"hashMatrix", m}, {"poolPsid", psid[m]}})},
            {"list", list}};
        if (r.contains("path") && !r["path"].is_null()) {
            json p = r["path"], sib = json::array();
            for (auto &x : p["siblings"])
                sib.push_back(elem(x));
            path = {{"index", p["index"]}, {"leaf", elem(p["leaf"])}, {"siblings", sib}};
            body["follow"] = {{"index", p["index"]}};
        }
        auto [st, o] = qfree("poolAspTree", body);
        EQ(st, want_(r), r["name"]);
        if (!o.is_null())
            EQ(json::array({o["root"], o["path"]}), json::array({elem(r["root"]), path}), r["name"]);
    }
    EQ(d["asp"].size(), 12, "asp");
}

static void pqz_delivery_rows() {
    json d = qvec("delivery.json");
    void *payee = qvspend(d["payee"]), *payer = qvspend(d["payer"]);
    // refused by a length or by the anchor the pages give, before the KEM key is used
    std::set<std::string> before{"kemCt/short",   "kemCt/long",       "sealedNote/short",     "sealedNote/long",
                                 "anchor/word-q", "anchor/not-given", "anchor/leaf-not-given"};
    auto uses = [] { return u64(accepted("counters", qdoor("counters", json::object()))["kemUses"]); };
    for (auto &r : d["deliveries"]) {
        uint64_t n = uses();
        auto [st, o] = qdoor("open", {{"row", r}}, payee);
        EQ(st, want_(r), r["name"]);
        EQ(uses() - n, before.count(r["name"].get<std::string>()) ? 0 : 1, r["name"].dump() + " key uses");
        if (o.is_null())
            continue;
        EQ(pick(o, {"v", "k"}), pick(r["opened"], {"v", "k"}), r["name"]);
        EQ(pick(accepted("seal", qdoor("seal", {{"row", r}}, payer)), {"kemCt", "sealedNote", "creatorMemo"}),
           pick(r, {"kemCt", "sealedNote", "creatorMemo"}), r["name"]);
    }
    for (auto &r : d["memos"]) {
        auto [st, o] = qdoor("memoOpen", {{"row", r}}, payer);
        EQ(st, want_(r), r["name"]);
        if (!o.is_null())
            EQ(o["a"], r["opened"]["a"], r["name"]);
    }
    EQ(json::array({d["deliveries"].size(), d["memos"].size()}), json::array({20, 13}), "counts");
}

// --- one proving and one reading call, on a token of entries.json ---

// the fields the test door makes the bodies of `fx`'s first mds token from
static json entries_bodies(const json &fx) {
    json t;
    for (auto &x : fx["tokens"])
        if (t.is_null() && x["poolConfig"]["hashMatrix"] == 0)
            t = x;
    return {{"token", ptoken({{"chainUid", fx["chainUid"]}, {"token", t["address"]}, {"poolPsid", t["poolPsid"]}})},
            {"domain", {{"contract", t["address"]}, {"chainId", fx["chainId"]}, {"chainUid", fx["chainUid"]}}},
            {"denomination", 1000000}};
}

// each key handle accepted in its slot, refused in the others on the same body; the auditor's key is its scope's own
static void pqz_key_handles_in_their_slots() {
    json fx = qvec("entries-fixture.json"), ua = qvec("delivery.json")["payee"], q = entries_bodies(fx);
    json body = accepted("keyed", qdoor("keyed", merge(q, {{"ua", ua}}), qvspend(ua)));
    auto auditor =
        W("pq_kat").pqzScopedKey(0, 0, bytes(ua), 0x0130, bytes(fx["chainUid"]), bytes(q["domain"]["contract"]), 2);
    EQ(auditor.pk() == bytes(body["pk"]), true, "the scope's own key");
    auto msig = [&] {
        W("pq_kat").pqzScopedKey(0, 0, bytes(ua), 0x0120, bytes(fx["chainUid"]), bytes(q["domain"]["contract"]), 2);
    };
    EQ(code_of(msig), "UAArgument", "an msig's key is held, never derived (MOK-0014)");
    auto signer = W("pq_kat").uaKey(0x0131, 0, 0);
    auto pqz = W("pq_kat").pqzKey(0, 0);
    PqzPoolHandles hs[5]; // signers, auditor, PQZ, UA, none
    hs[0].signers = {&signer};
    hs[1].auditorKey = &auditor;
    hs[2].pqzKey = &pqz;
    hs[3].uaKey = &signer;
    for (int own : {0, 1})
        for (int i = 0; i < 5; ++i) {
            auto [st, o] = got_([&] {
                return own ? pqzPoolCall("poolLinkRead", body["linkRead"].dump(), hs[i])
                           : pqzPoolCall("poolSignAspRoot", body["signAspRoot"].dump(), hs[i]);
            });
            EQ(json::array({own, i, st}), json::array({own, i, i == own ? "accept" : "Argument"}), "slot");
            if (own == 1 && i == 1)
                EQ(num(o["depositNo"]), "7", "the deposit number");
        }
}

static void pqz_proves_and_reads() {
    json fx = qvec("entries-fixture.json"), ua = qvec("delivery.json")["payee"];
    json body = accepted("bodies", qdoor("bodies", entries_bodies(fx), qvspend(ua)));
    std::string withdraw = body["withdraw"].dump(), recover = body["recover"].dump();
    auto s = W("pq_kat").pqzPoolSpend(bytes(ua));
    auto view = pqz_view("full/default", fx["chainUid"].get<std::string>()),
         other = pqz_view("full/default", PQZ_CHAIN);
    json o = accepted("withdraw", got_([&] { return s.call("poolWithdraw", withdraw); }));
    EQ(num(o["op"]["amount"]), "400", "amount");
    EQ(o["proof"].get<std::string>().size() > 1000, true, "a proof");
    EQ(got_([&] { return view[0].call("poolWithdraw", withdraw); }).first, "Argument",
       "a viewing handle proves nothing");
    for (auto &r : {got_([&] { return s.call("poolRecover", recover); }),
                    got_([&] { return view[0].call("poolRecover", recover); })}) {
        json l = accepted("recover", r)["lines"][0];
        EQ(json::array({l["end"], l["notes"][0]["v"]}), json::array({"live", "1000000"}), "the note");
    }
    EQ(got_([&] { return other[0].call("poolRecover", recover); }).first, "Argument", "another chain's handle");
}
