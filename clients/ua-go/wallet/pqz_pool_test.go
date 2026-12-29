// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0

// pqz-pool L3 Task 23 (PQP-0115, PQP-0119, RFP-0004): the PQZ pool's rows through this binding. Every row of a list is read,
// its count asserted and its outcome compared by code; a refusal gives nothing. Rows that need a secret or fixed randomness
// go through ua-c's test-only library (internal/testdoor); a missing one is a failure, never a skip. UNAUDITED.
package wallet

import (
	"encoding/binary"
	"math/big"
	"os"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"unsafe"
)

const pqzSet = "n2304-kmax4096"

var pqzChain = "0x" + strings.Repeat("07", 32)

// jsonFile is a vector file with its numbers as their digits.
func jsonFile(path string) obj {
	return o(dec(must(os.ReadFile("../../../smartcontracts/vectors/" + path))))
}
func pqzVec(name string) obj { return jsonFile("pqz-pool/" + pqzSet + "/" + name) }

// errCode is a call's outcome: accept, or its code without the UA prefix.
func errCode(err error) string { return outcomeOf(code(err)) }

func want(r obj) string {
	if e, ok := r["error"]; ok {
		return e.(string)
	}
	return "accept"
}

type pqzFix struct {
	*fix
	wal *Wallet
	vw  unsafe.Pointer
}

func newPqz(t *testing.T) *pqzFix {
	f := newFix(t)
	return &pqzFix{fix: f, wal: f.w("pq_kat")}
}

func (f *pqzFix) free(cmd string, body any) (string, obj) {
	return answer(PqzPoolCall(cmd, js(body), nil))
}

func answer(s string, err error) (string, obj) {
	if err != nil {
		return errCode(err), nil
	}
	return "accept", o(dec([]byte(s)))
}

func (f *pqzFix) ok(ctx any, st string, a obj) obj {
	f.t.Helper()
	if st != "accept" {
		f.t.Fatalf("%v: %s", ctx, st)
	}
	return a
}

func (f *pqzFix) freeOk(cmd string, body any) obj {
	f.t.Helper()
	st, a := f.free(cmd, body)
	return f.ok(cmd, st, a)
}

func (f *pqzFix) spend(ua any) *PqzPoolSpend {
	s := must(f.wal.PqzPoolSpend(b32(ua)))
	f.t.Cleanup(s.Close)
	return s
}

// view imports a row of viewkeys.json on a chain.
func (f *pqzFix) view(name, chain string) *PqzPoolView {
	v := jsonFile("pqz-pool/viewkeys.json")
	for _, r := range rows(v["viewKeys"]) {
		if r["name"] == name {
			h, a, err := f.wal.PqzPoolViewImport(b(r["bytes"]), js(obj{"ua": v["ua"], "chainUid": chain, "records": v["kemRecords"], "readsAgreed": true}))
			must0(err)
			f.t.Cleanup(h.Close)
			eq(f.t, name, o(dec([]byte(a)))["check"], r["check"])
			return h
		}
	}
	panic(name)
}

func pqzToken(x obj) obj {
	psid := rows(pqzVec("entries-fixture.json")["tokens"])[0]["poolPsid"]
	return merge(obj{"chainUid": pqzChain, "token": "0x" + strings.Repeat("11", 20), "set": pqzSet, "hashMatrix": 0, "poolPsid": psid}, x)
}

// door is a test-door command on the test-only library; vspend its spend handle of a UA.
func (f *pqzFix) door(cmd string, body any, s unsafe.Pointer) (string, obj) {
	f.t.Helper()
	l := V(f.t)
	if f.vw == nil {
		if st, _ := l.PqzCall(nil, nil, "unlock", "{}"); st != "" {
			f.t.Fatal(st)
		}
		m := f.mn["pq_kat"]
		w, st := l.Wallet(m["words"].(string), m["passphrase"].(string))
		if st != "" {
			f.t.Fatal(st)
		}
		f.vw = w
		f.t.Cleanup(func() { l.FreeWallet(w) })
	}
	st, out := l.PqzCall(f.vw, s, cmd, js(body))
	if st != "" {
		return outcomeOf(st), nil
	}
	return "accept", o(dec([]byte(out)))
}

func (f *pqzFix) vspend(ua any) unsafe.Pointer {
	f.door("counters", obj{}, nil)
	s, st := V(f.t).PqzSpend(f.vw, b32(ua))
	if st != "" {
		f.t.Fatal(st)
	}
	f.t.Cleanup(func() { V(f.t).FreePqzSpend(s) })
	return s
}

func count(t *testing.T, ctx string, v any, n int) {
	t.Helper()
	eq(t, ctx+": count", len(v.([]any)), n)
}

func list(v any) []obj {
	if v == nil {
		return nil
	}
	return rows(v)
}

// --- the surface and the door ---

func TestPqzPoolSurfaceIsFull(t *testing.T) {
	src := string(must(os.ReadFile("../../ua-rs/src/facade/pqz_pool/cmd.rs")))
	block := src[strings.Index(src, "pub const PQZ_POOL_COMMANDS"):]
	block = block[:strings.Index(block, "\n];")]
	names, got := []string{}, []any{}
	for _, m := range regexp.MustCompile(`\bc\(\s*"([A-Za-z]+)",`).FindAllStringSubmatch(block, -1) {
		names = append(names, m[1])
	}
	for _, c := range dec([]byte(must(PqzPoolCommands()))).([]any) {
		got = append(got, o(c)["name"])
	}
	eq(t, "the list", got, names)
	eq(t, "count", len(names), 58)
}

func TestPqzPoolDoorRefusals(t *testing.T) {
	f := newPqz(t)
	body := obj{"token": pqzToken(nil), "depositNo": 7}
	f.freeOk("poolLabel", body)
	for _, k := range []string{"seed", "ask", "nk", "rho", "note"} {
		st, _ := f.free("poolLabel", merge(body, obj{k: "0x01"}))
		eq(t, k, st, "Argument")
		st, _ = f.free("poolLabel", merge(body, obj{"token": pqzToken(obj{k: "0x01"})}))
		eq(t, k+" nested", st, "Argument")
	}
	// a viewing handle has no proving, signing or link command; its control: the address both handles answer
	view, spend := f.view("full/default", pqzChain), f.spend(pqzVec("delivery.json")["payee"])
	for _, c := range []string{"poolWithdraw", "poolLink", "poolDepositPublic", "poolRagequit"} {
		_, err := view.Call(c, "{}", nil)
		eq(t, c, errCode(err), "Argument")
	}
	at := js(obj{"token": pqzToken(nil), "version": 1, "k": 1})
	eq(t, "address", must(view.Call("poolAddress", at, nil)), must(spend.Call("poolAddress", at, nil)))
	// a nil signer, a key handle a command does not take, an OFFCHAIN scope's key for the pool's
	_, err := PqzPoolCall("poolLabel", js(body), &PqzPoolHandles{Signers: []*Key{nil}})
	eq(t, "nil signer", errCode(err), "Argument")
	k := must(f.wal.PqzKey(0, 0))
	t.Cleanup(k.Close)
	_, err = PqzPoolCall("poolLabel", js(body), &PqzPoolHandles{PqzKey: k})
	eq(t, "a key not taken", errCode(err), "Argument")
}

func TestPqzPoolPurposesRefusedOnTheDigestDoor(t *testing.T) {
	f := newPqz(t)
	s := pqzVec("typed-signer.json")
	r := rows(s["poolSigned"])[0]
	shown := f.freeOk("poolTypedData", obj{"struct": r["struct"], "domain": r["domain"], "message": r["value"]})
	k := f.key(f.wal, 0x0108, 0, 0)
	for _, tag := range []any{shown["purpose"], rows(s["verifyRequests"])[0]["purposeTag"]} {
		_, err := k.SignUA(b32(tag), b32(shown["digest"]))
		eq(t, tag, errCode(err), "PurposeUnknown")
	}
	e := rows(pqzVec("typed.json")["signed"])[0]
	q := obj{"struct": e["struct"], "domain": e["domain"], "message": message(e)}
	meta := f.freeOk("poolTypedData", q)
	_, err := k.SignUA(b32(meta["purpose"]), b32(meta["digest"]))
	eq(t, "the control", errCode(err), "accept")
}

func message(r obj) any {
	if m, ok := r["message"]; ok {
		return m
	}
	return r["value"]
}

// --- the typed rows ---

func TestPqzPoolTypedRows(t *testing.T) {
	f := newPqz(t)
	s := pqzVec("typed-signer.json")
	n, signs := 0, 0
	for _, l := range []any{pqzVec("typed.json")["signed"], pqzVec("auth.json")["signed"], s["poolSigned"]} {
		for _, r := range rows(l) {
			q := obj{"struct": r["struct"], "domain": r["domain"], "message": message(r)}
			eq(t, r["struct"], f.freeOk("poolTypedData", q)["digest"], r["digest"])
			for _, x := range list(r["signs"]) {
				a := f.freeOk("poolTypedData", merge(q, obj{"kind": x["kind"]}))
				eq(t, r["struct"], []any{a["message"], a["purpose"]}, []any{x["message"], r["purposeTag"]})
				signs++
			}
			n++
		}
	}
	eq(t, "typed rows", []int{n, signs}, []int{8, 6})
	ty, th := pqzVec("typed.json"), obj{}
	for _, r := range rows(ty["typehashes"]) {
		th[r["name"].(string)] = r["typehash"]
	}
	built, tax := 0, 0
	for _, r := range rows(ty["ctx"]) {
		q := obj{"struct": r["struct"], "domain": rows(ty["signed"])[0]["domain"], "message": r["value"]}
		// the taxed step B (PPX-0041): counted apart, a set has rows of it for the forms it admits
		if r["struct"] == "PqzPoolPayWithTax" {
			tax++
		} else {
			built++
		}
		a := f.freeOk("poolTypedData", q)
		eq(t, r["struct"], []any{a["structHash"], a["typehash"]}, []any{r["ctx"], th[r["struct"].(string)]})
	}
	eq(t, "ctx rows", []any{built, tax >= 10, len(th)}, []any{62, true, 12})
	for _, r := range rows(s["custody"]) {
		a := f.freeOk("poolTypedCustody", r["value"])
		eq(t, r["name"], []any{a["digest"], a["structHash"]}, []any{r["digest"], r["hashStruct"]})
	}
	role1 := 0 // role 1's record over the deposit's digest and its payee, null for a self-deposit
	for _, r := range rows(s["custody"]) {
		c := o(r["record"])
		if c["deposit"] == nil {
			continue
		}
		a := f.freeOk("poolTypedCustodyDeposit", obj{"depositDigest": c["digest"], "payee": c["payee"]})
		d := o(c["deposit"])
		eq(t, r["name"], []any{a["structHash"], o(a["typed"])["message"]}, []any{d["hashStruct"], d["value"]})
		role1++
	}
	eq(t, "role-1 custody rows", role1, 8)
	base := map[any]obj{}
	for _, r := range rows(s["verifyRequests"]) {
		base[r["name"]] = r
		eq(t, r["name"], f.freeOk("poolRequestId", pick(r, "request"))["requestId"], r["requestId"])
		eq(t, r["name"], f.freeOk("poolTypedVerifyRequest", pick(r, "domain", "class", "requestId", "request"))["digest"], r["digest"])
	}
	for _, r := range rows(s["verifyRefusals"]) {
		st, a := f.free("poolTypedVerifyRequest", merge(pick(base[r["of"]], "domain", "request"), pick(r, "class", "requestId")))
		eq(t, r["name"], []any{st, a["digest"]}, []any{want(r), r["digest"]})
	}
	count(t, "custody", s["custody"], 14)
	count(t, "verifyRequests", s["verifyRequests"], 9)
	count(t, "verifyRefusals", s["verifyRefusals"], 3)
	for _, r := range rows(s["verifyIds"]) {
		q := merge(o(base[r["of"]]["request"]), obj{r["field"].(string): r["value"]})
		eq(t, r["field"], f.freeOk("poolRequestId", obj{"request": q})["requestId"], r["requestId"])
	}
	count(t, "verifyIds", s["verifyIds"], 11)
	for _, r := range rows(s["verifyWire"]) {
		eq(t, r["name"], f.freeOk("poolRequestId", pick(r, "request"))["requestId"], r["requestId"])
	}
	count(t, "verifyWire", s["verifyWire"], 18)
}

func TestPqzPoolTypedOpsAndPaymentRows(t *testing.T) {
	f := newPqz(t)
	ops := o(jsonFile("typed/typed_ops.json")["ops"])
	r := o(ops["UAPqzPoolExclude"])
	d := o(o(r["domains"])["gov_router"])
	dom := o(d["domain"])
	a := f.freeOk("poolTypedExclude", obj{"router": dom["verifyingContract"], "chainId": u64(dom["chainId"]), "chainUid": dom["salt"], "message": r["message"]})
	eq(t, "exclude", []any{a["digest"], a["structHash"], a["typehash"]}, []any{d["digest"], r["structHash"], r["typehash"]})
	r = o(ops["UAPqzPoolDepositHidden"])
	d = o(o(r["domains"])["pqz"])
	dom = o(d["domain"])
	a = f.freeOk("poolTypedData", obj{"struct": "UAPqzPoolDepositHidden", "message": r["message"],
		"domain": obj{"contract": dom["verifyingContract"], "chainId": u64(dom["chainId"]), "chainUid": dom["salt"]}})
	eq(t, "envelope", []any{a["digest"], a["structHash"], a["typehash"]}, []any{d["digest"], r["structHash"], r["typehash"]})
	p := jsonFile("ua/payment_request.json")
	for _, x := range rows(p["rows"]) {
		a := f.freeOk("poolPaymentRequestRecord", pick(x, "record"))
		eq(t, "request record", []any{a["hash"], a["digest"]}, []any{x["hashStruct"], x["digest"]})
	}
	for _, x := range rows(p["kemRecords"]) {
		eq(t, "KEM record", f.freeOk("poolPaymentKemRecord", pick(x, "record"))["digest"], x["digest"])
	}
	count(t, "payment requests", p["rows"], 4)
	count(t, "KEM records", p["kemRecords"], 2)
}

// --- the derivation rows ---

func TestPqzPoolDerivationRows(t *testing.T) {
	f := newPqz(t)
	d, s := pqzVec("derive.json"), pqzVec("seeds.json")
	psid := map[string]any{}
	for _, x := range rows(pqzVec("entries-fixture.json")["tokens"]) {
		psid[num(o(x["poolConfig"])["hashMatrix"])] = x["poolPsid"]
	}
	for _, r := range rows(d["labels"]) {
		m := map[any]int{"mds": 0, "p2": 1}[r["matrix"]]
		tok := obj{"chainUid": r["chainUid"], "token": r["token"], "set": pqzSet, "hashMatrix": m, "poolPsid": psid[num(m)]}
		e := []byte{}
		for _, w := range r["label"].([]any) {
			x, _ := new(big.Int).SetString(w.(string), 10)
			e = binary.BigEndian.AppendUint64(e, x.Uint64())
		}
		eq(t, r["depositNo"], f.freeOk("poolLabel", obj{"token": tok, "depositNo": r["depositNo"]})["label"], hx(e))
	}
	count(t, "labels", d["labels"], 6)
	n := 0
	for _, u := range rows(s["ua"]) {
		for _, r := range rows(u["lines"]) {
			st, a := f.door("line", obj{"set": pqzSet, "ua": u["ua"], "row": r}, nil)
			eq(t, r["line"], f.ok(r["line"], st, a)["out"], r["out"])
			n++
		}
		vs, seeds := []any{}, []any{}
		for _, k := range rows(o(u["kem"])["versions"]) {
			vs, seeds = append(vs, k["version"]), append(seeds, k["seed"])
		}
		st, a := f.door("paymentKem", obj{"ua": u["ua"], "versions": vs}, nil)
		eq(t, "payment KEM", f.ok("paymentKem", st, a), obj{"root": o(u["kem"])["root"], "seeds": seeds})
	}
	eq(t, "lines", n, 48)
	n = 0
	for _, x := range rows(s["chainNotes"]) { // a note's key chain: ak, o and the payee's a_k
		for i, dk := range x["d_k"].([]any) {
			st, a := f.door("chain", obj{"set": pqzSet, "matrix": x["matrix"], "ask": x["ask"], "nk": x["nk"], "d": dk}, nil)
			eq(t, x["matrix"], f.ok("chain", st, a), obj{"ak": x["ak"], "o": x["o"], "a": x["a_k"].([]any)[i]})
			n++
		}
	}
	eq(t, "chain notes", n, 4)
}

func TestPqzPoolViewKeyRows(t *testing.T) {
	f := newPqz(t)
	v := jsonFile("pqz-pool/viewkeys.json")
	for _, r := range rows(v["viewKeyMalformed"]) {
		h, _, err := f.wal.PqzPoolViewImport(b(r["bytes"]), js(obj{"ua": r["ua"], "chainUid": pqzChain, "records": v["kemRecords"], "readsAgreed": true}))
		eq(t, r["name"], errCode(err), want(r))
		if (h != nil) != (err == nil) {
			t.Errorf("%v: a handle beside a refusal", r["name"])
		}
		if h != nil {
			h.Close()
		}
	}
	s := f.spend(v["ua"])
	for _, r := range rows(v["viewKeys"]) {
		body := obj{}
		for _, k := range []string{"tier", "dedications", "version", "knownVersions"} {
			if r[k] != nil {
				body[k] = r[k]
			}
		}
		st, shown := answer(s.Call("poolViewKeyExport", js(body), nil))
		terms := o(f.ok(r["name"], st, shown)["terms"])
		eq(t, r["name"], []any{len(shown), terms["check"]}, []any{1, r["check"]})
		k, err := s.ViewKeyExport(js(body))
		eq(t, "unconfirmed", []any{errCode(err), k}, []any{"Argument", nil})
		k = must(s.ViewKeyExport(js(merge(body, obj{"confirmed": terms}))))
		eq(t, r["name"], hx(k), r["bytes"])
		k, err = s.ViewKeyExport(js(merge(body, obj{"confirmed": merge(terms, obj{"publishStep": "another line"})})))
		eq(t, "other terms", []any{errCode(err), k}, []any{"PolicyRefused", nil})
	}
	count(t, "viewKeyMalformed", v["viewKeyMalformed"], 32)
	count(t, "viewKeys", v["viewKeys"], 6)
}

// --- the delivery rows ---

func TestPqzPoolWireRows(t *testing.T) {
	f := newPqz(t)
	q := pqzVec("requests.json")
	for _, r := range rows(q["requests"]) {
		st, a := f.free("poolRequestRead", obj{"request": r["fields"], "origin": r["origin"]})
		eq(t, r["name"], st, want(r))
		if a != nil {
			eq(t, r["name"], []any{a["kemVersion"], a["k"]}, []any{num(r["kemVersion"]), r["k"]})
		}
	}
	for _, r := range rows(q["resends"]) {
		st, a := f.free("poolResendRead", obj{"resend": r["fields"]})
		eq(t, r["name"], st, want(r))
		if a != nil {
			eq(t, r["name"], []any{a["depositNo"], a["leafIndex"]}, []any{num(r["depositNo"]), r["leafIndex"]})
		}
	}
	count(t, "requests", q["requests"], 57)
	count(t, "resends", q["resends"], 19)
}

// The registry's storage words of payment KEM family 2: each outcome; a built request is the payee's own, at the record's k
// and aK (requests.json's published rows at the set the generator read, each below every set's q).
func TestPqzPoolPublishedRequestRows(t *testing.T) {
	f := newPqz(t)
	s, ak := jsonFile("ua/payment_request_state_family2.json"), map[any]any{}
	for _, r := range rows(jsonFile("pqz-pool/n2048-kmax1024/requests.json")["requests"]) {
		ak[r["name"]] = o(r["fields"])["aK"]
	}
	token := pqzToken(obj{"chainUid": s["chainUid"], "token": s["token"]})
	for _, r := range rows(s["rows"]) {
		body := obj{"token": token}
		for _, k := range []string{"words", "code", "payee", "seq", "agreed"} {
			body[k] = r[k]
		}
		st, a := f.free("poolPublishedRequest", body)
		if st == "accept" {
			st = "built"
		}
		eq(t, r["name"], st, r["outcome"])
		if a != nil {
			q, k, row := o(a["request"]), "0x00000001", "published/genuine"
			if r["name"] == "secp256k1/k-max" {
				k, row = "0xffffffff", "published/k-max"
			}
			eq(t, r["name"], []any{q["recipient"], q["kemVersion"], q["k"], q["aK"]},
				[]any{r["payee"], "0x0000000000000001", k, ak[row]})
		}
	}
	count(t, "published", s["rows"], 25)
}

// An ASP's list on both hash instances: the root and the followed path, or the refusal.
func TestPqzPoolAspRows(t *testing.T) {
	f := newPqz(t)
	d, psid := pqzVec("trees.json"), map[string]any{}
	for _, x := range rows(pqzVec("entries-fixture.json")["tokens"]) {
		psid[num(o(x["poolConfig"])["hashMatrix"])] = x["poolPsid"]
	}
	elem := func(v any) string {
		e := []byte{}
		for _, w := range v.([]any) {
			x, _ := new(big.Int).SetString(w.(string), 10)
			e = binary.BigEndian.AppendUint64(e, x.Uint64())
		}
		return hx(e)
	}
	for _, r := range rows(d["asp"]) {
		m := map[any]int{"mds": 0, "p2": 1}[r["matrix"]]
		l := []any{}
		for _, x := range rows(r["list"]) {
			l = append(l, obj{"position": x["position"], "label": elem(x["label"])})
		}
		body := obj{"token": pqzToken(obj{"chainUid": d["chainUid"], "token": d["token"], "hashMatrix": m, "poolPsid": psid[num(m)]}), "list": l}
		var path any
		if r["path"] != nil {
			p, sib := o(r["path"]), []any{}
			for _, x := range p["siblings"].([]any) {
				sib = append(sib, elem(x))
			}
			path = obj{"index": p["index"], "leaf": elem(p["leaf"]), "siblings": sib}
			body["follow"] = obj{"index": p["index"]}
		}
		st, a := f.free("poolAspTree", body)
		eq(t, r["name"], st, want(r))
		if a != nil {
			eq(t, r["name"], []any{a["root"], a["path"]}, []any{elem(r["root"]), path})
		}
	}
	count(t, "asp", d["asp"], 12)
}

func TestPqzPoolDeliveryRows(t *testing.T) {
	// the key-use counters are per OS thread, and a goroutine moves between threads
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	f := newPqz(t)
	d := pqzVec("delivery.json")
	payee, payer := f.vspend(d["payee"]), f.vspend(d["payer"])
	// refused by a length or by the anchor the pages give, before the KEM key is used
	before := map[any]bool{"kemCt/short": true, "kemCt/long": true, "sealedNote/short": true, "sealedNote/long": true,
		"anchor/word-q": true, "anchor/not-given": true, "anchor/leaf-not-given": true}
	uses := func() uint64 {
		_, a := f.door("counters", obj{}, nil)
		return u64(num(a["kemUses"]))
	}
	for _, r := range rows(d["deliveries"]) {
		n := uses()
		st, a := f.door("open", obj{"row": r}, payee)
		eq(t, r["name"], st, want(r))
		used := uint64(1)
		if before[r["name"]] {
			used = 0
		}
		eq(t, []any{r["name"], "key uses"}, uses()-n, used)
		if a != nil {
			eq(t, r["name"], pick(a, "v", "k"), pick(o(r["opened"]), "v", "k"))
			st, a := f.door("seal", obj{"row": r}, payer)
			eq(t, r["name"], pick(f.ok("seal", st, a), "kemCt", "sealedNote", "creatorMemo"), pick(r, "kemCt", "sealedNote", "creatorMemo"))
		}
	}
	for _, r := range rows(d["memos"]) {
		st, a := f.door("memoOpen", obj{"row": r}, payer)
		eq(t, r["name"], st, want(r))
		if a != nil {
			eq(t, r["name"], a["a"], o(r["opened"])["a"])
		}
	}
	count(t, "deliveries", d["deliveries"], 20)
	count(t, "memos", d["memos"], 13)
}

// --- one proving and one reading call, on a token of entries.json ---

// entriesBodies is entries-fixture.json, its first mds token, and the fields the test door makes that token's bodies from.
func entriesBodies() (fx, tok, q obj) {
	fx = pqzVec("entries-fixture.json")
	for _, x := range rows(fx["tokens"]) {
		if num(o(x["poolConfig"])["hashMatrix"]) == "0" {
			tok = x
			break
		}
	}
	return fx, tok, obj{"token": pqzToken(obj{"chainUid": fx["chainUid"], "token": tok["address"], "poolPsid": tok["poolPsid"]}),
		"domain": obj{"contract": tok["address"], "chainId": fx["chainId"], "chainUid": fx["chainUid"]}, "denomination": 1000000}
}

// Each key handle accepted in its slot, refused in the others on the same body; the auditor's key is its scope's own.
func TestPqzPoolKeyHandlesInTheirSlots(t *testing.T) {
	f := newPqz(t)
	fx, tok, q := entriesBodies()
	ua := pqzVec("delivery.json")["payee"]
	st, body := f.door("keyed", merge(q, obj{"ua": ua}), f.vspend(ua))
	f.ok("keyed", st, body)
	token := [20]byte(b(tok["address"]))
	aud := must(f.wal.PqzScopedKey(0, 0, b32(ua), 0x0130, b32(fx["chainUid"]), &token, 2))
	t.Cleanup(aud.Close)
	eq(t, "the scope's own key", hx(must(aud.PublicKey())), body["pk"])
	_, err := f.wal.PqzScopedKey(0, 0, b32(ua), 0x0120, b32(fx["chainUid"]), &token, 2)
	eq(t, "an msig's key is held, never derived (MOK-0014)", errCode(err), "Argument")
	pqz := must(f.wal.PqzKey(0, 0))
	t.Cleanup(pqz.Close)
	signer := f.key(f.wal, 0x0131, 0, 0)
	hs := []*PqzPoolHandles{{Signers: []*Key{signer}}, {AuditorKey: aud}, {PqzKey: pqz}, {UAKey: signer}, nil}
	for i, cmd := range []string{"poolSignAspRoot", "poolLinkRead"} {
		for j, h := range hs {
			st, a := answer(PqzPoolCall(cmd, js(body[[]string{"signAspRoot", "linkRead"}[i]]), h))
			if i != j {
				eq(t, []any{cmd, "slot", j}, st, "Argument")
				continue
			}
			f.ok(cmd, st, a)
			if h.AuditorKey != nil {
				eq(t, "the deposit number", num(a["depositNo"]), "7")
			}
		}
	}
}

func TestPqzPoolProvesAndReads(t *testing.T) {
	f := newPqz(t)
	fx, _, q := entriesBodies()
	ua := pqzVec("delivery.json")["payee"]
	st, body := f.door("bodies", q, f.vspend(ua))
	f.ok("bodies", st, body)
	s, view := f.spend(ua), f.view("full/default", fx["chainUid"].(string))
	st, a := answer(s.Call("poolWithdraw", js(body["withdraw"]), nil))
	a = f.ok("withdraw", st, a)
	eq(t, "amount", num(o(a["op"])["amount"]), "400")
	if len(a["proof"].(string)) < 1000 {
		t.Error("no proof")
	}
	st, _ = answer(view.Call("poolWithdraw", js(body["withdraw"]), nil))
	eq(t, "a viewing handle proves nothing", st, "Argument")
	for _, call := range []func(string, string, *PqzPoolHandles) (string, error){s.Call, view.Call} {
		st, a := answer(call("poolRecover", js(body["recover"]), nil))
		l := rows(f.ok("recover", st, a)["lines"])[0]
		eq(t, "the note", []any{l["end"], rows(l["notes"])[0]["v"]}, []any{"live", "1000000"})
	}
	st, _ = answer(f.view("full/default", pqzChain).Call("poolRecover", js(body["recover"]), nil))
	eq(t, "another chain's handle", st, "Argument")
}
