// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0

// zether-pool L3 Task 25 (ZAP-0076, ZAP-0079): the pool's command doors through this binding. The rows whose expected value
// is a public output go through the product library; the rows that need fixed randomness, the test string or a secret's
// value go through ua-c's test-only library (controller call 25d: clients/ua-c/target/vectors/debug, or
// SCAAS_UA_C_VECTORS_LIB), opened by internal/testdoor beside the binding, never by it (CheckBuild refuses its feature bits).
// A missing test-only library is a failure, never a skip. Each list's count is asserted; each refusal's exact code is read.
// The proving keys load once a process: TestPoolKeysThroughTheABI's refusals run before the first load (Go runs a file's
// tests in source order, and this file's load comes after them). UNAUDITED.
package wallet

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"unsafe"

	ua "github.com/dinhduongha/scaas/clients/ua-go"
	"github.com/dinhduongha/scaas/clients/ua-go/wallet/internal/testdoor"
)

var rPool, _ = new(big.Int).SetString("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001", 16)

func poolVec(t *testing.T, name string) obj {
	return vec(t, "smartcontracts/vectors/zether-pool/"+name)
}

// dec decodes JSON with its numbers as their digits (json.Number): an answer's u64 past 2^53 stays exact.
func dec(raw []byte) any {
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.UseNumber()
	var o any
	must0(d.Decode(&o))
	return o
}

// norm is v as JSON decodes it (numbers by their digits, structs maps), so two values compare by their JSON.
func norm(v any) any {
	raw, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return dec(raw)
}

func eq(t *testing.T, ctx any, got, want any) {
	t.Helper()
	if g, w := norm(got), norm(want); !reflect.DeepEqual(g, w) {
		t.Errorf("%v: got %v, want %v", ctx, js(g), js(w))
	}
}

// pj is (the status name, "" for ok; the decoded answer or nil).
func pj(s string, err error) (string, any) {
	if err != nil {
		return code(err), nil
	}
	return "", dec([]byte(s))
}

// num is a JSON number or a decimal string as its digits (no exponent), the rows' two forms of one value.
func num(v any) string {
	if f, ok := v.(float64); ok {
		return strconv.FormatFloat(f, 'f', -1, 64)
	}
	return fmt.Sprint(v)
}

// bit is a flag as 0 or 1 (a JSON bool or number).
func bit(v any) int {
	if v == true || num(v) == "1" {
		return 1
	}
	return 0
}

func outcomeOf(st string) string {
	if st == "" {
		return "accept"
	}
	return strings.TrimPrefix(st, "UA")
}

func kk(b []byte) []byte { h := ua.Keccak256(b); return h[:] }

func purposeHex(name string) string { p := must(ua.PurposeTag(name)); return hx(p[:]) }

func o(v any) obj { return v.(obj) }

func b20(v any) (x [20]byte) { copy(x[:], b(v)); return }

func word(x *big.Int) string { return hx(x.FillBytes(make([]byte, 32))) }

// --- ua-c's test-only library ---

var (
	vOnce sync.Once
	vLib  *testdoor.Lib
	vErr  error
)

func V(t *testing.T) *testdoor.Lib {
	t.Helper()
	vOnce.Do(func() {
		p := os.Getenv("SCAAS_UA_C_VECTORS_LIB")
		if p == "" {
			p = "../../ua-c/target/vectors/debug/libscaas_ua_c.so"
		}
		if vLib, vErr = testdoor.Open(p); vErr == nil {
			if vLib.Features()&FeatureVectors == 0 {
				vErr = fmt.Errorf("the test-only library is not a vectors build")
			} else if st, _ := vLib.Call(nil, nil, "unlock", "{}"); st != "" {
				vErr = fmt.Errorf("unlock: %s", st)
			}
		}
	})
	if vErr != nil {
		t.Fatal(vErr)
	}
	return vLib
}

func vcall(t *testing.T, cmd string, body any, w, s unsafe.Pointer) (string, any) {
	t.Helper()
	st, out := V(t).Call(w, s, cmd, js(body))
	if st != "" {
		return st, nil
	}
	return "", dec([]byte(out))
}

func vok(t *testing.T, cmd string, body any, w, s unsafe.Pointer) obj {
	t.Helper()
	st, r := vcall(t, cmd, body, w, s)
	if st != "" {
		t.Fatalf("%s: %s", cmd, st)
	}
	if r == nil {
		return obj{}
	}
	return r.(obj)
}

type poolFix struct {
	*fix
	d obj
}

func newPool(t *testing.T) *poolFix { return &poolFix{newFix(t), poolVec(t, "derivations.json")} }

func (f *poolFix) pspend(r obj, w *Wallet) *PoolSpend {
	if w == nil {
		w = f.w(r["id"].(string))
	}
	s := must(w.PoolSpend(b32(r["ua"]), b32(r["chainUid"]), b20(r["token"])))
	f.t.Cleanup(s.Close)
	return s
}

func (f *poolFix) vwallet(mid string) unsafe.Pointer {
	m := f.mn[mid]
	w, st := V(f.t).Wallet(m["words"].(string), m["passphrase"].(string))
	if st != "" {
		f.t.Fatal(st)
	}
	f.t.Cleanup(func() { V(f.t).FreeWallet(w) })
	return w
}

func (f *poolFix) vspend(r obj, w unsafe.Pointer) unsafe.Pointer {
	if w == nil {
		w = f.vwallet(r["id"].(string))
	}
	s, st := V(f.t).Spend(w, b32(r["ua"]), b32(r["chainUid"]), b20(r["token"]))
	if st != "" {
		f.t.Fatal(st)
	}
	f.t.Cleanup(func() { V(f.t).FreeSpend(s) })
	return s
}

func spendCmd(s *PoolSpend, cmd string, body any, h *PoolHandles) (string, any) {
	return pj(s.Call(cmd, js(body), h))
}

func freeCall(cmd string, body any) (string, any) { return pj(PoolCall(cmd, js(body), nil)) }

func (f *poolFix) seedOf(id any) string {
	for _, r := range rows(f.d["seeds"]) {
		if r["ua"] == id {
			return r["id"].(string)
		}
	}
	panic(id)
}

func pick(r obj, keys ...string) obj {
	x := obj{}
	for _, k := range keys {
		x[k] = r[k]
	}
	return x
}

func merge(a obj, b obj) obj {
	x := obj{}
	for k, v := range a {
		x[k] = v
	}
	for k, v := range b {
		x[k] = v
	}
	return x
}

// --- the surface and the door ---

func TestPoolStatusCodes44To64(t *testing.T) {
	names := []string{"UAPoolTranscript", "UAPoolCircuit", "UAPoolKeyMismatch", "UAPoolProof", "UAKemHashMismatch",
		"UAAnonRequestForeign", "UALeafMismatch", "UAAnonRequestUnverified",
		"UAPqzSeedReused", "UAPqzSealerUnusable", "UAPqzOpeningUnsupported", "UAPqzScopedKeyUnsupported", "UAPqzSinkCreditNeeded",
		"UAHandoffMismatch", "UAProofNotValid", "UAPaymentKemFamily", "UAPaymentRequestToken", "UAPaymentRequestLength",
		"UAPqzFeeUnmatched", "UAPqzKeyMismatch", "UATokenKeyExposureNotAccepted"}
	for i, n := range names {
		eq(t, 44+i, StatusName(int32(44+i)), n)
	}
	eq(t, 65, StatusName(65), "UAStatusUnknown")
}

func TestPoolBindingRefusesTheTestOnlyLibrary(t *testing.T) {
	err := CheckBuild(ABIVersion, V(t).Features())
	if err == nil || !strings.Contains(err.Error(), "vectors") {
		t.Fatalf("the test-only library's features accepted: %v", err)
	}
	if Features()&FeatureVectors != 0 {
		t.Fatal("the product library is a vectors build")
	}
}

func TestPoolCommandsAreTheFacadeList(t *testing.T) {
	// surface_is_full: the binding's list is ua-rs's POOL_COMMANDS, read from its source, not written here
	src := string(must(os.ReadFile("../../ua-rs/src/facade/zether_pool/cmd.rs")))
	block := src[strings.Index(src, "pub const POOL_COMMANDS"):]
	block = block[:strings.Index(block, "\n];")]
	names := []string{}
	for _, m := range regexp.MustCompile(`\bc\(\s*"([A-Za-z]+)",`).FindAllStringSubmatch(block, -1) {
		names = append(names, m[1])
	}
	var lst []obj
	must0(json.Unmarshal([]byte(must(PoolCommands())), &lst))
	got := []string{}
	for _, c := range lst {
		got = append(got, c["name"].(string))
		if d := int(c["doors"].(float64)); d == 0 || d&^15 != 0 {
			t.Errorf("doors %v", c)
		}
	}
	eq(t, "the list", got, names)
	eq(t, "count", len(names), 55)
}

func TestPoolRefusalsAtTheDoor(t *testing.T) {
	f := newPool(t)
	st, _ := freeCall("poolTypeString", obj{"name": "ZetherPoolRagequit"})
	eq(t, "control", st, "")
	for _, k := range []string{"transcript", "key"} {
		st, r := freeCall("poolTypeString", obj{"name": "ZetherPoolRagequit", k: obj{}})
		eq(t, k, []any{st, r}, []any{"UAArgument", nil})
	}
	st, _ = freeCall("poolTypeString", obj{"name": []any{[]any{[]any{[]any{[]any{[]any{[]any{[]any{[]any{"x"}}}}}}}}}})
	eq(t, "deep", st, "UAArgument")
	st, _ = pj(PoolCall("poolTypeString", `{"name":"`+strings.Repeat("a", 1<<20)+`"}`, nil))
	eq(t, "big", st, "UAArgument")
	st, _ = freeCall("poolNoSuchCommand", obj{})
	eq(t, "unknown", st, "UAArgument")
	st, _ = freeCall("poolAddress", obj{"version": 1, "k": 1})
	eq(t, "a spend command on the free door", st, "UAArgument")
	s := f.pspend(rows(f.d["seeds"])[0], nil)
	st, _ = spendCmd(s, "poolAddress", obj{"version": 1, "k": 1, "transcript": obj{}}, nil)
	eq(t, "transcript field", st, "UAArgument")
}

func TestPoolKeysThroughTheABI(t *testing.T) {
	// the transcript is a byte input of the binding, never a command field: one byte changed and one byte long refused
	tr := must(os.ReadFile("../../../smartcontracts/vectors/zether-pool/srs/eip4844-2p15.json"))
	changed := append([]byte{}, tr...)
	changed[len(tr)/2] ^= 1
	eq(t, "changed", code(PoolKeysLoad(changed)), "UAPoolTranscript")
	eq(t, "long", code(PoolKeysLoad(append(append([]byte{}, tr...), 0))), "UAPoolTranscript")
}

// --- derivations.json ---

func TestPoolDerivationRows(t *testing.T) {
	f := newPool(t)
	n := 0
	for _, r := range rows(f.d["seeds"]) {
		s := f.pspend(r, nil)
		st, a := spendCmd(s, "poolAddress", obj{"version": 0, "k": 0}, nil)
		eq(t, r["id"], []any{st, a}, []any{"", obj{"address": r["a0"]}})
		for _, ver := range rows(r["versions"]) {
			for _, a := range rows(ver["addresses"]) {
				st, got := spendCmd(s, "poolAddress", obj{"version": ver["version"], "k": a["k"]}, nil)
				eq(t, []any{r["id"], ver["version"], a["k"]}, []any{st, got}, []any{"", obj{"address": a["a"]}})
				n++
			}
		}
	}
	eq(t, "addresses", n, 8)
	n = 0
	for _, r := range rows(f.d["paymentKem"]) {
		w := f.w(f.seedOf(r["ua"]))
		for _, ver := range rows(r["versions"]) {
			k := must(w.PaymentKemKey(b32(r["ua"]), uint8(n32(r["family"])), u64(ver["version"])))
			t.Cleanup(k.Close)
			pk, h, err := k.Public()
			must0(err)
			eq(t, []any{r["family"], ver["version"]}, []string{hx(pk), hx(h[:])}, []any{ver["kemPk"], ver["kemPkHash"]})
			n++
		}
	}
	eq(t, "payment KEM keys", n, 4)
}

func TestPoolViewKeyRows(t *testing.T) {
	f := newPool(t)
	s := f.pspend(rows(f.d["seeds"])[0], nil)
	vk := rows(f.d["viewKeys"])
	eq(t, "count", len(vk), 8)
	for _, r := range vk {
		body := obj{"tier": r["tier"], "dedications": r["dedications"]}
		if n32(r["scope"]) == 1 {
			body["version"] = r["version"]
		}
		if kv, ok := r["knownVersions"]; ok {
			body["knownVersions"] = kv
		}
		st, shown := spendCmd(s, "poolViewKeyExport", body, nil)
		_, has := o(shown)["bytes"]
		eq(t, r["name"], []any{st, has, o(o(shown)["terms"])["check"]}, []any{"", false, r["check"]})
		confirmed := merge(body, obj{"confirmed": r["check"]})
		st, got := spendCmd(s, "poolViewKeyExport", confirmed, nil)
		_, has = o(got)["bytes"]
		eq(t, r["name"], []any{st, has}, []any{"", false}) // review cx-F-7: never in JSON
		key, err := s.ViewKeyExport(js(confirmed))
		eq(t, r["name"], []any{code(err), hx(key)}, []any{"", r["bytes"]})
		Wipe(key)
		c := r["check"].(string)
		other := c[:len(c)-1] + map[bool]string{true: "1", false: "0"}[c[len(c)-1] == '0']
		key, err = s.ViewKeyExport(js(merge(body, obj{"confirmed": other})))
		eq(t, r["name"], []any{code(err), key == nil}, []any{"UAPolicyRefused", true})
	}
	ints := func(v any) []string {
		if v == nil {
			return nil
		}
		out := []string{}
		for _, x := range v.([]any) {
			out = append(out, fmt.Sprint(x))
		}
		return out
	}
	imp, refused := rows(f.d["viewKeyImport"]), 0
	eq(t, "imports", len(imp), 16)
	for _, r := range imp {
		v, out, err := PoolViewImport(b(r["bytes"]), js(pick(r, "named", "kemRecords")))
		if e, ok := r["error"]; ok {
			eq(t, r["name"], []any{code(err), v == nil}, []any{"UA" + e.(string), true})
			refused++
			continue
		}
		if err != nil {
			t.Fatalf("%v: %v", r["name"], err)
		}
		if r["name"] == "genuine/full" { // the view handle's export: terms by JSON, the bytes apart
			req := obj{"dedications": []any{}, "knownVersions": []any{"1"}}
			sh, err := v.Call("poolViewKeyExport", js(req), nil)
			must0(err)
			var shown obj
			must0(json.Unmarshal([]byte(sh), &shown))
			_, has := shown["bytes"]
			eq(t, "view door", has, false)
			key, err := v.ViewKeyExport(js(merge(req, obj{"confirmed": o(shown["terms"])["check"]})))
			must0(err)
			eq(t, "view key head", hx(key[:2]), "0x0100")
		}
		v.Close()
		var got obj
		must0(json.Unmarshal([]byte(out), &got))
		eq(t, r["name"], got["check"], r["check"])
		eq(t, r["name"], ints(got["rebuilt"]), ints(r["rebuilt"]))
		eq(t, r["name"], ints(got["outside"]), ints(r["outside"]))
		eq(t, r["name"], ints(got["knownVersions"]), ints(r["knownVersions"]))
		if g, ok := r["genuineCheck"]; ok && got["check"] == g {
			t.Errorf("%v: the genuine check", r["name"])
		}
	}
	eq(t, "refused", refused, 11)
}

func TestPoolDerivationSecretRows(t *testing.T) {
	// the test-only library: fs, seeds, rho / change / memo key, KEM seeds, box and record keys, malformed view keys
	f := newPool(t)
	fs := rows(f.d["fs"])
	eq(t, "fs", len(fs), 2)
	for _, r := range fs {
		inj, _ := r["injectedFirstZero"].(bool)
		eq(t, r["name"], vok(t, "fs", obj{"s": r["s"], "info": r["info"], "injectedFirstZero": inj}, nil, nil)["out"], r["out"])
	}
	seeds := rows(f.d["seeds"])
	eq(t, "seeds", len(seeds), 2)
	for _, r := range seeds {
		w := f.vwallet(r["id"].(string))
		eq(t, r["id"], vok(t, "seed", obj{}, w, nil)["bip39Seed"], r["bip39Seed"])
		s := f.vspend(r, w)
		c := vok(t, "chain", obj{}, nil, s)
		for _, k := range []string{"poolSeed", "fvkSeed", "ivkSeed", "ask", "nk", "ak", "o", "d0"} {
			eq(t, []any{r["id"], k}, c[k], r[k])
		}
		for _, ver := range rows(r["versions"]) {
			eq(t, ver["version"], vok(t, "ivkSeedV", obj{"version": ver["version"]}, nil, s)["ivkSeedV"], ver["ivkSeedV"])
			for _, a := range rows(ver["addresses"]) {
				got := vok(t, "diversifier", obj{"version": ver["version"], "k": a["k"]}, nil, s)["d"]
				eq(t, []any{r["id"], ver["version"], a["k"]}, got, a["d"])
			}
		}
	}
	s := f.vspend(seeds[0], nil)
	rho := rows(f.d["rho"])
	eq(t, "rho", len(rho), 3)
	for _, r := range rho {
		eq(t, r["name"], vok(t, "rho", pick(r, "source", "nonce", "salt", "owner"), nil, s)["rho"], r["rho"])
	}
	ch := o(f.d["change"])
	eq(t, "lineage", vok(t, "rhoChange", obj{"nf": ch["nf"]}, nil, s)["rho"], ch["lineage"])
	free := rows(ch["free"])
	eq(t, "free", len(free), 2)
	for _, x := range free {
		eq(t, "free", vok(t, "rhoChange", obj{"nf": ch["nf"], "owner2": x["owner2"]}, nil, s)["rho"], x["rho"])
	}
	m := o(f.d["creatorMemoKey"])
	eq(t, "memo key", vok(t, "creatorMemoKey", obj{"leaf": m["leaf"]}, nil, s)["key"], m["key"])
	st, _ := vcall(t, "creatorMemoKey", obj{"leaf": word(rPool)}, nil, s) // a word >= r refused, r - 1 the accept twin
	eq(t, "r", st, "UAArgument")
	st, _ = vcall(t, "creatorMemoKey", obj{"leaf": word(new(big.Int).Sub(rPool, big.NewInt(1)))}, nil, s)
	eq(t, "r - 1", st, "")
	n := 0
	for _, r := range rows(f.d["paymentKem"]) {
		w := f.vwallet(f.seedOf(r["ua"]))
		vs := []any{}
		for _, ver := range rows(r["versions"]) {
			vs = append(vs, ver["version"])
		}
		got := vok(t, "paymentKemRoot", obj{"ua": r["ua"], "family": r["family"], "versions": vs}, w, nil)
		eq(t, "root", got["root"], r["root"])
		for i, ver := range rows(r["versions"]) {
			eq(t, []any{r["family"], ver["version"]}, got["seeds"].([]any)[i], ver["seed"])
			n++
		}
	}
	eq(t, "KEM seeds", n, 4)
	bx := o(f.d["box"])
	h0 := rows(bx["handles"])[0]
	eq(t, "spend", h0["name"], "spend")
	got := vok(t, "boxKeyAad", obj{}, nil, s)
	eq(t, "box", []any{got["key"], got["aad"]}, []any{h0["key"], h0["aad"]})
	fields := []string{"branchSeed", "ua", "chainUid", "token", "tier", "scope", "version"}
	brows := append(rows(bx["handles"]), rows(o(bx["changed"])["rows"])...)
	eq(t, "box rows", len(brows), 10)
	for _, r := range brows {
		got := vok(t, "boxKeyAad", pick(r, fields...), nil, nil)
		eq(t, r, []any{got["key"], got["aad"]}, []any{r["key"], r["aad"]})
	}
	rec := o(f.d["record"])
	for i, uaScope := range []bool{false, true} {
		r := rows(rec["handles"])[i]
		got := vok(t, "recordKeyAad", obj{"type": r["type"], "uaScope": uaScope}, nil, s)
		eq(t, r["name"], []any{got["key"], got["aad"]}, []any{r["key"], r["aad"]})
	}
	rrows := append(rows(rec["handles"]), rows(o(rec["changed"])["rows"])...)
	eq(t, "record rows", len(rrows), 5)
	for _, r := range rrows {
		got := vok(t, "recordKeyAad", pick(r, append(fields, "type", "recordScope", "label")...), nil, nil)
		eq(t, r, []any{got["key"], got["aad"]}, []any{r["key"], r["aad"]})
	}
	mal, accepted := rows(f.d["viewKeyMalformed"]), 0
	eq(t, "malformed", len(mal), 61)
	for _, r := range mal {
		st, got := vcall(t, "viewKeyParse", obj{"bytes": r["bytes"]}, nil, nil)
		if _, ok := r["accept"]; ok {
			eq(t, r["name"], []any{st, got}, []any{"", obj{}})
			accepted++
		} else {
			eq(t, r["name"], []any{st, got}, []any{"UA" + r["error"].(string), nil})
		}
	}
	eq(t, "accepted", accepted, 10)
}

// --- delivery.json `sealing` (`rows` has no ua-rs reader: controller call 25e) ---

// Review C-6 (RFP-0004): trees.json asp.rows through the free door's poolAspTree, the count and the exact code.
func TestPoolAspRows(t *testing.T) {
	asp := rows(o(poolVec(t, "trees.json")["asp"])["rows"])
	eq(t, "asp rows", len(asp), 6)
	for _, r := range asp {
		body := obj{"list": r["list"]}
		if l, has := r["label"]; has {
			body["label"] = l
		}
		st, got := freeCall("poolAspTree", body)
		eq(t, r["name"], outcomeOf(st), r["outcome"])
		if st == "" {
			eq(t, r["name"], []any{o(got)["root"], o(got)["path"]}, []any{r["root"], r["path"]})
		} else if got != nil {
			t.Errorf("%v: an answer beside a refusal", r["name"])
		}
	}
}

func TestPoolDeliveryRows(t *testing.T) {
	f := newPool(t)
	sl := o(poolVec(t, "delivery.json")["sealing"])
	req := rows(sl["requests"])
	eq(t, "requests", len(req), 30)
	for _, r := range req {
		p := o(r["paying"])
		st, got := freeCall("poolRequestCheck", obj{"request": r["fields"], "chainUid": p["chainUid"], "token": p["token"]})
		eq(t, r["name"], outcomeOf(st), r["outcome"])
		if st == "" {
			g := o(got)
			eq(t, r["name"], []any{num(g["kemVersion"]), g["k"], g["aK"]}, []any{num(r["kemVersion"]), r["k"], r["aK"]})
		} else if got != nil {
			t.Errorf("%v: an answer beside a refusal", r["name"])
		}
	}
	res := rows(sl["resends"])
	eq(t, "resends", len(res), 14)
	for _, r := range res {
		st, got := freeCall("poolResendCheck", obj{"resend": r["fields"]})
		eq(t, r["name"], outcomeOf(st), r["outcome"])
		if st == "" {
			g := o(got)
			eq(t, r["name"], []string{num(g["leafIndex"]), num(g["kemVersion"])}, []string{num(r["leafIndex"]), num(r["kemVersion"])})
		} else if got != nil {
			t.Errorf("%v: an answer beside a refusal", r["name"])
		}
	}
	c := o(sl["control"])
	q := o(c["request"])
	st, got := freeCall("poolRequestCheck", obj{"request": q, "chainUid": q["chainUid"], "token": q["token"]})
	eq(t, "control", []any{st, o(got)["kemVersion"], o(got)["k"]}, []any{"", 1, 1})
	s := f.pspend(rows(f.d["seeds"])[0], nil)
	body := obj{"version": 1, "leafIndex": 41, "leaf": c["leaf"], "kemCt": c["kemCt"], "sealedNote": c["sealedNote"]}
	st, got = spendCmd(s, "poolOpenDelivery", body, nil)
	n, g := o(c["opened"]), o(got)
	eq(t, "open", []any{st, g["position"], num(g["v"]), g["label"]}, []any{"", 41, num(n["v"]), n["label"]})
	eq(t, "open", []any{bit(g["passed"]), num(g["k"])}, []any{bit(n["passed"]), num(n["k"])})
	if _, has := g["rho"]; has || strings.Contains(js(g), n["rho"].(string)[2:]) {
		t.Error("the note's rho in the answer")
	}
}

func TestPoolDeliverySecretRows(t *testing.T) {
	f := newPool(t)
	sl := o(poolVec(t, "delivery.json")["sealing"])
	sealed := rows(sl["sealed"])
	eq(t, "sealed", len(sealed), 3)
	for _, r := range sealed {
		got := vok(t, "sealTo", pick(r, "kemSeed", "m", "e", "chainUid", "token", "note", "owner"), nil, nil)
		for _, k := range []string{"kemPkHash", "kemCt", "sealedNote", "leaf", "aad"} {
			eq(t, []any{r["name"], k}, got[k], r[k])
		}
		key := vok(t, "deliveryKey", obj{"kemSecret": r["kemSecret"], "chainUid": r["chainUid"], "token": r["token"], "anchor": got["leaf"]}, nil, nil)
		eq(t, r["name"], []any{key["key"], key["aad"]}, []any{r["key"], r["aad"]})
		if m, ok := r["creatorMemo"].(obj); ok {
			body := obj{"fvkSeed": m["fvkSeed"], "chainUid": r["chainUid"], "token": r["token"], "leaf": got["leaf"],
				"owner": r["owner"], "passed": o(r["note"])["passed"]}
			eq(t, r["name"], vok(t, "creatorMemoSeal", body, nil, nil)["memo"], m["memo"])
		}
	}
	op := rows(sl["openings"])
	eq(t, "openings", len(op), 26)
	for _, r := range op {
		switch r["mode"] {
		case "delivery":
			st, got := vcall(t, "openWith", pick(r, "kemSeed", "kemCt", "sealedNote", "chainUid", "token", "leaf", "owner"), nil, nil)
			eq(t, r["name"], outcomeOf(st), r["outcome"])
			if st == "" {
				n, g := o(r["note"]), o(got)
				eq(t, r["name"], []any{num(g["v"]), g["label"], g["rho"], bit(g["passed"]), num(g["k"])},
					[]any{num(n["v"]), n["label"], n["rho"], bit(n["passed"]), num(n["k"])})
			} else if got != nil {
				t.Errorf("%v: an answer beside a refusal", r["name"])
			}
		case "aead":
			k := vok(t, "deliveryKey", obj{"kemSecret": "0x" + strings.Repeat("00", 32), "chainUid": r["chainUid"], "token": r["token"], "anchor": r["anchor"]}, nil, nil)
			eq(t, r["name"], k["aad"] == r["aad"], n32(r["family"]) == 1)
			pt, err := AeadOpen(AeadAes256GcmSiv, b(r["key"]), make([]byte, 12), b(r["aad"]), b(r["sealedNote"]))
			eq(t, r["name"], outcomeOf(code(err)), r["outcome"])
			if err == nil {
				eq(t, r["name"], hx(pt), r["plaintext"])
			}
		case "creatorMemo":
			st, got := vcall(t, "creatorMemoOpen", pick(r, "fvkSeed", "chainUid", "token", "leaf", "memo"), nil, nil)
			eq(t, r["name"], outcomeOf(st), r["outcome"])
			if st == "" {
				eq(t, r["name"], []any{o(got)["owner"], bit(o(got)["passed"])}, []any{r["owner"], bit(r["passed"])})
			}
		default:
			t.Errorf("%v: mode %v", r["name"], r["mode"])
		}
	}
	c, fx := o(sl["control"]), sealed[0]
	s := f.vspend(rows(f.d["seeds"])[0], nil)
	body := obj{"request": c["request"], "note": merge(o(c["note"]), obj{"passed": 0}), "m": fx["m"], "e": fx["e"], "creator": false}
	got := vok(t, "sealDelivery", body, nil, s)
	eq(t, "control sealed", pick(got, "leaf", "kemCt", "sealedNote"), pick(c, "leaf", "kemCt", "sealedNote"))
}

// --- typed.json (typed_ops.json's exclusion row), through the builders ---

// genStream: typed.json's inputs rebuilt from the generator's word stream (keccak256(tag)), as zether_pool_typed.rs does.
type genStream struct{}

func (genStream) w(tag string) string { return hx(kk([]byte(tag))) }
func (genStream) bytes(tag string, n int) string {
	out := []byte{}
	for j := 0; len(out) < n; j++ {
		out = append(out, kk([]byte(fmt.Sprintf("%s/%d", tag, j)))...)
	}
	return hx(out[:n])
}
func (g genStream) g1(tag string) obj {
	x := obj{}
	for _, k := range []string{"x0", "x1", "y0", "y1"} {
		x[k] = g.w(tag + "." + k)
	}
	return x
}
func (genStream) o() obj {
	z := "0x" + strings.Repeat("00", 32)
	return obj{"x0": z, "x1": z, "y0": z, "y1": z}
}
func (genStream) scalar(tag string) string {
	return word(new(big.Int).Mod(new(big.Int).SetBytes(kk([]byte(tag))), rPool))
}
func (g genStream) pok(tag string) obj {
	return obj{"a": g.g1(tag + ".a"), "zV": g.scalar(tag + ".zV"), "zR0": g.scalar(tag + ".zR0"), "zR1": g.scalar(tag + ".zR1")}
}
func (g genStream) delivery(populated bool) obj {
	if populated {
		return obj{"kemScheme": 1, "kemCt": g.bytes("kemCt", 1600), "sealedNote": g.bytes("sealedNote", 93), "creatorMemo": g.bytes("memo", 49)}
	}
	return obj{"kemScheme": 0, "kemCt": "0x", "sealedNote": "0x", "creatorMemo": "0x"}
}
func (g genStream) link(on bool) obj {
	d := obj{}
	for _, k := range []string{"cA", "dA", "cCp", "a1", "a2", "a3"} {
		if on {
			d[k] = g.g1("link." + k)
		} else {
			d[k] = g.o()
		}
	}
	for _, k := range []string{"zL", "zT", "zR0", "zR1"} {
		if on {
			d[k] = g.scalar("link." + k)
		} else {
			d[k] = "0"
		}
	}
	if on {
		d["pok"] = g.pok("link.pok")
	} else {
		d["pok"] = obj{"a": g.o(), "zV": "0", "zR0": "0", "zR1": "0"}
	}
	return d
}
func (g genStream) depositHidden(populated bool) obj {
	tr := obj{"accSeq": 7, "sendCounter": 3, "validUntilBlock": "1000000", "salt": g.bytes("t.salt", 16),
		"beneficiaryUA": g.w("t.beneficiaryUA"), "decoyFee": "0", "yFrom": g.g1("t.yFrom"), "dOut": g.g1("t.dOut"),
		"cDeb": g.g1("t.cDeb"), "legs": []any{obj{"yTo": g.g1("hPool"), "cOut": g.g1("t.cOut"), "cAud": g.g1("t.cAud"), "dAud": g.g1("t.dAud")}},
		"sealedMemo": g.bytes("t.sealedMemo", 77)}
	sigma := obj{"cCp": g.g1("sigma.cCp"), "a1": g.g1("sigma.a1"), "a2": g.g1("sigma.a2"), "pok": g.pok("sigma.pok")}
	for _, k := range []string{"zV", "zS", "zR0", "zR1"} {
		sigma[k] = g.scalar("sigma." + k)
	}
	return obj{"depositor": g.w("depositor"), "transfer": tr, "leaf": g.w("leaf"), "label": g.w("label"),
		"delivery": g.delivery(populated), "validUntilBlock": 999000, "transferProof": g.bytes("transferProof", 1312),
		"sigma": sigma, "depositProof": g.bytes("depositProof", 384)}
}
func (g genStream) depositPublic() obj {
	return obj{"depositor": g.w("pub.depositor"), "denomination": 1000000, "rightPair": g.w("pub.rightPair"),
		"salt": g.bytes("pub.salt", 16), "nonce": 4, "delivery": g.delivery(true), "validUntilBlock": 998000}
}
func (g genStream) withdraw(leg int, on, populated bool) obj {
	x := obj{"leg": leg, "recipient": g.w("w.recipient"), "amount": 250000, "relayer": g.w("w.relayer"), "fee": 1500, "validUntilBlock": 997000}
	for _, k := range []string{"root", "aspRoot", "nullifier", "changeLeaf"} {
		x[k] = g.w("w." + k)
	}
	return obj{"w": x, "delivery": g.delivery(populated), "link": g.link(on), "linkOn": on}
}
func (g genStream) withdrawHidden(on, populated bool) obj {
	x := obj{"fee": 900, "validUntilBlock": 996000}
	for _, k := range []string{"root", "aspRoot", "nullifier", "changeLeaf", "recipient", "wMemo", "relayer"} {
		x[k] = g.w("wh." + k)
	}
	credit := obj{"cW": g.g1("c.cW"), "dW": g.g1("c.dW"), "cWa": g.o(), "dWa": g.o(), "cCpW": g.g1("c.cCpW")}
	if on {
		credit["cWa"], credit["dWa"] = g.g1("c.cWa"), g.g1("c.dWa")
	}
	return obj{"w": x, "credit": credit, "delivery": g.delivery(populated), "link": g.link(on), "linkOn": on}
}
func (g genStream) ragequit() obj {
	return obj{"label": g.w("rq.label"), "leafIndex": 41, "amount": 500000, "nullifier": g.w("rq.nullifier"),
		"validUntilBlock": 995000, "proof": g.bytes("rq.proof", 512)}
}
func (g genStream) aspRoot() obj {
	return obj{"root": g.w("asp.root"), "seq": 12, "validUntilBlock": 994000}
}

// row is (the builder command, the named fields) of a typed.json row.
func (g genStream) row(name string) (string, obj) {
	switch name {
	case "depositHidden/delivery":
		return "poolTypedDepositHidden", g.depositHidden(true)
	case "depositHidden/self":
		return "poolTypedDepositHidden", g.depositHidden(false)
	case "depositPublic":
		return "poolTypedDepositPublic", g.depositPublic()
	case "withdraw/public/link":
		return "poolTypedWithdraw", g.withdraw(1, true, true)
	case "withdraw/zether/nolink":
		return "poolTypedWithdraw", g.withdraw(2, false, false)
	case "withdrawHidden/link":
		return "poolTypedWithdrawHidden", g.withdrawHidden(true, true)
	case "withdrawHidden/nolink":
		return "poolTypedWithdrawHidden", g.withdrawHidden(false, false)
	case "ragequit":
		return "poolTypedRagequit", g.ragequit()
	case "aspRoot":
		return "poolTypedAspRoot", g.aspRoot()
	}
	panic(name)
}

func typedDom(tv obj) obj {
	d := o(tv["domain"])
	return obj{"contract": d["verifyingContract"], "chainId": d["chainId"], "chainUid": d["salt"]}
}

func hexMod(s string) *big.Int {
	x, _ := new(big.Int).SetString(strings.TrimPrefix(s, "0x"), 16)
	return x
}

func TestPoolTypedRows(t *testing.T) {
	tv, g := poolVec(t, "typed.json"), genStream{}
	dom, zp := typedDom(tv), purposeHex("zether-pool")
	structs := rows(tv["structs"])
	eq(t, "structs", len(structs), 10)
	for _, r := range structs {
		st, got := freeCall("poolTypeString", obj{"name": r["name"]})
		ts := o(got)["typeString"].(string)
		eq(t, r["name"], []any{st, ts, hx(kk([]byte(ts)))}, []any{"", r["typeString"], r["typehash"]})
	}
	st, got := freeCall("poolTypeString", obj{"name": "UAZetherPoolExclude"})
	eq(t, "exclude", []any{st, got}, []any{"UAArgument", nil})
	trows := rows(tv["rows"])
	eq(t, "rows", len(trows), 9)
	for _, r := range trows {
		cmd, fields := g.row(r["name"].(string))
		st, got := freeCall(cmd, obj{"domain": dom, "fields": fields})
		eq(t, r["name"], st, "")
		x := o(got)
		if sd, ok := r["statementDigest"]; ok {
			eq(t, r["name"], x["statementDigest"], sd)
			ctx := hexMod(x["ctx"].(string))
			eq(t, r["name"], ctx.String(), num(r["ctx"]))
			eq(t, r["name"], ctx.String(), new(big.Int).Mod(hexMod(sd.(string)), rPool).String())
		} else {
			eq(t, r["name"], []any{x["statementDigest"], x["ctx"]}, []any{nil, nil})
		}
		if sg, ok := r["signedDigest"]; ok {
			eq(t, r["name"], []any{x["signedDigest"], x["purpose"]}, []any{sg, zp})
		} else {
			eq(t, r["name"], []any{x["signedDigest"], x["purpose"]}, []any{nil, nil})
		}
		// no caller-supplied hash: a hash field or chainUid among the named fields refused
		for _, k := range []string{"deliveryHash", "sigmaHash", "creditHash", "auditorLinkHash", "transferProofHash",
			"depositProofHash", "proofHash", "chainUid"} {
			st, got := freeCall(cmd, obj{"domain": dom, "fields": merge(fields, obj{k: "0x" + strings.Repeat("01", 32)})})
			eq(t, []any{r["name"], k}, []any{st, got}, []any{"UAArgument", nil})
		}
	}
	// the exclusion row: an unbound relayer and fee recipient zeroed
	op := o(o(vec(t, "smartcontracts/vectors/typed/typed_ops.json")["ops"])["UAZetherPoolExclude"])
	dm := o(o(op["domains"])["gov_router"])
	dd := o(dm["domain"])
	body := obj{"router": dd["verifyingContract"], "chainId": dd["chainId"], "chainUid": dd["salt"], "message": op["message"]}
	st, got = freeCall("poolTypedExclude", body)
	eq(t, "exclusion", []any{st, o(got)["signedDigest"], o(got)["purpose"]}, []any{"", dm["digest"], purposeHex("metatx")})
	eq(t, "mode", o(op["message"])["mode"], 0)
	m := merge(o(op["message"]), obj{"relayer": "0x" + strings.Repeat("00", 19) + "aa", "feeRecipient": "0x" + strings.Repeat("00", 19) + "bb"})
	st, got = freeCall("poolTypedExclude", merge(body, obj{"message": m}))
	eq(t, "unbound", []any{st, o(got)["signedDigest"], o(o(o(got)["signed"])["message"])["relayer"]},
		[]any{"", dm["digest"], "0x" + strings.Repeat("00", 20)})
}

func TestPoolCustodyRows(t *testing.T) {
	tv, g := poolVec(t, "typed.json"), genStream{}
	dom, zp, c := typedDom(tv), purposeHex("zether-pool"), o(poolVec(t, "typed.json")["custody"])
	custodyDeposit := func(payee any, msig, member string) obj {
		st, got := freeCall("poolTypedCustodyDeposit", obj{"msig": msig, "member": member, "domain": dom, "deposit": g.depositPublic(), "payee": payee})
		eq(t, "custody deposit", st, "")
		return o(got)
	}
	m1, m2 := "0x"+strings.Repeat("01", 32), "0x"+strings.Repeat("02", 32)
	st, got := freeCall("poolTypeString", obj{"name": "ZetherPoolCustody"})
	ts := o(got)["typeString"].(string)
	eq(t, "custody", []any{st, ts, hx(kk([]byte(ts)))}, []any{"", c["typeString"], c["typehash"]})
	_, dep := freeCall("poolTypedDepositPublic", obj{"domain": dom, "fields": g.depositPublic()})
	crows := rows(c["rows"])
	eq(t, "custody rows", len(crows), 6)
	for _, r := range crows {
		m := o(r["message"])
		var dg any
		if n32(m["role"]) == 1 {
			dr := o(r["depositRecord"])
			eq(t, r["name"], o(dep)["signedDigest"], dr["depositDigest"])
			x := custodyDeposit(dr["payee"], m["msig"].(string), m["member"].(string))
			dg = x["signedDigest"]
			eq(t, r["name"], []any{x["purpose"], o(o(x["signed"])["message"])["recordDigest"]}, []any{zp, m["recordDigest"]})
		} else {
			st, got := freeCall("poolTypedCustody", pick(m, "msig", "member", "role", "recordDigest"))
			eq(t, r["name"], st, "")
			dg = o(got)["digest"]
		}
		eq(t, r["name"], dg, r["typedDigest"])
		if um, ok := r["uaMessage"]; ok {
			got := must(ua.UAMessage(uint16(n32(r["memberKind"])), b32(zp), b32(dg)))
			eq(t, r["name"], hx(got[:]), um)
		}
	}
	st, got = freeCall("poolTypedCustodyDeposit", obj{"msig": m1, "member": m2, "domain": dom, "deposit": g.aspRoot(), "payee": nil})
	eq(t, "not a deposit", []any{st, got}, []any{"UAArgument", nil})
	rec := o(c["depositRecord"])
	st, got = freeCall("poolTypeString", obj{"name": "ZetherPoolCustodyDeposit"})
	ts = o(got)["typeString"].(string)
	eq(t, "deposit record", []any{st, ts, hx(kk([]byte(ts)))}, []any{"", rec["typeString"], rec["typehash"]})
	rr := rows(rec["rows"])
	eq(t, "deposit record rows", len(rr), 7)
	for _, r := range rr {
		var payee any
		if r["name"] != "self" {
			payee = pick(r, "recipient", "kemVersion", "kemPkHash", "k", "aK")
		}
		x := custodyDeposit(payee, m1, m2)
		eq(t, r["name"], o(o(x["signed"])["message"])["recordDigest"], r["recordDigest"])
		if r["recordDigest"] == r["depositDigest"] {
			t.Errorf("%v: the record's digest is the deposit's", r["name"])
		}
	}
	// the cosigner's check, 25 rows; review E-5: the msig's first structure and its current ones (the row's, none: the
	// first); the members as read (the row's `membersRead` when it names them) give key data only
	sc := o(c["scenario"])
	checks := rows(c["checks"])
	eq(t, "checks", len(checks), 25)
	for _, r := range checks {
		read, ok := r["membersRead"]
		if !ok {
			read = sc["members"]
		}
		members := []any{}
		for _, m := range rows(read) {
			members = append(members, pick(m, "kind", "id", "keyData"))
		}
		structures, ok := r["structures"]
		if !ok {
			structures = []any{}
		}
		a := o(r["attestation"])
		att := merge(o(a["message"]), obj{"signature": a["signature"]})
		var asked obj
		switch n32(r["role"]) {
		case 1:
			asked = obj{"deposit": merge(o(r["record"]), obj{"payee": r["payee"]})}
		case 2:
			asked = obj{"kemRecord": r["record"]}
		default:
			var req any
			for _, q := range o(sc["requests"]) {
				if _, d := freeCall("poolPaymentRequestRecord", obj{"record": q}); o(d)["digest"] == r["asked"] {
					req = q
				}
			}
			var kept any
			if k, ok := r["kept"].(obj); ok {
				kept = merge(o(k["message"]), obj{"signature": k["signature"]})
			}
			asked = obj{"request": obj{"record": req, "kept": kept, "registered": r["registeredKemPkHash"]}}
		}
		st, got := freeCall("poolCustodyCheck", obj{"msig": sc["msig"], "first": sc["first"], "structures": structures, "members": members, "asked": asked, "attestation": att})
		switch r["outcome"] {
		case "verified":
			eq(t, r["name"], []any{st, got}, []any{"", obj{"verified": r["member"]}})
		case "notVerified":
			eq(t, r["name"], []any{st, got}, []any{"", "notVerified"})
		default:
			eq(t, r["name"], []any{st, got}, []any{"UA" + r["outcome"].(string), nil})
		}
	}
}

func TestPoolCustodyAttestRows(t *testing.T) {
	// typed.json `attesting` (7) on seed A's handle for the scenario's msig, signed by member A (its native key imported,
	// keccak256("custody.key.A")) through the spend door: the own three each the cosigner row's; another seed's refused
	f, tv := newPool(t), poolVec(t, "typed.json")
	c := o(tv["custody"])
	sc := o(c["scenario"])
	w := f.w(o(sc["seeds"])["A"].(string))
	a := must(w.ImportNativeKey(network("evm"), kk([]byte("custody.key.A"))))
	t.Cleanup(a.Close)
	s := must(w.PoolSpend(b32(sc["msig"]), b32(sc["chainUid"]), b20(sc["token"])))
	t.Cleanup(s.Close)
	h := &PoolHandles{Signers: []*Key{a}}
	reg := hx(kk(b(o(o(sc["kemRecords"])["A1"])["kemPk"])))
	at := rows(c["attesting"])
	eq(t, "attesting", len(at), 7)
	for _, r := range at {
		role := n32(r["role"])
		var twin obj
		for _, x := range rows(c["checks"]) {
			if x["name"] == fmt.Sprintf("role%d/native", role) {
				twin = x
			}
		}
		var rec obj
		switch role {
		case 1:
			rec = obj{"deposit": obj{"domain": typedDom(r), "deposit": r["deposit"], "payee": nil, "delivery": r["delivery"]}}
		case 2:
			rec = obj{"kemRecord": merge(o(r["record"]), obj{"kemPkHash": hx(kk(b(o(r["record"])["kemPk"])))})}
		default:
			rec = obj{"request": obj{"record": r["record"], "registered": reg}}
		}
		ta := o(twin["attestation"])
		shown := obj{"msig": sc["msig"], "member": o(ta["message"])["member"], "role": role}
		// the decoded record first (shown without its record signs nothing), then the attestation over it (Codex P4-3)
		st, got := spendCmd(s, "poolCustodyAttest", obj{"record": rec, "shown": shown}, h)
		if st == "" {
			shown["record"] = o(got)["record"]
			st, got = spendCmd(s, "poolCustodyAttest", obj{"record": rec, "shown": shown}, h)
		}
		if r["outcome"] == "Argument" {
			eq(t, r["name"], []any{st, got}, []any{"UAArgument", nil})
			continue
		}
		x := o(got)
		eq(t, r["name"], []any{st, x["attestation"]}, []any{"", merge(o(ta["message"]), obj{"signature": ta["signature"]})})
		eq(t, r["name"], []any{o(x["attestation"])["recordDigest"], o(x["record"])["role"]}, []any{r["recordDigest"], role})
	}
}

// --- the registration call, the class (b) routes, the payment records ---

func TestPoolRegistrationCalldataRows(t *testing.T) {
	rc := o(uaVec(t, "portable.json")["registrationCalldata"])
	rr, seen := rows(rc["rows"]), map[string]bool{}
	for _, r := range rr {
		n := n32(r["paymentKemCount"])
		eq(t, "count", len(o(o(r["args"])["attrs"])["paymentKems"].([]any)), int(n))
		var got obj
		must0(json.Unmarshal([]byte(must(RegistryCalldata(js(r["args"])))), &got))
		cd := got["calldata"].(string)
		eq(t, []any{r["entry"], n}, []any{cd, cd[:10]}, []any{r["calldata"], r["selector"]})
		seen[fmt.Sprint(r["entry"], n)] = true
	}
	eq(t, "six entries x 0, 1, 2", len(seen), 18)
	reg := o(rc["uaRegistered"])
	eq(t, "topic0", hx(kk([]byte(reg["signature"].(string)))), reg["topic0"])
	_, err := RegistryCalldata(js(merge(o(rr[0]["args"]), obj{"entry": "setKemKey"})))
	eq(t, "another entry", code(err), "UAArgument")
	_, err = RegistryCalldata(js(merge(o(rr[0]["args"]), obj{"extra": 1})))
	eq(t, "an extra field", code(err), "UAArgument")
}

func TestPoolClassBRoutesRefuseThePoolPurpose(t *testing.T) {
	// the binding's msig route (UASig with `msig`) takes no record: the record half of R4-1 has no export here
	f := newPool(t)
	zp, mt := must(ua.PurposeTag("zether-pool")), must(ua.PurposeTag("metatx"))
	var digest [32]byte
	for i := range digest {
		digest[i] = 7
	}
	k := f.key(f.w("pq_kat"), 0x0108, 0, 0)
	_, err := k.SignUA(zp, digest)
	eq(t, "sign_ua", code(err), "UAArgument")
	_, err = k.SignUA(mt, digest)
	eq(t, "sign_ua control", code(err), "")
	_, err = UASig(js(obj{"purpose": hx(zp[:]), "digest": hx(digest[:]), "key": 0}), []*Key{k})
	eq(t, "uasig key", code(err), "UAArgument")
	_, err = UASig(js(obj{"purpose": hx(mt[:]), "digest": hx(digest[:]), "key": 0}), []*Key{k})
	eq(t, "uasig key control", code(err), "")
	_, err = WebAuthnChallenge(zp, digest)
	eq(t, "webauthn", code(err), "UAArgument")
	_, err = WebAuthnChallenge(mt, digest)
	eq(t, "webauthn control", code(err), "")
	var r obj
	for _, x := range rows(uaVec(t, "sign.json")["msig"]) {
		if _, refused := x["refused"]; !refused {
			r = x
			break
		}
	}
	keys := []*Key{}
	pos := func(x obj) int {
		k := x["key"].(obj)
		keys = append(keys, f.key(f.w(k["mnemonic"].(string)), k["kind"], k["account"], k["index"]))
		return len(keys) - 1
	}
	slots := []obj{}
	for _, s := range rows(r["slots"]) {
		if ms, ok := s["members"]; ok {
			inner := []obj{}
			for _, x := range rows(ms) {
				inner = append(inner, obj{"index": x["index"], "key": pos(x)})
			}
			slots = append(slots, obj{"index": s["index"], "members": inner})
		} else {
			slots = append(slots, obj{"index": s["index"], "key": pos(s)})
		}
	}
	m := obj{"keyData": r["keyData"], "slots": slots}
	if in, ok := r["inner"]; ok {
		m["inner"] = in
	}
	_, err = UASig(js(obj{"purpose": hx(zp[:]), "digest": r["digest"], "msig": m}), keys)
	eq(t, "uasig msig", code(err), "UAArgument")
	_, err = UASig(js(obj{"purpose": r["purposeTag"], "digest": r["digest"], "msig": m}), keys)
	eq(t, "uasig msig control", code(err), "")
}

func TestPoolPaymentRows(t *testing.T) {
	f := newPool(t)
	p := uaVec(t, "payment_request.json")
	eq(t, "counts", []int{len(rows(p["rows"])), len(rows(p["kemRecords"]))}, []int{4, 2})
	for _, r := range rows(p["rows"]) {
		st, got := freeCall("poolPaymentRequestRecord", obj{"record": r["record"]})
		eq(t, "request record", []any{st, o(got)["hash"], o(got)["digest"]}, []any{"", r["hashStruct"], r["digest"]})
	}
	for _, r := range rows(p["kemRecords"]) {
		rec := merge(o(r["record"]), obj{"kemPkHash": hx(kk(b(o(r["record"])["kemPk"])))})
		st, got := freeCall("poolPaymentKemRecord", obj{"record": rec})
		eq(t, "KEM record", []any{st, o(got)["digest"]}, []any{"", r["digest"]})
	}
	s := uaVec(t, "payment_request_state.json")
	aK := rows(rows(rows(f.d["seeds"])[0]["versions"])[0]["addresses"])[0]["a"]
	pk := rows(rows(f.d["paymentKem"])[0]["versions"])
	hashes := []string{hx(kk(b(pk[0]["kemPk"]))), hx(kk(b(pk[1]["kemPk"])))}
	sr := rows(s["rows"])
	eq(t, "published rows", len(sr), 23)
	for _, r := range sr {
		body := merge(pick(r, "words", "code", "payee", "seq", "agreed"), obj{"chainUid": s["chainUid"], "token": s["token"]})
		st, got := freeCall("poolPublishedRequestCheck", body)
		out := "built"
		if st != "" {
			out = st[2:]
		}
		eq(t, r["name"], out, r["outcome"])
		if st == "" {
			key := 0
			if strings.HasSuffix(r["name"].(string), "/B-record") {
				key = 1
			}
			eq(t, r["name"], got, obj{"recipient": r["payee"], "kemVersion": 1, "kemPkHash": hashes[key], "k": 1, "aK": aK})
		} else if got != nil {
			t.Errorf("%v: an answer beside a refusal", r["name"])
		}
	}
}

// --- the entry rows (the test-only library) ---

func committed(e obj) obj {
	c := pick(e, "circuitId", "w", "deliveryHash", "digest", "ctx", "proof")
	for _, k := range []string{"link", "sigma"} {
		if x, ok := e[k].(obj); ok {
			c[k] = merge(x, obj{"pok": o(x["pok"])["bytes"]})
		}
	}
	for _, k := range []string{"credit", "keyEpoch"} {
		if x, ok := e[k]; ok {
			c[k] = x
		}
	}
	return c
}

func TestPoolEntryRows(t *testing.T) {
	pair := func(f string) (obj, obj) {
		fix, ent := rows(poolVec(t, f+"-fixture.json")["rows"])[0], rows(poolVec(t, f+"-entries.json")["rows"])[0]
		eq(t, f, fix["name"], ent["name"])
		return fix, ent
	}
	fix, e := rows(poolVec(t, "entries-fixture.json")["rows"])[0], rows(poolVec(t, "entries.json")["rows"])[0]
	eq(t, "the deposit row", []any{fix["name"], e["seed"]}, []any{e["name"], 100})
	empty := obj{"kemScheme": 0, "kemCt": "0x", "sealedNote": "0x", "creatorMemo": "0x"}
	got := vok(t, "depositHiddenRow", obj{"row": fix, "delivery": empty, "seed": 100}, nil, nil)
	for _, k := range []string{"D", "statement", "memo", "transferProof", "label", "leaf", "entryRef", "depositor", "cCp", "depositProof"} {
		eq(t, k, got[k], e[k])
	}
	eq(t, "D", got["D"], fix["D"])
	sg := o(e["sigma"])
	eq(t, "sigma", got["sigma"], merge(pick(sg, "a1", "a2", "zV", "zS", "zR0", "zR1"), obj{"pok": o(sg["pok"])["bytes"]}))
	for _, f := range []string{"withdraw", "link", "hidden", "asp", "exclude", "integrated"} {
		fix, e := pair(f)
		eq(t, f, vok(t, "withdrawRow", obj{"row": fix}, nil, nil), committed(e))
	}
	for _, f := range []string{"ragequit", "exclude-ragequit"} {
		fix, e := pair(f)
		got := vok(t, "ragequitRow", obj{"row": fix}, nil, nil)
		pub, fl := got["public"].([]any), o(got["fields"])
		eq(t, f, []any{got["circuitId"], pub[0], pub[4], pub[6], fl["nullifier"], fl["proof"], got["digest"]},
			[]any{e["circuitId"], e["leaf"], e["nullifier"], e["ctx"], e["nullifier"], e["proof"], e["digest"]})
	}
}

// --- every page set of state.json (review C-10) ---

func TestPoolStateRead(t *testing.T) {
	// ZAP-0079: every page set read at the pinned layout (namespaces.json zetherPool) and scanned by each handle its
	// expect names: the answer is the page set's expect (the notes the forge writer stored from the prover's sealed
	// notes, each nullifier the page set published), the counts asserted. Read page by page as the door takes a run (one
	// page of `page` leaves and its records), each call handed the box the one before returned (controller call 1:
	// many_imports does not fit one command).
	const page = 100
	f := newPool(t)
	st := poolVec(t, "state.json")
	root := b(o(vec(t, "smartcontracts/evm/test/v2/layout/namespaces.json")["zetherPool"])["root"])
	field := func(n byte) []byte { return append(append([]byte{}, root[:31]...), n) }
	at := func(i int, slot []byte) []byte {
		return kk(append(new(big.Int).SetInt64(int64(i)).FillBytes(make([]byte, 32)), slot...))
	}
	sets, handles, notes := 0, 0, 0
	for _, h := range rows(st["histories"]) {
		for _, ps := range rows(h["pageSets"]) {
			words, code := map[string]string{}, map[string]any{}
			for _, w := range ps["words"].([]any) {
				words[w.([]any)[0].(string)] = w.([]any)[1].(string)
			}
			for _, c := range ps["code"].([]any) {
				code[strings.ToLower(c.([]any)[0].(string))] = c.([]any)[1]
			}
			wordOf := func(slot []byte) []byte {
				if v, ok := words[hx(slot)]; ok {
					return b(v)
				}
				return make([]byte, 32)
			}
			next := int(ps["nextIndex"].(float64))
			leaves := []any{}
			for i := 0; i < next; i++ {
				leaves = append(leaves, hx(wordOf(at(i, field(68)))))
			}
			records := []obj{}
			for i := int(ps["deliveryFirst"].(float64)); i < int(ps["deliveryEnd"].(float64)); i++ {
				w := wordOf(at(i, field(75)))
				records = append(records, obj{"leafIndex": new(big.Int).SetBytes(w[28:]).Int64(), "code": code[hx(w[8:28])]})
			}
			for _, e := range rows(ps["expect"]) {
				ctx := fmt.Sprintf("%v/%v %v %v", h["name"], ps["name"], e["seed"], e["ua"])
				s := must(f.w(e["seed"].(string)).PoolSpend(b32(e["ua"]), b32(h["chainUid"]), b20(h["token"])))
				t.Cleanup(s.Close)
				got, kept := []obj{}, []any{}
				for start := 0; start < next; start += page {
					d := []any{}
					for _, r := range records {
						if li := r["leafIndex"].(int64); li >= int64(start) && li < int64(start+page) {
							d = append(d, r)
						}
					}
					body := obj{"versions": []any{1}, "creator": h["creator"], "entries": kept,
						"run": obj{"start": start, "pages": []any{leaves[start:min(start+page, next)]}, "nextIndex": next, "deliveries": d}}
					st1, out := spendCmd(s, "poolScan", body, nil)
					eq(t, fmt.Sprintf("%s page %d", ctx, start), []any{st1, o(out)["stale"]}, []any{"", []any{}})
					got, kept = append(got, rows(o(out)["notes"])...), o(out)["kept"].([]any)
				}
				want := rows(e["notes"])
				eq(t, ctx+": the notes", len(got), len(want))
				for i := range min(len(got), len(want)) {
					n, x := got[i], want[i]
					g := obj{"position": n["position"], "v": n["v"], "label": n["label"], "k": n["k"],
						"kemVersion": n["kemVersion"], "passed": n["passed"], "nullifier": nil}
					if x["nullifier"] != nil {
						g["nullifier"] = n["nullifier"]
					}
					eq(t, ctx, g, x)
				}
				eq(t, ctx+": one kept entry per note", len(kept), len(got))
				handles, notes = handles+1, notes+len(want)
			}
			sets++
		}
	}
	eq(t, "counts", []any{len(rows(st["histories"])), sets, handles, notes}, []any{19, 30, 126, 1061})
}

// --- the proving keys (loaded once a process: after TestPoolKeysThroughTheABI) ---

func loadRelease(t *testing.T) {
	tr := must(os.ReadFile("../../../smartcontracts/vectors/zether-pool/srs/eip4844-2p15.json"))
	must0(PoolKeysLoad(tr))
	must0(PoolKeysLoad(tr))
}

func TestPoolReleaseProofs(t *testing.T) {
	loadRelease(t)
	n := 0
	var keys []any
	must0(json.Unmarshal(must(os.ReadFile("../../../smartcontracts/vectors/zether-pool/keys-release.json")), &keys))
	for _, r := range rows(keys) {
		if st, got := freeCall("poolKeyDigest", obj{"circuitId": r["circuitId"]}); st == "" {
			eq(t, r["circuitId"], o(got)["digest"], r["digest"])
			n++
		}
	}
	eq(t, "key digests", n, len(keys)) // review B-9: every row's digest, none skipped
	pr := rows(poolVec(t, "proofs-release.json")["rows"])
	verify := func(c int, r obj) (string, any) {
		pub := "0x"
		for _, x := range r["public"].([]any) {
			pub += x.(string)[2:]
		}
		return freeCall("poolVerifyRagequit", obj{"circuitId": c, "public": pub, "proof": r["proof"]})
	}
	for _, c := range []int{16, 17} {
		st, got := verify(c, pr[c])
		eq(t, c, []any{pr[c]["circuitId"], st, got}, []any{c, "", obj{"verified": true}})
	}
	eq(t, "withdraw row", pr[0]["circuitId"], 0)
	st, _ := verify(0, pr[0])
	eq(t, "own circuit", st, "UAPoolCircuit")
	st, _ = verify(16, pr[0])
	eq(t, "as a ragequit", st, "UAPoolProof")
	for _, c := range []int{15, 18, 19, 20} {
		st, _ := verify(c, pr[0])
		eq(t, c, st, "UAPoolCircuit")
	}
}

func TestPoolProvingEndToEnd(t *testing.T) {
	// seed 0's public deposit, then its ragequit (circuit 16) proved on the handle and verified by poolVerifyRagequit
	loadRelease(t)
	f := newPool(t)
	r := rows(f.d["seeds"])[0]
	s := f.pspend(r, nil)
	dom := obj{"contract": r["token"], "chainId": 22779, "chainUid": r["chainUid"]}
	shown := obj{"amount": 1000, "fee": 0, "auditor": false, "payee": nil, "groupTerms": false, "attesting": nil}
	dep := obj{"domain": dom, "denomination": 1000, "payee": nil, "nonce": 3, "validUntilBlock": 1, "creator": false, "dummy": false}
	st, got := spendCmd(s, "poolDepositPublic", obj{"args": dep, "shown": shown}, nil)
	eq(t, "deposit", st, "")
	d := o(got)
	opening := obj{"v": 1000, "label": d["label"], "source": 2, "nonce": 3, "salt": o(d["fields"])["salt"]}
	args := obj{"domain": dom, "creator": false, "index": 0, "pages": []any{[]any{d["leaf"]}}, "opening": obj{"deposit": opening},
		"record": obj{"depositor": r["ua"], "source": 2, "nonce": 3}, "validUntilBlock": 1}
	rq := obj{"depositor": r["ua"], "value": 1000}
	st, got = spendCmd(s, "poolRagequit", obj{"args": args, "shown": rq}, nil)
	q := o(got)
	eq(t, "ragequit", []any{st, q["circuitId"]}, []any{"", 16})
	st, got = freeCall("poolVerifyRagequit", obj{"circuitId": 16, "public": q["public"], "proof": o(q["fields"])["proof"]})
	eq(t, "verified", []any{st, got}, []any{"", obj{"verified": true}})
	bad := merge(args, obj{"opening": obj{"deposit": merge(opening, obj{"v": 999})}})
	if st, _ := spendCmd(s, "poolRagequit", obj{"args": bad, "shown": rq}, nil); st == "" {
		t.Error("a changed opening proved")
	}
}

// Review B-7: a nil signer is UAArgument at the door, never a nil dereference (C++ and Python answer the same).
func TestPoolNilSignerRefused(t *testing.T) {
	_, err := PoolCall("poolCommands", "{}", &PoolHandles{Signers: []*Key{nil}})
	var e *Error
	if !errors.As(err, &e) || e.Code != "UAArgument" {
		t.Fatalf("a nil signer: %v", err)
	}
}
