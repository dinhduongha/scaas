package ua

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
)

type obj = map[string]any

func load(t *testing.T, name string) obj {
	raw, err := os.ReadFile("../../smartcontracts/vectors/ua/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var v obj
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func rows(v obj, k string) []obj {
	out := []obj{}
	for _, r := range v[k].([]any) {
		out = append(out, r.(obj))
	}
	return out
}

func bs(v any) []byte {
	b, err := hex.DecodeString(strings.TrimPrefix(v.(string), "0x"))
	if err != nil {
		panic(err)
	}
	return b
}
func b32(v any) (o [32]byte) { copy(o[:], bs(v)); return }
func b20(v any) (o [20]byte) { copy(o[:], bs(v)); return }
func hx(b []byte) string     { return "0x" + hex.EncodeToString(b) }
func kind(v any) uint16      { return uint16(v.(float64)) }

func code(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return "no UAError: " + err.Error()
}

func TestTableGroupsPurposesConstants(t *testing.T) {
	k := load(t, "kinds.json")
	if len(rows(k, "kinds")) != len(Kinds) {
		t.Fatal("kind count")
	}
	for _, r := range rows(k, "kinds") {
		n := kind(r["kind"])
		info, err := KindInfo(n)
		if err != nil || info.Name != r["name"] || info.Native != r["native"] {
			t.Fatalf("kind %#x", n)
		}
		want := []int{}
		for _, l := range r["lengths"].([]any) {
			want = append(want, int(l.(float64)))
		}
		if len(want) != len(info.Lengths) {
			t.Fatalf("%s lengths", info.Name)
		}
		for i := range want {
			if want[i] != info.Lengths[i] {
				t.Fatalf("%s lengths", info.Name)
			}
		}
		group, _ := r["group"].(string)
		if info.Group != group || IsSigning(n) != r["signing"] || IsZether(n) != r["zether"] ||
			IsMember(n, false) != r["member"] || IsMember(n, true) != r["memberHedera"] || IsPqzHolder(n) != r["pqzHolder"] {
			t.Fatalf("%s sets or group", info.Name)
		}
		if info.Native {
			if _, err := Tag(n); code(err) != "UAKindNotDerived" {
				t.Fatalf("%s tag", info.Name)
			}
			continue
		}
		s, _ := KindTagString(n)
		tg, _ := Tag(n)
		if s != r["tag"] || hx(tg[:]) != r["TAG"] {
			t.Fatalf("%s tag", info.Name)
		}
	}
	if len(rows(k, "schemes")) != len(Schemes) {
		t.Fatal("scheme count")
	}
	for i, r := range rows(k, "schemes") {
		s, _ := KindTagString(kind(r["kind"]))
		tg, _ := Tag(kind(r["kind"]))
		if Schemes[i].Number != kind(r["kind"]) || Schemes[i].Name != r["name"] || Schemes[i].Group != r["group"] ||
			s != r["tag"] || hx(tg[:]) != r["TAG"] {
			t.Fatalf("scheme %v", r["name"])
		}
		if _, err := UAOf(Schemes[i].Number, make([]byte, 16384)); code(err) != "UAKindNotDerived" {
			t.Fatal("scheme UAOf")
		}
		if code(ValidateKeyData(Schemes[i].Number, make([]byte, 16384), false)) != "UAKindNotDerived" {
			t.Fatal("scheme validate")
		}
	}
	pqzKey := bs(k["pqzKey"])
	if kh, err := KeyHashOf(0x0142, pqzKey); err != nil || hx(kh[:]) != k["pqzKeyHash"] {
		t.Fatal("pqzKeyHash")
	}
	for _, r := range rows(k, "groups") {
		s, _ := GroupTagString(r["group"].(string))
		g, _ := GroupTag(r["group"].(string))
		if s != r["tag"] || hx(g[:]) != r["GROUP"] {
			t.Fatalf("group %s", r["group"])
		}
	}
	if len(rows(k, "purposes")) != len(Purposes)+1 { // `pop` has v1 and v2
		t.Fatal("purpose count")
	}
	for _, r := range rows(k, "purposes") {
		p, err := PurposeTagV(r["purpose"].(string), uint32(r["version"].(float64)))
		if err != nil || hx(p[:]) != r["purposeTag"] {
			t.Fatalf("purpose %s", r["purpose"])
		}
	}
	for _, bad := range []struct {
		p string
		v uint32
	}{{"metatx", 2}, {"pop", 3}, {"pop", 0}, {"nope", 1}} {
		if _, err := PurposeTagV(bad.p, bad.v); code(err) != "UAPurposeUnknown" {
			t.Fatalf("purpose %v", bad)
		}
	}
	c := k["constants"].(obj)
	pop, _ := PurposeTag("pop")
	dt, at, nh := Keccak256([]byte(DomainType)), Keccak256([]byte(UAAuthType)), Keccak256([]byte(RegistryName))
	if hx(MsgTag[:]) != c["MSG_TAG"] || hx(pop[:]) != c["POP_TAG"] || hx(dt[:]) != c["DOMAIN_TYPEHASH"] ||
		hx(at[:]) != c["UAAUTH_TYPEHASH"] || hx(nh[:]) != c["NAME_HASH"] {
		t.Fatal("constants")
	}
}

func TestValidRows(t *testing.T) {
	for _, r := range rows(load(t, "kinds.json"), "valid") {
		n, d := kind(r["kind"]), bs(r["keyData"])
		u, err := DeriveUA(n, d, r["hederaNative"].(bool))
		if err != nil || hx(u[:]) != r["ua"] {
			t.Fatalf("%s: %v", r["name"], err)
		}
		h, err := KeyHashOf(n, d)
		if err != nil {
			t.Fatal(err)
		}
		if (h == nil) != (r["keyHash"] == nil) || (h != nil && hx(h[:]) != r["keyHash"]) {
			t.Fatalf("%s keyHash", r["name"])
		}
	}
}

func TestInvalidRows(t *testing.T) {
	for _, r := range rows(load(t, "kinds.json"), "invalid") {
		err := ValidateKeyData(kind(r["kind"]), bs(r["keyData"]), r["hederaNative"].(bool))
		if err == nil || code(err) != r["error"] {
			t.Errorf("%v %s: got %v", r["kind"], r["reason"], err)
		}
	}
}

func TestNativesNativeSpaceCanonicalIDs(t *testing.T) {
	k := load(t, "kinds.json")
	for _, r := range rows(k, "natives") {
		id, err := NativeID(kind(r["kind"]), bs(r["raw"]))
		c, _ := CanonicalID(hx(id[:]))
		if err != nil || hx(id[:]) != r["id"] || c != r["canonical"] {
			t.Fatalf("native %v", r["kind"])
		}
	}
	for _, r := range rows(k, "nativeInvalid") {
		if _, err := NativeID(kind(r["kind"]), bs(r["raw"])); err == nil || code(err) != r["error"] {
			t.Fatalf("nativeInvalid %v", r["kind"])
		}
	}
	for _, r := range rows(k, "nativeSpace") {
		if InNativeSpace(b32(r["id"])) != r["inNativeSpace"] {
			t.Fatalf("nativeSpace %s", r["id"])
		}
	}
	for _, r := range rows(k, "canonicalIds") {
		got, err := CanonicalID(r["input"].(string))
		if want, ok := r["canonical"]; ok {
			if err != nil || got != want {
				t.Fatalf("canonical %q", r["input"])
			}
		} else if err == nil || code(err) != r["error"] {
			t.Fatalf("canonical %q accepted", r["input"])
		}
	}
}

// ua-mtx-merge spec §6, MD-9: every row of id_display.json, and a row for every kind of the table.
func TestIDDisplayRows(t *testing.T) {
	d := rows(load(t, "id_display.json"), "rows")
	for _, r := range d {
		got, err := IDDisplay(r["id"].(string), kind(r["kind"]))
		if w, ok := r["display"].(obj); ok {
			want, isAddr := w["address"]
			if !isAddr {
				want = w["urn"]
			}
			if err != nil || got != want {
				t.Errorf("%v: got %q %v, want %v", r["name"], got, err, want)
			}
		} else if err == nil || code(err) != r["error"] {
			t.Errorf("%v: got %q %v, want %v", r["name"], got, err, r["error"])
		}
	}
	for _, k := range Kinds {
		has := false
		for _, r := range d {
			w, _ := r["display"].(obj)
			_, urn := w["urn"]
			has = has || (kind(r["kind"]) == k.Number && ((k.Native && r["error"] == "UAKindNotDerived") || (!k.Native && urn)))
		}
		if !has {
			t.Errorf("no row for %s", k.Name)
		}
	}
}

func TestMessages(t *testing.T) {
	for _, r := range rows(load(t, "kinds.json"), "messages") {
		p, _ := PurposeTagV(r["purpose"].(string), uint32(r["version"].(float64))) // each row carries its purpose `version` (A4-c1)
		if hx(p[:]) != r["purposeTag"] {
			t.Fatalf("message purposeTag %v", r["purpose"])
		}
		m, err := UAMessage(kind(r["kind"]), p, b32(r["digest"]))
		if err != nil || hx(m[:]) != r["uaMsg"] {
			t.Fatalf("message %v %s", r["kind"], r["purpose"])
		}
	}
}

// zeroKem is hashStruct(UAKemRecord{ua, 0, 0, 0}): no KEM record (TS-D2).
func zeroKem(ua [32]byte) [32]byte { h, _ := KemRecordHash(ua, 0, nil); return h }

func TestStructures(t *testing.T) {
	s := load(t, "structures.json")
	k := load(t, "kinds.json")
	ctx := s["contexts"].(obj)
	for _, p := range rows(s, "pop") {
		ua, kd, h, kr := b32(p["ua"]), kind(p["kind"]), b32(p["pqzKeyHash"]), b32(p["kemRecordHash"])
		portable := PortableRecordDigest(ua, kd, h, kr)
		reg := RegistrationDigest(ua, kd, h, kr, b32(p["pqzPopHash"]))
		if hx(portable[:]) != p["portableRecordDigest"] || hx(reg[:]) != p["registrationDigest"] {
			t.Fatalf("pop %v", p["ua"])
		}
	}
	pqzKey := bs(k["pqzKey"])
	proof := bytes.Repeat([]byte{7}, 32)
	for _, r := range rows(s, "pqzReg") {
		ua, kem := b32(r["ua"]), b32(r["kemRecordHash"])
		h, err := KeyHashOf(0x0142, pqzKey)
		portable := PortableRecordDigest(ua, kind(r["kind"]), *h, kem)
		msg, _ := UAMessage(0x0142, PopV2Tag, portable)
		if err != nil || hx(h[:]) != r["pqzKeyHash"] || hx(portable[:]) != r["portableRecordDigest"] || hx(msg[:]) != r["pqzRegMessage"] {
			t.Fatalf("pqzReg %v", r["ua"])
		}
		if kem != zeroKem(ua) {
			continue // the row's KEM record hash is opaque (a label); the real records are in portable.json
		}
		m, err := PqzRegMessage(kind(r["kind"]), ua, pqzKey, nil)
		got, err2 := HolderPopMessage(kind(r["kind"]), ua, nil, pqzKey, nil, proof, nil)
		if err != nil || err2 != nil || hx(m[:]) != r["pqzRegMessage"] || hx(got.PqzKeyHash[:]) != r["pqzKeyHash"] ||
			hx(got.PortableRecordDigest[:]) != r["portableRecordDigest"] {
			t.Fatalf("pqzReg holder %v", r["ua"])
		}
		for _, bad := range []uint16{0x0101, 0x0133} {
			if _, err := HolderPopMessage(bad, ua, nil, pqzKey, nil, proof, nil); code(err) != "UAPqzHolder" {
				t.Fatalf("holder kind %#x", bad)
			}
		}
	}
	for _, r := range rows(s, "pqzMsig") {
		d := bs(r["keyData"])
		got, err := MsigPqzEligible(d)
		u, err2 := DeriveUA(0x0120, d, false)
		h := [32]byte{}
		if got {
			h = b32(k["pqzKeyHash"])
		}
		pd := PortableRecordDigest(b32(r["ua"]), 0x0120, h, zeroKem(b32(r["ua"])))
		if err != nil || err2 != nil || got != r["eligible"] || hx(u[:]) != r["ua"] || hx(pd[:]) != r["portableRecordDigest"] {
			t.Fatalf("pqzMsig %v", r["reason"])
		}
	}
	for _, a := range rows(s, "uaAuth") {
		c := ctx[a["context"].(string)].(obj)
		d := Domain{uint32(a["generation"].(float64)), uint64(c["chainId"].(float64)), b20(c["registry"]), b32(c["chainUid"])}
		sep := UAAuthDomainSeparator(d)
		got := UAAuthDigest(d, b32(a["ua"]), b32(a["purposeTag"]), b32(a["digest"]))
		if hx(sep[:]) != a["domainSeparator"] || hx(got[:]) != a["uaAuthDigest"] {
			t.Fatalf("uaAuth %s %v", a["context"], a["generation"])
		}
	}
	for _, m := range rows(s, "member") {
		got := MemberDigest(b32(m["structureUa"]), b32(m["uaMsg"]))
		if hx(got[:]) != m["memberDigest"] {
			t.Fatal("member")
		}
	}
}

func opt(r obj, k string) string { s, _ := r[k].(string); return s }
func hxp(p *[32]byte) string {
	if p == nil {
		return ""
	}
	return hx(p[:])
}
func u64(v any) uint64 { return uint64(v.(float64)) }

// register is the holder call over a registration row's attrs (and the proof bytes, or only their hash).
func register(row obj, hashOnly bool) (*HolderPop, error) {
	a := row["attrs"].(obj)
	pop, hash, pk := bs(row["pqzPop"]), bs(a["pqzPopHash"]), bs(a["kemPk"])
	if hashOnly {
		pop = nil
	}
	return HolderPopMessage(kind(row["kind"]), b32(row["ua"]), bs(row["keyData"]), bs(a["pqzKey"]), pop, hash, pk)
}

func find(rs []obj, k string, v any) obj {
	for _, r := range rs {
		if r[k] == v {
			return r
		}
	}
	panic(fmt.Sprintf("no row with %s = %v", k, v))
}

// encodeType is EIP-712 encodeType from a wallet's typed-data JSON: primary, then the referenced types sorted by name.
func encodeType(types obj, name string) string {
	deps, todo := map[string]bool{}, []string{name}
	for len(todo) > 0 {
		n := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		for _, f := range types[n].([]any) {
			ft := f.(obj)["type"].(string)
			if _, ok := types[ft]; ok && !deps[ft] {
				deps[ft] = true
				todo = append(todo, ft)
			}
		}
	}
	one := func(n string) string {
		fs := []string{}
		for _, f := range types[n].([]any) {
			fs = append(fs, f.(obj)["type"].(string)+" "+f.(obj)["name"].(string))
		}
		return n + "(" + strings.Join(fs, ",") + ")"
	}
	names := []string{}
	for d := range deps {
		if d != name {
			names = append(names, d)
		}
	}
	sort.Strings(names)
	out := one(name)
	for _, d := range names {
		out += one(d)
	}
	return out
}

// hashStructJSON is an independent EIP-712 hashStruct over the field types the portable records use.
func hashStructJSON(types obj, name string, data obj) [32]byte {
	th := Keccak256([]byte(encodeType(types, name)))
	enc := th[:]
	for _, f := range types[name].([]any) {
		ft, v := f.(obj)["type"].(string), data[f.(obj)["name"].(string)]
		var w [32]byte
		switch {
		case types[ft] != nil:
			w = hashStructJSON(types, ft, v.(obj))
		case ft == "string":
			w = Keccak256([]byte(v.(string)))
		case ft == "bytes32":
			w = b32(v)
		case ft == "uint8" || ft == "uint16" || ft == "uint64":
			if s, ok := v.(string); ok { // a uint64 above 32 bits is a decimal string (UAPqzKeyVersion.version)
				n, err := strconv.ParseUint(s, 10, 64)
				if err != nil {
					panic(err)
				}
				copy(w[:], word(n))
			} else {
				copy(w[:], word(uint64(v.(float64))))
			}
		default:
			panic("field type " + ft)
		}
		enc = append(enc, w[:]...)
	}
	return Keccak256(enc)
}

func hashTypedData(td obj) string {
	types := td["types"].(obj)
	ds := hashStructJSON(types, "EIP712Domain", td["domain"].(obj))
	m := hashStructJSON(types, td["primaryType"].(string), td["message"].(obj))
	d := Keccak256([]byte{0x19, 0x01}, ds[:], m[:])
	return hx(d[:])
}

func with(td obj, primary string, msg any) obj {
	out := obj{}
	for k, v := range td {
		out[k] = v
	}
	out["primaryType"], out["message"] = primary, msg
	return out
}

// TestPortableTyped (TS-D1): the domain separator and the five typehashes pinned and re-derived; every row's typedData (the
// JSON eth_signTypedData_v4 signs) hashes to its digest and its message carries the row's words (kind included).
func TestPortableTyped(t *testing.T) {
	p := load(t, "portable.json")
	ty := p["typed"].(obj)
	dom := ty["domain"].(obj)
	const ds = "0x9a2c390d4dc940ccdb5fa6b21e673e87159bdd99aeef22ea791bcea9efc64ca1"
	derived := Keccak256(func() []byte {
		a, b, c := Keccak256([]byte(PortableDomainType)), Keccak256([]byte(PortableDomainName)), Keccak256([]byte(PortableDomainVersion))
		return append(append(a[:], b[:]...), c[:]...)
	}())
	if hx(PortableDomainSeparator[:]) != ds || ty["domainSeparator"] != ds || derived != PortableDomainSeparator ||
		PortableDomainType != "EIP712Domain(string name,string version)" || ty["domainType"] != PortableDomainType ||
		PortableDomainName != "SCaaS UA Portable" || dom["name"] != PortableDomainName || PortableDomainVersion != "1" || dom["version"] != PortableDomainVersion {
		t.Fatal("domain")
	}
	pinned := map[string]string{
		"UAKemRecord":           "0x0ab7989827627b89c268e88a0a0b06b62aefa70b0a466014931ca44acfa9a201",
		"UAPortableRecord":      "0x0c1553cfab3c35326558484df79963dced75ead85272d2a85985f264757bfe7f",
		"UARegistration":        "0xc78b548ceb2fadf1f0a895f79f88b517327c120f0f9ab345f02981441048c87e",
		"UAPqzKey":              "0x827d90728b100bc830d06b04dd2b9b5f7853adaa05502b4082875f881d925a00",
		"UAPqzKeyRecord":        "0xaba20a80603724f71232573a76d2506ae38f60f39ea9cd8e71f4b64775dd7567",
		"UAPqzKeyVersion":       "0x56bb760a3968427f1aa06b0497de42c05374beae46765175b61976c12e38b158",
		"UAPqzKeyVersionRecord": "0x2e00b7c0ff5cfbca3f50e0445bcd02bb227e0154c239c812b38d9b8fa6e7d6e5",
		"UAMembership":          "0x2ffb61cab130ef54f9af88d7255ca81c570651b2562c2c368286a1f43bfe5cb4",
		"UAMsigUpdate":          "0x4f444098cb5d1c5e604d10d13c9c803ac8429ef9938342ded6997343b9c48ac6",
		"UAMsigMember":          "0x49ee2633d577df4283fdcf2546b6c8b72f1e3cddb2449cefdfc6eed31e26a05a",
	}
	types := ty["types"].(obj)
	if len(types) != len(pinned) || len(PortableTypes) != len(pinned) {
		t.Fatal("type count")
	}
	for name, th := range pinned {
		got := PortableTypehash(name)
		if hx(got[:]) != th || types[name].(obj)["typehash"] != th || types[name].(obj)["type"] != PortableTypes[name] {
			t.Fatalf("typehash %s", name)
		}
	}
	n := 0
	for _, r := range rows(p, "registrations") {
		name, td, ua, kd := r["name"], r["typedData"].(obj), b32(r["ua"]), kind(r["kind"])
		tt := td["types"].(obj)
		for _, x := range []string{"UARegistration", "UAPortableRecord", "UAKemRecord"} {
			if encodeType(tt, x) != PortableTypes[x] {
				t.Fatalf("%v encodeType %s", name, x)
			}
		}
		msg := td["message"].(obj)
		rec := msg["record"].(obj)
		kem := rec["kem"].(obj)
		pk, v := bs(r["attrs"].(obj)["kemPk"]), uint64(0) // the register KEM key is version 0 (owner 2026-10-31)
		kh, err := KemRecordHash(ua, v, pk)
		wantV, wantS, wantH := uint64(0), uint64(0), [32]byte{} // TS-D2: no KEM record = {ua, 0, 0, 0}
		if len(pk) > 0 {
			wantV, wantS, wantH = v, uint64(pk[0]), Keccak256(pk)
		}
		js := hashStructJSON(tt, "UAKemRecord", kem)
		ph := PortableRecordHash(ua, kd, b32(r["pqzKeyHash"]), b32(r["kemRecordHash"]))
		pd := PortableRecordDigest(ua, kd, b32(r["pqzKeyHash"]), b32(r["kemRecordHash"]))
		if td["primaryType"] != "UARegistration" || hashTypedData(td) != r["registrationDigest"] ||
			kind(rec["kind"]) != kd || rec["ua"] != r["ua"] || kem["ua"] != r["ua"] || rec["pqzKeyHash"] != r["pqzKeyHash"] ||
			msg["pqzPopHash"] != r["attrs"].(obj)["pqzPopHash"] || err != nil || hx(kh[:]) != r["kemRecordHash"] || hx(js[:]) != r["kemRecordHash"] ||
			u64(kem["version"]) != wantV || u64(kem["scheme"]) != wantS || b32(kem["kemPkHash"]) != wantH ||
			ph != hashStructJSON(tt, "UAPortableRecord", rec) || hashTypedData(with(td, "UAPortableRecord", rec)) != r["portableRecordDigest"] ||
			hx(pd[:]) != r["portableRecordDigest"] {
			t.Fatalf("%v typed", name)
		}
		n++
	}
	for _, r := range rows(p, "kemRecords") {
		td, ua, v, pk := r["typedData"].(obj), b32(r["ua"]), u64(r["version"]), bs(r["kemPk"])
		m := td["message"].(obj)
		sh, err := KemRecordHash(ua, v, pk)
		js := hashStructJSON(td["types"].(obj), "UAKemRecord", m)
		if td["primaryType"] != "UAKemRecord" || hashTypedData(td) != r["digest"] || err != nil || hx(sh[:]) != r["structHash"] ||
			hx(js[:]) != r["structHash"] || u64(m["version"]) != v || u64(m["scheme"]) != uint64(pk[0]) || m["ua"] != r["ua"] {
			t.Fatalf("%v typed", r["id"])
		}
		n++
	}
	for _, r := range rows(p, "pqzKeyRecords") {
		td, ua, h, ph := r["typedData"].(obj), b32(r["ua"]), b32(r["pqzKeyHash"]), b32(r["pqzPopHash"])
		m := td["message"].(obj)
		key := m["key"].(obj)
		rd, kd := PqzKeyRecordDigest(ua, h, ph), PqzKeyDigest(ua, h)
		if td["primaryType"] != "UAPqzKeyRecord" || hashTypedData(td) != r["recordDigest"] || key["ua"] != r["ua"] ||
			key["pqzKeyHash"] != r["pqzKeyHash"] || m["pqzPopHash"] != r["pqzPopHash"] || hx(rd[:]) != r["recordDigest"] ||
			hashTypedData(with(td, "UAPqzKey", key)) != r["pqzKeyDigest"] || hx(kd[:]) != r["pqzKeyDigest"] {
			t.Fatalf("%v typed", r["name"])
		}
		n++
	}
	if n != len(rows(p, "registrations"))+len(rows(p, "kemRecords"))+len(rows(p, "pqzKeyRecords")) {
		t.Fatal("rows")
	}
}

func TestPortable(t *testing.T) {
	p := load(t, "portable.json")
	tags := p["tags"].(obj)
	tg := func(n string) string { return tags[n].(obj)["hash"].(string) }
	kem, pqk := kemPurpose, pqzKeyPurpose
	_, raw1 := tags["KEM_RECORD_TAG"]
	_, raw2 := tags["PQZ_KEY_RECORD_TAG"] // raw record tags are legacy (TS-D3)
	if hx(PopV2Tag[:]) != tg("PURPOSE_POP_V2") || hx(kem[:]) != tg("PURPOSE_KEM") || hx(pqk[:]) != tg("PURPOSE_PQZ_KEY") || raw1 || raw2 {
		t.Fatal("tags")
	}
	n, withPqz, msigs := 0, 0, 0
	for _, r := range rows(p, "registrations") {
		name := r["name"]
		ua := b32(r["ua"])
		if got, err := UAOf(kind(r["kind"]), bs(r["keyData"])); err != nil || hx(got[:]) != r["ua"] {
			t.Fatalf("%v ua", name)
		}
		for _, hashOnly := range []bool{false, true} {
			h, err := register(r, hashOnly)
			if err != nil {
				t.Fatalf("%v: %v", name, err)
			}
			portable := PortableRecordDigest(ua, kind(r["kind"]), h.PqzKeyHash, h.KemRecordHash)
			reg := RegistrationDigest(ua, kind(r["kind"]), h.PqzKeyHash, h.KemRecordHash, h.PqzPopHash)
			msg, _ := UAMessage(kind(r["kind"]), PopV2Tag, reg)
			if hx(h.PqzKeyHash[:]) != r["pqzKeyHash"] || hx(h.PqzPopHash[:]) != r["attrs"].(obj)["pqzPopHash"] ||
				hx(h.KemRecordHash[:]) != r["kemRecordHash"] || hx(h.PortableRecordDigest[:]) != r["portableRecordDigest"] ||
				hx(h.RegistrationDigest[:]) != r["registrationDigest"] || hx(h.Message[:]) != r["popMessage"] ||
				portable != h.PortableRecordDigest || reg != h.RegistrationDigest || msg != h.Message ||
				hxp(h.MemberDigest) != opt(r, "memberDigest") {
				t.Fatalf("%v (hashOnly %v)", name, hashOnly)
			}
		}
		a := r["attrs"].(obj)
		if pk := bs(a["pqzKey"]); len(pk) > 0 {
			withPqz++
			m, err := PqzRegMessage(kind(r["kind"]), ua, pk, bs(a["kemPk"]))
			want, _ := UAMessage(0x0142, PopV2Tag, b32(r["portableRecordDigest"])) // TS-D3: R_REG over the typed UAPortableRecord
			if err != nil || hx(m[:]) != r["pqzRegMessage"] || m != want {
				t.Fatalf("%v pqzRegMessage", name)
			}
		} else if b32(r["pqzRegMessage"]) != ([32]byte{}) {
			t.Fatalf("%v pqzRegMessage not zero", name)
		}
		if kind(r["kind"]) == 0x0120 {
			msigs++
		}
		n++
	}
	if n != len(rows(p, "registrations")) || withPqz != 8 || msigs != 6 {
		t.Fatalf("counts %d %d %d", n, withPqz, msigs)
	}
	// mldsa87 (CTR-UA-0039), fndsa1024 (CTR-UA-0040): holders, read here and in the record tests: a registration with its KEM
	// register key, KEM records v1-v3, PQZ key records at the four sets
	for _, k := range []uint16{0x0134, 0x0135} {
		var got [3]int
		for i, s := range []string{"registrations", "kemRecords", "pqzKeyRecords"} {
			for _, r := range rows(p, s) {
				if kind(r["kind"]) == k {
					got[i]++
				}
			}
		}
		if got != [3]int{1, 3, 4} {
			t.Fatalf("%#x rows %v", k, got)
		}
	}
}

func TestMembershipRows(t *testing.T) {
	p := load(t, "portable.json")
	if len(rows(p, "memberships")) != 6 {
		t.Fatal("memberships")
	}
	for _, r := range rows(p, "memberships") {
		ua := b32(r["ua"])
		d := MembershipDigest(ua, b32(r["member"]))
		m, err := UAMessage(0x0120, membershipPurpose, d)
		md := MemberDigest(ua, m)
		if err != nil || hx(d[:]) != r["digest"] || hx(m[:]) != r["message"] || hx(md[:]) != r["memberDigest"] {
			t.Fatalf("membership %v", r["name"])
		}
	}
}

// CTR-UA-0044: every updateMsig row: the typed digest, the message and memberDigest a derived member signs.
func TestMsigUpdateRows(t *testing.T) {
	p := load(t, "portable.json")
	if len(rows(p, "msigUpdates")) != 4 {
		t.Fatal("msigUpdates")
	}
	for _, r := range rows(p, "msigUpdates") {
		var members []MsigMember
		for _, m := range r["members"].([]any) {
			o := m.(obj)
			members = append(members, MsigMember{kind(o["kind"]), bs(o["id"]), uint16(o["weight"].(float64))})
		}
		e, err := strconv.ParseUint(r["enabled"].(string), 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		ua := b32(r["ua"])
		d := MsigUpdateDigest(ua, b32(r["chainUid"]), b20(r["registry"]), uint64(r["version"].(float64)), uint16(r["threshold"].(float64)),
			members, w32(e), uint64(r["validUntilBlock"].(float64)))
		m, err := UAMessage(0x0120, msigUpdatePurpose, d)
		md := MemberDigest(ua, m)
		if err != nil || hx(d[:]) != r["digest"] || hx(m[:]) != r["message"] || hx(md[:]) != r["memberDigest"] {
			t.Fatalf("msig update %v", r["name"])
		}
	}
}

func TestKemRecord(t *testing.T) {
	p := load(t, "portable.json")
	for _, r := range rows(p, "kemRecords") {
		ua, pk := b32(r["ua"]), bs(r["kemPk"])
		d, err := KemRecordDigest(ua, u64(r["version"]), pk)
		m, err2 := KemRecordMessage(kind(r["kind"]), ua, u64(r["version"]), pk)
		sh, err3 := KemRecordHash(ua, u64(r["version"]), pk)
		want, _ := UAMessage(kind(r["kind"]), kemPurpose, d)
		if err != nil || err2 != nil || err3 != nil || hx(d[:]) != r["digest"] || hx(sh[:]) != r["structHash"] || hx(m[:]) != r["message"] || m != want {
			t.Fatalf("kem %v", r["id"])
		}
		if kind(r["kind"]) == 0x0120 {
			t.Fatalf("kem %v: an msig holds no KEM key (CTR-UA-32)", r["id"])
		}
	}
	if len(rows(p, "kemRecords")) != 12 {
		t.Fatal("kem count")
	}
	// CTR-UA-0032 (T66a): the single PQ kinds only; an msig has no KEM record message
	mq := find(rows(p, "registrations"), "name", "msig-pq/n2048-kmax1024")
	if _, err := KemRecordMessage(0x0120, b32(mq["ua"]), 1, bs(rows(p, "kemRecords")[0]["kemPk"])); err == nil || code(err) != "UAKemHolder" {
		t.Fatalf("msig kem record message: %v", err)
	}
	u := bytes.Repeat([]byte{1}, 32)
	var ua [32]byte
	copy(ua[:], u)
	for _, c := range []struct {
		v    uint64
		pk   []byte
		code string
	}{{0, kemKey(1601, 1), "UAKemVersion"}, {1, kemKey(1600, 1), "UAKemKeyLength"}, {1, kemKey(1602, 1), "UAKemKeyLength"}, {1, nil, "UAKemKeyLength"},
		{1, kemKey(1601, 0), "UAKemScheme"}, {1, kemKey(1601, 2), "UAKemScheme"}, {1, kemKey(1600, 255), "UAKemScheme"}} {
		if _, err := KemRecordDigest(ua, c.v, c.pk); code(err) != c.code {
			t.Fatalf("kem %v: %v", c.code, err)
		}
	}
	// TS-D2: (0, no key) is the zero record's hash; owner 2026-10-31: version 0 with a key is the register key's record
	// (scheme != 0: scheme 0 is UAKemScheme), never a setKemKey record (UAKemVersion)
	th := Keccak256([]byte("UAKemRecord(bytes32 ua,uint64 version,uint8 scheme,bytes32 kemPkHash)"))
	if zeroKem(ua) != Keccak256(th[:], ua[:], make([]byte, 96)) {
		t.Fatal("zero KEM record")
	}
	pk0 := Keccak256(kemKey(1601, 1))
	if h, err := KemRecordHash(ua, 0, kemKey(1601, 1)); err != nil || h != Keccak256(th[:], ua[:], make([]byte, 32), word(1), pk0[:]) {
		t.Fatal("version 0 with a key")
	}
	if _, err := KemRecordHash(ua, 0, kemKey(1601, 0)); code(err) != "UAKemScheme" {
		t.Fatal("version 0 with scheme 0")
	}
	if _, err := KemRecordHash(ua, 1, nil); code(err) != "UAKemKeyLength" {
		t.Fatal("version 1 without a key")
	}
	if _, err := KemRecordDigest(ua, 0, nil); code(err) != "UAKemVersion" {
		t.Fatal("the zero record is not signed")
	}
	// known answer shared with ua-rs: pins the 8-byte version word
	if d, err := KemRecordDigest(ua, ^uint64(0), kemKey(1601, 1)); err != nil || hx(d[:]) != "0xa17c0532a09c93de7c5e12d26f41156791c52c21a0a791ed8a36634f03930123" {
		t.Fatal("max version")
	}
	if c := ChainKeyHash(1<<40 + 7); hx(c[:]) != "0x6e45d591a544f53396f6e86d49f5809196c5725f9d99dbd2ca97f9925c7ce950" { // keccak256("evm:1099511627783")
		t.Fatal("chain key hash")
	}
}

// Group 3g: portable.json pqzKeyVersions by digest, message and args; the builder's refusals on pqzKeyVersionNegatives.
func TestPqzKeyVersions(t *testing.T) {
	p := load(t, "portable.json")
	regs, zero, vers := rows(p, "registrations"), rows(p, "pqzKeyRecords"), rows(p, "pqzKeyVersions")
	if len(vers) != 16 {
		t.Fatal("rows")
	}
	storedOf := func(r obj, versions []uint64) (s []StoredPqzKey) {
		base := strings.Split(r["name"].(string), "/")[0]
		for _, v := range versions {
			name := fmt.Sprintf("%s/%v", base, r["set"])
			src := zero
			if v > 0 {
				name, src = fmt.Sprintf("%s/v%d/%v", base, v, r["set"]), vers
			}
			s = append(s, StoredPqzKey{v, b32(find(src, "name", name)["pqzKeyHash"])})
		}
		return
	}
	for _, r := range vers {
		ua, h, ph, v, k := b32(r["ua"]), b32(r["pqzKeyHash"]), b32(r["pqzPopHash"]), uint64(r["version"].(float64)), kind(r["kind"])
		kd := bs(find(regs, "ua", r["ua"])["keyData"])
		want := []uint64{0}
		if v == 2 {
			want = []uint64{0, 1}
		}
		g, err := PqzKeyVersionRecordMessage(k, ua, kd, v, bs(r["pqzKey"]), nil, ph[:], storedOf(r, want), nil)
		if err != nil {
			t.Fatalf("%v: %v", r["name"], err)
		}
		if hx(g.PqzKeyHash[:]) != r["pqzKeyHash"] || hx(g.VersionDigest[:]) != r["versionDigest"] || hx(g.RecordDigest[:]) != r["recordDigest"] ||
			hx(g.Message[:]) != r["message"] || hx(g.PqzRegMessage[:]) != r["pqzRegMessage"] || hxp(g.MemberDigest) != opt(r, "memberDigest") ||
			g.VersionDigest != PqzKeyVersionDigest(ua, v, h) || g.RecordDigest != PqzKeyVersionRecordDigest(ua, v, h, ph) ||
			hashTypedData(r["typedData"].(obj)) != r["recordDigest"] {
			t.Fatalf("%v", r["name"])
		}
		sameJSON(t, r["name"].(string), NewSetPqzKeyVersionArgs(ua, v, bs(r["pqzKey"]), ph, recordSig(r)), r["args"])
	}
	negs, n := rows(p, "pqzKeyVersionNegatives"), 0
	if len(negs) != 28 {
		t.Fatal("negatives")
	}
	for _, x := range negs {
		if x["error"] == "UAUnauthorized" {
			continue // a signature's verdict, not the builder's
		}
		m := x["mutation"].(obj)
		r := find(vers, "name", m["row"])
		var versions []uint64
		for _, v := range m["stored"].([]any) {
			versions = append(versions, uint64(v.(float64)))
		}
		key := bs(r["pqzKey"])
		if o, ok := m["set"].(obj)["pqzKey"]; ok {
			key = bs(o)
		}
		_, err := PqzKeyVersionRecordMessage(kind(r["kind"]), b32(r["ua"]), bs(find(regs, "ua", r["ua"])["keyData"]), uint64(r["version"].(float64)), key, nil,
			bs(r["pqzPopHash"]), storedOf(r, versions), nil)
		if code(err) != x["error"] {
			t.Fatalf("%v: %v", x["name"], err)
		}
		n++
	}
	if n != 16 {
		t.Fatalf("builder rows %d", n)
	}
	r := vers[0]
	if _, err := PqzKeyVersionRecordMessage(kind(r["kind"]), b32(r["ua"]), bs(find(regs, "ua", r["ua"])["keyData"]), 0, bs(r["pqzKey"]), nil, bs(r["pqzPopHash"]), nil, nil); code(err) != "UAPqzKeySet" {
		t.Fatal("version 0")
	}
}

func TestPqzKeyRecord(t *testing.T) {
	p := load(t, "portable.json")
	regs := rows(p, "registrations")
	n, msigRows := 0, 0
	for _, r := range rows(p, "pqzKeyRecords") {
		ua, key, hash := b32(r["ua"]), bs(r["pqzKey"]), bs(r["pqzPopHash"])
		k := kind(r["kind"])
		kd := bs(find(regs, "ua", r["ua"])["keyData"])
		pop := bs(find(regs, "set", r["set"])["pqzPop"])
		for _, hashOnly := range []bool{false, true} {
			var g *PqzKeyRecord
			var err error
			if hashOnly {
				g, err = PqzKeyRecordMessage(k, ua, kd, key, nil, hash, false)
			} else {
				g, err = PqzKeyRecordMessage(k, ua, kd, key, pop, nil, false)
			}
			if err != nil {
				t.Fatalf("%v: %v", r["name"], err)
			}
			if hx(g.PqzKeyHash[:]) != r["pqzKeyHash"] || hx(g.PqzPopHash[:]) != r["pqzPopHash"] || hx(g.PqzKeyDigest[:]) != r["pqzKeyDigest"] ||
				hx(g.RecordDigest[:]) != r["recordDigest"] || hx(g.Message[:]) != r["message"] || hx(g.PqzRegMessage[:]) != r["pqzRegMessage"] ||
				g.PqzKeyDigest != PqzKeyDigest(ua, g.PqzKeyHash) || g.RecordDigest != PqzKeyRecordDigest(ua, g.PqzKeyHash, g.PqzPopHash) ||
				(g.MemberDigest != nil) != (k == 0x0120) || hxp(g.MemberDigest) != opt(r, "memberDigest") {
				t.Fatalf("%v (hashOnly %v)", r["name"], hashOnly)
			}
			if k == 0x0120 {
				msigRows++
				if *g.MemberDigest != MemberDigest(ua, g.Message) {
					t.Fatal("member digest")
				}
			}
		}
		if _, err := PqzKeyRecordMessage(k, ua, kd, key, nil, hash, true); code(err) != "UAPqzKeySet" { // write-once
			t.Fatalf("%v write-once", r["name"])
		}
		n++
	}
	if n != len(rows(p, "pqzKeyRecords")) || msigRows != 8 { // 4 msig rows, each with the proof bytes and hash-only
		t.Fatalf("counts %d %d", n, msigRows)
	}
}

// TestNativeMemberTypedDigest (TS-D4): a native msig member signs the record's typed digest itself (what
// eth_signTypedData_v4 of typedData returns), a derived member keeps MemberDigest(ua, message); only under the portable purposes.
func TestNativeMemberTypedDigest(t *testing.T) {
	p := load(t, "portable.json")
	metatx, pop := mustTag(t, "metatx"), mustTag(t, "pop")
	if !IsPortablePurpose(PopV2Tag) || !IsPortablePurpose(kemPurpose) || !IsPortablePurpose(pqzKeyPurpose) || !IsPortablePurpose(membershipPurpose) || IsPortablePurpose(metatx) || IsPortablePurpose(pop) {
		t.Fatal("IsPortablePurpose")
	}
	r := find(rows(p, "registrations"), "name", "msig-pq-native")
	h, err := register(r, false)
	if err != nil || hashTypedData(r["typedData"].(obj)) != hx(h.RegistrationDigest[:]) || *h.MemberDigest != MemberDigest(b32(r["ua"]), h.Message) ||
		*h.MemberDigest == h.RegistrationDigest {
		t.Fatal("native member digest")
	}
	for _, k := range rows(p, "pqzKeyRecords") {
		if k["ua"] == r["ua"] && hashTypedData(k["typedData"].(obj)) != k["recordDigest"] {
			t.Fatalf("%v typed", k["name"])
		}
	}
	n := find(rows(p, "negatives"), "name", "native-personal-sign-under-metatx")
	if IsPortablePurpose(b32(n["mutation"].(obj)["set"].(obj)["purposeTag"])) ||
		find(rows(p, "negatives"), "name", "native-member-personal-sign")["error"] != "UAPoP" {
		t.Fatal("metatx is not portable; personal_sign refused")
	}
}

func mustTag(t *testing.T, p string) [32]byte {
	tg, err := PurposeTag(p)
	if err != nil {
		t.Fatal(err)
	}
	return tg
}

func TestHolderRefusals(t *testing.T) {
	p := load(t, "portable.json")
	regs := rows(p, "registrations")
	run, sigLevel := 0, 0
	for _, n := range rows(p, "negatives") {
		if n["rule"] == "msig-minimal" {
			continue // a registry rule over a full registration (msig minimal form), not a digest-layer row
		}
		name, entry, want := n["name"], n["entry"], n["error"]
		m := n["mutation"].(obj)
		set, _ := m["set"].(obj)
		plain := true
		for k := range set {
			plain = plain && (strings.HasPrefix(k, "attrs.") || k == "pqzPop")
		}
		switch {
		case (entry == "register" || entry == "storePqzPop") && plain:
			row := find(regs, "name", m["row"])
			mut := obj{}
			for k, v := range row {
				mut[k] = v
			}
			attrs := obj{}
			for k, v := range row["attrs"].(obj) {
				attrs[k] = v
			}
			mut["attrs"] = attrs
			for _, o := range []obj{func() obj { w, _ := m["registerWith"].(obj); return w }(), set} { // registerWith first, then the mutation
				for k, v := range o {
					if f, ok := strings.CutPrefix(k, "attrs."); ok {
						attrs[f] = v
					} else {
						mut[k] = v
					}
				}
			}
			got, err := register(mut, false)
			if want == "UAPoP" { // the digest layer accepts it; the PoP of the unmutated row does not cover it
				if err != nil || hx(got.Message[:]) == row["popMessage"] {
					t.Fatalf("%v: %v", name, err)
				}
			} else if err == nil || code(err) != want {
				t.Fatalf("%v: want %v got %v", name, want, err)
			}
			run++
		case entry == "setPqzKey" && (want == "UAPqzKeySet" || want == "UAPqzHolder" || want == "UAPqzPopHash"):
			rec := find(rows(p, "pqzKeyRecords"), "name", m["row"])
			uaHex, hashV := rec["ua"], rec["pqzPopHash"]
			if v, ok := set["ua"]; ok {
				uaHex = v
			}
			if v, ok := set["pqzPopHash"]; ok {
				hashV = v
			}
			holder := find(regs, "ua", uaHex)
			_, err := PqzKeyRecordMessage(kind(holder["kind"]), b32(uaHex), bs(holder["keyData"]), bs(rec["pqzKey"]), nil, bs(hashV), holder["attrs"].(obj)["pqzKey"] != "0x")
			if err == nil || code(err) != want {
				t.Fatalf("%v: want %v got %v", name, want, err)
			}
			run++
		case entry == "setKemKey" && name == "kem-record-of-other-ua":
			// the record of one UA offered for another: the signed message differs, so the signature cannot verify
			k := find(rows(p, "kemRecords"), "id", m["row"])
			target := find(regs, "ua", set["ua"])
			msg, err := KemRecordMessage(kind(target["kind"]), b32(set["ua"]), u64(k["version"]), bs(k["kemPk"]))
			if err != nil || hx(msg[:]) == k["message"] {
				t.Fatalf("%v", name)
			}
			run++
		case entry == "setKemKey" && want == "UAKemHolder":
			// msig-kem-record (CTR-UA-0032): a well-formed record of an msig is refused by its kind, before any signature
			k := find(rows(p, "kemRecords"), "id", m["row"])
			target := find(regs, "ua", set["ua"])
			if kind(target["kind"]) != kind(m["kind"]) {
				t.Fatalf("%v: kind", name)
			}
			if _, err := KemRecordMessage(kind(target["kind"]), b32(set["ua"]), u64(k["version"]), bs(set["kemPk"])); err == nil || code(err) != want {
				t.Fatalf("%v: want %v got %v", name, want, err)
			}
			run++
		default:
			sigLevel++ // signatures / native personal_sign / another record's pop: verified by the signature vectors
		}
	}
	if run != 58 || sigLevel != len(rows(p, "negatives"))-59 { // 59: 58 + the skipped msig-minimal row
		t.Fatalf("negatives %d digest-layer, %d signature-level", run, sigLevel)
	}
	u, key, proof := b32(hx(bytes.Repeat([]byte{1}, 32))), make([]byte, 16384), bytes.Repeat([]byte{7}, 32)
	mq := find(regs, "name", "msig-pq/n2048-kmax1024")
	no := false
	if _, _, err := RegistrationArgs(RegistrationInput{Kind: 0x0120, KeyData: bs(mq["keyData"]), KemPk: kemKey(1601, 1), KemCommit: &no}); err == nil || code(err) != "UAKemHolder" {
		t.Fatalf("msig registration args with a KEM key: %v", err)
	}
	// malformed msig key data is UAKeyData, not "not a holder"; an msig without key data is not a holder
	for _, kd := range [][]byte{{0, 2, 0}, {0, 2, 0, 2, 9, 9}} {
		if _, err := HolderPopMessage(0x0120, u, kd, key, nil, proof, nil); code(err) != "UAKeyData" {
			t.Fatalf("msig key data %x", kd)
		}
	}
	for _, c := range []struct {
		kind               uint16
		kd, key, pop, hash []byte
		kemPk              []byte
		code               string
	}{
		{0x0120, nil, key, nil, proof, nil, "UAPqzHolder"},
		{0x0130, nil, key, nil, make([]byte, 31), nil, "UAPqzPopHash"},
		{0x0130, nil, key, []byte{}, nil, nil, "UAPqzPopHash"},
		{0x0130, nil, make([]byte, 100), nil, proof, nil, "UAKeyData"},
		{0x0130, nil, nil, nil, nil, kemKey(1600, 1), "UAKemKeyLength"},
		{0x0130, nil, nil, nil, nil, kemKey(1601, 0), "UAKemScheme"},
		{0x0101, nil, nil, nil, nil, kemKey(1601, 1), "UAKemHolder"},
		// CTR-UA-0032: a PQ-eligible msig holds a PQZ key but no KEM key
		{0x0120, bs(mq["keyData"]), nil, nil, nil, kemKey(1601, 1), "UAKemHolder"},
	} {
		if _, err := HolderPopMessage(c.kind, u, c.kd, c.key, c.pop, c.hash, c.kemPk); err == nil || code(err) != c.code {
			t.Fatalf("refusal %+v: %v", c, err)
		}
	}
	// a zero-length proof hash is absent (same as no hash)
	a, _ := HolderPopMessage(0x0130, u, nil, nil, nil, nil, nil)
	b, _ := HolderPopMessage(0x0130, u, nil, nil, nil, []byte{}, nil)
	if a.Message != b.Message {
		t.Fatal("empty proof hash is absent")
	}
}

// kemKey is n bytes: the scheme byte, then zeros.
// CTR-UA-0079: every `admission` row of pqchat/tree.json, through the check and the record builder.
func TestKemAdmission(t *testing.T) {
	a := load(t, "../pqchat/tree.json")["admission"].(obj)
	accepted, refused := rows(a, "accepted"), rows(a, "refused")
	if len(accepted) < 5 || len(refused) < 15 {
		t.Fatal("admission rows", len(accepted), len(refused))
	}
	for _, r := range accepted {
		if _, err := KemRecordDigest([32]byte{1}, 1, bs(r["kemPk"])); err != nil || KemAdmission(bs(r["kemPk"])) != "" {
			t.Fatal(r["name"], err)
		}
	}
	for _, r := range refused {
		want, ok := map[string]string{"wrong scheme byte": "UAKemScheme", "wrong length": "UAKemKeyLength"}[r["error"].(string)]
		if !ok {
			want = "UAKemCheck"
		}
		if _, err := KemRecordDigest([32]byte{1}, 1, bs(r["kemPk"])); code(err) != want || KemAdmission(bs(r["kemPk"])) != r["error"] {
			t.Fatal(r["name"], err)
		}
	}
}

func kemKey(n int, scheme byte) []byte {
	k := make([]byte, n)
	k[0], k[n-1] = scheme, 9 // pk_X the public check admits (CTR-UA-0079)
	return k
}

// memberSigs is abi.encode(MemberSig[]) (the vectors' byte form of an msig pop / sig) back to the typed list.
func memberSigs(blob []byte) []MemberSig {
	out := []MemberSig{}
	if len(blob) == 0 {
		return out
	}
	w := func(o int) int {
		v := 0
		for _, c := range blob[o+24 : o+32] {
			v = v<<8 | int(c)
		}
		return v
	}
	base := w(0)
	for i := 0; i < w(base); i++ {
		t := base + 32 + w(base+32+32*i)
		field := func(k int) []byte { o := t + w(t+32*k); return blob[o+32 : o+32+w(o)] }
		out = append(out, MemberSig{Index: uint16(w(t)), Members: []InnerSig{}, Sig: field(2)})
	}
	return out
}

func regInput(row obj) RegistrationInput {
	a := row["attrs"].(obj)
	in := RegistrationInput{Kind: kind(row["kind"]), KeyData: bs(row["keyData"]), PqzKey: bs(a["pqzKey"]), PqzPopHash: bs(a["pqzPopHash"]),
		PqzPop: bs(row["pqzPop"]), KemPk: bs(a["kemPk"])}
	if in.Kind == 0x0120 {
		in.Members = memberSigs(bs(row["pop"]))
	} else {
		in.Pop = bs(row["pop"])
	}
	return in
}

func recordSig(r obj) UASig {
	if kind(r["kind"]) == 0x0120 {
		return NewUASig(nil, nil, memberSigs(bs(r["sig"])))
	}
	return NewUASig(nil, bs(r["sig"]), nil)
}

// sameJSON: the named JSON of v equals the vector row.
func sameJSON(t *testing.T, name string, v, want any) {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var got any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%s: named arguments differ", name)
	}
}

// typed-signing R1 / R1b: the registry's explicit arguments, as clientkeys registrationArgs and ua-rs registration_args.
func TestRegistrationArgsTyped(t *testing.T) {
	p := load(t, "portable.json")
	yes, no, commits := true, false, 0
	for _, row := range rows(p, "registrations") {
		name := row["name"].(string)
		in := regInput(row)
		in.KemCommit = &no
		args, fill, err := RegistrationArgs(in)
		if err != nil || fill != nil {
			t.Fatal(name, err, fill)
		}
		sameJSON(t, name, args, row["args"])
		c, ok := row["kemCommit"].(obj)
		if !ok {
			continue
		}
		in.KemCommit = &yes
		if args, fill, err = RegistrationArgs(in); err != nil || fill == nil {
			t.Fatal(name, err)
		}
		sameJSON(t, name, args, c["register"])
		sameJSON(t, name, fill, c["fill"])
		commits++
	}
	if commits != 7 { // + mldsa87, fndsa1024; msig-pq/<set> without a KEM key (CTR-UA-0032)
		t.Fatal(commits)
	}
	for _, k := range rows(p, "kemRecords") {
		a, err := NewSetKemKeyArgs(b32(k["ua"]), u64(k["version"]), bs(k["kemPk"]), recordSig(k))
		if err != nil {
			t.Fatal(err)
		}
		sameJSON(t, k["id"].(string), a, k["args"])
	}
	for _, r := range rows(p, "pqzKeyRecords") {
		sameJSON(t, r["name"].(string), NewSetPqzKeyArgs(b32(r["ua"]), bs(r["pqzKey"]), b32(r["pqzPopHash"]), recordSig(r)), r["args"])
	}
	if _, err := KemKeyOf(bytes.Repeat([]byte{1}, 32)); code(err) != "UAKemKeyLength" {
		t.Fatal(err)
	}
}

// PRV L6: the registry's KEM key check runs before a form is chosen; a setKemKey without a key is no call.
func TestMalformedKemRefused(t *testing.T) {
	kem := func(head byte, n int) []byte { k := bytes.Repeat([]byte{0x5a}, n); k[0] = head; return k }
	yes, no := true, false
	for _, commit := range []*bool{&yes, &no, nil} {
		for want, kemPk := range map[string][]byte{"UAKemKeyLength": kem(1, 40), "UAKemScheme": kem(2, 1601)} {
			in := RegistrationInput{Kind: 0x0130, KeyData: bytes.Repeat([]byte{0x5a}, 1312), KemPk: kemPk, KemCommit: commit}
			if _, _, err := RegistrationArgs(in); code(err) != want {
				t.Fatal(want, err)
			}
		}
	}
	if _, err := NewSetKemKeyArgs([32]byte{1}, 1, nil, NewUASig(nil, nil, nil)); code(err) != "UAKemKeyLength" {
		t.Fatal(err)
	}
}

// The hash commit only when the full call does not fit one transaction (owner 2026-10-31; X0: PQZH n2560-kmax16384 with a PQZ
// key and a KEM key): the figures of clientkeys, ua-rs and forge test_r1_kemHashCommitFits.
func TestRegistrationHashCommitWhenOverLimit(t *testing.T) {
	proof := func(set string) int {
		raw, err := os.ReadFile("../../smartcontracts/evm/test/vectors/pqz-gas/" + set + ".json")
		if err != nil {
			t.Fatal(err)
		}
		var g obj
		if err := json.Unmarshal(raw, &g); err != nil {
			t.Fatal(err)
		}
		return int(g["pqzh"].(obj)["REGISTER"].(obj)["proof"].(float64))
	}
	x5a := func(n int) []byte { return bytes.Repeat([]byte{0x5a}, n) }
	kemPk := x5a(1601)
	kemPk[0] = 1
	input := func(set string, n int) RegistrationInput {
		return RegistrationInput{Kind: 0x0131, KeyData: x5a(1952), PqzKey: x5a(n), PqzPop: x5a(proof(set)), KemPk: kemPk, Pop: x5a(3309)}
	}
	if RegisterCalldataLimit != 261_909 {
		t.Fatal(RegisterCalldataLimit)
	}
	x, no := input("n2560-kmax16384", 20480), false
	x.KemCommit = &no
	full, fill, err := RegistrationArgs(x)
	if err != nil || fill != nil || full.CalldataLength() != 262_180 {
		t.Fatal(err, fill, full.CalldataLength())
	}
	x.KemCommit = nil
	auto, fill, err := RegistrationArgs(x)
	if err != nil || fill == nil || auto.CalldataLength() != 260_612 || fill.CalldataLength() != 2020 {
		t.Fatal(err, fill)
	}
	id, _ := UAOf(0x0131, x.KeyData)
	if !bytes.Equal(fill.UA, id[:]) || !bytes.Equal(fill.Kem.MlkemEk, kemPk[1:1569]) || !bytes.Equal(fill.Kem.X25519, kemPk[1569:]) {
		t.Fatal("fill")
	}
	if _, fill, err = RegistrationArgs(input("n2304-kmax4096", 18432)); err != nil || fill != nil {
		t.Fatal("under the limit: the full key", err)
	}
}

// R1b (TS-D13): webauthn-p256 / MuSig2 / FROST through registerWebAuthn / registerMuSig2 / registerFrost, typed keys that assemble
// to the packed key data (kinds.json valid rows), calldata as cast 1.8.5 (no attributes, 32-byte pop).
func TestRegistrationArgsTypedKeys(t *testing.T) {
	k := load(t, "kinds.json")
	u16be := func(n int) []byte { return []byte{byte(n >> 8), byte(n)} }
	n := 0
	for _, v := range rows(k, "valid") {
		var entry string
		size := 0
		switch kind(v["kind"]) {
		case 0x0100:
			entry, size = "registerWebAuthn", 644
		case 0x0110, 0x0112:
			entry, size = "registerMuSig2", 1188
		case 0x0111, 0x0113:
			entry, size = "registerFrost", 2372
		default:
			continue
		}
		d := bs(v["keyData"])
		a, _, err := RegistrationArgs(RegistrationInput{Kind: kind(v["kind"]), KeyData: d, Pop: make([]byte, 32)})
		if err != nil || a.Entry != entry || a.CalldataLength() != size {
			t.Fatal(v["name"], err, a.CalldataLength())
		}
		if entry == "registerWebAuthn" { // ZAP-0054 (Task 25c): a non-empty paymentKems counts (1604 B, as cast calldata)
			ms := []MemberSig{{Index: 2, Members: []InnerSig{{Index: 3, Sig: Hex{0x66}}}, Sig: Hex{0x77}}}
			kem := KemKey{Scheme: 1, MlkemEk: Hex{0x11, 0x22}, X25519: make(Hex, 32)}
			a.Attrs.PaymentKems = []UAPaymentKemAttr{{1, 7, kem, NewUASig([]byte{0x33}, []byte{0x44, 0x55}, ms)}}
			if a.CalldataLength() != 1604 {
				t.Fatal("paymentKems", a.CalldataLength())
			}
		}
		var packed []byte
		switch key := a.Key.(type) {
		case *WebAuthnKey:
			packed = append(append(append(packed, key.X...), key.Y...), key.RpIdHash...)
		case *MuSig2Key:
			packed = append(append(packed, key.AggKey...), u16be(len(key.MemberKeys))...)
			for _, m := range key.MemberKeys {
				packed = append(packed, m...)
			}
		case *FrostKey:
			packed = append(append(append(packed, key.GroupKey...), u16be(int(key.Threshold))...), u16be(len(key.Members))...)
			for _, m := range key.Members {
				for _, c := range m.Commitments {
					packed = append(packed, c...)
				}
				packed = append(append(packed, m.R...), m.Z...)
			}
		}
		if !bytes.Equal(packed, d) {
			t.Fatal(v["name"], "the typed key is the packed key data")
		}
		n++
	}
	if n != 6 {
		t.Fatal(n)
	}
	a, _, err := RegistrationArgs(RegistrationInput{Kind: 0x0101, KeyData: bs(rows(k, "valid")[1]["keyData"])})
	if err != nil || a.Entry != "register" {
		t.Fatal(err)
	}
}

// Nested msig: nested.json, the rows forge runs on the registry (spec 2026-11-02-msig-nested). No signature is verified here.
func nestedKeys(n obj) Inner {
	return func(id [32]byte) []byte {
		for _, r := range rows(n, "registrations") {
			if kind(r["kind"]) == 0x0120 && b32(r["ua"]) == id {
				return bs(r["keyData"])
			}
		}
		return nil
	}
}

func slotsOf(list any) []MemberSig {
	slots := []MemberSig{}
	for _, s := range list.([]any) {
		m := s.(obj)
		inner := []InnerSig{}
		for _, x := range m["members"].([]any) {
			inner = append(inner, InnerSig{uint16(x.(obj)["index"].(float64)), bs(x.(obj)["sig"])})
		}
		slots = append(slots, MemberSig{uint16(m["index"].(float64)), inner, bs(m["sig"])})
	}
	return slots
}

// slotsLen is `Σ slots` of abi.encode(MemberSig[]) as the library counts it: signing slot 192 + ⌈sig/32⌉×32, msig slot 192 + Σ leaves,
// leaf 128 + ⌈sig/32⌉×32.
func slotsLen(list any) int {
	full, none := SetKemKeyArgs{Sig: NewUASig(nil, nil, slotsOf(list))}, SetKemKeyArgs{}
	return full.CalldataLength() - none.CalldataLength()
}

func TestNestedEligibility(t *testing.T) {
	n := load(t, "nested.json")
	for _, r := range rows(n, "eligibility") {
		in := r["inner"].(obj)
		got, err := MsigPqzEligibleWith(bs(r["keyData"]), func(id [32]byte) []byte { return bs(in[hxp(&id)]) })
		if err != nil || got != r["eligible"].(bool) {
			t.Fatalf("%v: %v %v", r["reason"], got, err)
		}
		if _, err := MsigPqzEligible(bs(r["keyData"])); code(err) != "UAMemberUnknown" {
			t.Fatalf("the key data alone: %v", err)
		}
	}
}

func TestNestedStructures(t *testing.T) {
	n := load(t, "nested.json")
	if got := len(rows(n, "structures")); got != 2 {
		t.Fatal(got)
	}
	for _, s := range rows(n, "structures") {
		name, d := s["name"].(string), bs(s["keyData"])
		id, err := UAOf(0x0120, d)
		if err != nil || hxp(&id) != s["ua"] {
			t.Fatal(name, err)
		}
		st, err := MsigStructureOf(d)
		if err != nil {
			t.Fatal(name, err)
		}
		sameJSON(t, name, st, s["structure"])
		_, err = MsigPqzEligibleWith(d, nestedKeys(n))
		var e *Error
		if !errors.As(err, &e) || e.Code != s["error"] || e.Reason != s["member"] {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestNestedRegistrations(t *testing.T) {
	n := load(t, "nested.json")
	all := append(rows(n, "registrations"), rows(n, "afterAcceptance")...)
	if len(all) != 17 {
		t.Fatal(len(all))
	}
	yes, no := true, false
	for _, r := range all {
		name, k, a := r["name"].(string), kind(r["kind"]), r["attrs"].(obj)
		ua, kem := b32(r["ua"]), bs(a["kemPk"])
		id, err := UAOf(k, bs(r["keyData"]))
		if err != nil || id != ua {
			t.Fatal(name, err)
		}
		p, err := HolderPopMessageWith(k, ua, bs(r["keyData"]), nil, nil, nil, kem, nestedKeys(n))
		if err != nil {
			t.Fatal(name, err)
		}
		got := []string{hxp(&p.KemRecordHash), hxp(&p.PortableRecordDigest), hxp(&p.RegistrationDigest), hxp(&p.Message)}
		if want := []string{r["kemRecordHash"].(string), r["portableRecordDigest"].(string), r["registrationDigest"].(string), r["popMessage"].(string)}; !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: %v", name, got)
		}
		in := RegistrationInput{Kind: k, KeyData: bs(r["keyData"]), KemPk: kem, KemCommit: &no}
		if k == 0x0120 {
			in.Members = slotsOf(r["args"].(obj)["pop"])
			if want, _ := r["memberDigest"].(string); hxp(p.MemberDigest) != want {
				t.Fatal(name, "memberDigest")
			}
			if len(in.Members) > 0 && slotsLen(r["args"].(obj)["pop"])+64 != len(bs(r["pop"])) {
				t.Fatal(name, "slot sizes")
			}
			// owner 2026-11-03: memberSigHashOf per slot, the hash of the bytes its UAMemberSig carries
			hs := r["memberSigHashes"].([]any)
			if len(hs) != len(in.Members) {
				t.Fatal(name, "memberSigHashes")
			}
			for i, s := range in.Members {
				b := []byte(s.Sig)
				if len(s.Members) > 0 {
					b = EncodeInnerSigs(s.Members)
				}
				h := Keccak256(b)
				if e := hs[i].(obj); uint16(e["index"].(float64)) != s.Index || hx(h[:]) != e["hash"] {
					t.Fatal(name, "memberSigHashes", i)
				}
			}
		} else {
			in.Pop = bs(r["pop"])
		}
		args, _, err := RegistrationArgs(in)
		if err != nil {
			t.Fatal(name, err)
		}
		sameJSON(t, name, args, r["args"])
		if c, ok := r["kemCommit"].(obj); ok {
			in.KemCommit = &yes
			args, fill, err := RegistrationArgs(in)
			if err != nil {
				t.Fatal(name, err)
			}
			sameJSON(t, name, args, c["register"])
			sameJSON(t, name, fill, c["fill"])
		}
		ds, _ := r["innerDigests"].([]any)
		for _, x := range ds {
			d := x.(obj)
			md, err := InnerDigest(b32(d["inner"]), b32(r["memberDigest"]))
			if err != nil || hxp(&md) != d["memberDigest"] {
				t.Fatalf("%v: inner digest", r["name"])
			}
		}
	}
}

func TestNestedRecords(t *testing.T) {
	n := load(t, "nested.json")
	kem, pqz := rows(n, "kemRecords"), rows(n, "pqzKeyRecords")
	if len(kem) != 0 || len(pqz) != 4 { // CTR-UA-0032 (T66a): an msig holds no KEM key, so no KEM record
		t.Fatal(len(kem), len(pqz))
	}
	pq := find(rows(n, "registrations"), "name", "msig-nested-pq")
	if _, err := KemRecordMessage(0x0120, b32(pq["ua"]), 1, kemKey(1601, 1)); err == nil || code(err) != "UAKemHolder" {
		t.Fatalf("nested msig kem record message: %v", err)
	}
	if _, err := HolderPopMessageWith(0x0120, b32(pq["ua"]), bs(pq["keyData"]), nil, nil, nil, kemKey(1601, 1), nestedKeys(n)); err == nil || code(err) != "UAKemHolder" {
		t.Fatalf("nested msig holder pop with a KEM key: %v", err)
	}
	for _, r := range kem {
		name, k, ua, v, pk := r["id"].(string), kind(r["kind"]), b32(r["ua"]), u64(r["version"]), bs(r["kemPk"])
		h, err := KemRecordHash(ua, v, pk)
		if err != nil {
			t.Fatal(name, err)
		}
		d, err := KemRecordDigest(ua, v, pk)
		if err != nil {
			t.Fatal(name, err)
		}
		m, err := KemRecordMessage(k, ua, v, pk)
		if err != nil {
			t.Fatal(name, err)
		}
		md := MemberDigest(ua, m)
		if hxp(&h) != r["structHash"] || hxp(&d) != r["digest"] || hxp(&m) != r["message"] || hxp(&md) != r["memberDigest"] {
			t.Fatal(name)
		}
		list := r["args"].(obj)["sig"].(obj)["members"]
		a, err := NewSetKemKeyArgs(ua, v, pk, NewUASig(nil, nil, slotsOf(list)))
		if err != nil {
			t.Fatal(name, err)
		}
		sameJSON(t, name, a, r["args"])
		if slotsLen(list)+64 != len(bs(r["sig"])) {
			t.Fatal(name, "slot sizes")
		}
	}
	for _, r := range pqz {
		name, ua, key := r["name"].(string), b32(r["ua"]), bs(r["pqzKey"])
		g, err := PqzKeyRecordMessageWith(kind(r["kind"]), ua, nestedKeys(n)(ua), key, nil, bs(r["pqzPopHash"]), false, nestedKeys(n))
		if err != nil {
			t.Fatal(name, err)
		}
		got := []string{hxp(&g.PqzKeyHash), hxp(&g.PqzKeyDigest), hxp(&g.RecordDigest), hxp(&g.Message), hxp(&g.PqzRegMessage), hxp(g.MemberDigest)}
		want := []string{r["pqzKeyHash"].(string), r["pqzKeyDigest"].(string), r["recordDigest"].(string), r["message"].(string), r["pqzRegMessage"].(string), r["memberDigest"].(string)}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: %v", name, got)
		}
		list := r["args"].(obj)["sig"].(obj)["members"]
		sameJSON(t, name, NewSetPqzKeyArgs(ua, key, b32(r["pqzPopHash"]), NewUASig(nil, nil, slotsOf(list))), r["args"])
		if slotsLen(list)+64 != len(bs(r["sig"])) {
			t.Fatal(name, "slot sizes")
		}
	}
}

func TestNestedMemberships(t *testing.T) {
	n := load(t, "nested.json")
	if got := len(rows(n, "memberships")); got != 4 {
		t.Fatal(got)
	}
	tag, _ := PurposeTag("membership")
	for _, m := range rows(n, "memberships") {
		d := MembershipDigest(b32(m["ua"]), b32(m["member"]))
		msg, err := UAMessage(0x0120, tag, d)
		md := MemberDigest(b32(m["ua"]), msg)
		if err != nil || hxp(&d) != m["digest"] || hxp(&msg) != m["message"] || hxp(&md) != m["memberDigest"] {
			t.Fatalf("%v", m["name"])
		}
	}
}

// CTR-UA-0037: the bytes of UAMemberSig give back the slot, an msig slot its list, with no new signature.
func TestNestedReplay(t *testing.T) {
	n := load(t, "nested.json")
	refused := func(keyData []byte, index uint16, stored []byte) {
		t.Helper()
		if _, err := ReplayedMemberSig(keyData, index, stored); code(err) != "UAUnauthorized" {
			t.Fatal(err)
		}
	}
	replays := 0
	for _, m := range rows(n, "memberships") {
		name, index, key, stored := m["name"].(string), uint16(m["index"].(float64)), nestedKeys(n)(b32(m["ua"])), bs(m["stored"])
		if h := Keccak256(stored); hx(h[:]) != m["storedHash"] {
			t.Fatal(name, "storedHash")
		}
		slot, err := ReplayedMemberSig(key, index, stored)
		if err != nil {
			t.Fatal(name, err)
		}
		sameJSON(t, name, slot, obj{"index": m["index"], "members": m["members"], "sig": m["sig"]})
		refused(key, 16, nil)
		if len(m["members"].([]any)) == 0 {
			continue
		}
		replays++
		if hx(EncodeInnerSigs(slot.Members)) != m["stored"] {
			t.Fatal(name)
		}
		refused(key, index, append(bytes.Clone(stored), 0))
		refused(key, index, nil)
		wide := bytes.Clone(stored)
		wide[64+32+29] = 1 // a leaf index over uint16
		refused(key, index, wide)
		// CTR-UA-0074: the list followed by the member's version tag gives the tag back; 8 zero bytes refused
		tag := []byte{0, 0, 0, 0, 0, 0, 0, 2}
		got, err := ReplayedMemberSig(key, index, append(bytes.Clone(stored), tag...))
		if err != nil || hx(got.Sig) != hx(tag) || hx(EncodeInnerSigs(got.Members)) != m["stored"] {
			t.Fatal(name, "tagged", err)
		}
		refused(key, index, append(bytes.Clone(stored), make([]byte, 8)...))
	}
	if replays != 1 {
		t.Fatal(replays)
	}
}

func TestNestedAuthorizations(t *testing.T) {
	n := load(t, "nested.json")
	if got := len(rows(n, "authorizations")); got != 5 {
		t.Fatal(got)
	}
	for _, a := range rows(n, "authorizations") {
		name := a["name"].(string)
		msg, err := UAMessage(0x0120, b32(a["purposeTag"]), b32(a["digest"]))
		md := MemberDigest(b32(a["ua"]), msg)
		if err != nil || hxp(&md) != a["memberDigest"] {
			t.Fatal(name, err)
		}
		list := a["uaSig"].(obj)["members"]
		sameJSON(t, name, NewUASig(nil, nil, slotsOf(list)), a["uaSig"])
		if slotsLen(list)+64 != len(bs(a["sig"])) {
			t.Fatal(name, "slot sizes")
		}
	}
}

// Shape and size only: these refusals are the registry's, this library verifies no signature.
func TestNestedNegatives(t *testing.T) {
	n := load(t, "nested.json")
	if got := len(rows(n, "negatives")); got != 13 {
		t.Fatal(got)
	}
	no := false
	for _, x := range rows(n, "negatives") {
		name := x["name"].(string)
		var r obj
		for _, c := range append(rows(n, "registrations"), rows(n, "afterAcceptance")...) {
			if c["name"] == x["row"] {
				r = c
			}
		}
		args, _, err := RegistrationArgs(RegistrationInput{Kind: 0x0120, KeyData: bs(r["keyData"]), KemPk: bs(r["attrs"].(obj)["kemPk"]), Members: slotsOf(x["popTyped"]), KemCommit: &no})
		if err != nil {
			t.Fatal(name, err)
		}
		sameJSON(t, name, args.Pop, x["popTyped"])
		// inner-slot-not-accepted: afterAcceptance's own pop, refused by the state (its inner slot not accepted yet), not by its bytes
		if (x["pop"] == r["pop"]) != (name == "inner-slot-not-accepted") || slotsLen(x["popTyped"])+64 != len(bs(x["pop"])) {
			t.Fatal(name)
		}
	}
}

// governance T14: every row of governance_bits.json against GovernanceBits, both ways, each with its sentences.
func TestGovernanceBitsRows(t *testing.T) {
	raw, err := os.ReadFile("../../smartcontracts/vectors/governance/governance_bits.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Bits []struct {
			Bit       int               `json:"bit"`
			Name      string            `json:"name"`
			Type      string            `json:"type"`
			Sentences map[string]string `json:"sentences"`
		} `json:"bits"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Bits) != len(GovernanceBits) {
		t.Fatalf("%d rows in the file, %d in GovernanceBits", len(v.Bits), len(GovernanceBits))
	}
	for i, r := range v.Bits {
		if r.Bit != i || (GovernanceBit{r.Name, r.Type}) != GovernanceBits[i] {
			t.Errorf("bit %d: file %d %q %q, table %+v", i, r.Bit, r.Name, r.Type, GovernanceBits[i])
		}
		if len(r.Sentences) == 0 {
			t.Errorf("bit %d: no sentence", i)
		}
		for k, s := range r.Sentences {
			if s == "" {
				t.Errorf("bit %d: %s empty", i, k)
			}
		}
	}
}

// TestBlsMulti: bls12381-multi (0x0121, spec 2026-11-19-bls12381-multi §2): kinds.json's ten valid rows (d, s, the stored ua ‖ s,
// keyOf, the typed key; Review Focus 1's weights {65535, 65535}), its 18 refusals (TestInvalidRows), portable.json
// blsMultiRegistrations (registerBlsMulti's named args, the calldata length). This library verifies no BLS signature, so
// groups.json's signature rows are not its.
func TestBlsMulti(t *testing.T) {
	if !HasSurplusForm(0x0121) || HasSurplusForm(0x0106) || HasSurplusForm(0x0120) {
		t.Fatal("surplus form")
	}
	n := 0
	for _, r := range rows(load(t, "kinds.json"), "valid") {
		if kind(r["kind"]) != 0x0121 {
			continue
		}
		name := r["name"].(string)
		d := bs(r["keyData"])
		if err := ValidateKeyData(0x0121, d, false); err != nil {
			t.Fatal(name, err)
		}
		s, err := BlsMultiCompress(d)
		if err != nil || hx(s) != r["compressed"] {
			t.Fatal(name, err)
		}
		if e, err := BlsMultiExpand(s); err != nil || !bytes.Equal(e, d) {
			t.Fatal(name, err)
		}
		ua, err := UAOf(0x0121, d)
		if err != nil || hx(append(ua[:], s...)) != r["stored"] || hx(d[:256]) != r["keyOf"] {
			t.Fatal(name, err)
		}
		k, err := TypedKey(0x0121, d)
		if err != nil {
			t.Fatal(name, err)
		}
		bk := k.(*BlsMultiKey)
		packed := append(append([]byte{}, bk.AggKey...), byte(bk.Threshold>>8), byte(bk.Threshold), 0, byte(len(bk.Members)))
		for _, m := range bk.Members {
			packed = append(append(packed, m.Key...), byte(m.Weight>>8), byte(m.Weight))
		}
		if !bytes.Equal(packed, d) {
			t.Fatal(name, "typed key")
		}
		n++
	}
	if n != 10 {
		t.Fatal(n)
	}
	bad := append([]byte{1}, bs(rows(load(t, "kinds.json"), "valid")[0]["keyData"])...)
	if _, err := BlsMultiCompress(bad); err == nil {
		t.Fatal("a length off by one")
	}
	for _, row := range rows(load(t, "portable.json"), "blsMultiRegistrations") {
		name := row["name"].(string)
		in := regInput(row)
		args, fill, err := RegistrationArgs(in)
		if err != nil || fill != nil {
			t.Fatal(name, err)
		}
		sameJSON(t, name, args, row["args"])
		m := len(args.Key.(*BlsMultiKey).Members)
		if args.CalldataLength() != 4+128+96+288+32+384*m+352+160+32 { // empty attrs, a 128-byte pop, no pqzPop
			t.Fatal(name, args.CalldataLength())
		}
	}
}

// CTR-UA-0065 (spec 2026-11-19-registry-verify-only-kinds §12): a registration goes only where kindHome(kind) == registry.
var gen1, gen2 = [20]byte{0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11}, [20]byte{0x22}

func TestTargetEqualOk(t *testing.T) {
	if err := RegistrationTargetOk(0x0131, gen1, gen1); err != nil {
		t.Fatal(err)
	}
}

func TestTargetOtherVerifyOnly(t *testing.T) {
	var te *TargetError
	if err := RegistrationTargetOk(0x0131, gen2, gen1); !errors.As(err, &te) || *te != (TargetError{"UAVerifyOnly", 0x0131, gen1}) {
		t.Fatal(err)
	}
}

func TestTargetZeroHomeNotOnLine(t *testing.T) {
	for _, reg := range [][20]byte{gen1, {}} {
		var te *TargetError
		if err := RegistrationTargetOk(0x0131, reg, [20]byte{}); !errors.As(err, &te) || *te != (TargetError{"UAKindNotOnLine", 0x0131, [20]byte{}}) {
			t.Fatal(err)
		}
	}
}
