package ua

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strconv"
)

// The registry's explicit arguments (typed-signing R1 / R1b: TS-D10 … TS-D13; owner KEM rulings 2026-10-31), as clientkeys
// registrationArgs and ua-rs registration_args. Every struct marshals to the named JSON of clientkeys and the node job API.

// Hex is bytes that marshal as 0x-hex JSON.
type Hex []byte

func (h Hex) MarshalJSON() ([]byte, error) { return []byte(`"0x` + hex.EncodeToString(h) + `"`), nil }

// RegisterCalldataLimit is the largest calldata whose EIP-7976 floor (15,000 + 64 per byte) fits the EIP-7825 cap 2^24: 261,909 B.
const RegisterCalldataLimit = ((1 << 24) - 15_000) / 64

// KemKey is the registry's KEM key (TS-D11): kemPk = Scheme ‖ MlkemEk ‖ X25519; the empty key is scheme 0, no ek, x25519 0.
type KemKey struct {
	Scheme  uint8 `json:"scheme"`
	MlkemEk Hex   `json:"mlkemEk"`
	X25519  Hex   `json:"x25519"`
}

// KemKeyOf splits an assembled kemPk; empty = the empty key; a malformed key is refused as the registry does (KemRecordHash:
// UAKemScheme, UAKemKeyLength, UAKemCheck).
func KemKeyOf(kemPk []byte) (KemKey, error) {
	if len(kemPk) == 0 {
		return KemKey{X25519: make(Hex, 32)}, nil
	}
	if _, err := KemRecordHash([32]byte{}, 0, kemPk); err != nil {
		return KemKey{}, err
	}
	return KemKey{kemPk[0], kemPk[1 : len(kemPk)-32], kemPk[len(kemPk)-32:]}, nil
}

// UAAttrs is the registration's attributes: KemPkHash non-zero is the KEM hash commit (Kem = the scheme only).
type UAAttrs struct {
	PqzKey     Hex    `json:"pqzKey"`
	PqzPopHash Hex    `json:"pqzPopHash"`
	Kem        KemKey `json:"kem"`
	KemPkHash  Hex    `json:"kemPkHash"`
	// PaymentKems is ZAP-0054 (Task 25c): the payment KEM entries at registration; RegistrationArgs builds none (L3).
	PaymentKems []UAPaymentKemAttr `json:"paymentKems"`
}

// UAPaymentKemAttr is one payment KEM entry of UAAttrs (ZAP-0054): the family's KEM key at a version, signed by the subject.
type UAPaymentKemAttr struct {
	Family  uint8  `json:"family"`
	Version uint64 `json:"version"`
	Kem     KemKey `json:"kem"`
	Sig     UASig  `json:"sig"`
}

// MsigMember is one member of a typed MsigStructure.
type MsigMember struct {
	Kind   uint16 `json:"kind"`
	ID     Hex    `json:"id"`
	Weight uint16 `json:"weight"`
}

// MsigStructure is CTR-UA-0009 key data, typed (TS-D10).
type MsigStructure struct {
	Threshold uint16       `json:"threshold"`
	Members   []MsigMember `json:"members"`
}

// MsigStructureOf parses msig key data.
func MsigStructureOf(keyData []byte) (*MsigStructure, error) {
	d := keyData
	if len(d) < 4 || len(d) != 4+36*(int(d[2])<<8|int(d[3])) {
		return nil, keyDataErr("length")
	}
	s := &MsigStructure{Threshold: uint16(d[0])<<8 | uint16(d[1]), Members: []MsigMember{}}
	for o := 4; o < len(d); o += 36 {
		s.Members = append(s.Members, MsigMember{uint16(d[o])<<8 | uint16(d[o+1]), d[o+2 : o+34], uint16(d[o+34])<<8 | uint16(d[o+35])})
	}
	return s, nil
}

// WebAuthnKey is the typed key of 0x0100.
type WebAuthnKey struct {
	X        Hex `json:"x"`
	Y        Hex `json:"y"`
	RpIdHash Hex `json:"rpIdHash"`
}

// MuSig2Key is the typed key of 0x0110 / 0x0112.
type MuSig2Key struct {
	AggKey     Hex   `json:"aggKey"`
	MemberKeys []Hex `json:"memberKeys"`
}

// FrostMember is one signer of a FrostKey.
type FrostMember struct {
	Commitments []Hex `json:"commitments"`
	R           Hex   `json:"r"`
	Z           Hex   `json:"z"`
}

// FrostKey is the typed key of 0x0111 / 0x0113.
type FrostKey struct {
	GroupKey  Hex           `json:"groupKey"`
	Threshold uint16        `json:"threshold"`
	Members   []FrostMember `json:"members"`
}

// BlsMultiMember is one member of a BlsMultiKey: its G2 key (256 B, EIP-2537) and weight.
type BlsMultiMember struct {
	Key    Hex    `json:"key"`
	Weight uint16 `json:"weight"`
}

// BlsMultiKey is the typed key of 0x0121 (spec 2026-11-19-bls12381-multi §2): apk, threshold, the members sorted by key.
type BlsMultiKey struct {
	AggKey    Hex              `json:"aggKey"`
	Threshold uint16           `json:"threshold"`
	Members   []BlsMultiMember `json:"members"`
}

// TypedKey is the typed key of packed key data (R1b, TS-D13): *WebAuthnKey, *MuSig2Key or *FrostKey (points of 33 B on secp256k1,
// 64 B on bn254); nil for any other kind. The registry assembles the same bytes (same id).
func TypedKey(kind uint16, keyData []byte) (any, error) {
	d := keyData
	if kind == 0x0121 {
		n, err := u16At(d, 258)
		if err != nil || len(d) != 260+258*n {
			return nil, keyDataErr("length")
		}
		k := &BlsMultiKey{AggKey: d[:256], Threshold: uint16(d[256])<<8 | uint16(d[257]), Members: []BlsMultiMember{}}
		for i := 0; i < n; i++ {
			o := 260 + 258*i
			k.Members = append(k.Members, BlsMultiMember{d[o : o+256], uint16(d[o+256])<<8 | uint16(d[o+257])})
		}
		return k, nil
	}
	if kind == 0x0100 {
		if len(d) != 96 {
			return nil, keyDataErr("length")
		}
		return &WebAuthnKey{d[:32], d[32:64], d[64:]}, nil
	}
	s := map[uint16]int{0x0110: 33, 0x0111: 33, 0x0112: 64, 0x0113: 64}[kind]
	if s == 0 {
		return nil, nil
	}
	if kind == 0x0110 || kind == 0x0112 {
		n, err := u16At(d, s)
		if err != nil {
			return nil, err
		}
		if len(d) != s+2+n*s {
			return nil, keyDataErr("length")
		}
		k := &MuSig2Key{AggKey: d[:s], MemberKeys: []Hex{}}
		for i := 0; i < n; i++ {
			k.MemberKeys = append(k.MemberKeys, d[s+2+i*s:s+2+(i+1)*s])
		}
		return k, nil
	}
	t, err := u16At(d, s)
	if err != nil {
		return nil, err
	}
	n, err := u16At(d, s+2)
	if err != nil {
		return nil, err
	}
	per := (t+1)*s + 32
	if len(d) != s+4+n*per {
		return nil, keyDataErr("length")
	}
	k := &FrostKey{GroupKey: d[:s], Threshold: uint16(t), Members: []FrostMember{}}
	for i := 0; i < n; i++ {
		o := s + 4 + i*per
		m := FrostMember{Commitments: []Hex{}, R: d[o+t*s : o+(t+1)*s], Z: d[o+(t+1)*s : o+per]}
		for j := 0; j < t; j++ {
			m.Commitments = append(m.Commitments, d[o+j*s:o+(j+1)*s])
		}
		k.Members = append(k.Members, m)
	}
	return k, nil
}

// InnerSig is one signature of a member of an inner msig: its slot there. No list of its own: a third level has no form.
type InnerSig struct {
	Index uint16 `json:"index"`
	Sig   Hex    `json:"sig"`
}

// MemberSig is one msig slot's signature: a signing member Sig, Members empty; an msig member Members, Sig empty.
type MemberSig struct {
	Index   uint16     `json:"index"`
	Members []InnerSig `json:"members"`
	Sig     Hex        `json:"sig"`
}

// EncodeInnerSigs is abi.encode(InnerSig[]): what UAMemberSig carries for an msig slot.
func EncodeInnerSigs(members []InnerSig) []byte {
	out, tails, at := append(word(32), word(uint64(len(members)))...), []byte{}, 32*len(members)
	for _, m := range members {
		out = append(out, word(uint64(at))...)
		t := append(append(append(word(uint64(m.Index)), word(64)...), word(uint64(len(m.Sig)))...), m.Sig...)
		t = append(t, make([]byte, -len(m.Sig)&31)...)
		tails = append(tails, t...)
		at += len(t)
	}
	return append(out, tails...)
}

// ReplayedMemberSig is the MemberSig a copy sends to acceptMembership from the bytes of its UAMemberSig alone, which hash to memberSigHashOf(ua, index) (CTR-UA-0037): an msig slot's
// stored bytes are abi.encode(InnerSig[]), canonical, at most 16, followed by that member's version tag (CTR-UA-0074: 8 bytes big-endian, >= 1,
// when the length is 8 mod 32), which comes back as Sig; a signing slot's its sig. UAUnauthorized otherwise.
func ReplayedMemberSig(keyData []byte, index uint16, stored []byte) (*MemberSig, error) {
	s, err := MsigStructureOf(keyData)
	if err != nil {
		return nil, err
	}
	refused := fail("UAUnauthorized", "slot "+strconv.Itoa(int(index)))
	if int(index) >= len(s.Members) {
		return nil, refused
	}
	if s.Members[index].Kind != 0x0120 {
		return &MemberSig{index, []InnerSig{}, stored}, nil
	}
	tag := Hex{}
	if len(stored)%32 == 8 {
		stored, tag = stored[:len(stored)-8], append(Hex{}, stored[len(stored)-8:]...)
		if binary.BigEndian.Uint64(tag) == 0 {
			return nil, refused
		}
	}
	// no offset, length or index reaches 2^28, so the sums below cannot overflow
	w := func(o int) int {
		if o+32 > len(stored) {
			return -1
		}
		for _, x := range stored[o : o+28] {
			if x != 0 {
				return -1
			}
		}
		if v := binary.BigEndian.Uint32(stored[o+28:]); v < 1<<28 {
			return int(v)
		}
		return -1
	}
	n := w(32)
	if w(0) != 32 || n < 0 || n > 16 {
		return nil, refused
	}
	members := []InnerSig{}
	for j := 0; j < n; j++ {
		h := w(64 + 32*j)
		if h < 0 {
			return nil, refused
		}
		u := 64 + h
		i, t := w(u), w(u+32)
		if t < 0 || i < 0 || i > 0xFFFF {
			return nil, refused
		}
		l := w(u + t)
		if l < 0 || u+t+32+l > len(stored) {
			return nil, refused
		}
		members = append(members, InnerSig{uint16(i), stored[u+t+32 : u+t+32+l]})
	}
	if string(EncodeInnerSigs(members)) != string(stored) {
		return nil, refused
	}
	return &MemberSig{index, members, tag}, nil
}

// UASig is the signature of requireAuthorized / setKemKey / setPqzKey (TS-D12): native — Signature; a derived single key —
// KeyData (empty for the stored kinds) + Signature; an msig — Members. A portable record's signature never has KeyData.
type UASig struct {
	KeyData   Hex         `json:"keyData"`
	Signature Hex         `json:"signature"`
	Members   []MemberSig `json:"members"`
}

// NewUASig fills a UASig (nil members = none).
func NewUASig(keyData, signature []byte, members []MemberSig) UASig {
	if members == nil {
		members = []MemberSig{}
	}
	return UASig{keyData, signature, members}
}

// SetKemKeyArgs is setKemKey(ua, version, kem, sig).
type SetKemKeyArgs struct {
	UA      Hex    `json:"ua"`
	Version uint64 `json:"version"`
	Kem     KemKey `json:"kem"`
	Sig     UASig  `json:"sig"`
}

// NewSetKemKeyArgs builds setKemKey's arguments; sig empty for the version-0 hash-commit fill; no key is no call.
func NewSetKemKeyArgs(ua [32]byte, version uint64, kemPk []byte, sig UASig) (*SetKemKeyArgs, error) {
	if len(kemPk) == 0 {
		return nil, fail("UAKemKeyLength", "0")
	}
	kem, err := KemKeyOf(kemPk)
	if err != nil {
		return nil, err
	}
	return &SetKemKeyArgs{ua[:], version, kem, sig}, nil
}

// SetPqzKeyArgs is setPqzKey(ua, pqzKey, pqzPopHash, sig).
type SetPqzKeyArgs struct {
	UA         Hex   `json:"ua"`
	PqzKey     Hex   `json:"pqzKey"`
	PqzPopHash Hex   `json:"pqzPopHash"`
	Sig        UASig `json:"sig"`
}

// NewSetPqzKeyArgs builds setPqzKey's arguments.
func NewSetPqzKeyArgs(ua [32]byte, pqzKey []byte, pqzPopHash [32]byte, sig UASig) *SetPqzKeyArgs {
	return &SetPqzKeyArgs{ua[:], pqzKey, pqzPopHash[:], sig}
}

// SetPqzKeyVersionArgs is setPqzKey(ua, version, pqzKey, pqzPopHash, sig) (group 3g); version 0 is SetPqzKeyArgs' row.
type SetPqzKeyVersionArgs struct {
	UA         Hex    `json:"ua"`
	Version    uint64 `json:"version"`
	PqzKey     Hex    `json:"pqzKey"`
	PqzPopHash Hex    `json:"pqzPopHash"`
	Sig        UASig  `json:"sig"`
}

// NewSetPqzKeyVersionArgs builds setPqzKey's arguments for a version.
func NewSetPqzKeyVersionArgs(ua [32]byte, version uint64, pqzKey []byte, pqzPopHash [32]byte, sig UASig) *SetPqzKeyVersionArgs {
	return &SetPqzKeyVersionArgs{ua[:], version, pqzKey, pqzPopHash[:], sig}
}

// RegisterArgs is one registry call: register (Kind, KeyData), registerMsig (Structure), registerWebAuthn (Key) or
// registerMuSig2 / registerFrost (Kind, Key). Pop is a Hex, or []MemberSig for registerMsig.
type RegisterArgs struct {
	Entry     string         `json:"entry"`
	Kind      uint16         `json:"kind,omitempty"`
	KeyData   Hex            `json:"keyData,omitempty"`
	Structure *MsigStructure `json:"structure,omitempty"`
	Key       any            `json:"key,omitempty"`
	Attrs     UAAttrs        `json:"attrs"`
	PqzPop    Hex            `json:"pqzPop"`
	Pop       any            `json:"pop"`
}

func tailLen(b []byte) int { return 32 + (len(b)+31)/32*32 } // a `bytes` tail: length word + padded data
func bytesArrLen(xs []Hex) int {
	n := 32
	for _, x := range xs {
		n += 32 + tailLen(x)
	}
	return n
}
func kemLen(k KemKey) int { return 96 + tailLen(k.MlkemEk) }
func attrsLen(a UAAttrs) int {
	// ZAP-0054 (Task 25c): `paymentKems`, a `UAPaymentKemAttr[]` tail: per entry its offset, (family, version, kem,
	// sig) heads, both tails
	n := 160 + tailLen(a.PqzKey) + kemLen(a.Kem) + 32
	for _, e := range a.PaymentKems {
		n += 32 + 128 + kemLen(e.Kem) + uaSigLen(e.Sig)
	}
	return n
}
func uaSigLen(s UASig) int {
	return 96 + tailLen(s.KeyData) + tailLen(s.Signature) + memberSigsLen(s.Members)
}
func memberSigsLen(ms []MemberSig) int {
	n := 32
	for _, m := range ms {
		n += 32 + 96 + 32 + tailLen(m.Sig)
		for _, x := range m.Members {
			n += 32 + 64 + tailLen(x.Sig)
		}
	}
	return n
}

// CalldataLength is the ABI calldata length of the call (selector included), as clientkeys registryCalldataLength.
func (a *RegisterArgs) CalldataLength() int {
	rest := attrsLen(a.Attrs) + tailLen(a.PqzPop)
	if ms, ok := a.Pop.([]MemberSig); ok {
		return 4 + 128 + 96 + 96*len(a.Structure.Members) + rest + memberSigsLen(ms)
	}
	rest += tailLen(a.Pop.(Hex))
	switch k := a.Key.(type) {
	case *WebAuthnKey:
		return 4 + 192 + rest
	case *BlsMultiKey: // heads 128; key 96 + aggKey + members (offset, key, weight, key bytes)
		n := 4 + 128 + 96 + tailLen(k.AggKey) + 32 + rest
		for _, m := range k.Members {
			n += 32 + 64 + tailLen(m.Key)
		}
		return n
	case *MuSig2Key:
		return 4 + 160 + 64 + tailLen(k.AggKey) + bytesArrLen(k.MemberKeys) + rest
	case *FrostKey:
		n := 4 + 160 + 96 + tailLen(k.GroupKey) + 32 + rest
		for _, m := range k.Members {
			n += 32 + 96 + bytesArrLen(m.Commitments) + tailLen(m.R)
		}
		return n
	}
	return 4 + 160 + tailLen(a.KeyData) + rest
}

// CalldataLength is the ABI calldata length of setKemKey (selector included).
func (a *SetKemKeyArgs) CalldataLength() int {
	return 4 + 128 + kemLen(a.Kem) + uaSigLen(a.Sig)
}

// RegistrationInput is the registration of RegistrationArgs. Pop: the signer's signature; Members: an msig's member signatures.
// KemCommit: nil chooses by size, true forces the hash commit, false the full key.
type RegistrationInput struct {
	Kind                                       uint16
	KeyData, PqzKey, PqzPopHash, PqzPop, KemPk []byte
	Pop                                        []byte
	Members                                    []MemberSig
	KemCommit                                  *bool
}

// RegistrationArgs is the registry call of a registration (TS-D10 … TS-D13), as clientkeys registrationArgs. The KEM key is
// version 0 (owner 2026-10-31): in full, or, only when the full call is over RegisterCalldataLimit (X0: PQZH n2560-kmax16384 with
// a PQZ key) or KemCommit, the hash commit (Kem = {scheme, empty, 0}, KemPkHash = keccak256(kemPk)) plus the returned fill
// setKemKey(ua, 0, kem, UASig{}), open to anyone (the pop signed the same record).
func RegistrationArgs(in RegistrationInput) (*RegisterArgs, *SetKemKeyArgs, error) {
	if len(in.KemPk) != 0 && !IsKemHolder(in.Kind) {
		return nil, nil, fail("UAKemHolder", fmt.Sprintf("0x%04x may not hold a KEM key", in.Kind))
	}
	var popHash [32]byte
	if len(in.PqzKey) > 0 || len(in.PqzPopHash) > 0 {
		h, err := proofHashOf(in.PqzPop, in.PqzPopHash)
		if err != nil {
			return nil, nil, err
		}
		popHash = h
	}
	kem, err := KemKeyOf(in.KemPk)
	if err != nil {
		return nil, nil, err
	}
	a := &RegisterArgs{Entry: "register", Attrs: UAAttrs{in.PqzKey, popHash[:], kem, make(Hex, 32), []UAPaymentKemAttr{}}, PqzPop: in.PqzPop, Pop: Hex(in.Pop)}
	switch in.Kind {
	case 0x0120:
		if a.Structure, err = MsigStructureOf(in.KeyData); err != nil {
			return nil, nil, err
		}
		a.Entry, a.Pop = "registerMsig", NewUASig(nil, nil, in.Members).Members
	case 0x0100:
		a.Entry = "registerWebAuthn"
	case 0x0121:
		a.Entry = "registerBlsMulti"
	case 0x0110, 0x0112:
		a.Entry, a.Kind = "registerMuSig2", in.Kind
	case 0x0111, 0x0113:
		a.Entry, a.Kind = "registerFrost", in.Kind
	default:
		a.Kind, a.KeyData = in.Kind, in.KeyData
	}
	if a.Key, err = TypedKey(in.Kind, in.KeyData); err != nil {
		return nil, nil, err
	}
	commit := a.CalldataLength() > RegisterCalldataLimit
	if in.KemCommit != nil {
		commit = *in.KemCommit
	}
	if len(in.KemPk) == 0 || !commit {
		return a, nil, nil
	}
	ua, err := UAOf(in.Kind, in.KeyData)
	if err != nil {
		return nil, nil, err
	}
	h := Keccak256(in.KemPk)
	a.Attrs.Kem, a.Attrs.KemPkHash = KemKey{Scheme: kem.Scheme, X25519: make(Hex, 32)}, h[:]
	fill, err := NewSetKemKeyArgs(ua, 0, in.KemPk, NewUASig(nil, nil, nil))
	return a, fill, err
}
