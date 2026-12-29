// Package ua is the SCaaS Universal Account identity layer (accounts.md §1.3–§1.6) for Go client systems: the kind table,
// ids, keyHash, purpose tags, ua_msg, the portable PoP / KEM record / PQZ key record digests, the registry's UAAuth digest, member digests, canonical ids and key-data
// validation. The same rules live in Solidity (UAKinds.sol), JS (clientkeys ua.js), Rust (scaas-ua), Python and C#;
// smartcontracts/vectors/ua pins all six. UNAUDITED.
package ua

import (
	"encoding/hex"
	"fmt"
	"math/big"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/sha3"
)

// Error carries the code every implementation and the vector files share (UAKeyData, UAKindUnknown, …).
type Error struct{ Code, Reason string }

func (e *Error) Error() string {
	if e.Reason == "" {
		return e.Code
	}
	return e.Code + ": " + e.Reason
}

func fail(code, reason string) error { return &Error{Code: code, Reason: reason} }

func keyDataErr(reason string) error { return &Error{Code: "UAKeyData", Reason: reason} }

// Kind is one row of the kind table; Lengths empty = variable-length key data; Group "" = none.
type Kind struct {
	Number  uint16
	Name    string
	Native  bool
	Lengths []int
	Group   string
}

var Kinds = []Kind{
	{0x0001, "evm-eoa", true, []int{20}, ""},
	{0x0002, "evm-contract", true, []int{20}, ""},
	{0x0003, "hedera-native", true, []int{20}, ""},
	{0x0010, "solana-ed25519", true, []int{32}, ""},
	{0x0011, "stellar-account", true, []int{32}, ""},
	{0x0012, "soroban-contract", true, []int{32}, ""},
	{0x0013, "aptos-account", true, []int{32}, ""},
	{0x0014, "sui-address", true, []int{32}, ""},
	{0x0015, "cosmos-account", true, []int{20, 32}, ""},
	{0x0016, "ton-wallet", true, []int{32}, ""},
	{0x0017, "near-account", true, []int{32}, ""},
	{0x0018, "algorand-address", true, []int{32}, ""},
	// NET-ICP-0005: a principal of 1 to 29 bytes
	{0x0019, "icp-principal", true, []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29}, ""},
	{0x0100, "webauthn-p256", false, []int{96}, "p256"},
	{0x0101, "p256", false, []int{64}, "p256"},
	{0x0102, "ed25519", false, []int{32}, "ed25519"},
	{0x0103, "bip340", false, []int{32}, "secp256k1"},
	{0x0104, "schnorr-bn254", false, []int{64}, "bn254-g1"},
	{0x0105, "schnorr-bls12381", false, []int{128}, "bls12381-g1"},
	{0x0106, "bls12381-minsig", false, []int{256}, "bls12381-g2"},
	{0x0107, "bls-bn254-minsig", false, []int{128}, "bn254-g2"},
	{0x0110, "musig2-secp256k1", false, nil, "secp256k1"},
	{0x0111, "frost-secp256k1", false, nil, "secp256k1"},
	{0x0112, "musig2-bn254", false, nil, "bn254-g1"},
	{0x0113, "frost-bn254", false, nil, "bn254-g1"},
	{0x0120, "msig", false, nil, ""},
	{0x0130, "mldsa44", false, []int{1312}, "mldsa44"},
	{0x0131, "mldsa65", false, []int{1952}, "mldsa65"},
	{0x0132, "fndsa512", false, []int{897}, "fndsa512"},
	{0x0133, "slhdsa128s", false, []int{32}, "slhdsa128s"},
	{0x0141, "zether-bls12381", false, []int{128}, "bls12381-g1"},
	{0x0108, "secp256k1", false, []int{64}, "secp256k1"},   // 2026-10-17, appended as in kinds.json
	{0x0134, "mldsa87", false, []int{2592}, "mldsa87"},     // CTR-UA-0039, 2026-11-04, appended as in kinds.json
	{0x0135, "fndsa1024", false, []int{1793}, "fndsa1024"}, // CTR-UA-0040, 2026-11-04, appended as in kinds.json
	{0x0121, "bls12381-multi", false, nil, ""},             // spec 2026-11-19-bls12381-multi, appended as in kinds.json; no keyHash
}

// Schemes are not kinds (UA-6 U14): 0x0142 is the PQZ key attribute of a PQ holder; it keeps its tag and keyHash group.
var Schemes = []Kind{{0x0142, "pqz-mlwe", false, PqzKeyLengths, "pqz-mlwe"}}

// PqzKeyLengths are the public key lengths of the PQZ parameter sets (PqzSet.PK).
var PqzKeyLengths = []int{16384, 18432, 20480, 22528}

var Groups = []string{"p256", "ed25519", "secp256k1", "bn254-g1", "bls12381-g1", "bls12381-g2", "bn254-g2", "mldsa44",
	"mldsa65", "fndsa512", "slhdsa128s", "mldsa87", "fndsa1024", "pqz-mlwe"}

var Purposes = []string{"pop", "metatx", "metatx-cancel", "member", "zether-auth", "zether-owner", "keyop",
	"payee-fee", "vp", "vc-anchor", "trade", "kem", "pqz-key", "membership", "msig-update", "pqz-verdict",
	"auditor-consent", "zether-pool"}

const (
	DomainType   = "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)"
	UAAuthType   = "UAAuth(bytes32 ua,bytes32 purpose,bytes32 digest)"
	RegistryName = "SCaaS UARegistry"
)

func Keccak256(parts ...[]byte) (out [32]byte) {
	h := sha3.NewLegacyKeccak256()
	for _, p := range parts {
		h.Write(p)
	}
	copy(out[:], h.Sum(nil))
	return
}

var MsgTag = Keccak256([]byte("scaas.ua.msg.v1"))

// GovernanceBit is a row of the governance bits 0-34 (spec 2026-11-02-governance §1.2). The disclosure sentences are read by the app from
// smartcontracts/vectors/governance/governance_bits.json; bits 35-127 are free, 128-255 the application's bitLabel(bit).
type GovernanceBit struct{ Name, Type string }

// GovernanceBits is indexed by bit.
var GovernanceBits = []GovernanceBit{
	{"PAYABLE", "capability"}, {"MINTABLE", "power"}, {"BURNABLE", "capability"}, {"RATE_ADJUSTABLE", "power"},
	{"WRAP_DISABLEABLE", "power"}, {"FREEZE", "power"}, {"FORCE", "power"}, {"PAUSE", "power"}, {"ALLOWLIST", "power"},
	{"DENYLIST", "power"}, {"RECORD", "power"}, {"LISTING", "power"}, {"FEE_ROUTING", "power"}, {"", "unused"}, {"", "unused"},
	{"ARBITRATE", "reserved"}, {"CORRECT", "reserved"}, {"RESCUABLE", "capability"}, {"PUBLISH", "power"}, {"DEPRECATE", "power"},
	{"ENABLE_KIND", "power"}, {"MODERATE", "power"}, {"OPERATOR_TRANSFER", "power"}, {"TAX", "power"}, {"PQZ_PROOF", "power"},
	// group 3l (wrap limits spec 2026-11-10 §2): the hybrids' wrap controls
	{"WRAP_LIMIT", "capability"}, {"WRAP_LIST", "power"}, {"REDEEMER", "power"},
	// round 3s (CTR-GOV-0024): 8, 9 the token's lists (powers), 28 the compliance registry check
	{"KYC", "capability"},
	// CTR-DEX-0032 (owner 2026-11-12): the DEX's closed markets
	{"CLOSED_MARKETS", "capability"},
	// round 3zb + 3zc (CTR-GOV-0029, CTR-GOV-0030): the Normal kinds' burner role, the wrapped kinds' adjustable caps
	{"BURNER", "power"}, {"SUPPLY_CAP_ADJUSTABLE", "capability"},
	// the setAuditor round (CTR-GOV-0031): the confidential kinds' auditor replacement
	{"AUDITOR", "power"},
	// CTR-GOV-0035, CTR-GOV-0036 (owner 2026-12-22): a hidden relayer fee's minimums, the per-seller tax account
	{"RELAY_FEE_MIN", "power"}, {"TAX_ACCOUNT", "power"},
}

func KindInfo(kind uint16) (*Kind, error) {
	for i := range Kinds {
		if Kinds[i].Number == kind {
			return &Kinds[i], nil
		}
	}
	return nil, fail("UAKindUnknown", fmt.Sprintf("0x%04x", kind))
}

func derived(kind uint16) (*Kind, error) {
	for i := range Schemes {
		if Schemes[i].Number == kind {
			return nil, fail("UAKindNotDerived", Schemes[i].Name)
		}
	}
	k, err := KindInfo(kind)
	if err != nil {
		return nil, err
	}
	if k.Native {
		return nil, fail("UAKindNotDerived", k.Name)
	}
	return k, nil
}

// tagged accepts a kind or a scheme (tag, keyHash, message); ids and key data take kinds only.
func tagged(kind uint16) (*Kind, error) {
	for i := range Schemes {
		if Schemes[i].Number == kind {
			return &Schemes[i], nil
		}
	}
	return derived(kind)
}

func singleSigning(k uint16) bool {
	return (k >= 0x0100 && k <= 0x0108) || (k >= 0x0110 && k <= 0x0113) || (k >= 0x0130 && k <= 0x0135)
}

func IsNative(kind uint16) bool { k, err := KindInfo(kind); return err == nil && k.Native }
func IsZether(kind uint16) bool { return kind == 0x0141 }
func IsSigning(kind uint16) bool {
	return kind == 0x0120 || kind == 0x0121 || kind == 0x0141 || singleSigning(kind)
}

// HasSurplusForm: the kinds whose signatures have a surplus form (spec 2026-11-19-bls12381-multi §5.3): bls12381-multi only.
func HasSurplusForm(kind uint16) bool { return kind == 0x0121 }

// IsPqzHolder: kinds that may hold a PQZ key attribute, mldsa44, mldsa65, fndsa512, mldsa87, fndsa1024 (CTR-UA-0039 / -0040; an msig per
// MsigPqzEligible).
func IsPqzHolder(kind uint16) bool {
	return (kind >= 0x0130 && kind <= 0x0132) || kind == 0x0134 || kind == 0x0135
}

// IsMember: an msig too, one level down; a record that holds one is refused as a member by the registry.
func IsMember(kind uint16, hederaNative bool) bool {
	return singleSigning(kind) || kind == 0x0120 || kind == 0x0121 || kind == 0x0001 || kind == 0x0002 ||
		(hederaNative && kind == 0x0003)
}

// TargetError is why a registration of Kind does not belong on a registry (RegistrationTargetOk): Code UAVerifyOnly (register at
// KindHome) or UAKindNotOnLine (KindHome zero: no generation of the line enables the kind).
type TargetError struct {
	Code     string
	Kind     uint16
	KindHome [20]byte
}

func (e *TargetError) Error() string {
	return fmt.Sprintf("%s: kind 0x%04x kindHome 0x%x", e.Code, e.Kind, e.KindHome)
}

// RegistrationTargetOk is CTR-UA-0065 (spec 2026-11-19-registry-verify-only-kinds §12 "Clients"): a registration of
// kind is sent to registry only where kindHome (the registry's kindHome(kind), read by the caller: no RPC here) equals it.
func RegistrationTargetOk(kind uint16, registry, kindHome [20]byte) error {
	if kindHome == ([20]byte{}) {
		return &TargetError{"UAKindNotOnLine", kind, kindHome}
	}
	if kindHome != registry {
		return &TargetError{"UAVerifyOnly", kind, kindHome}
	}
	return nil
}

func KindTagString(kind uint16) (string, error) {
	k, err := tagged(kind)
	if err != nil {
		return "", err
	}
	return "scaas.ua." + k.Name + ".v1", nil
}

func Tag(kind uint16) ([32]byte, error) {
	s, err := KindTagString(kind)
	if err != nil {
		return [32]byte{}, err
	}
	return Keccak256([]byte(s)), nil
}

func GroupTagString(group string) (string, bool) {
	for _, g := range Groups {
		if g == group {
			return "scaas.ua.group." + g + ".v1", true
		}
	}
	return "", false
}

func GroupTag(group string) ([32]byte, bool) {
	s, ok := GroupTagString(group)
	if !ok {
		return [32]byte{}, false
	}
	return Keccak256([]byte(s)), true
}

func PurposeTag(purpose string) ([32]byte, error) { return PurposeTagV(purpose, 1) }

// PurposeTagV is the tag of a purpose version: every purpose is v1, "pop" is also v2 (UA-8: the portable PoP).
func PurposeTagV(purpose string, version uint32) ([32]byte, error) {
	for _, p := range Purposes {
		if p == purpose && (version == 1 || (p == "pop" && version == 2)) {
			return Keccak256([]byte("scaas.ua.purpose." + p + ".v" + strconv.FormatUint(uint64(version), 10))), nil
		}
	}
	return [32]byte{}, fail("UAPurposeUnknown", purpose)
}

// UAOf is keccak256(TAG(kind) ‖ keyData), without validation (see DeriveUA).
func UAOf(kind uint16, keyData []byte) ([32]byte, error) {
	if _, err := derived(kind); err != nil {
		return [32]byte{}, err
	}
	t, err := Tag(kind)
	if err != nil {
		return t, err
	}
	return Keccak256(t[:], keyData), nil
}

func InNativeSpace(id [32]byte) bool {
	for _, b := range id[:12] {
		if b != 0 {
			return false
		}
	}
	return true
}

// DeriveUA validates, derives, and refuses an id whose top 96 bits are zero (CTR-UA-0003).
func DeriveUA(kind uint16, keyData []byte, hederaNative bool) ([32]byte, error) {
	if err := ValidateKeyData(kind, keyData, hederaNative); err != nil {
		return [32]byte{}, err
	}
	u, err := UAOf(kind, keyData)
	if err != nil {
		return u, err
	}
	if InNativeSpace(u) {
		return [32]byte{}, fail("UAIdInNativeSpace", hex.EncodeToString(u[:]))
	}
	return u, nil
}

// NativeID left-pads a native id to 32 bytes.
func NativeID(kind uint16, raw []byte) (id [32]byte, err error) {
	k, err := KindInfo(kind)
	if err != nil {
		return id, err
	}
	if !k.Native {
		return id, fail("UAKindNotNative", k.Name)
	}
	for _, n := range k.Lengths {
		if n == len(raw) {
			copy(id[32-n:], raw)
			if kind == 0x0019 { // icp-principal (NET-ICP-0005): u8 n ‖ 0x00 × (31 − n) ‖ principal
				if n == 1 && raw[0] == 0x04 {
					return [32]byte{}, keyDataErr("anonymous principal")
				}
				id[0] = byte(n)
			}
			return id, nil
		}
	}
	return id, keyDataErr("length")
}

// KeyHashOf is keccak256(GROUP(g) ‖ canonical pubkey), nil for structures. Call on validated key data.
func KeyHashOf(kind uint16, keyData []byte) (*[32]byte, error) {
	k, err := tagged(kind)
	if err != nil {
		return nil, err
	}
	if k.Group == "" {
		return nil, nil
	}
	lo, hi := 0, len(keyData)
	switch kind {
	case 0x0100, 0x0101, 0x0108:
		hi = 32
	case 0x0110, 0x0111:
		lo, hi = 1, 33
	case 0x0112, 0x0113:
		hi = 64
	}
	if hi > len(keyData) {
		return nil, keyDataErr("length")
	}
	g, _ := GroupTag(k.Group)
	h := Keccak256(g[:], keyData[lo:hi])
	return &h, nil
}

func UAMessage(kind uint16, purpose, digest [32]byte) ([32]byte, error) {
	t, err := Tag(kind)
	if err != nil {
		return t, err
	}
	return Keccak256(MsgTag[:], t[:], purpose[:], digest[:]), nil
}

func ChainKeyHash(chainID uint64) [32]byte {
	return Keccak256([]byte("evm:" + strconv.FormatUint(chainID, 10)))
}

func word(v uint64) []byte {
	w := make([]byte, 32)
	for i := 0; i < 8; i++ {
		w[31-i] = byte(v >> (8 * i))
	}
	return w
}

func addressWord(a [20]byte) []byte { return append(make([]byte, 12), a[:]...) }

var (
	// PopV2Tag is PURPOSE_POP_V2 = keccak256("scaas.ua.purpose.pop.v2").
	PopV2Tag, _          = PurposeTagV("pop", 2)
	kemPurpose, _        = PurposeTag("kem")
	pqzKeyPurpose, _     = PurposeTag("pqz-key")
	membershipPurpose, _ = PurposeTag("membership")
	msigUpdatePurpose, _ = PurposeTag("msig-update")
)

// KemSchemeMlkem1024X25519 is kemPk[0] of the one enabled KEM scheme (CTR-UA-0032); 2 (ML-KEM-1024 + HQC + X25519, after
// FIPS 207) is reserved and refused (UAKemScheme).
const KemSchemeMlkem1024X25519 = 1

// KemPkLength is the one KEM key the registry stores: 0x01 ‖ ML-KEM-1024 ek ‖ X25519 pk (X-Wing order).
const KemPkLength = 1601

// The portable EIP-712 domain (typed-signing TS-D1): name and version only, no chainId / verifyingContract / salt (the
// records register a UA on every chain, CTR-UA-0007).
const (
	PortableDomainType    = "EIP712Domain(string name,string version)"
	PortableDomainName    = "SCaaS UA Portable"
	PortableDomainVersion = "1"
)

const (
	kemType    = "UAKemRecord(bytes32 ua,uint64 version,uint8 scheme,bytes32 kemPkHash)"
	recordType = "UAPortableRecord(bytes32 ua,uint16 kind,bytes32 pqzKeyHash,UAKemRecord kem)"
	pqzKeyType = "UAPqzKey(bytes32 ua,bytes32 pqzKeyHash)"
)

var (
	// PortableDomainSeparator is DS_P = keccak256(keccak256(type) ‖ keccak256(name) ‖ keccak256(version)).
	PortableDomainSeparator = func() [32]byte {
		t, n, v := Keccak256([]byte(PortableDomainType)), Keccak256([]byte(PortableDomainName)), Keccak256([]byte(PortableDomainVersion))
		return Keccak256(t[:], n[:], v[:])
	}()
	// PortableTypes is the EIP-712 encodeType of each portable struct (primary, then the referenced types sorted by name).
	PortableTypes = map[string]string{
		"UAKemRecord":      kemType,
		"UAPortableRecord": recordType + kemType,
		"UARegistration":   "UARegistration(UAPortableRecord record,bytes32 pqzPopHash)" + kemType + recordType,
		"UAPqzKey":         pqzKeyType,
		"UAPqzKeyRecord":   "UAPqzKeyRecord(UAPqzKey key,bytes32 pqzPopHash)" + pqzKeyType,
		// group 3g (KV-1): a PQZ key version v >= 1 and the UA's consent to it
		"UAPqzKeyVersion":       pqzKeyVersionType,
		"UAPqzKeyVersionRecord": "UAPqzKeyVersionRecord(UAPqzKeyVersion key,bytes32 pqzPopHash)" + pqzKeyVersionType,
		"UAMembership":          "UAMembership(bytes32 ua,bytes32 member)",
		// CTR-UA-0044 (TODO 3ze): an msig's structure update on one registry
		"UAMsigUpdate": "UAMsigUpdate(bytes32 ua,bytes32 chainUid,address registry,uint64 version,uint16 threshold,UAMsigMember[] members," +
			"uint256 enabled,uint64 validUntilBlock)" + msigMemberType,
		"UAMsigMember": msigMemberType,
	}
)

// PortableTypehash is keccak256(encodeType) of a portable struct by name (panics on another name).
func PortableTypehash(name string) [32]byte {
	t, ok := PortableTypes[name]
	if !ok {
		panic("not a portable struct: " + name)
	}
	return Keccak256([]byte(t))
}

// HashStruct is keccak256(typehash(name) ‖ words): every portable field is a 32-byte word or a nested struct hash.
func HashStruct(name string, words ...[32]byte) [32]byte {
	th := PortableTypehash(name)
	parts := [][]byte{th[:]}
	for i := range words {
		parts = append(parts, words[i][:])
	}
	return Keccak256(parts...)
}

// typed is keccak256(0x1901 ‖ DS_P ‖ structHash): what eth_signTypedData_v4 returns for a portable record.
func typed(structHash [32]byte) [32]byte {
	return Keccak256([]byte{0x19, 0x01}, PortableDomainSeparator[:], structHash[:])
}

func w32(v uint64) (o [32]byte) { copy(o[:], word(v)); return }

var (
	p25519 = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	// the canonical X25519 values of small order: 0, 1, the two of order 8, p - 1
	x25519SmallOrder = []string{
		"0",
		"1",
		"325606250916557431795983626356110631294008115727848805560023387167927233504",
		"39382357235489614581723060781553021112529911719440698176882885853963445705823",
		new(big.Int).Sub(p25519, big.NewInt(1)).String(),
	}
)

// KemAdmission is the public admission check of a scheme-1 kemPk (CTR-UA-0079), as the contracts, clientkeys and ua-rs: scheme
// byte 1, 1,601 B, every 12-bit coefficient of ek below 3,329 (FIPS 203 §7.2), pk_X canonical (bit 255 clear, below p) and of
// none of the five small orders. "" when admitted, else the reason. A rule on bytes only.
func KemAdmission(kemPk []byte) string {
	if len(kemPk) == 0 || kemPk[0] != KemSchemeMlkem1024X25519 {
		return "wrong scheme byte"
	}
	if len(kemPk) != KemPkLength {
		return "wrong length"
	}
	for i := 1; i < 1537; i += 3 {
		b0, b1, b2 := int(kemPk[i]), int(kemPk[i+1]), int(kemPk[i+2])
		if b0|(b1&15)<<8 >= 3329 || b1>>4|b2<<4 >= 3329 {
			return "modulus check"
		}
	}
	be := make([]byte, 32)
	for i, b := range kemPk[1569:] {
		be[31-i] = b
	}
	if be[0]&0x80 != 0 {
		return "pkX bit 255"
	}
	x := new(big.Int).SetBytes(be)
	if x.Cmp(p25519) >= 0 {
		return "pkX not below p"
	}
	if slices.Contains(x25519SmallOrder, x.String()) {
		return "pkX small order"
	}
	return ""
}

// KemRecordHash is hashStruct(UAKemRecord{ua, version, scheme = kemPk[0], kemPkHash = keccak256(kemPk)}): version 0 … 2^64 − 1
// (version 0 = the key given at register, owner 2026-10-31), kemPk = scheme byte ‖ key (empty: UAKemKeyLength; scheme not
// enabled, 0 included: UAKemScheme; another length: UAKemKeyLength; a key KemAdmission refuses: UAKemCheck). No key (version 0, no key) is the zero record
// UAKemRecord{ua, 0, 0, 0} (TS-D2: a present record has scheme ≠ 0): the kem word of a UAPortableRecord.
func KemRecordHash(ua [32]byte, version uint64, kemPk []byte) ([32]byte, error) {
	if version == 0 && len(kemPk) == 0 {
		return HashStruct("UAKemRecord", ua, [32]byte{}, [32]byte{}, [32]byte{}), nil
	}
	if len(kemPk) > 0 && kemPk[0] != KemSchemeMlkem1024X25519 {
		return [32]byte{}, fail("UAKemScheme", strconv.Itoa(int(kemPk[0])))
	}
	if len(kemPk) != KemPkLength {
		return [32]byte{}, fail("UAKemKeyLength", strconv.Itoa(len(kemPk)))
	}
	if why := KemAdmission(kemPk); why != "" {
		return [32]byte{}, fail("UAKemCheck", why)
	}
	return HashStruct("UAKemRecord", ua, w32(version), w32(uint64(kemPk[0])), Keccak256(kemPk)), nil
}

// KemRecordDigest is the typed UAKemRecord digest setKemKey signs (versions ≥ 1: version 0 is the register key, UAKemVersion here).
func KemRecordDigest(ua [32]byte, version uint64, kemPk []byte) ([32]byte, error) {
	if version == 0 {
		return [32]byte{}, fail("UAKemVersion", "0")
	}
	h, err := KemRecordHash(ua, version, kemPk)
	if err != nil {
		return h, err
	}
	return typed(h), nil
}

// PortableRecordHash is hashStruct(UAPortableRecord{ua, kind, pqzKeyHash, kem}), kemRecordHash = KemRecordHash (the zero
// record's hash when there is none).
func PortableRecordHash(ua [32]byte, kind uint16, pqzKeyHash, kemRecordHash [32]byte) [32]byte {
	return HashStruct("UAPortableRecord", ua, w32(uint64(kind)), pqzKeyHash, kemRecordHash)
}

// PortableRecordDigest is the typed UAPortableRecord: what R_REG proves over at register / the first storePqzPop.
func PortableRecordDigest(ua [32]byte, kind uint16, pqzKeyHash, kemRecordHash [32]byte) [32]byte {
	return typed(PortableRecordHash(ua, kind, pqzKeyHash, kemRecordHash))
}

// RegistrationDigest is the typed UARegistration{record, pqzPopHash}: what the signer's pop signs under
// UAMessage(kind, POP_V2, ·) (and a native msig member signs itself, TS-D4).
func RegistrationDigest(ua [32]byte, kind uint16, pqzKeyHash, kemRecordHash, pqzPopHash [32]byte) [32]byte {
	return typed(HashStruct("UARegistration", PortableRecordHash(ua, kind, pqzKeyHash, kemRecordHash), pqzPopHash))
}

// KemRecordMessage is what the UA signs for a KEM record: UAMessage(kind, PURPOSE_KEM, KemRecordDigest); a KEM holder only (UAKemHolder).
func KemRecordMessage(kind uint16, ua [32]byte, version uint64, kemPk []byte) ([32]byte, error) {
	if !IsKemHolder(kind) {
		return [32]byte{}, fail("UAKemHolder", fmt.Sprintf("0x%04x may not hold a KEM key", kind))
	}
	d, err := KemRecordDigest(ua, version, kemPk)
	if err != nil {
		return d, err
	}
	return UAMessage(kind, kemPurpose, d)
}

// IsKemHolder: a KEM key holder (CTR-UA-0032, T66a) is a single PQ kind only; an msig holds no KEM key (UAKemHolder, as the registry).
func IsKemHolder(kind uint16) bool { return IsPqzHolder(kind) }

// holds: a PQZ key holder is a single-key PQ kind, or an msig whose key data is PQ-eligible (malformed key data is UAKeyData).
func holds(kind uint16, keyData []byte, inner Inner) (bool, error) {
	if IsPqzHolder(kind) {
		return true, nil
	}
	if kind == 0x0120 && len(keyData) > 0 {
		return MsigPqzEligibleWith(keyData, inner)
	}
	return false, nil
}

// pqzKeyHashOf is KeyHashOf(0x0142, key); a key of no parameter set's length is UAKeyData.
func pqzKeyHashOf(pqzKey []byte) ([32]byte, error) {
	for _, n := range PqzKeyLengths {
		if n == len(pqzKey) {
			h, err := KeyHashOf(0x0142, pqzKey)
			if err != nil {
				return [32]byte{}, err
			}
			return *h, nil
		}
	}
	return [32]byte{}, keyDataErr("PQZ key length")
}

// proofHashOf is the proof hash from the proof bytes and / or the hash (absent = zero; an empty or all-zero hash is absent);
// both given and different is UAPqzPopHash, and so is keccak256("") (an empty proof is no proof).
func proofHashOf(pqzPop, pqzPopHash []byte) ([32]byte, error) {
	var proof, given *[32]byte
	if len(pqzPop) > 0 {
		h := Keccak256(pqzPop)
		proof = &h
	}
	if len(pqzPopHash) > 0 {
		if len(pqzPopHash) != 32 {
			return [32]byte{}, fail("UAPqzPopHash", "hash must be 32 bytes")
		}
		var g [32]byte
		copy(g[:], pqzPopHash)
		if g != ([32]byte{}) {
			given = &g
		}
	}
	if proof != nil && given != nil && *proof != *given {
		return [32]byte{}, fail("UAPqzPopHash", "proof and hash differ")
	}
	var h [32]byte
	if proof != nil {
		h = *proof
	} else if given != nil {
		h = *given
	}
	if h == Keccak256(nil) {
		return h, fail("UAPqzPopHash", "empty proof")
	}
	return h, nil
}

// HolderPop is the portable PoP of a registration (UA-8 P1, P2; typed-signing TS-D3), as HolderPopMessage returns it.
// KemRecordHash is hashStruct(UAKemRecord) (the zero record's when none), PortableRecordDigest the typed UAPortableRecord,
// RegistrationDigest the typed UARegistration. Message is UAMessage(kind, POP_V2, RegistrationDigest): what the signer's pop
// signs (every kind). MemberDigest (msig only, else nil) is MemberDigest(ua, Message): what each derived member signs under
// `member`; a native member signs RegistrationDigest itself (eth_signTypedData_v4, TS-D4).
type HolderPop struct {
	PqzKeyHash, PqzPopHash, KemRecordHash, PortableRecordDigest, RegistrationDigest, Message [32]byte
	MemberDigest                                                                             *[32]byte
}

// HolderPopMessage is the portable PoP message of a registration. Attributes: pqzKey with its proof pqzPop (or only its hash
// pqzPopHash; a relayer may hold only that) and the initial KEM key kemPk (its record is always version 0, owner 2026-10-31);
// nil / empty = absent. Only holders may carry them
// (UAPqzHolder: an msig needs keyData to show it is PQ-eligible; UAKemHolder: a single PQ kind only, never an msig); a PQZ key always comes with its proof hash and
// only with it (UAPqzPopHash).
func HolderPopMessage(kind uint16, ua [32]byte, keyData, pqzKey, pqzPop, pqzPopHash, kemPk []byte) (*HolderPop, error) {
	return HolderPopMessageWith(kind, ua, keyData, pqzKey, pqzPop, pqzPopHash, kemPk, nil)
}

// HolderPopMessageWith is HolderPopMessage for an msig with msig members: inner gives their key data.
func HolderPopMessageWith(kind uint16, ua [32]byte, keyData, pqzKey, pqzPop, pqzPopHash, kemPk []byte, inner Inner) (*HolderPop, error) {
	if len(pqzKey) > 0 {
		ok, err := holds(kind, keyData, inner)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, fail("UAPqzHolder", fmt.Sprintf("0x%04x may not hold a PQZ key", kind))
		}
	}
	if len(kemPk) != 0 && !IsKemHolder(kind) {
		return nil, fail("UAKemHolder", fmt.Sprintf("0x%04x may not hold a KEM key", kind))
	}
	popHash, err := proofHashOf(pqzPop, pqzPopHash)
	if err != nil {
		return nil, err
	}
	if (len(pqzKey) > 0) != (popHash != [32]byte{}) {
		return nil, fail("UAPqzPopHash", "a PQZ key comes with its proof hash and only with it")
	}
	r := &HolderPop{PqzPopHash: popHash}
	if len(pqzKey) > 0 {
		if r.PqzKeyHash, err = pqzKeyHashOf(pqzKey); err != nil {
			return nil, err
		}
	}
	if r.KemRecordHash, err = KemRecordHash(ua, 0, kemPk); err != nil {
		return nil, err
	}
	r.PortableRecordDigest = PortableRecordDigest(ua, kind, r.PqzKeyHash, r.KemRecordHash)
	r.RegistrationDigest = RegistrationDigest(ua, kind, r.PqzKeyHash, r.KemRecordHash, popHash)
	if r.Message, err = UAMessage(kind, PopV2Tag, r.RegistrationDigest); err != nil {
		return nil, err
	}
	if kind == 0x0120 {
		m := MemberDigest(ua, r.Message)
		r.MemberDigest = &m
	}
	return r, nil
}

// PqzRegMessage is the message R_REG proves over: UAMessage(0x0142, POP_V2, PortableRecordDigest(ua, kind, keyHash(0x0142,
// pqzKey), kemRecordHash)), kind the registering kind (TS-D3); kemPk the register KEM key (version 0), nil / empty = none.
func PqzRegMessage(kind uint16, ua [32]byte, pqzKey, kemPk []byte) ([32]byte, error) {
	kr, err := KemRecordHash(ua, 0, kemPk) // the KEM record first, as ua-rs and the JS
	if err != nil {
		return kr, err
	}
	h, err := pqzKeyHashOf(pqzKey)
	if err != nil {
		return h, err
	}
	return UAMessage(0x0142, PopV2Tag, PortableRecordDigest(ua, kind, h, kr))
}

// PqzKeyDigest is the typed UAPqzKey{ua, pqzKeyHash}: what a later PQZ key's R_REG proves over (no proof hash: no cycle).
func PqzKeyDigest(ua, pqzKeyHash [32]byte) [32]byte {
	return typed(HashStruct("UAPqzKey", ua, pqzKeyHash))
}

// PqzKeyRecordDigest is the typed UAPqzKeyRecord{UAPqzKey{ua, pqzKeyHash}, pqzPopHash}: what setPqzKey's signature signs
// under UAMessage(kind, PURPOSE_PQZ_KEY, ·) (and a native msig member signs itself, TS-D4).
func PqzKeyRecordDigest(ua, pqzKeyHash, pqzPopHash [32]byte) [32]byte {
	return typed(HashStruct("UAPqzKeyRecord", HashStruct("UAPqzKey", ua, pqzKeyHash), pqzPopHash))
}

// MembershipDigest is the typed UAMembership{ua, member}: what member signs to accept its slot in the msig ua (CTR-UA-0037): a
// native member this digest itself, a derived member MemberDigest(ua, UAMessage(MSIG, PURPOSE_MEMBERSHIP, ·)) under member.
func MembershipDigest(ua, member [32]byte) [32]byte {
	return typed(HashStruct("UAMembership", ua, member))
}

const msigMemberType = "UAMsigMember(uint16 kind,bytes32 id,uint16 weight)"

// MsigUpdateDigest (CTR-UA-0044) is the typed UAMsigUpdate{ua, chainUid, registry, version, threshold, members, enabled,
// validUntilBlock}, members an EIP-712 array of UAMsigMember{kind, id, weight}, enabled the uint256 bitmap (bit i = slot i): what a
// quorum of the stored structure of the msig ua signs for updateMsig on that one registry, under UAMessage(MSIG, PURPOSE_MSIG_UPDATE, ·)
// (a native member this digest itself).
func MsigUpdateDigest(ua, chainUID [32]byte, registry [20]byte, version uint64, threshold uint16, members []MsigMember, enabled [32]byte,
	validUntilBlock uint64) [32]byte {
	hs := make([][]byte, len(members))
	for i, m := range members { // MsigMember (registry.go): ID is the 32-byte id
		var id [32]byte
		copy(id[:], m.ID)
		h := HashStruct("UAMsigMember", w32(uint64(m.Kind)), id, w32(uint64(m.Weight)))
		hs[i] = h[:]
	}
	var reg [32]byte
	copy(reg[12:], registry[:])
	return typed(HashStruct("UAMsigUpdate", ua, chainUID, reg, w32(version), w32(uint64(threshold)), Keccak256(hs...), enabled,
		w32(validUntilBlock)))
}

const pqzKeyVersionType = "UAPqzKeyVersion(bytes32 ua,uint64 version,bytes32 pqzKeyHash)"

// PqzKeyVersionDigest (group 3g) is the typed UAPqzKeyVersion{ua, version, pqzKeyHash}: what version v >= 1's R_REG proves over.
func PqzKeyVersionDigest(ua [32]byte, version uint64, pqzKeyHash [32]byte) [32]byte {
	return typed(pqzKeyVersionHash(ua, version, pqzKeyHash))
}

func pqzKeyVersionHash(ua [32]byte, version uint64, pqzKeyHash [32]byte) [32]byte {
	return HashStruct("UAPqzKeyVersion", ua, [32]byte(word(version)), pqzKeyHash)
}

// PqzKeyVersionRecordDigest (group 3g) is the typed UAPqzKeyVersionRecord{UAPqzKeyVersion{ua, version, pqzKeyHash}, pqzPopHash}:
// what the UA signs for version v >= 1 under UAMessage(kind, PURPOSE_PQZ_KEY, ·).
func PqzKeyVersionRecordDigest(ua [32]byte, version uint64, pqzKeyHash, pqzPopHash [32]byte) [32]byte {
	return typed(HashStruct("UAPqzKeyVersionRecord", pqzKeyVersionHash(ua, version, pqzKeyHash), pqzPopHash))
}

// StoredPqzKey is one stored version of a UA (the chain's pqzKeyAt).
type StoredPqzKey struct {
	Version    uint64
	PqzKeyHash [32]byte
}

// PqzKeyVersionRecord is PQZ key version v >= 1 of setPqzKey(ua, version, ...), see PqzKeyVersionRecordMessage.
type PqzKeyVersionRecord struct {
	PqzKeyHash, PqzPopHash, VersionDigest, RecordDigest, Message, PqzRegMessage [32]byte
	MemberDigest                                                                *[32]byte
}

// PqzKeyVersionRecordMessage (group 3g, KV-1) refuses, from the UA's stored versions: version 0 (UAPqzKeySet: a new key gets a new
// version), a version other than latest + 1 or no version 0 (UAPqzKeyVersion), a key a stored version holds (UAKeyInUse). The holder
// rules of HolderPopMessage; inner gives an msig member's key data (nil: none). Message is what the UA signs, PqzRegMessage what the
// key's R_REG proves over.
func PqzKeyVersionRecordMessage(kind uint16, ua [32]byte, keyData []byte, version uint64, pqzKey, pqzPop, pqzPopHash []byte, stored []StoredPqzKey, inner Inner) (*PqzKeyVersionRecord, error) {
	ok, err := holds(kind, keyData, inner)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fail("UAPqzHolder", fmt.Sprintf("0x%04x may not hold a PQZ key", kind))
	}
	if version == 0 {
		return nil, fail("UAPqzKeySet", "version 0 is write-once: a new key gets a new version")
	}
	hasZero, latest := false, uint64(0)
	for _, s := range stored {
		hasZero = hasZero || s.Version == 0
		latest = max(latest, s.Version)
	}
	if !hasZero || version != latest+1 {
		return nil, fail("UAPqzKeyVersion", fmt.Sprint(version))
	}
	r := &PqzKeyVersionRecord{}
	if r.PqzKeyHash, err = pqzKeyHashOf(pqzKey); err != nil {
		return nil, err
	}
	for _, s := range stored {
		if s.PqzKeyHash == r.PqzKeyHash {
			return nil, fail("UAKeyInUse", "a stored version holds this key")
		}
	}
	if r.PqzPopHash, err = proofHashOf(pqzPop, pqzPopHash); err != nil {
		return nil, err
	}
	if r.PqzPopHash == ([32]byte{}) {
		return nil, fail("UAPqzPopHash", "a PQZ key record needs its proof hash")
	}
	r.VersionDigest = PqzKeyVersionDigest(ua, version, r.PqzKeyHash)
	r.RecordDigest = PqzKeyVersionRecordDigest(ua, version, r.PqzKeyHash, r.PqzPopHash)
	if r.Message, err = UAMessage(kind, pqzKeyPurpose, r.RecordDigest); err != nil {
		return nil, err
	}
	if r.PqzRegMessage, err = UAMessage(0x0142, pqzKeyPurpose, r.VersionDigest); err != nil {
		return nil, err
	}
	if kind == 0x0120 {
		m := MemberDigest(ua, r.Message)
		r.MemberDigest = &m
	}
	return r, nil
}

// PqzKeyRecord is the PQZ key record of setPqzKey (ruling A1-I1), see PqzKeyRecordMessage. Message is what the UA signs,
// PqzRegMessage what the key's R_REG proves over.
type PqzKeyRecord struct {
	PqzKeyHash, PqzPopHash, PqzKeyDigest, RecordDigest, Message, PqzRegMessage [32]byte
	MemberDigest                                                               *[32]byte
}

// PqzKeyRecordMessage is the signed, portable, write-once PQZ key record: accepted only by a registration without a PQZ key
// (alreadySet = it has one: UAPqzKeySet). The holder rules of HolderPopMessage; the key and its proof hash are both required.
func PqzKeyRecordMessage(kind uint16, ua [32]byte, keyData, pqzKey, pqzPop, pqzPopHash []byte, alreadySet bool) (*PqzKeyRecord, error) {
	return PqzKeyRecordMessageWith(kind, ua, keyData, pqzKey, pqzPop, pqzPopHash, alreadySet, nil)
}

// PqzKeyRecordMessageWith is PqzKeyRecordMessage for an msig with msig members: inner gives their key data.
func PqzKeyRecordMessageWith(kind uint16, ua [32]byte, keyData, pqzKey, pqzPop, pqzPopHash []byte, alreadySet bool, inner Inner) (*PqzKeyRecord, error) {
	ok, err := holds(kind, keyData, inner)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fail("UAPqzHolder", fmt.Sprintf("0x%04x may not hold a PQZ key", kind))
	}
	if alreadySet {
		return nil, fail("UAPqzKeySet", "write-once")
	}
	r := &PqzKeyRecord{}
	if r.PqzKeyHash, err = pqzKeyHashOf(pqzKey); err != nil {
		return nil, err
	}
	if r.PqzPopHash, err = proofHashOf(pqzPop, pqzPopHash); err != nil {
		return nil, err
	}
	if r.PqzPopHash == ([32]byte{}) {
		return nil, fail("UAPqzPopHash", "a PQZ key record needs its proof hash")
	}
	r.PqzKeyDigest = PqzKeyDigest(ua, r.PqzKeyHash)
	r.RecordDigest = PqzKeyRecordDigest(ua, r.PqzKeyHash, r.PqzPopHash)
	if r.Message, err = UAMessage(kind, pqzKeyPurpose, r.RecordDigest); err != nil {
		return nil, err
	}
	if r.PqzRegMessage, err = UAMessage(0x0142, pqzKeyPurpose, r.PqzKeyDigest); err != nil {
		return nil, err
	}
	if kind == 0x0120 {
		m := MemberDigest(ua, r.Message)
		r.MemberDigest = &m
	}
	return r, nil
}

// IsPortablePurpose: POP_V2, KEM, PQZ_KEY, MEMBERSHIP. Under these, and under the portable record purposes this predicate
// does not list (ua-rs portable_record_purposes, clientkeys PORTABLE_RECORD_TAGS: pqz-scoped-key and payment-kem, ZAP-0054's
// payment KEM record and payment request) and under msig-update, a code-less native msig member signs the record's typed
// digest itself (eth_signTypedData_v4, 65-byte r ‖ s ‖ v; a contract member answers ERC-1271 over it; TS-D4); every other
// purpose stays UAAuth (CTR-MTX-0014). False here alone does not mean UAAuth.
func IsPortablePurpose(tag [32]byte) bool {
	return tag == PopV2Tag || tag == kemPurpose || tag == pqzKeyPurpose || tag == membershipPurpose
}

// Domain is the registry's EIP-712 domain ("SCaaS UARegistry", "<generation>", chainId, registry, salt = chainUid).
type Domain struct {
	Generation uint32
	ChainID    uint64
	Registry   [20]byte
	ChainUID   [32]byte
}

func UAAuthDomainSeparator(d Domain) [32]byte {
	t, n, v := Keccak256([]byte(DomainType)), Keccak256([]byte(RegistryName)), Keccak256([]byte(strconv.FormatUint(uint64(d.Generation), 10)))
	return Keccak256(t[:], n[:], v[:], word(d.ChainID), addressWord(d.Registry), d.ChainUID[:])
}

// UAAuthDigest is the EIP-712 digest of UAAuth(ua, purpose, digest): what native signers behind the registry sign, except
// that under the portable purposes (IsPortablePurpose, and the portable record purposes it does not list: pqz-scoped-key,
// payment-kem, and msig-update) a code-less native msig member signs the record's typed digest instead (CTR-MTX-0014, TS-D4).
func UAAuthDigest(d Domain, ua, purpose, digest [32]byte) [32]byte {
	t := Keccak256([]byte(UAAuthType))
	s := Keccak256(t[:], ua[:], purpose[:], digest[:])
	sep := UAAuthDomainSeparator(d)
	return Keccak256([]byte{0x19, 0x01}, sep[:], s[:])
}

func MemberDigest(structureUA, uaMsg [32]byte) [32]byte { return Keccak256(structureUA[:], uaMsg[:]) }

// CanonicalID returns lower-case hex; a 32-byte id with the top 96 bits zero is written as its 20-byte native id.
func CanonicalID(text string) (string, error) {
	h, ok := strings.CutPrefix(text, "0x")
	if !ok || (len(h) != 40 && len(h) != 64) {
		return "", fail("UAIdFormat", text)
	}
	if _, err := hex.DecodeString(h); err != nil {
		return "", fail("UAIdFormat", text)
	}
	h = strings.ToLower(h)
	if len(h) == 64 && strings.HasPrefix(h, strings.Repeat("0", 24)) {
		h = h[24:]
	}
	return "0x" + h, nil
}

// IDDisplay is how a client shows a bytes32 id before the user signs (ua-mtx-merge spec §6, MD-9): the EIP-55 address of an id
// in the native space (top 96 bits zero, CTR-UA-0003), else the URN "urn:scaas:ua:v1:<kind name>:<hex32>" (NET-ALL-0021) under kind,
// the id's registry kind (0 = none known: refused, never an address). id is "0x" + 64 hex digits.
func IDDisplay(id string, kind uint16) (string, error) {
	h, ok := strings.CutPrefix(id, "0x")
	if _, err := hex.DecodeString(h); !ok || len(h) != 64 || err != nil {
		return "", fail("UAIdFormat", id)
	}
	h = strings.ToLower(h)
	if strings.HasPrefix(h, strings.Repeat("0", 24)) {
		a := []byte(h[24:])
		d := Keccak256(a)
		for i, c := range a {
			if c >= 'a' && d[i/2]>>(4*(1-i%2))&0xf >= 8 {
				a[i] = c - 32
			}
		}
		return "0x" + string(a), nil
	}
	k, err := KindInfo(kind)
	if err != nil {
		return "", err
	}
	if k.Native {
		return "", fail("UAKindNotDerived", k.Name)
	}
	return "urn:scaas:ua:v1:" + k.Name + ":" + h, nil
}

// Inner gives an msig member's key data by its id, nil if unknown.
type Inner func(id [32]byte) []byte

// MsigPqzEligible: the weight of an msig's classical members is below the threshold (CTR-PQZ-0012). The key data alone does not show an
// msig member, so one is UAMemberUnknown here: MsigPqzEligibleWith reads its record.
func MsigPqzEligible(keyData []byte) (bool, error) { return MsigPqzEligibleWith(keyData, nil) }

// MsigPqzEligibleWith: a member is PQ if its kind is in 0x0130-0x0135, or it is an msig that is PQ-eligible itself; no answer from inner,
// or an inner that holds an msig (two levels only), is UAMemberUnknown.
func MsigPqzEligibleWith(keyData []byte, inner Inner) (bool, error) {
	d := keyData
	if len(d) < 4 || len(d) != 4+36*(int(d[2])<<8|int(d[3])) {
		return false, keyDataErr("length")
	}
	classical := 0
	for o := 4; o < len(d); o += 36 {
		k := int(d[o])<<8 | int(d[o+1])
		pq := k >= 0x0130 && k <= 0x0135
		if k == 0x0120 {
			var kd []byte
			if inner != nil {
				kd = inner([32]byte(d[o+2 : o+34]))
			}
			if kd == nil {
				return false, fail("UAMemberUnknown", "0x"+hex.EncodeToString(d[o+2:o+34]))
			}
			var err error
			if pq, err = MsigPqzEligible(kd); err != nil {
				return false, err
			}
		}
		if !pq {
			classical += int(d[o+34])<<8 | int(d[o+35])
		}
	}
	return classical < int(d[0])<<8|int(d[1]), nil
}

// InnerDigest is md_I = MemberDigest(I, UAMessage(MSIG, member, md_U)): what the members of the inner msig sign for its slot in an outer
// whose member digest is md, purpose member whatever the outer's.
func InnerDigest(inner, md [32]byte) ([32]byte, error) {
	tag, err := PurposeTag("member")
	if err != nil {
		return [32]byte{}, err
	}
	m, err := UAMessage(0x0120, tag, md)
	if err != nil {
		return [32]byte{}, err
	}
	return MemberDigest(inner, m), nil
}

// Member is one msig member.
type Member struct {
	Kind   uint16
	ID     [32]byte
	Weight uint16
}

// EncodeMsig is u16 threshold ‖ u16 count ‖ count × (u16 kind ‖ bytes32 id ‖ u16 weight).
func EncodeMsig(threshold uint16, members []Member) []byte {
	out := []byte{byte(threshold >> 8), byte(threshold), byte(len(members) >> 8), byte(len(members))}
	for _, m := range members {
		out = append(out, byte(m.Kind>>8), byte(m.Kind))
		out = append(out, m.ID[:]...)
		out = append(out, byte(m.Weight>>8), byte(m.Weight))
	}
	return out
}
