> **Research note — background and rationale only, not normative; the current rules are in docs/ (see decisions.md).**

# Bản wrap công khai mặc định: một wrap bảo mật không chủ cho mỗi underlying, kind và số decimal (nghiên cứu, 2026-12-02)

Bản tiếng Việt của [2026-12-02-public-default-wrap.md](2026-12-02-public-default-wrap.md); **bản tiếng Anh là bản gốc**.
Viết ngày 2026-12-02 theo ý tưởng của owner cùng ngày. **Đây là nghiên cứu, không phải spec, không phải quy tắc; chưa có gì
được quyết** ngoài các điều chỉnh của owner ngày 2026-12-02, ghi "owner".

**Trạng thái (2026-12-04): đã có spec.** Các câu trả lời của owner ở cuối và các quyết định ngày 2026-12-04 được viết
thành [superpowers/specs/2026-12-04-public-wraps.md](../superpowers/specs/2026-12-04-public-wraps.md) (decisions
[CTR-TOK-0032](../decisions.md#CTR-TOK-0032) và [ARCH-POS-0038](../decisions.md#ARCH-POS-0038)). Chỗ nào ghi chú này khác spec
thì theo spec: entry là `createPublicWraps(underlying, kind)` trong `OpenFactory` (một lần gọi, ba số decimal), hàm đọc
là `publicWraps(underlying)`, config do release của token dựng, trường pool có ba trạng thái và mặc định bật, và factory
còn 574 B chứ không phải 312 B (§6 đo trước lever ngày 2026-12-02).

**Ý tưởng.** Bất kỳ ai cũng có thể tạo, cho một ERC-20 bên ngoài `U`, một **wrap công khai mặc định**: một token wrap bảo
mật kind 5 `WRAPPED_PQZ` hoặc kind 3 `WRAPPED_ZETHER`, có anonymity pool, không có quản trị nào (admin 0, không role, không
gì thay đổi được), ba biến thể theo số decimal `d` ∈ {0, 2, 6}; tức sáu bản cho mỗi underlying. Mọi người gọi qua một
creator công khai chung, nên mỗi bản trong sáu có đúng một địa chỉ (CREATE3) và đã tạo rồi thì không ai tạo lại được. SCaaS
không tạo bản nào; cộng đồng tạo.

**Tóm tắt.** Code factory và token hôm nay đã diễn đạt được token như vậy, trừ một chỗ hở (phần dư khi wrap, §3.5). Cách
đặt gọn nhất không phải một entry mới trong `OpenFactory` mà là một contract creator nhỏ không chủ gọi `createToken` có sẵn
(§5): factory chỉ còn 312 B dưới ngưỡng kích thước (§6), và một entry nằm trong factory bất biến sẽ đóng băng một encoding
của `TokenConfig`, trong khi pool đổi encoding đó. Thời điểm đã quyết: sau khi pool được build (§6, owner).

## 1. Code hôm nay

### 1.1 Factory

| Cái gì | Ở đâu | Làm gì |
|---|---|---|
| `TokenKind` | `IOpenFactory.sol:23-38` | 0 `NORMAL`, 1 `WRAPPED`, 2 `NORMAL_ZETHER`, 3 `WRAPPED_ZETHER`, 4 `NORMAL_PQZ`, 5 `WRAPPED_PQZ`, 6 `RETIRED_6` (`NORMAL_ZETHER_PQZ` đã bỏ, không dùng lại), 7 `RETIRED_7` (`WRAPPED_ZETHER_PQZ` đã bỏ, không dùng lại), 8 `NORMAL_REGULATED`, 9 `WRAPPED_REGULATED`, 10 `NORMAL_ZETHER_REGULATED`, 11 `WRAPPED_ZETHER_REGULATED`, 12 `NORMAL_PQZ_REGULATED`, 13 `WRAPPED_PQZ_REGULATED`. Wrap công khai **chỉ dùng 3 và 5**. |
| Class id | `OpenFactory.sol:48-49` | `CLASS_TOKEN = 1` (class của wrap công khai), `CLASS_DEX = 2`. |
| `createToken(kind, version, initArgs, salt)` | `OpenFactory.sol:559-570` | ai cũng gọi được; release phải tồn tại, chưa deprecated, đã dùng được (`usableFrom`); rồi `_create`. |
| `_create` | `OpenFactory.sol:1223-1245` | kind đang bật (`KindDisabled`); `creatorId = _creatorId()`; `_instance`; `_index` trước khi code token chạy; `initialize(creatorId, version, initArgs)`; kiểm tra `chainUid()` sau; `underlyings()` đẩy vào `_wrappers[creatorId][u]` và `_byUnderlying[u]`; `TokenCreated`. |
| `_creatorId()` | `OpenFactory.sol:1087-1092` | `pad(msg.sender)`; qua `govRouter` của chain thì là `subject()` của router. Một contract gọi `createToken` thì chính nó là creator. |
| `_s` / `_instance` | `OpenFactory.sol:1094-1117` | salt CREATE3 `keccak256(abi.encode(creatorId, class, kind, salt))`; `SaltAlreadyUsed(predicted)` khi proxy đã có hoặc địa chỉ đã có record hay code. **Địa chỉ chỉ phụ thuộc creator, class, kind và salt**, không phụ thuộc version, implementation hay env. |
| `predictAddress(creatorId, class, kind, salt)` | `OpenFactory.sol:588-594` | cùng địa chỉ đó, dạng view. |
| `_wrappers`, `getWrapper*`, `deployedFor` | `OpenFactory.sol:89-90`, `619-638` | theo creator và underlying, theo thứ tự tạo; `getWrapper` trả bản đầu tiên. |
| `creatorOf(token)` | `OpenFactory.sol:608-612` | creator dạng địa chỉ khi id là native, ngược lại 0. |
| `_chainEnv` | `OpenFactory.sol:994-998` | `ChainEnv` gắn vào code của clone: `chainUid`, `registry`, `govRouter`, `smartKeyAccountImpl`, `hedera`, `deps`, `params`, lấy từ `Env` đã công bố của release (`IFactoryToken.sol:32-54`). Với kind 5 `deps[0]` là `PqzKeyVerifier` của release; với kind 3 là bốn dependency Zether (transfer, burn, inner-product verifier, disclosure). Creator không chọn gì trong đó, chỉ chọn version. |

Token giữ `creator()` dạng địa chỉ khi id là native, 0 nếu không (`MetaTokenBase.sol:86-95`, dòng 92).

### 1.2 `TokenConfig` và cấu hình bảo mật

`initArgs = abi.encode(TokenConfig)` (`IFactoryToken.sol:132-151`): `name`, `symbol`, `decimals`, `features`,
`lockedFeatures`, `admin`, `roles`, `initialSupply`, `initialHolder`, `legs`, `rate`, `conf`, `grantDelay`, `rescueTo`,
`maxSupply`, `maxWrapSupply`, `reg`. `Leg` là `(underlying, num, den)` (`:62-66`), `RateConfig` là `(rateDelay,
maxRateStepBps)` (`:69-72`), `ConfidentialConfig` (`:82-116`) gồm `auditorKey`, `shieldScale`, `maxShielded`,
`confidentialFee`, `disclosureMode`, `auditorMode`, `minDecoyFee`, `pqzVerifyMode`, `pqzVerifierUA`, `pqzVerifierFixed`,
`proofStore`, `verifierFee`, `verifierFeeMax`, `pqzOwnKey`, `pqzOpening`.

Các đường init:

- **Kind 5:** `PqzWrappedLib.init` (`PqzWrappedLib.sol:26-41`): `initialSupply` / `initialHolder` rỗng, `reg` rỗng
  (`requireRegOfKind`), rồi `WrappedLib.initToken` và `PqzStateLib.init` (`PqzStateLib.sol:56-136`): `shieldScale` khác 0,
  `maxShielded` lớn hơn 0 và không quá 2 mũ 62, `confidentialFee` nhỏ hơn 2 mũ 64 và nhỏ hơn `maxShielded`,
  `confidentialFee + verifierFeeMax + 8 · minDecoyFee` nhỏ hơn 2 mũ 64 và nhỏ hơn `maxShielded`, khoá auditor rỗng hoặc 32
  byte, `disclosureMode` không quá `COMPACT`, `auditorMode` là `NONE` khi và chỉ khi không có khoá, bit 32 cần auditor và
  admin, `PRECOMPILE` thì mọi trường verifier rỗng, `proofStore` là 0 `NONE` hoặc 1 `LOG` (`PqzCore.sol:275-279`,
  `292-293`). Ở `PRECOMPILE` token đọc precompile và proof-system id từ `PqzKeyVerifier` của release, nên **bộ tham số PQZ
  là của release** (`:120-127`).
- **Kind 3:** `ZetherWrappedLib.init` (`ZetherWrappedLib.sol:35-47`): hai trường rỗng như trên, `WrappedLib.initToken`, rồi
  `ZetherLib.init` (`ZetherLib.sol:287-339`): mọi trường PQZ bằng 0 (`ConfigFieldForOtherKind(4)`), verifier của release
  phải chạy được ở đây (`VerifierUnsupportedOnThisChain`: EIP-2537), `maxShielded` lớn hơn 0 và không quá 2 mũ 54 (`:225`),
  `confidentialFee + 16 · minDecoyFee` nhỏ hơn 2 mũ 64 và nhỏ hơn `maxShielded`, cùng các quy tắc mode.
- **Cả hai:** `WrappedLib.initToken` (`WrappedLib.sol:181-244`): 1 đến 8 leg; `MINTABLE` khi và chỉ khi `maxSupply` khác 0;
  bit 25-27 chỉ trên hybrid; `GovernanceLib.init`; không có bit 3 thì `RateConfig` phải là `(0, 0)`; `maxWrapSupply` không
  quá `maxSupply` khi cả hai khác 0. `_addLeg` (`:246-287`): underlying có code và không phải chính token; token đã đăng
  ký của factory này mà có bit 6 `FORCE` hoặc bit 21 `MODERATE` bị từ chối; `decimals()` phải trả một word không quá 255
  (`DecimalsUnreadable`); `num`, `den` từ 1 đến 2 mũ 96 trừ 1 (`MAX_RATE`, `:95`).
- **Quản trị:** `GovernanceLib.init` (`GovernanceLib.sol:99-159`): mỗi bit phải hợp lệ cho kind; `lockedFeatures` chỉ gồm
  bit đã set (trừ 8, 9, 28); `rescueTo` chỉ đi với `RESCUABLE`, không bao giờ là token hay một pool; `admin = 0` nghĩa là
  không bao giờ có quản trị, và khi đó không được có holder sống (`_noLiveHolder`, `:157`); bit 0, 2, 17 luôn bị khoá
  (`:126`).

### 1.3 Quy tắc hiện có

[CTR-TOK-0016](../contracts/token-wrappers.md#CTR-TOK-0016): "mỗi creator một wrapper, tra theo `(creator, underlying)`";
không có wrapper "chính thức", và một hàm trả lời "đâu là *cái* wrapper xDAI" sẽ nói dối.
[CTR-TOK-0017](../contracts/token-wrappers.md#CTR-TOK-0017): nguồn gốc thay cho gác cổng.
[CTR-TOK-0015](../contracts/token-wrappers.md#CTR-TOK-0015): SCaaS deploy factory, không deploy token. Wrap công khai mặc định
cần một **Change cho CTR-TOK-0016**: `publicWrapOf(U, kind, d)` trả lời "bản wrap mà creator công khai đã tạo", một dữ kiện
nguồn gốc, không phải sự bảo chứng; CTR-TOK-0017 và CTR-TOK-0015 giữ nguyên (cộng đồng tạo wrap).

## 2. Kind, bit tính năng, role, admin

**Kind.** Entry chỉ tạo kind 3 `WRAPPED_ZETHER` và kind 5 `WRAPPED_PQZ`; mọi giá trị khác của `TokenKind` (0, 1, 2, 4, 6,
7, 8 đến 13) bị từ chối (`KindNotPublic`). **Class** `CLASS_TOKEN = 1`.

**Dải bit** ([CTR-GOV-0010](../decisions.md#ctr-gov-0010--bit-bands-0-127-one-meaning-128-255-per-application-none-refused)):
bit 0 đến 127 là của SCaaS, một nghĩa ở mọi nơi (`GovernanceBits.sol`); bit 128 đến 255 thuộc từng ứng dụng. Wrap công
khai dùng **hai bit, cả hai trong dải 0 đến 127: bit 0 `PAYABLE` và bit 17 `RESCUABLE`**; không dùng bit nào của dải 128
đến 255. Mask hợp lệ: kind 5 là `WRAPPED_BITS | PQZ_KIND_BITS | AUDITOR_BITS` = bit 0, 1, 3, 4, 17, 24, 25, 26, 27, 31, 32
(`WrappedPqzTokenCore.sol:64-67`); kind 3 như vậy nhưng không có 24 (`WrappedZetherTokenCore.sol:62-64`). Bit ngoài mask
bị từ chối `FeatureInvalidForKind`.

**Đề xuất:** `features = lockedFeatures = (1 << 0) | (1 << 17) = 0x20001`.

| Bit | Tên | Nghĩa | Hợp lệ trên 3 / 5 | Wrap công khai | Lý do |
|---|---|---|---|---|---|
| 0 | `PAYABLE` | các entry `IERC20Payment` (`mtxPay`, `payWithFee`, …) trên số dư công khai; không holder | có / có | **set, khoá** (luôn khoá) | một khả năng không ai đứng sau; wrap mặc định không nên thiếu cái mà wrap riêng của bất kỳ creator nào có được |
| 1 | `MINTABLE` | `minter` mint; trên kind wrap tạo hybrid (`maxSupply` khác 0) | có / có | clear | mint sẽ phá bảo chứng đầy đủ |
| 2 | `BURNABLE` | holder tự burn, kind Normal | không / không | clear | không hợp lệ cho kind |
| 3 | `RATE_ADJUSTABLE` | `rateAdmin` đổi tỷ giá | có / có | clear | tỷ giá cố định theo số decimal (§3.2) |
| 4 | `WRAP_DISABLEABLE` | `guardian` tắt wrap theo leg | có / có | clear | cần holder |
| 5 | `FREEZE` | regulated | không / không | clear | không hợp lệ cho kind |
| 6 | `FORCE` | regulated | không / không | clear | không hợp lệ |
| 7 | `PAUSE` | regulated | không / không | clear | không hợp lệ |
| 8 | `ALLOWLIST` | danh sách regulated | không / không | clear | không hợp lệ |
| 9 | `DENYLIST` | danh sách regulated | không / không | clear | không hợp lệ |
| 10 | `RECORD` | regulated, `compliance` | không / không | clear | không hợp lệ |
| 11 | `LISTING` | quyền của DEX | không / không | clear | của DEX |
| 12 | `FEE_ROUTING` | quyền của DEX | không / không | clear | của DEX |
| 13-16 | — | chưa cấp | không | clear | — |
| 17 | `RESCUABLE` | `rescue(asset)` của bất kỳ ai, gửi tới `rescueTo` bất biến | có / có | **set, khoá** (luôn khoá) | **owner 2026-12-02**; xem dưới |
| 18-20 | — | chưa cấp | không | clear | — |
| 21 | `MODERATE` | regulated, đã đổi phạm vi | không / không | clear | không hợp lệ |
| 22 | `OPERATOR_TRANSFER` | regulated | không / không | clear | không hợp lệ |
| 23 | `TAX` | regulated | không / không | clear | không hợp lệ |
| 24 | `PQZ_PROOF` | holder đổi `proofStore` | không / có | clear | không có bit này thì `proofStore` cố định mãi |
| 25 | `WRAP_LIMIT` | giới hạn wrap, chỉ hybrid | có / có | clear | không phải hybrid (`WrapControlNeedsHybrid`) |
| 26 | `WRAP_LIST` | danh sách wrapper, chỉ hybrid | có / có | clear | như trên |
| 27 | `REDEEMER` | unwrap vượt quyền hưởng, chỉ hybrid | có / có | clear | như trên |
| 28 | `KYC` | regulated | không / không | clear | không hợp lệ |
| 29 | `CLOSED_MARKETS` | DEX | không / không | clear | của DEX |
| 30 | `BURNER` | kind Normal | không / không | clear | không hợp lệ |
| 31 | `SUPPLY_CAP_ADJUSTABLE` | admin đổi `maxSupply` / `maxWrapSupply` | có / có | clear | cần admin; trần cố định |
| 32 | `AUDITOR` | holder thay auditor | có / có | clear | cần auditor và admin (`FeatureNeedsAdmin`) |
| 33-127 | — | chưa cấp trong dải 0 đến 127 | không | clear | — |
| 128-255 | dải ứng dụng | theo ứng dụng | không | clear | không nằm trong mask của kind |

**Bit 17 khi admin bằng 0 (owner 2026-12-02: set).** `rescue(asset)` là entry trực tiếp cho **bất kỳ ai**, không chữ ký,
không qua allow-list (`WrappedPqzToken.sol:1167`, `WrappedZetherToken.sol:1049`, cả hai tới `WrappedLib.rescue`).
`GovernanceLib.rescueOpen` (`GovernanceLib.sol:548-555`) từ chối chính đơn vị của token (`asset == address(this)`,
`RescueAssetInvalid`), nên giá trị đã shield (các đơn vị `SHIELD_POOL` giữ trong sổ cái của token) và giá trị trong pool
(trong state của chính token) không bao giờ bị chạm tới. `WrappedLib.rescue` (`WrappedLib.sol:593-621`): với underlying của
leg chỉ trả `balance − reserve` (token gửi nhầm, rebase dương, quà tặng), kiểm tra trước và sau (`ReserveShortfall`); phần
bảo chứng, tức reserve, không bao giờ di chuyển; với tài sản khác (token lạ gửi nhầm, coin native) trả toàn bộ số dư; số
dư của mọi leg khác phải không đổi (`RescueTouchedLeg`). Đích là `rescueTo`, ghi một lần lúc init, sau đó không ai ghi;
`rescueTo = 0` kèm bit 17 lưu `RescueLib.SCAAS_DEV_RESCUE` (`GovernanceLib.sol:128`, `RescueLib.sol:20-25`), tức
`RescueVault` ở một địa chỉ CREATE2 cố định ([CTR-GOV-0025](../decisions.md#CTR-GOV-0025),
[CTR-GOV-0006](../decisions.md#ctr-gov-0006--rescue-to-an-immutable-rescueto)). Đề xuất `rescueTo = 0`.

**Role** (`GovernanceLib.Roles`, `GovernanceLib.sol:38-45`), tất cả bằng `0`: `minter` (bit 1), `rateAdmin` (bit 3),
`guardian` (bit 4), `issuer` (bit 5 đến 9, 23, 24), `compliance` (bit 10), `burner` (bit 30). Không thể thêm holder về
sau: chỉ admin mới cấp. **Admin `0`**: không bao giờ có quản trị (`IFactoryToken.sol:138`); `grantDelay = 0`.

## 3. Tham số cấu hình

### 3.1 Trường chung (`TokenConfig`, cả hai kind)

| Trường | Kiểu | Nghĩa | Miền trong code | Wrap công khai | Lý do |
|---|---|---|---|---|---|
| `name` | string | hiển thị | bất kỳ | `"Public PQZ wrap of " + S + " (" + d + " decimals)"`, Zether: `"Public Zether wrap of …"` | chỉ để hiển thị |
| `symbol` | string | hiển thị | bất kỳ | PQZ `"pq" + S + "." + d`, Zether `"zt" + S + "." + d` | chỉ để hiển thị |
| `decimals` | uint8 | số decimal của wrap, chỉ hiển thị ([CTR-TOK-0008](../contracts/token-wrappers.md#CTR-TOK-0008)) | bất kỳ | **`d`** ∈ {0, 2, 6} | owner: biến thể chính là số decimal |
| `features` | uint256 | §2 | mask của kind | `0x20001` | §2 |
| `lockedFeatures` | uint256 | §2 | tập con của `features` | `0x20001` | §2 |
| `admin` | bytes32 | quản trị | id bất kỳ, 0 = không có | `0` | không quản trị |
| `roles` | `Roles` | holder ban đầu | chỉ cho bit đã set | tất cả `0` | §2 |
| `initialSupply`, `initialHolder` | uint256, address | kind Normal | phải bằng 0 | `0`, `0` | kind wrap |
| `legs` | `Leg[]` | 1 đến 8 leg | `num`, `den` từ 1 đến 2 mũ 96 trừ 1 | một leg `(U, 1, 10 mũ (D − d))` | §3.2 |
| `rate` | `RateConfig` | chỉ với bit 3 | `(0, 0)` khi không có bit 3 | `(0, 0)` | tỷ giá cố định |
| `grantDelay` | uint64 | cấp quyền hai lần gọi | không quá 30 ngày | `0` | không admin |
| `rescueTo` | address | đích rescue | 0 hoặc một địa chỉ, không phải token hay pool | `0` (= `SCAAS_DEV_RESCUE`) | owner, §2 |
| `maxSupply` | uint256 | trần của hybrid | 0 = không hybrid | `0` | không mint |
| `maxWrapSupply` | uint256 | trần wrap | 0 = không trần | `0` | không trần; trần shield là `maxShielded` |
| `reg` | `RegulatedParams` | kind 8 đến 13 | phải rỗng | rỗng | kind thường |

**`S`, symbol của underlying:** creator đọc trên chain (`symbol()` dạng string ABI), không tin cậy, chỉ để hiển thị: chỉ giữ
nếu dài 1 đến 11 byte gồm `[A-Za-z0-9]`, nếu không thì `"TOKEN"`. Ví hiển thị địa chỉ underlying bên cạnh; không gì dùng name
hay symbol để quyết định.

### 3.2 Tỷ giá và số decimal (owner 2026-12-02: không phải 1:1)

Với underlying có `D` decimal và biến thể có `d` decimal, **một đơn vị wrap bằng 10 mũ (D − d) đơn vị underlying**:
`Leg(U, num = 1, den = 10 mũ (D − d))`, bit 3 clear, `RateConfig (0, 0)`. Ví dụ `D = 18`: `d = 0` là 10 mũ 18, `d = 2` là
10 mũ 16, `d = 6` là 10 mũ 12; `D = 6` (stablecoin đô la): 10 mũ 6, 10 mũ 4, 1; `D = 8`: 10 mũ 8, 10 mũ 6, 10 mũ 2.

- **Hôm nay đã hỗ trợ:** tỷ giá cố định khác 1 là đường leg bình thường của kind 3 và 5 (`_addLeg` lưu `num / den`; wrap mint
  phần nguyên của `received · num / den`, `WrappedLib.sol:309`; unwrap trả phần nguyên của `wrapped · den / num`, `:499`).
  Không đường PQZ hay Zether nào giả định 1:1: wrap-shield cần lượng mint là bội của `shieldScale`
  (`WrappedPqzTokenCore.sol:97-106`), unshield-unwrap trả phần nguyên của `amount · shieldScale · den / num`.
- **Số decimal và `shieldScale`:** đề xuất `decimals = d` cho wrap và **`shieldScale = 1`**, để một đơn vị công khai và một
  đơn vị shield cùng bằng 10 mũ (D − d) đơn vị underlying ([CTR-ZTH-0004](../contracts/zether.md#CTR-ZTH-0004): `shieldScale`
  bằng 10 mũ (decimals − keep), với `keep = decimals = d`). Code cho phép mọi `shieldScale` từ 1 trở lên và mọi `decimals`;
  lựa chọn này không để bụi công khai giữa hai phía và cho thấy `d` ngay trong `decimals()` của token.
- **Từ chối:** `D < d` (`UnderlyingDecimalsBelow(D, d)`); `D − d > 28`, vì 10 mũ 29 lớn hơn 2 mũ 96 trừ 1 (leg sẽ revert
  `RateInvalid`; creator từ chối trước với lỗi có tên `RateTooWide`); `D` không đọc được (`DecimalsUnreadable`, từ
  `_addLeg`). Creator tự đọc `decimals()`, theo đúng quy tắc của `_addLeg`, để tính `den`.
- **Unwrap:** `out = wrapped · 10 mũ (D − d)` chính xác (`num = 1`), không có phần dư.

### 3.3 Kind 5, `WRAPPED_PQZ` (`ConfidentialConfig`)

| Trường | Kiểu | Nghĩa | Miền trong code | Wrap công khai | Lý do |
|---|---|---|---|---|---|
| `shieldScale` | uint256 | số đơn vị công khai cho một đơn vị shield | từ 1, `maxShielded · shieldScale` không tràn | `1` | §3.2 |
| `maxShielded` | uint256 | trần tổng shield | từ 1 đến 2 mũ 62 | 2 mũ 62 | lớn nhất; không có admin để nâng |
| `confidentialFee` | uint256 | phí bên trong mỗi chuyển khoản bảo mật, trả cho beneficiary UA ([CTR-ZTH-0005](../contracts/zether.md#CTR-ZTH-0005)) | nhỏ hơn 2 mũ 64 và nhỏ hơn `maxShielded` | `0` | một giá cố định mãi mà không ai đổi được; relayer nhận phí qua envelope |
| `minDecoyFee` | uint256 | phí decoy tối thiểu mỗi leg | nhỏ hơn 2 mũ 64 | `0` | mặc định; người gửi có thể trả hơn |
| `disclosureMode` | uint8 | 0 `BUNDLE`, 1 `COMPACT` | không quá 1 | `0 BUNDLE` | mặc định |
| `auditorMode`, `auditorKey` | uint8, bytes | auditor | `NONE` khi và chỉ khi khoá rỗng | `0 NONE`, rỗng | auditor là một bên; wrap công khai không có |
| `pqzVerifyMode` | uint8 | 0 `PRECOMPILE`, 1 `OFFCHAIN` | không quá 1 | `0 PRECOMPILE` | lớp khoá registry ([CTR-PQZ-0037](../contracts/pq-zero-knowledge.md#CTR-PQZ-0037)); `OFFCHAIN` cần một người vận hành verifier |
| `pqzVerifierUA`, `pqzVerifierFixed` | bytes32, bool | chỉ `OFFCHAIN` | 0 / false ở `PRECOMPILE` | `0`, `false` | mode bắt buộc |
| `verifierFee`, `verifierFeeMax` | uint64 | chỉ `OFFCHAIN` | 0 ở `PRECOMPILE` | `0`, `0` | mode bắt buộc |
| `pqzOwnKey`, `pqzOpening` | bool | lớp khoá | cả hai false ở `PRECOMPILE` | `false`, `false` | lớp `registry`, không khoá riêng của token |
| `proofStore` | uint8 | 0 `NONE`, 1 `LOG` ([CTR-PQZ-0035](../contracts/pq-zero-knowledge.md#CTR-PQZ-0035)) | không quá 1 | `0 NONE` | bit 24 clear nên cố định mãi; proof vẫn nằm trong calldata của giao dịch; `LOG` tốn gas mỗi lần debit |
| `pqzPool` (release có pool) | `PqzPoolConfig` | [PQP-0001](../superpowers/specs/2026-11-30-pqz-anonymity-pool.md#PQP-0001) | PQP-0002 | `enabled = true`, mặc định của spec: `hashMatrix 0` Cauchy MDS, `hashKind 0` algebraic, `ragequitMode 0 LINEAGE`, `associationMode 0 ALL` (`CHAIN_DERIVED` bị từ chối trên kind 5), `aspUA 0`, `auditorLink false` (không auditor), `denominations` rỗng (không nạp công khai), `maxFee 0` | không có người vận hành nào; với bộ `n2304-kmax4096` và `PRECOMPILE`, các giá trị này cho hidden withdraw một giao dịch (PQP-0003) |

**Bộ tham số:** của release (§1.2); các chain SCaaS chạy `n2304-kmax4096`. Token có pool bị từ chối ở `n2816-kmax65536`
(`PoolUnsupportedSet`, PQP-0002). **Trần theo đơn vị nguyên:** 2 mũ 62 xấp xỉ 4,6 tỷ tỷ đơn vị shield, tức khoảng 4,6 tỷ tỷ
đơn vị nguyên khi `d = 0`, khoảng 46 triệu tỷ khi `d = 2`, khoảng 4,6 nghìn tỷ khi `d = 6`.

### 3.4 Kind 3, `WRAPPED_ZETHER` (`ConfidentialConfig`)

| Trường | Kiểu | Nghĩa | Miền trong code | Wrap công khai | Lý do |
|---|---|---|---|---|---|
| `shieldScale` | uint256 | như kind 5 | từ 1 | `1` | §3.2 |
| `maxShielded` | uint256 | trần tổng, bằng `maxDecryptableShielded()` ([CTR-ZTH-0026](../contracts/zether.md#CTR-ZTH-0026)) | từ 1 đến 2 mũ 54 | 2 mũ 54 | lớn nhất; mọi số dư vẫn giải mã được bằng BSGS |
| `confidentialFee` | uint256 | phí bên trong | nhỏ hơn 2 mũ 64 và nhỏ hơn `maxShielded` | `0` | như kind 5 |
| `minDecoyFee` | uint256 | phí decoy tối thiểu, tối đa 16 leg | `confidentialFee + 16 · minDecoyFee` nhỏ hơn 2 mũ 64 và nhỏ hơn `maxShielded` | `0` | như kind 5 |
| `disclosureMode` | uint8 | `BUNDLE` / `COMPACT` | không quá 1 | `0 BUNDLE` | mặc định |
| `auditorMode`, `auditorKey` | uint8, bytes | auditor | `NONE` khi và chỉ khi rỗng | `0 NONE`, rỗng | như kind 5 |
| mọi trường PQZ | — | của kind khác | phải bằng 0 (`ConfigFieldForOtherKind(4)`) | 0 | bắt buộc |
| `zetherPool` (release có pool) | `ZetherPoolConfig` | ZAP-0001 của [spec pool Zether](../superpowers/specs/2026-11-30-zether-anonymity-pool.md) | ZAP-0002 | `enabled = true`, `denominations` rỗng, `ragequitMode 0 LINEAGE`, `auditorLink false`, `associationMode 0 ALL`, `aspUA 0`, `depositProofSystem 0` CP-PLONK / KZG | mặc định của spec, không người vận hành |

**Chain:** verifier Zether của release phải chạy được (EIP-2537; `VerifierUnsupportedOnThisChain`). **Trần theo đơn vị
nguyên:** 2 mũ 54 xấp xỉ 18 triệu tỷ: khoảng 18 triệu tỷ đơn vị nguyên khi `d = 0`, khoảng 180 nghìn tỷ khi `d = 2`,
khoảng 18 tỷ khi `d = 6`. Chỉ tổng đã shield bị giới hạn; số dư wrap công khai thì không (`maxWrapSupply 0`).

### 3.5 Phần dư khi wrap (một chỗ hở trong code hôm nay)

Wrap một lượng không phải bội của 10 mũ (D − d) sẽ mint phần nguyên của `received` chia 10 mũ (D − d) và cộng **toàn bộ**
`received` vào reserve (`WrappedLib.sol:309`, `:370`). Phần dư khi đó bị khoá mãi: unwrap trả đúng bội số, còn `rescue` chỉ
trả `balance − reserve`. Với `D = 18, d = 0`, wrap 1,5 token sẽ mint 1 và khoá 0,5. Hai cách, mỗi cách là một thay đổi trong
`WrappedLib` (mọi kind wrap):

- **(a) từ chối** `amount` không phải bội số (`WrapNotMultiple`);
- **(b) chỉ kéo phần bội số**, `used = amount − amount mod 10 mũ (D − d)` (tổng quát là `used` của `previewWrap`, một bội của
  `den / gcd(num, den)`), phần còn lại ở lại với người gửi; `used = 0` là `WrapTooSmall`.

Khuyến nghị **(b)**: lệnh relay "wrap toàn bộ số dư" chạy được với mọi số dư và client không phải tính gì. Underlying có phí
khi chuyển vẫn có thể để lại dưới một đơn vị wrap trong reserve (delta đo được không phải bội số); phần đó vẫn bị khoá như
hôm nay, có ghi rõ.

## 4. Underlying nào được chấp nhận

| Kiểm tra | Code hôm nay | Đề xuất |
|---|---|---|
| Contract có code, không phải chính token | `_addLeg` (`UnderlyingInvalid`) | giữ nguyên |
| Coin native (`address(0)`), `D = 18` | `_addLeg` chấp nhận (`NATIVE`) | chấp nhận; wrap qua relay không nhận coin (như hôm nay) |
| `decimals()` đọc được, không quá 255 | `_addLeg` (`DecimalsUnreadable`) | giữ nguyên; thêm `D ≥ d`, `D − d` không quá 28 (§3.2) |
| Token SCaaS đã đăng ký có bit 6 hoặc 21 | `_addLeg` từ chối | giữ nguyên |
| Token bảo mật SCaaS (kind 2, 3, 4, 5, 10, 11, 12, 13 của factory này) | được chấp nhận | **từ chối** (`UnderlyingConfidential`): creator đọc `isToken(U)` và `versionOf(U)`; wrap công khai của một token bảo mật là trần thứ hai và lồng nhau vô ích |
| Kind công khai SCaaS thường và regulated 0, 1, 8, 9 | được chấp nhận (EOA wrap bằng chữ ký, [CTR-TOK-0020](../contracts/token-wrappers.md#CTR-TOK-0020)) | chấp nhận; issuer regulated có thể freeze reserve của wrap: công bố rõ, như với stablecoin bên ngoài |
| Phí khi chuyển, trừ vào lượng chuyển | hỗ trợ: wrap ghi nhận delta đo được (`WrappedLib.sol:365-368`) | hỗ trợ, công bố ([CTR-TOK-0011](../contracts/token-wrappers.md#CTR-TOK-0011)) |
| Phí tính thêm cho người gửi; rebase | không hỗ trợ, không phát hiện được lúc tạo; rebase âm làm dừng wrap (`ReserveShortfall`) | như CTR-TOK-0011; không có guardian để tắt một leg hỏng, nên client cảnh báo trước mỗi lần wrap |

## 5. Entry

**Đặt ở đâu.** Hai cách:

- **(A) Một entry trong `OpenFactory`**, creator id là `pad(address(this))` (factory không bao giờ tự gọi mình và không có
  khoá, nên không caller nào chạm tới id đó). Nó không vừa ngưỡng kích thước của factory (§6) nếu không có linked library,
  cần build lại factory (địa chỉ factory mới, tức reset chain), và phải dựng `initArgs` cho một encoding `TokenConfig` duy
  nhất trong code bất biến: pool đổi encoding đó (PQP-0001, ZAP-0001), và factory không biết release nào nhận encoding nào nếu
  không có một danh sách do admin giữ.
- **(B) Một creator riêng không chủ, `PublicWrapCreator`**, gọi `createToken` có sẵn. Creator id của nó là
  `pad(PublicWrapCreator)`; chỉ nó tạo ra được id đó (`_creatorId`, `OpenFactory.sol:1089`), nên không ai chiếm trước địa
  chỉ của nó qua `createToken`. Không đổi factory, không có vấn đề kích thước. Constructor ghim factory và hai version release
  (`immutable`), nên nó dựng đúng encoding của các release đó; một thế hệ release sau là một `PublicWrapCreator` mới (creator
  id mới, bộ địa chỉ mới), bản cũ và các wrap của nó không bị chạm. Nó không giữ gì, không admin, và được deploy qua CREATE2
  deployer tất định như `RescueVault`, nên địa chỉ giống nhau trên mọi chain. Nếu một release đã ghim bị deprecated, nó không
  tạo thêm gì cho kind đó; các wrap đã tạo vẫn chạy.

Khuyến nghị **(B)**. Hình dạng:

```solidity
contract PublicWrapCreator {
    IOpenFactory public immutable FACTORY;
    uint64 public immutable PQZ_VERSION;    // a WRAPPED_PQZ release with the pool
    uint64 public immutable ZETHER_VERSION; // a WRAPPED_ZETHER release with the pool

    /// Anyone, unsigned. Returns the existing wrap (created = false) instead of reverting.
    function createPublicWrap(address underlying, IOpenFactory.TokenKind kind, uint8 shieldDecimals)
        external returns (address token, bool created);

    /// The address on every chain, and whether it exists here.
    function publicWrapOf(address underlying, IOpenFactory.TokenKind kind, uint8 shieldDecimals)
        external view returns (address token, bool exists);

    event PublicWrapCreated(address indexed token, address indexed underlying, IOpenFactory.TokenKind kind,
        uint8 shieldDecimals, uint8 underlyingDecimals);
}
```

- **Salt:** `keccak256(abi.encode(underlying, shieldDecimals))`; kind, class và creator đã nằm trong `_s` của factory; thế
  hệ release chính là contract creator. `token = FACTORY.predictAddress(pad(this), 1, kind, salt)`; tồn tại khi và chỉ khi
  `FACTORY.isToken(token)`.
- **Trả địa chỉ đã có, không revert:** hai người cùng tạo một wrap đều thành công; event chỉ phát khi tạo (cùng
  `TokenCreated` của factory).
- **Lỗi, theo thứ tự:** `KindNotPublic(kind)` (không phải 3 hay 5); `ShieldDecimalsInvalid(d)` (không phải 0, 2, 6);
  `UnderlyingConfidential(U)`; `UnderlyingDecimalsBelow(D, d)`; `RateTooWide(D, d)`; sau đó các từ chối của factory và token
  nổi lên nguyên vẹn (`VersionDeprecated`, `KindDisabled`, `UnderlyingInvalid`, `DecimalsUnreadable`, `BadInit`,
  `PoolUnsupportedOnThisChain` của pool, …).
- **Relay:** không cần chữ ký subject, không có state của subject: ai cũng gọi trực tiếp được, kể cả relayer hay nhà tài trợ.
  Đây không phải entry `mtx*` và không cần dòng allow-list nào ở node.
- **Nguồn gốc:** `token.creator()` và `FACTORY.creatorOf(token)` cho địa chỉ `PublicWrapCreator`; `infoOf(token)` cho
  `pad(PublicWrapCreator)`; `contractsOfCreator(pad(PublicWrapCreator), 1, …)` liệt kê mọi wrap công khai của thế hệ đó;
  `getWrapperCount(pad(PublicWrapCreator), U)` tối đa 6; `admin()` bằng 0, `features()` là `0x20001`.

## 6. Thời điểm, phụ thuộc, kích thước

**Thời điểm (owner 2026-12-02, đã quyết):** wrap công khai chờ tới khi anonymity pool được build; ghi chú này đi trước. Lý
do nằm trong code: pool là một trường của `ConfidentialConfig`, đọc một lần lúc `initialize` và bất biến (PQP-0001, ZAP-0001), nên
wrap tạo trước release có pool sẽ không bao giờ có pool, và release có pool đổi encoding của `TokenConfig`.

**Phụ thuộc:** các release có pool của kind 3 và 5 (spec pool PQZ, spec pool Zether, đều SPECIFIED, chưa build); thay đổi
phần dư trong `WrappedLib` (§3.5) trong cùng các release đó; Change của CTR-TOK-0016 (§1.3); với kind 5 cần precompile PQZ
trên chain (`PRECOMPILE`), với kind 3 cần EIP-2537.

**Kích thước:** `size-baseline.json` ghim `OpenFactory` ở **34.974 B**, dạng `plain`. Trần runtime 131.072 B
(`scripts/size_gate.py:31`) không phải giới hạn ràng buộc: vạch T-1 của dạng `plain`, vạch deploy 60 triệu gas, là
**35.286 B** (`size_gate.py:32-37`), vượt là lỗi, nên factory chỉ còn **312 B** (và đã vượt vạch thông báo T-2, 33.516 B).
Một entry đọc underlying, dựng và encode một `TokenConfig` lồng nhau rồi gọi `_create` sẽ cần nhiều hơn thế (ước lượng, chưa
đo): với (A) cần một linked library như `OpenFactoryLib`, một đòn bẩy kích thước mà owner phải duyệt. Với (B) factory không
đổi; `PublicWrapCreator` là một contract `plain` mới, nhỏ.

## 7. Câu hỏi mở cho owner

1. **Đặt ở đâu: (A) entry trong `OpenFactory` hay (B) một `PublicWrapCreator` riêng không chủ?** Khuyến nghị (B): không đổi
   factory, không đòn bẩy kích thước, và mỗi thế hệ release có creator riêng thay vì một factory bất biến bị đóng băng trên
   một encoding `TokenConfig` (§5, §6).
2. **Phần dư khi wrap: từ chối lượng không phải bội số, hay chỉ kéo phần bội số và để phần còn lại cho người gửi?** Khuyến
   nghị chỉ kéo phần bội số (§3.5); đây là thay đổi `WrappedLib` cho mọi kind wrap.
3. **Chain không có precompile PQZ:** không có wrap PQZ công khai ở đó (chỉ Zether, nơi EIP-2537 chạy), hay một wrap PQZ công
   khai ở mode `OFFCHAIN` với verifier UA cố định mãi? Khuyến nghị không có: verifier cố định là một người vận hành mà wrap
   không bao giờ rời được; ai cũng vẫn tạo được wrap `OFFCHAIN` của riêng mình qua `createToken`, nên kind vẫn có trên chain
   đó ([ARCH-POS-0018](../decisions.md#ARCH-POS-0018)).
4. **Change của CTR-TOK-0016:** chấp nhận một phép tra cứu chỉ ra wrap của creator công khai cho `(U, kind, d)`? Khuyến nghị
   có, diễn đạt như nguồn gốc ("bản wrap mà creator công khai đã tạo"), không bao giờ là "chính thức".

**Trả lời của chủ sở hữu (2026-12-02).**
1. Nơi tạo: **(A)**, một entry trong `OpenFactory` (không dùng creator riêng). Factory còn 312 B dưới ngưỡng `plain`;
   size lever cho entry này do chủ sở hữu quyết, hỏi kèm số đo khi viết spec.
2. Phần dư: **chỉ kéo phần bội**; phần còn lại ở lại với người gửi (`WrappedLib`, mọi kind wrapped).
3. Chain không có precompile PQZ: **không có wrap PQZ public**; ở đó wrap public chỉ là Zether.
4. CTR-TOK-0016: **đồng ý** tra cứu theo nguồn gốc ("wrap do public creator tạo"), không bao giờ gọi là "official". Bit 0
   `PAYABLE` và bit 17 `RESCUABLE` bật và khóa (`features = lockedFeatures = 0x20001`).
