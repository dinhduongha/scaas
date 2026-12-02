> **Research note — background and rationale only, not normative; the current rules are in docs/ (see decisions.md).**

> Bản tiếng Việt của [2026-12-02-pqz-crypto-inventory.md](2026-12-02-pqz-crypto-inventory.md). Bản tiếng Anh là bản
> chính; nếu hai bản khác nhau, bản tiếng Anh đúng.

# Các hệ mật mã của PQZ, pool PQZ và pool Zether (tổng hợp, 2026-12-02)

Tổng hợp mọi thành phần mật mã mà token PQZ, pool ẩn danh PQZ (watch-only O4) và, song song, pool Zether cổ điển sử
dụng, kèm giả định an toàn của từng thành phần. Định nghĩa chuẩn nằm ở các tài liệu được dẫn ở mỗi dòng; nếu khác
nhau, tài liệu đó đúng. Mọi thứ liệt kê ở đây là `UNAUDITED`, trừ khi một vòng audit AI phủ nó tại commit hiện tại
(ARCH-POS-14).

## 1. Token PQZ (số dư bí mật)

| Vai trò | Hệ mật | Giả định | Nguồn |
|---|---|---|---|
| Mã hóa số dư, credit, bản sao cho auditor | **MLWE-BFV-add**: mã hóa module-LWE chỉ cộng, mã hóa kiểu BFV, cài trong `pqz-core` (không dùng thư viện FHE) | MLWE; chỉ IND-CPA | [CTR-PQZ-02](../contracts/pq-zero-knowledge.md#CTR-PQZ-02) |
| Proof trên ciphertext (đúng dạng, khoảng giá trị, cân bằng, khóa) | **PQZL**: proof zero-knowledge trên lattice, LNP22 như LaZer cài đặt, commitment ABDLOP | MSIS (knowledge soundness, binding), MLWE (hiding, zero knowledge) | [pq-zero-knowledge.md](../contracts/pq-zero-knowledge.md) |
| Hệ proof thứ hai | **PQZH**: Ligero trên `F_q`, commitment Merkle | hash như random oracle | [PQZH transcript](../contracts/pq-zero-knowledge.md#pqzh-transcript) |
| Transcript Fiat–Shamir, id, digest | Keccak-256 (ví dụ `SCAAS-PQZH-LIGERO-V1`, `proofSystemId`), SHAKE128 (ma trận công khai `A`), SHAKE256 (hằng số, ngẫu nhiên của prover) | random oracle / kháng va chạm | như trên |
| Memo số tiền | keystream HKDF-SHA256 (`PQZ/memo/v1`, `sendCounter` là word 32 byte, owner 2026-12-02) | PRF | `pqz-core/ffi/src/memo.rs` |
| Mô hình khóa | khóa registry `PRECOMPILE`; khóa `OFFCHAIN` dùng chung kèm opening niêm phong và rollover do holder ký; khóa `OFFCHAIN` riêng theo token (tùy chọn) | ruling ba khóa của owner | CTR-PQZ-41 và spec ba khóa |

**Đồng cấu.** MLWE-BFV-add chỉ đồng cấu phép cộng: `Enc(a) + Enc(b) = Enc(a + b)`. Một lần chuyển cộng credit vào
ciphertext của người nhận và trừ ở ciphertext của người gửi mà không cần giải mã; proof PQZL chứng minh các ciphertext
mới đúng dạng và số tiền cân bằng. Không có phép nhân ciphertext, nên không cần khóa relinearization, không cần
bootstrapping. CKKS (xấp xỉ, giải mã làm lộ nhiễu) và TFHE bị loại (CTR-PQZ-02). Bản rõ là giá trị 64 bit, viết thành
16 chữ số cơ số 16 ở các hệ số thấp. `K_MAX` giới hạn số credit một tài khoản nhận giữa hai lần refresh, để nhiễu cộng
dồn luôn giải mã đúng (ngân sách nhiễu).

**Tham số (set mặc định `n2304-kmax4096`, dùng trên các chain của chúng ta;**
[SET.md](../../pqz-core/params/sets/n2304-kmax4096/SET.md)**):** vành `R_q` (đa thức bậc dưới 64, hệ số theo modulo `q`, rút gọn theo X mũ 64 + 1), hạng module `k = 36`
(chiều LWE 2304), `q` khoảng 2 mũ 45,8, nguyên tố với `q ≡ 9 mod 16` (NTT tách 4 phần, LNP22 cần điều này để challenge khả
nghịch), `Δ` = phần nguyên của `q` chia 2 mũ 18, bí mật CBD(1), nhiễu CBD(20), `K_MAX = 4096`. Mục tiêu an toàn: mọi tấn công được ước lượng
trên MLWE của mã hóa và trên MSIS / MLWE của proof đều tốn ít nhất bằng Kyber-512 (kích thước khối core-SVP β ≥ 450);
mã hóa không có hint ước lượng ở β 496. Các set khác (`n2048-kmax1024`, `n2560-kmax16384`, `n2816-kmax65536`) dành
cho chain của khách hàng.

**Vì sao có luật không làm decryption oracle.** Mã hóa lattice IND-CPA không chống được ciphertext chọn sẵn: khoảng
288 truy vấn giải mã được chế tạo là khôi phục được khóa. Do đó có ARCH-POS-13: không gì được giải mã một ciphertext do
người khác chọn rồi để họ biết bất cứ điều gì về kết quả.

**MSIS và MLWE, mỗi cái một dòng.** MSIS: cho ma trận công khai ngẫu nhiên `A` trên vành, tìm `z ≠ 0` ngắn với
`A·z = 0 mod q`; prover gian lận, hay mở một commitment ra hai giá trị, sẽ cho ra một `z` như vậy. MLWE: `A·s + e` với
`s, e` nhỏ không phân biệt được với ngẫu nhiên đều; nó che bản rõ và witness được commit. β của estimator là kích thước
khối BKZ mà tấn công tốt nhất đã biết cần dùng; lần chạy lại ngày 2026-12-02 (early audit PQL-1/2) không làm đổi tham
số nào và không đổi β nào.

## 2. Pool ẩn danh PQZ (O4) thêm vào

| Vai trò | Hệ mật | Giả định | Nguồn |
|---|---|---|---|
| Hash trong circuit: cây note, nullifier, chuỗi khóa `ask → ak → o → a`, pad của memo | **Poseidon2 trên `F_q`**, hai biến thể: ma trận Cauchy MDS (`hashMatrix = 0`) và ma trận Poseidon2 (`= 1`); hằng số sinh bằng SHAKE256 theo nhãn | một chiều, PRF với input bí mật, kháng va chạm | [ghi chú hash của pool](2026-11-30-pqz-pool-hash.md), PQP-10 |
| Proof của pool (rút, ragequit, chuyển trong pool, link) | PQZH (Ligero) trên các relation của pool, 31 opTag mỗi set | như PQZH | `2026-11-30-pqz-anonymity-core.md`, `-verify.md` |
| Payment KEM (nhận ẩn danh) | **ML-KEM-1024 + X25519** dạng hybrid, chỉ chạy ở client | IND-CCA của tổ hợp (chỉ hỏng khi cả hai phần cùng bị phá) | PQP-80, ZAP-54 |
| Niêm phong delivery và creator memo | **AES-256-GCM-SIV**, nonce 0, khóa dùng một lần, AAD gồm `chainUid` và token | AEAD (chịu được dùng lại nonce) | PQP-81 |
| Cây khóa: `poolSeed`, `fvkSeed`, `ivkSeed`, `ivkSeed_v`, gốc payment KEM | dẫn xuất có nhãn (HKDF) từ seed BIP-39 | entropy của seed; các output một chiều và tách biệt nhau (giả định A1–A5) | PQP-11, PQP-90 |
| Chữ ký trên payment request và KEM record | kind của chính UA (mục 4) | EUF-CMA | PQP-80 |

Mỗi tầng khóa xem tính được gì và không tính được gì được nêu thành các đảm bảo G1–G6 dưới các giả định trên
(PQP-11), kèm một danh sách lộ đã biết (không đầy đủ) trong overview.

**Điểm cần theo dõi:** Poseidon2 trên trường `F_q` của chúng ta là lựa chọn tham số tự làm. Phân tích của nó là ghi chú
hash của pool ở trên và các vòng review spec; chưa có phân tích mật mã nào từ bên ngoài cho các instance này.

## 3. Pool Zether (cổ điển, không hậu lượng tử; Zether không phải PQZ)

| Vai trò | Hệ mật | Giả định | Nguồn |
|---|---|---|---|
| Số dư tài khoản | ElGamal trên BLS12-381 | DDH trong các nhóm BLS12-381 | [zether.md](../contracts/zether.md) |
| Proof của giao dịch chuyển | Bulletproofs (khoảng giá trị) và Σ-protocol, một MSM gộp qua EIP-2537 | logarit rời rạc | CTR-ZTH-* |
| Proof của pool | PLONK (BLS12-381) và LegoGroth16 cho liên kết commitment | giả định pairing, trusted setup ở chỗ đã nêu | `2026-11-30-zether-anonymity-core.md` |
| Hash trong circuit | `hash2` có tag miền (`OWNER`, `NF`, `RHO`, `LEAF`, …) | như mục 2 | ZAP-28 |
| Payment KEM, niêm phong | cùng ML-KEM-1024 + X25519 và AES-256-GCM-SIV, family 1 | như mục 2 | ZAP-54, ZAP-55 |
| Khóa | dẫn xuất EIP-2333 | logarit rời rạc | [zether.md](../contracts/zether.md) |

Máy tính lượng tử phá được tính bí mật của Zether (và các phần dựa trên logarit rời rạc của pool) cả về sau, với dữ
liệu đã ghi lại; PQZ tồn tại cho trường hợp đó.

## 4. Chữ ký UA (mọi thao tác, cả PQZ và Zether)

ML-DSA-65 / ML-DSA-87, Falcon-512, secp256k1 ECDSA, P-256 (WebAuthn), chữ ký nhiều bên BLS12-381, MuSig2, FROST, và
quorum `msig` gồm các loại trên. Luật: [accounts.md](../contracts/accounts.md).

## 5. Giới hạn số tiền: PQZ và Zether

Cách đọc số trong mục này: "2 mũ 62" là 2 nhân với chính nó 62 lần. Một tỷ = 1.000.000.000; nghìn tỷ = 1.000 tỷ; triệu
tỷ = 1.000 nghìn tỷ; tỷ tỷ = 1.000 triệu tỷ.

Số tiền tính bằng **đơn vị ẩn** (shielded unit). **Số decimal** dưới đây là số chữ số thập phân của phía ẩn, mỗi token
tự chọn, không vượt số decimal của token gốc. Một đơn vị ẩn bằng `shieldScale` đơn vị gốc, với `shieldScale` là 10 mũ
(số decimal của token gốc − số decimal) (CTR-ZTH-04, PQZ dùng y như vậy). Ví dụ: token gốc 18 decimal, số decimal 6 thì
`shieldScale` là 10 mũ 12, tức một đơn vị ẩn bằng một nghìn tỷ đơn vị gốc.

**Mỗi thiết kế có ba con số.**

| | PQZ | Zether |
|---|---|---|
| Tổng tiền ẩn của một token (trần supply) | `maxShielded` tối đa 2 mũ 62, khoảng 4,61 tỷ tỷ đơn vị (CTR-PQZ-17) | `maxDecryptableShielded` tối đa 2 mũ 54, khoảng 18 triệu tỷ đơn vị (CTR-ZTH-26) |
| Một lần chuyển, tối đa theo proof | dưới 2 mũ 64, khoảng 18,4 tỷ tỷ đơn vị (16 chữ số cơ số 16) | dưới 2 mũ 64, khoảng 18,4 tỷ tỷ đơn vị (range proof 64 bit) |
| Một lần chuyển, tối đa thực tế | bằng số dư người gửi, nên không vượt trần supply | bằng số dư người gửi, nên không vượt trần supply |

**Quy ra số token nguyên, theo số decimal:**

| Số decimal | PQZ: supply | PQZ: một lần chuyển, theo proof | PQZ: một lần chuyển, thực tế | Zether: supply | Zether: một lần chuyển, theo proof | Zether: một lần chuyển, thực tế |
|---|---|---|---|---|---|---|
| 0 | khoảng 4,61 tỷ tỷ | khoảng 18,4 tỷ tỷ | khoảng 4,61 tỷ tỷ | khoảng 18 triệu tỷ | khoảng 18,4 tỷ tỷ | khoảng 18 triệu tỷ |
| 2 | khoảng 46,1 triệu tỷ | khoảng 184 triệu tỷ | khoảng 46,1 triệu tỷ | khoảng 180 nghìn tỷ | khoảng 184 triệu tỷ | khoảng 180 nghìn tỷ |
| 6 | khoảng 4,61 nghìn tỷ | khoảng 18,4 nghìn tỷ | khoảng 4,61 nghìn tỷ | khoảng 18 tỷ | khoảng 18,4 nghìn tỷ | khoảng 18 tỷ |

Cả hai thiết kế đều không có trần riêng cho một lần chuyển: một giao dịch chuyển được bất kỳ số tiền nào trong phạm vi số
dư, nên khoản lớn không phải chia nhỏ và số giao dịch không làm lộ quy mô khoản tiền.

**Vì sao proof chấp nhận tới 2 mũ 64 (khoảng 18,4 tỷ tỷ) trong khi tổng tiền nhỏ hơn.** Cả hai thiết kế chứng minh mỗi
số tiền và mỗi số dư mới nằm trong khoảng từ 0 đến dưới 2 mũ 64 (PQZ: 16 chữ số cơ số 16; Zether: range proof 64 bit).
Khoảng này là phép kiểm soundness, không phải giới hạn nghiệp vụ: nó chặn một số tiền âm "quay vòng" theo modulo `q`
(PQZ) hoặc bậc nhóm `r` (Zether) để in tiền. Giới hạn dùng được là trần tổng, chặt hơn, mà mọi số dư (và vì vậy mọi lần
chuyển) luôn nằm dưới. Trần cố ý đặt thấp hơn 2 mũ 64:
- **PQZ (2 mũ 62):** số dư + số tiền + phí phải luôn dưới 2 mũ 64 với mọi trạng thái hợp lệ, để range proof luôn chứng
  minh được (completeness), và giá trị vừa kiểu số nguyên có dấu 64 bit ở client.
- **Zether (2 mũ 54):** Zether giải mã bằng cách giải logarit rời rạc (BSGS), nên mọi số dư phải đủ nhỏ để tìm được:
  trần 2 mũ 54 cần khoảng 130 triệu bước, chừng 1–6 phút trên một nhân CPU; trần 2 mũ 64 sẽ mất khoảng 50 phút mỗi nhân
  (zether.md, mục "Raising the bound further").

PQZ đọc thẳng 16 chữ số nên không có giới hạn giải mã; vì vậy tổng của PQZ gấp 256 lần Zether.

Để hình dung: với số decimal 0, một token VND trên Zether chứa được khoảng 18 triệu tỷ đồng, gần 1,6 lần GDP một năm của
Việt Nam (khoảng 11 triệu tỷ đồng); trên PQZ khoảng 4,6 tỷ tỷ đồng.

### 5.1 Mở rộng số tiền PQZ lên 128 bit (ước lượng, 2026-12-02; chưa đo)

Nâng `maxShielded` lên gần 2 mũ 64 chỉ được thêm 4 lần (số dư + số tiền + phí vẫn phải dưới 2 mũ 64) và client mất kiểu số
nguyên có dấu 64 bit. Phương án thật là bản rõ 128 bit: 32 chữ số cơ số 16 ở hệ số 0..31 của `v`. `v` có 64 hệ số, nên
ciphertext, khóa, `q`, `Δ`, `K_MAX` và ngân sách nhiễu theo hệ số giữ nguyên (vẫn phải tính lại ngân sách nhiễu để xác
nhận).

**Witness tăng thêm** (`R_TX` ở `n2304-kmax4096`; phần nhị phân của witness, theo `tx_params.sage` của set):

| Thành phần | 64 bit (hiện tại) | 128 bit |
|---|---|---|
| chữ số số tiền và số dư mới | 64 + 64 bit | 128 + 128 bit |
| tổng chữ số `M_i` (16 bit mỗi chữ số) | 16 × 16 | 32 × 16 |
| số nhớ (13 bit) | 15 × 13 | 31 × 13 |
| nhiễu theo hệ số `e_T` (27 bit) | 16 × 27 | 32 × 27 |
| **tổng bit nhị phân** | **1.011** (16 đa thức) | **≈ 2.035** (32 đa thức) |
| `m1` (số đa thức witness) | 163 | ≈ 179 (+10 %) |

Phần lớn witness (khóa và nhiễu mã hóa, 144 đa thức; các khối `e2`) không đổi.

**Cơ sở tính.** Ở các relation của set, mỗi đa thức witness thêm khoảng 210–250 B proof (số của codegen trong `e-s1.txt`:
`tx` m1 163 → 48,7 KB, `txm40` m1 168 → 50,0 KB, `txm80` m1 248 → 67,5 KB, `txm8` m1 328 → 84,0 KB).

| | Hiện tại (64 bit) | 128 bit (ước lượng) | Thay đổi |
|---|---|---|---|
| Proof TRANSFER | 46,7 KB | ≈ 50–51 KB | ≈ +8 % |
| Proof BURN | 45,8 KB | ≈ 49–50 KB | ≈ +8 % |
| Proof REGISTER, DISCLOSE | 30–31,5 KB | gần như không đổi | ~0 (không có chữ số số tiền) |
| Proof op 7, M = 8 (lớn nhất) | 80,3 KB | ≈ 85–86 KB | ≈ +6 %; vẫn dưới `MAX_PROOF` 98,3 KB |
| Ciphertext, khóa công khai | 18,6 KB / 18,4 KB | như cũ | 0 |
| Thời gian prover và verifier | — | ≈ +5–10 % | tỷ lệ với `m1`; chưa đo |
| Gas calldata một lần chuyển | — | ≈ +60.000–250.000 | chỉ do proof dài thêm khoảng 4 KB; tùy giá calldata của chain |
| Proof PQZH (Ligero) | 293 KB (M = 4) | có lẽ +10–25 % | ràng buộc range gấp đôi; khó ước lượng, cần đo |
| Mức bảo mật (β) | 464–472 | gần như không đổi | `kmsis` có thể nhích một bậc ở relation lớn; chạy codegen sẽ biết |

**Kết luận.** Về kỹ thuật thì rẻ (proof +6–8 %), vì chữ số số tiền chỉ là phần nhỏ của witness. Cái đắt là công sức:
định dạng byte đổi ở mọi tầng (`uint64` → `uint128` trong hợp đồng, statement, ffi, node, `ua-rs`, clientkeys, mọi
client `ua-*`, SDK), relation của pool cần thêm limb (số tiền là phần tử `F_q`, `q` khoảng 2 mũ 45,8), `proofSystemId` mới, sinh
lại toàn bộ vector, full gate ở 4 set và audit lại phần code đã đổi. Chưa nằm trong kế hoạch; trần 2 mũ 62 cùng số decimal riêng
cho từng token đủ cho mọi token tiền tệ đang tính tới. Owner quyết nếu có nhu cầu thật.

## 6. Tóm tắt giả định

PQZ và pool của nó dựa trên MLWE và MSIS (lattice), Poseidon2 trên `F_q`, Keccak-256 / SHAKE / SHA-256, ML-KEM-1024 với
X25519, AES-256-GCM-SIV, và kind chữ ký của UA. Zether và pool của nó dựa trên logarit rời rạc và pairing trên
BLS12-381, cộng với cùng KEM và AEAD.
