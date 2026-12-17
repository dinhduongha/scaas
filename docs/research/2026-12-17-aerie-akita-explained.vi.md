> **Research note — background and rationale only, not normative; the current rules are in docs/ (see decisions.md).**

# Gộp chữ ký Falcon: so sánh LaZer, Orthus, Akita và Aerie, cách Aerie dùng Akita, hướng dựa trên hash, và các hướng tiếp theo (2026-12-17)

Bản tiếng Việt của [2026-12-17-aerie-akita-explained.md](2026-12-17-aerie-akita-explained.md). Bản tiếng Anh là bản
tham chiếu; khi hai bản khác nhau, bản tiếng Anh đúng.

Yêu cầu của chủ dự án (2026-12-17): sự khác nhau giữa bản gộp của LaZer, Orthus, Akita và Aerie; cách Akita và Aerie
kết hợp thành proof mà `fndsa512-multi` kiểm; và so sánh với hướng dựa trên hash của Ethereum (leanXMSS, leanSTARK).
Sau đó (cùng ngày): Aerie ở execution layer và consensus layer của Ethereum, Ethereum đã chốt leanXMSS chưa (§8), đệ
quy (§9), bảo mật trên 128 bit (§10), tăng số member (§11), Falcon-1024 (§12), và ROM với QROM (§13).
Trạng thái: **nghiên cứu**. Ghi chú này không quyết định gì. Nó gom các số đã đo trong hai ghi chú trước, giải thích
giao thức của Aerie theo đúng đặc tả của Aerie, và đọc hướng dựa trên hash từ các repository gốc.

- Số đo: [2026-12-10-aggregate-signatures-spike.md](2026-12-10-aggregate-signatures-spike.md) (LaZer, Orthus) và
  [2026-12-12-lattice-aggregation-candidates.md](2026-12-12-lattice-aggregation-candidates.md) (Akita, Aerie). Mọi số
  "đo ở đây" trong đó là lần chạy chức năng khi máy đang có tải: chỉ để tham khảo, không phải hiệu chuẩn.
- Quy tắc của `fndsa512-multi`: [pq-zero-knowledge.md §9.8](../contracts/pq-zero-knowledge.md#fndsa-multi),
  `CTR-PQZ-0046` đến `CTR-PQZ-0055`; spec
  [2026-12-13-fndsa-multi-l01.md](../superpowers/specs/2026-12-13-fndsa-multi-l01.md).
- Nhãn: [pin] = đọc trong `specs/falcon.md` của Aerie tại `49b6c212c209286c536196f53618823ffdf0e899`; [published] = số
  của chính các bài báo; [functional] = đo trong repository này khi máy có tải; [repo] = code hoặc quy tắc của
  repository này; [web] = đọc trong repository gốc tại commit ghi ở §7.

## 1. Tóm tắt

- **Bản gộp của LaZer và Orthus** đều dựng trên LaBRADOR. Proof nhỏ, nhưng mỗi lần verify mất **vài giây**, không
  giao dịch nào trả nổi. Chủ dự án đã đóng cả hai (2026-12-12).
- **Akita không phải bộ gộp chữ ký.** Nó là **lược đồ cam kết đa thức** (PCS) trên lattice: cam kết các đa thức và
  chứng minh giá trị của chúng tại một điểm.
- **Aerie là bộ gộp chữ ký Falcon.** Nó là một interactive oracle proof (PIOP) cho mệnh đề "N chữ ký Falcon đều hợp
  lệ", được biên dịch với Akita làm lược đồ cam kết. Verify mất **mili giây**. Đây là ứng viên chủ dự án chọn
  (2026-12-12), và `fndsa512-multi` là Aerie đã chỉnh sang Falcon round-3 của registry.
- Cặp này có cùng hình dạng với Plonk + KZG: Aerie đóng vai Plonk, Akita đóng vai KZG. Cả hai dựa trên giả thiết
  lattice, nên cặp này hướng tới kháng lượng tử.
- **leanXMSS và leanSTARK là con đường khác** (§7): chữ ký dựa trên hash của Ethereum, gộp bằng một zkVM dựa trên
  hash (leanVM). Chỉ cần hash, nhưng proof lớn gấp khoảng bốn lần của Aerie, và mức giá 30,000 gas của leanSTARK
  trong EIP-8288 dựa vào một thay đổi giao thức (builder verify ngoài chuỗi) mà chuỗi khách hàng không có.

## 2. Bốn hệ đặt cạnh nhau

| | Bản gộp LaZer | Orthus | Akita | Aerie |
|---|---|---|---|---|
| Là gì | Demo gộp chữ ký của thư viện LaZer, dùng proof LaBRADOR | LaBRADOR cải tiến cho việc gộp (ePrint 2026/398, Crypto 2026) | PCS trên lattice (ePrint 2026/1983, LayerZero Labs) | Bộ gộp Falcon dựng trên Akita (ePrint 2026/2501, a16z) |
| Gộp chữ ký Falcon thật | Demo **không**: một key, một target cố định, không message, không salt, không `HashToPoint`; `agg_sig_dec_all.py` chứng minh norm nới lỏng (khoảng 1.44·β). Chế độ `real` của spike thì có. | Có: N key, N message, N salt | **Không**: chỉ cam kết đa thức | Có: Falcon-512 và Falcon-1024 |
| Code | C và Python | C, trong LaBRADOR `18b6814` (submodule của LaZer) | Rust; kernel AVX-512, AVX2, NEON, scalar; back-end Metal | Rust; MIT hoặc Apache-2.0 |
| Kích thước proof | Khoảng 104–111 KiB [functional]; 74 KB [published] | 111–113 KiB, 2.4 GB bộ nhớ ở N = 10,000 [functional] | 58–68 KB [published] | Khoảng 61–66 KiB, cộng 40 B salt mỗi chữ ký [functional] |
| Verify | **Giây**: 2.65 s ở 10,000 [published]; 2.3 s ngay ở N = 1 [functional] | **Giây**: tốt nhất 1.05 s ở 16K trên một nhân AVX-512 [published] | 7.5 ms ở 2^22 và 32.5 ms ở 2^30 hệ số [published] | **Mili giây**: 6.5 / 10.1 / 12.3 / 41.3 ms ở N = 64 / 512 / 1,024 / 10,000, một luồng AVX2 [functional] |
| Giá on-chain (quy tắc PQZ, 375,000 gas mỗi ms) | Khoảng 994 M gas, gấp 59 lần trần 2^24 mỗi giao dịch; không có điểm hòa vốn | Chỉ có lời ở hàng nghìn chữ ký, và chỉ khi verify nhanh như native [giả định] | Không áp dụng | Hòa vốn ở N ≈ 130; 10,013 gas mỗi chữ ký ở N = 512, so với 28,336 cho một lần verify đơn |
| Tính di động | | Build được wasm32 nhưng trap khi chạy | | NEON và wasm32 chạy được (wasm chậm hơn native khoảng 8–9×) |
| Điểm yếu | Khoảng 14% proof hợp lệ bị từ chối ở N = 512 | Appendix F của Akita ghi binding của Orthus trước bản sửa chỉ khoảng 27.4 bit [chưa kiểm] | Tự nó không phải bộ gộp | "Research release": bộ tham số chưa đạt tiêu chí production của chính tác giả; không có zero knowledge |

**Phán quyết của chủ dự án (2026-12-12).** Chọn Aerie; đóng LaZer và Orthus. Aerie được chỉnh sang Falcon round-3 của
registry (`HashToPoint(salt ‖ msg)`, như `smartcontracts/evm/src/ua/FnDsa.sol`). Không thêm kind FN-DSA.

## 3. Phân vai: Aerie là PIOP, Akita là PCS

| | Aerie (PIOP) | Akita (PCS) |
|---|---|---|
| Việc | Biến "N chữ ký Falcon hợp lệ" thành các bảng đa thức, rồi chứng minh các ràng buộc trên chúng bằng sumcheck | Cam kết các bảng đó, rồi chứng minh "đa thức đã cam kết có giá trị X tại điểm r" |
| Toán | Trường F_p với p = 2^64 − 59, challenge trong F_{p²}, mở rộng đa tuyến [pin] | Cam kết Ajtai hai tầng (độ khó SIS), folding, opening dựa trên sumcheck |
| Biết về Falcon | Biết hết: phương trình ring, norm, encoding | Không biết gì; chỉ thấy đa thức |

## 4. Proof, từng bước

**Bước 0. Đầu vào công khai.** Key `h_i`, message `m_i` và salt. Verifier tự tính mọi target
`c_i = HashToPoint(salt_i ‖ m_i)`. Phép hash nằm ngoài quan hệ được chứng minh, và "không thứ gì có dạng target
được tin từ prover" [pin, spec §0].

**Bước 1. Witness thành bảng.** Mỗi bảng chạy trên (hệ số × chữ ký); số chữ ký được pad lên lũy thừa của 2, tối
thiểu 8 hàng [pin §3.2]:

| Bảng | Chứa |
|---|---|
| `S1` | các hệ số của `s1_i` |
| `e` | bốn giá trị bù mỗi chữ ký, sao cho `‖s1‖² + ‖s2‖² + Σ e² = ⌊β²⌋` chính xác |
| `a0, a1, a2, σ` | các chữ số cân bằng và dấu của `s2`, cho `S2 = σ·(a0 + 8·a1 + 128·a2 + 1,092)` |
| `u0, u1, u2` | các chữ số "budget" chứng minh encoding nén vừa 666 byte của Falcon |
| `C`, `h` | công khai: các target và các key |

**Bước 2. Akita cam kết, trước mọi challenge.** Bốn nhóm, mỗi nhóm một commitment [pin §5]:

| Nhóm | Độ rộng (bit) | Mở tại |
|---|---|---|
| `[S1]` | 14 | `r⁽³⁾` |
| `[e]` | 14 | `r⁽³⁾_e` |
| `[a0, a1, a2, σ]` | 4 | `r⁽³⁾` |
| `[u0, u1, u2]` | 4 | `r⁽³⁾_sig` |

Cả bốn commitment vào transcript trước projection seed. Độ rộng chỉ để định cỡ tham số cam kết: đặc tả ghi
"a PCS width alone MUST NOT be used as an extracted range guarantee". Khoảng giá trị do PIOP chứng minh.

**Bước 3. PIOP của Aerie.** Phép chiếu ngẫu nhiên có cấu trúc (cho norm) và sumcheck ba tầng chứng minh [pin §6–§8]:

- **phương trình ring** `s1_i + h_i·s2_i − c_i ≡ 0 (mod q)`. Verifier tự tính trọng số negacyclic của `h_i` từ key
  công khai (§8), nên không cam kết `s2` cũng không cam kết phần dư;
- **norm bằng chính xác**, không nới lỏng;
- khoảng giá trị của các chữ số, dấu, và budget encoding.

Sumcheck dồn mọi ràng buộc về **chín giá trị** của các đa thức đã cam kết, tại điểm ngẫu nhiên `r⁽³⁾`
(phương trình 7.16).

**Bước 4. Một Akita opening.** Một opening duy nhất, gộp bốn nhóm với một điểm mỗi nhóm, chứng minh chín giá trị đó
khớp với bốn commitment. Verifier thay chúng vào phương trình cuối và chấp nhận hoặc từ chối [pin §7.5].

```mermaid
flowchart TD
  P[key h_i, message m_i, salt] --> T[verifier tự tính c_i = HashToPoint]
  W[chữ ký s1_i, s2_i] --> X[bảng S1, e, a0..a2, sigma, u0..u2]
  X --> C[Akita: cam kết 4 nhóm]
  C --> S[Aerie: phép chiếu + sumcheck 3 tầng]
  T --> S
  S --> E[chín giá trị tại r3]
  E --> O[một Akita opening]
  O --> V{chấp nhận / từ chối}
```

## 5. Vì sao verify chỉ mất mili giây và proof gần như không lớn theo N

- Chữ ký không bao giờ tới verifier. Proof gồm bốn commitment, kết quả phép chiếu, các vòng sumcheck, chín giá trị
  và một opening.
- Opening gộp của Akita gần như phẳng theo N [pin §5, ước lượng của planner]: 58,926 B ở batch pad 8, 60,877 B ở
  1,024, 64,842 B ở 65,536 (Falcon-512).
- Verify của Akita ngắn gọn: 7.5 ms ở 2^22 hệ số [published]. Ở 2^30, Greyhound (PCS của LaBRADOR) mất 1,423 ms,
  Akita 32.5 ms. Đây là chỗ hướng LaBRADOR, tức LaZer và Orthus, thua.
- Phần việc của verifier trong sumcheck tăng theo số biến, tức theo log N, không theo N. Phần việc theo từng bản ghi
  còn lại cho verifier là hash: các target `c_i` và digest của key `hpk_i`.

## 6. Trong repository này [repo]

- Akita `e023b6a` được vendor với feature `dev-protocol`; catalog chọn chiều ring ở mỗi mức fold. Aerie `49b6c21`
  được vendor cạnh nó (CTR-PQZ-0049).
- Các patch chạm phía Akita:
  - `0001-integer-min-entropy`: phép kiểm min-entropy bằng `f64` của Akita được thay bằng số nguyên chính xác, để mọi
    validator ra cùng một kết quả (CTR-PQZ-0051);
  - nối hai workspace, để không build nào lấy gói `akita-*` từ git;
  - catalog audit chấp nhận Akita đã vendor qua pin check (`0003-audit-vendored-akita`).
- `pqz-ffi` giữ một setup Akita cho mỗi `k` (3 đến 10); ở `k` ≤ 9 lần gọi lạnh đầu tiên mất 71.5–85.9 ms và
  175–185 MiB.
- Bản chỉnh round-3 (CTR-PQZ-0046) **không chạm** Akita, các commitment, PIOP hay opening. Nó chỉ đổi framing của
  target `c_i` (ba chỗ trong `preprocess.rs`) và đổi tên gốc transcript cùng magic của frame (`aerie/falcon/r3`,
  `aerie/falcon/r3p`).
- Trạng thái: code là **UNAUDITED**. Tham số là của Aerie, với knowledge soundness 128 bit trong mô hình random
  oracle cổ điển và không có claim QROM (CTR-PQZ-0048). Dùng ở nơi có giá trị thật cần qua mốc mainnet của
  [CTR-UA-0076](../decisions/CTR-UA-0076.md).

## 7. Hướng dựa trên hash: leanXMSS, leanVM và leanSTARK [web]

Lộ trình Lean của Ethereum gộp chữ ký **dựa trên hash** bằng một proof **dựa trên hash**. Các tên:

- **leanXMSS** ([lean-xmss](https://github.com/ethereum/lean-xmss) tại `58a2b86`): chữ ký dựa trên hash **có trạng
  thái**. Một cây Merkle cao 32 trên WOTS+C; 2^32 chữ ký, mỗi lá một chữ ký, không bao giờ ký hai lần ở một lá.
  Chữ ký 2,260 B, public key 40 B; SUF-CMA 159 bit trong mô hình random permutation; chứng minh an toàn bằng Lean 4.
  Verify trực tiếp trên EVM tối đa 19,983 gas (warm). Repository gốc ghi "under audit, do not use in production".
  Nó dành cho validator, vốn chỉ ký một lần mỗi slot.
- **leanSPHINCS** ([lean-sphincs](https://github.com/ethereum/lean-sphincs) tại `27c690a`): bản không trạng thái cho
  người dùng. Chữ ký 6,772 B; verify trực tiếp tối đa 91,330 gas; cũng "under audit".
- **leanVM**, trước đây là leanMultisig ([leanEthereum/leanVM](https://github.com/leanEthereum/leanVM) tại
  `1dc254984`): một zkVM tối giản dựa trên hash, việc đầu tiên là gộp các chữ ký trên. PCS WHIR (còn gọi Ligerito)
  trên trường tháp nhị phân 192 bit, Keccak-256 chứng minh bằng GKR, ring switching kiểu Binius. Tuyên bố soundness
  128 bit trong ROM (64 bit trong QROM), không dựa vào giả thuyết proximity gap; đang kiểm chứng hình thức bằng Lean.
  README ghi: "not (yet) production ready".
- **leanSTARK**: verifier STARK của Lean Ethereum, theo cách
  [EIP-8288](https://github.com/ethereum/EIPs/blob/master/EIPS/eip-8288.md) (Draft, tại `7188434ff`) gọi tên. EIP-8288
  cho một frame transaction (EIP-8141) khai báo dependency (một chữ ký leanSPHINCS hoặc một proof leanSTARK); node
  mempool và builder gộp chúng thành **một STARK đệ quy cho mỗi block**, đi kèm cạnh block. Mỗi dependency trả giá
  cố định: 3,000 gas cho một chữ ký leanSPHINCS, 30,000 gas cho một proof leanSTARK. Đó không phải chi phí verify
  on-chain: "the actual STARK verification is performed off-chain by the builder". Chế độ leanSTARK vẫn đang
  **reserved**: frame dùng nó là không hợp lệ cho tới khi EIP định nghĩa.

**Số của leanVM** (README gốc, M4 Max, chỉ CPU; benchmark của chính leanVM):

| Lần chạy | Proof | Prove | Verify | Bộ nhớ đỉnh |
|---|---|---|---|---|
| 1,300 chữ ký leanXMSS (rate 1/4) | 252.2 KiB | 0.746 s (khoảng 1,743 chữ ký/s) | 7.8 ms | 4.8 GiB |
| 500 chữ ký leanSPHINCS (rate 1/2) | 362.0 KiB | 1.238 s (khoảng 404/s) | 8.3 ms | 7.4 GiB |
| Đệ quy 2-thành-1 trên hai lá leanXMSS | 321.4 KiB | 0.158 s | 12.3 ms | 1.1 GiB |

**So với Aerie.**

| | Aerie / Akita (`fndsa512-multi`) | leanVM / leanXMSS / leanSTARK |
|---|---|---|
| Chữ ký được gộp | Falcon-512 / -1024, không trạng thái; dạng round-3 của registry sau patch | leanXMSS (có trạng thái) và leanSPHINCS; về nguyên tắc mọi chương trình zkVM chạy được |
| Giả thiết | Lattice (SIS cho Akita, NTRU của Falcon) cộng Fiat–Shamir trong ROM; không claim QROM | Chỉ hash (Keccak-256); claim 64 bit QROM |
| Proof ở khoảng 1,000 chữ ký | Khoảng 102 KiB kể cả salt (khoảng 61 KiB không có salt) [functional] | 252.2 KiB ở 1,300 |
| Verify ở khoảng 1,000 chữ ký, M4 Max | 5.5 ms ở 1K, một luồng [published] | 7.8 ms ở 1,300 (không ghi số luồng) |
| Đệ quy | Không | 2-thành-1 trong 0.158 s |
| Kiểm chứng hình thức | Không | Đang làm (Lean) |
| Trạng thái gốc | "Research release"; bộ tham số chưa đạt tiêu chí production của tác giả | "Not (yet) production ready"; các chữ ký đang được audit |
| Kiểm ở đâu | Precompile trên mọi chuỗi cài nó (CTR-PQZ-0051) | EIP-8288: trong điều kiện hợp lệ của block Ethereum, sau EIP-8141 |

**Hệ quả cho SCaaS** [suy luận, chưa quyết định gì]:

- 30,000 gas của leanSTARK là giá của một con đường **giao thức**: builder verify một proof đệ quy cho cả block. Hợp
  đồng SCaaS không dùng được nó trên chuỗi không có EIP-8141 và EIP-8288, và quy tắc của repository là không giả
  định gì về chuỗi. Muốn hợp đồng kiểm một proof leanVM thì cần precompile riêng, giống `fndsa512-multi`.
- Chỉ riêng calldata cho proof 252.2 KiB đã khoảng 16.5 M gas ở mức sàn 64 gas mỗi byte của EIP-7976, khoảng 98%
  trần 2^24 mỗi giao dịch [ước lượng]. Proof của Aerie ở cùng quy mô chỉ khoảng một phần tư.
- leanXMSS có trạng thái. Ví ký hai lần ở một lá là hỏng, điều mà các kind không trạng thái của registry tránh được.
  Nó hợp với bên ký giữ trạng thái chặt (validator, key dịch vụ), không hợp với ví người dùng cuối.
- Kind dựa trên hash duy nhất của registry là `slhdsa128s` (SPECIFIED, CTR-UA-0023); bối cảnh về các bản nháp
  Ethereum: [pq-eips-vs-scaas.md](pq-eips-vs-scaas.md).
- Đáng theo dõi: claim QROM của leanVM, kiểm chứng hình thức, đệ quy, và việc leanSTARK có đặc tả cuối hay không. Một
  bản gộp leanVM cho chữ ký `slhdsa128s` sẽ là quan hệ mới và kind mới, nên là quyết định của chủ dự án.

## 8. Aerie ở execution layer và consensus layer của Ethereum [suy luận]

Chưa có gì được quyết định. Số liệu lấy từ §2, §7 và §9 đến §12.

**Execution layer: hợp hơn.**

1. **Một precompile gộp Falcon**, đúng dạng `fndsa512-multi` đã có trên chuỗi của mình. Hợp đồng verify N chữ ký
   trong một lần gọi. Dùng cho ví multisig, account, và bộ gộp chữ ký của ERC-4337: bundler gộp chữ ký Falcon của
   nhiều UserOperation thành một proof Aerie, như các bộ gộp BLS hiện nay. Hòa vốn ở khoảng N ≈ 130 so với verify
   đơn qua precompile Falcon-512 (§2), và sớm hơn nhiều so với `fndsa1024`, vốn verify đơn tốn 4.73 M gas bằng
   Solidity (§12).
2. **Aerie làm một scheme dependency trong frame kiểu EIP-8288.** Builder tạo một proof Aerie cho mỗi block, gồm mọi
   giao dịch ký bằng Falcon, và node verify trong vài mili giây. Ba trở ngại:
   - Aerie **không gộp được proof với nhau** (§9). Node mempool không ghép được các bản gộp một phần; builder phải có
     đủ mọi chữ ký và chứng minh một lần.
   - EIP-8288 đã chọn đường khác cho các scheme ngoài leanSPHINCS: bọc chúng trong leanSTARK ở phía client, tức là
     chứng minh việc verify Falcon bên trong leanVM (khoảng 146,664 cycle mỗi chữ ký, §9).
   - Framing: Aerie gốc chứng minh framing FN-DSA, gần FIPS 206 hơn bản patch round-3 của mình; một biến thể
     hash-to-point dựa trên Keccak sẽ cần sửa thêm.

**Consensus layer: không hợp.**

- Kế hoạch của Ethereum là chữ ký dựa trên hash, gộp bằng leanVM (§7). Đó là scheme duy nhất đang được xây, nhưng
  **chưa chốt** (§8.1).
- Gộp attestation là **gộp theo tầng**: subnet, aggregator, block. EIP-8292 đặc tả việc gộp các bản gộp. BLS cộng
  được các bản gộp; leanVM đệ quy; Aerie không làm được cả hai, nên mỗi block phải mang một proof cho mỗi committee,
  mỗi proof khoảng 65 KiB.
- Salt theo từng bản ghi tăng theo N: 40 B mỗi chữ ký, 2.6 MB ở 65,536 (§11). Chế độ common-salt bỏ được salt và hợp
  với consensus, nơi nhiều validator ký cùng một dữ liệu, nhưng cần một signer tất định ở target cố định, chưa có
  chứng minh quy về giả thiết lattice chuẩn.
- Ký Falcon dùng số thực dấu phẩy động và khó chống side-channel, trên một tập validator rất lớn.
- Chỗ có thể hợp: một chuỗi riêng hoặc rollup có validator dùng key Falcon. SCaaS testnet chạy Clique, và PQ ở tầng
  consensus nằm ngoài phạm vi của nó.

### 8.1 Ethereum đã chốt leanXMSS chưa? Chưa [web, 2026-12-17]

- leanXMSS là chữ ký consensus duy nhất đang được xây, nhưng mọi EIP mang nó đều là **Draft** và chưa gán fork nào:
  EIP-8530 "Replace BLS with XMSS" (tạo 2026-12-03), EIP-8483 đăng ký trước (2026-11-02), EIP-8450 key registry
  (2026-10-15), EIP-8292 aggregator (2026-06-07), EIP-8310 keystore (2026-06-19).
- Code tham chiếu ghi "under audit … may change for security reasons … do not use in production".
- Tham số khác nhau giữa các tài liệu (chữ ký 2,260 B ở `58a2b86`, 2,264 B ở README sau đó và EIP-8483, 2,404 B ở
  EIP-8450; EIP-8310 ghi Poseidon1 "still being evaluated"). pq.ethereum.org ghi "the parameter set is not fixed"
  (2026-11-25) và "the consensus choice and fork placement are open" (2026-12-12).
- Fork: trang kế hoạch (ngày 2026-12-15, tự ghi là bản nháp đang review) gọi fork là Izar, khoảng tháng 4/2027 cho
  PQ Orbit (không gộp) hoặc khoảng tháng 8/2027 cho PQ Gasper (gộp bằng leanVM): "neither is chosen yet".
- Điều đã chốt là **hướng đi**: chỉ dùng hash, không lattice, và gộp đệ quy là yêu cầu bắt buộc. Không có tài liệu EF
  nào giải thích riêng vì sao chọn hash thay vì lattice; các lý do được nêu là giả thiết tối thiểu và nhu cầu ghép
  các bản gộp [nguồn thứ cấp].

## 9. Đệ quy [web]

- **Aerie không có và không định làm.** Tóm tắt bài báo: "a single proof covers the whole batch, with no
  recursion". Tác giả cho rằng đệ quy "is intricate and bug-prone" và an toàn của nó "can't be established even in
  the random oracle model" (a16z, 2026-10-16). `specs/falcon.md` §12.2 không có mục nào về ghép proof.
- **Akita có nghiên cứu đệ quy, đều đi qua zkVM Jolt:** một harness verify Akita bên trong Jolt (khoảng 65.3 M cycle
  ở 2^20 biến; lần chạy đầy đủ ở 2^32 chưa xong), và một accumulation scheme (ePrint 2026/3289, 2026-12-09) ghép hai
  proof trong khoảng 768 M cycle RISC-V, chỉ chứng minh trong ROM cổ điển. Chưa có gì áp dụng cho bản gộp Aerie.
- **Folding trên lattice** (LatticeFold+, Neo/SuperNeo, Cyclo, PikkuFold, SALSAA) đang phát triển, phần lớn chỉ có
  ước lượng hoặc chi phí từng bước; IVC lattice duy nhất có benchmark (ePrint 2026/1127) mất khoảng 24 phút mỗi
  bước [nguồn thứ cấp].
- **Falcon bên trong leanVM** (PR #490, nhánh `riscv-exploration`, 2026-10-05; Ryzen 9 9950X3D, 32 luồng):
  28 chữ ký trong 1.902 s, proof 355.5 KiB, verify 3.33 ms, 10.8 GiB. Chậm hơn Aerie rất nhiều tính theo mỗi chữ ký,
  nhưng nối được vào đệ quy 2-thành-1 sẵn có của leanVM.
- **Với SCaaS:** `fndsa512-multi` không cần đệ quy: mỗi lần gọi một proof, member của nhóm đã biết. Đệ quy chỉ cần khi
  phải ghép các bản gộp một phần từ nhiều bên (consensus, mempool). Hai đường: áp accumulation của Akita cho Aerie
  (chưa ai công bố), hoặc đặt verifier Falcon trong một zkVM dựa trên hash (đã đo, chậm).

## 10. Bảo mật trên 128 bit

**Hiện trạng** [pin]:

- PIOP của Aerie: knowledge soundness 128 bit trong ROM **cổ điển**. Challenge nằm trong `K = F_{p²}`, nên
  `|K| ≈ 2^128`; transcript grind mọi vị trí challenge để trọng số mỗi chỗ không quá 2^-128.
- Commitment của Akita: SIS được chọn cỡ ít nhất 128 bit theo mô hình chi phí **lượng tử** ADPS16 (Akita
  `sis-quantum128-scalar-n-table.md`). Đó là ước lượng chi phí tấn công, không phải chứng minh trong QROM.
- Không có claim QROM cho phép biến đổi Fiat–Shamir (CTR-PQZ-0048). leanVM claim 128 bit trong ROM và **64 bit trong
  QROM**; hiện chưa hệ nào vượt 128 bit.
- Bản gộp chỉ mạnh bằng phần yếu nhất: chữ ký, proof và hash. Chỉ dùng Falcon-1024 (NIST level V) không đưa bản gộp
  Aerie lên trên 128 bit (§12).

**Muốn có bản 192 hoặc 256 bit thì cần** [suy luận; chưa đo gì]:

1. Trường challenge lớn hơn, `F_{p³}` hoặc `F_{p⁴}` (`|K|` khoảng 2^192 hoặc 2^256): mọi message sumcheck to ra,
   transcript và wire đổi (wire version mới).
2. Nâng mục tiêu grind lên mức mới ở mọi vị trí: prover tốn thêm công.
3. Chính sách SIS của Akita ở 192 hoặc 256 bit: chiều ring hoặc rank lớn hơn, nên commitment, opening và setup lớn
   hơn, và catalog phải sinh lại và audit lại.
4. Tính lại các ledger soundness (`falcon-ledger.md`, `falcon-1024-ledger.md`); kiểm lại chứng chỉ phép chiếu.
5. Một lập luận QROM, nếu "kháng lượng tử" phải có nghĩa hơn ước lượng SIS. Chưa ai có cho các hệ này.

Đây là nghiên cứu của phía gốc, không phải một patch cục bộ: CTR-PQZ-0048 ghi không có tham số nào là của mình. Nó
sẽ là proof system id mới, kind mới, và là quyết định của chủ dự án.

## 11. Tăng số member

**Giới hạn** [pin, README]:

- Aerie nhận 1 đến 65,536 bản ghi (`N*_sig ≤ 2^16`); verifier từ chối nhiều hơn. Giới hạn đến từ chứng chỉ phép
  chiếu (moment cap bậc 46); vượt lên cần chứng chỉ mới từ phía gốc.
- Ở 65,536 (README, M4 Max, Falcon-512): prove 1,071 ms trên 16 luồng, verify 101.2 ms trên một luồng (15.8 ms trên
  16), bản gộp 2,627 KiB với salt từng bản ghi hoặc 67 KiB với common salt, bộ nhớ đỉnh 4.1 GiB.

**Trần của mình là 1,024 (`k` ≤ 10, chủ dự án 2026-12-15).** Verify không bao giờ là trở ngại; key mới là
([2026-12-15-fndsa-multi-larger-n.md](2026-12-15-fndsa-multi-larger-n.md) §3, ước lượng). Verifier của Aerie cần mọi
key (trọng số ring dựng từ chúng), và precompile không đọc state, nên mọi key nằm trong input. Với key của mỗi member
là một blob SSTORE2 (CTR-UA-0077), một giao dịch tốn khoảng 6.4 M ở 512, **9.7 M ở 1,024 (vừa)**, 17.0 M ở 2,048
(vượt nhẹ 2^24) và 41 M ở 4,096.

**Đòn bẩy trên 1,024** [suy luận]:

- Chế độ common-salt bỏ 40 B mỗi bản ghi, đổi lại giả thiết signer ở target cố định (hiện bị từ chối,
  CTR-PQZ-0047).
- Nhiều proof trong nhiều giao dịch: không ghép được nếu không có đệ quy (§9), nên một quyết định cần một giao dịch
  hoặc phải cộng dồn trên chuỗi qua nhiều proof.
- Cam kết key thay vì truyền key: proof chứng minh mỗi key thuộc một danh sách đã cam kết (ví dụ một Merkle root do
  registry giữ). Việc này đổi quan hệ: nghiên cứu mới, proof system id mới (§11.1).
- Calldata cho mỗi bản ghi chỉ là salt (40 B); key và message là đầu vào của verifier.


### 11.1 Cam kết key thay vì truyền key [suy luận]

Chưa có prototype hay số đo nào.

**Vì sao Merkle tree key thông thường không giúp được.** Ở N lớn, trở ngại là dữ liệu key, không phải verify: mọi key
đi qua bộ nhớ EVM vào input của precompile, và bộ nhớ tốn `3w + w²/512` (1.7 M gas ở 1,024 key, 6.6 M ở 2,048, 26 M ở
4,096; [2026-12-15-fndsa-multi-larger-n.md](2026-12-15-fndsa-multi-larger-n.md) §3). Verifier của Aerie dùng key hai
lần: trọng số ring `w_ring` dựng từ mọi hệ số của mọi `h_i` (spec §8), và `hpk_i = SHAKE256(pk_i)` đi vào digest bản
ghi (CTR-PQZ-0046). Nếu chỉ có Merkle root trên chuỗi, người gọi vẫn phải gửi mọi key kèm path, và verifier vẫn đọc mọi
hệ số; calldata còn đắt hơn blob (897 B với 16 đến 64 gas mỗi byte, khoảng 14k đến 57k gas mỗi key). Chứng minh "key
này nằm dưới root" ngay trong proof cần Keccak hoặc SHAKE trong mạch, mà Aerie không có (cùng khoảng trống đang chặn
ML-DSA).

**Hướng có thể làm được: commitment Akita cho bảng key.** Verifier không cần từng key riêng. Nó cần một giá trị là hàm
tuyến tính của cả bảng key tại một điểm ngẫu nhiên: tích chập negacyclic tuyến tính theo `h`, và verifier đã tính
trọng số tensor của nó bằng prefix trie (§8). Đó đúng là thứ một PCS mở được.

1. **Khi lập nhóm:** tính commitment Akita `C_keys` cho bảng `h(j,i)` của mọi member (độ rộng 14 bit, vì hệ số nhỏ hơn
   q = 12,289). Contract lưu `C_keys` thay cho N blob.
2. **Khi nhóm ký:** prover thêm một sumcheck tích trong `Σ h(x)·T(x)`, với `T` là tensor negacyclic verifier tự tính.
   Nó dồn về **một opening `C_keys` tại một điểm**, gộp vào opening Akita sẵn có thành nhóm thứ năm.
3. **`hpk_i`** trong digest bản ghi được thay bằng `(C_keys, chỉ số i)`.
4. **Ai đã ký:** bitmap là selector công khai; verifier tính MLE của nó từ N bit (128 B ở 1,024).

Input của precompile chỉ còn `C_keys` (vài KB, chép từ blob), bitmap, message, salt (40 B mỗi người ký) và proof
(khoảng 65 KiB). **Không còn key trong input**, bộ nhớ EVM nhỏ, và verify gần như không phụ thuộc N. Trần lúc đó do
salt quyết định: salt từng bản ghi ở 4,096 người ký là 164 KB calldata (khoảng 2.6 đến 10.5 M gas), nên cỡ vài
nghìn; với common salt thì lên tới 65,536 của Aerie, đổi lại giả thiết signer ở target cố định (hiện bị từ chối,
CTR-PQZ-0047).

**Điểm mở và rủi ro.**

- **Tính `C_keys` trên chuỗi.** Commitment Ajtai tuyến tính, nên thêm một member có thể chỉ cập nhật khối của nó;
  nhưng Akita có hai tầng và phép decompose `G⁻¹` ở tầng ngoài không tuyến tính: phải kiểm việc cập nhật theo khối.
  Nếu không được thì dùng một op precompile `commitKeys` chạy một lần khi lập nhóm.
- **Tích chập trong sumcheck.** Quan hệ ring hiện dùng `h` như dữ liệu công khai; khi `h` bị commit, `h ⊛ S2` thành
  tích của hai bảng đã commit và cần sumcheck tích chập riêng (có thể ở bậc 3 hoặc 4; chưa tính).
- **Soundness:** ledger mới cho nhóm thứ năm và lập luận binding cho `C_keys`. Đây là thay đổi giao thức của riêng
  mình, vượt xa patch framing, trái với "không tham số nào là của mình" của CTR-PQZ-0048: proof system id mới, wire
  mới, vòng review mật mã, và UNAUDITED.
- **Lệch khỏi phía gốc:** mỗi pin Aerie mới đều phải port lại thay đổi này.

**Các bước, nếu làm:** R1, ghi chú khả thi (sumcheck tích chập; Akita có commit một bảng key cố định, mở tại điểm của
transcript và gộp với bốn nhóm kia được không; `C_keys` có cập nhật theo khối được không). R2, prototype trên một fork
Aerie trong thư mục research, đo kích thước proof, thời gian verify và gas ước lượng ở N = 1,024, 4,096 và 16,384. Sau
đó là spec (Fable), review (Codex và Fable), plan và build: quyết định của chủ dự án, vì giao thức và proof system id
đổi.

## 12. Falcon-1024

- Aerie hỗ trợ Falcon-1024 (parameter byte 10, cùng wire version 1, pad tối thiểu 4 hàng). `fndsa512-multi` từ chối
  degree byte 10 (CTR-PQZ-0047); `fndsa1024-multi` có tên trong spec nhưng chưa xây.
- Kind `fndsa1024` của registry (0x0135, round-3, NIST level V, CTR-UA-0040) đã có. Verify đơn tốn 4.73 M gas bằng
  Solidity thuần (chưa EIP nào định nghĩa precompile Falcon-1024), nên bản gộp có lời ngay từ vài chữ ký [suy luận].

| Chữ ký | Falcon-512: prove (16 luồng) / verify (1 luồng) / bản gộp / bộ nhớ | Falcon-1024: tương tự |
|---|---|---|
| 1,024 | 132 ms / 5.5 ms / 102 KiB / 198 MiB | 169 ms / 7.2 ms / 103 KiB / 286 MiB |
| 8,192 | 263 ms / 16.9 ms / 385 KiB / 658 MiB | 384 ms / 26.9 ms / 385 KiB / 1,126 MiB |
| 65,536 | 1,071 ms / 101.2 ms / 2,627 KiB / 4,127 MiB | 1,861 ms / 177.0 ms / 2,627 KiB / 7,947 MiB |

(README của Aerie, M4 Max, salt từng bản ghi.)

- Proof cùng kích thước: chữ ký không bao giờ tới verifier. Verify chậm hơn khoảng 1.3 đến 1.75 lần.
- Phần tăng gấp đôi là dữ liệu key: 1,793 B so với 897 B. Với key là blob, trần member ở cùng mức gas giảm còn khoảng
  một nửa [ước lượng]. Precompile cần hiệu chuẩn riêng và giới hạn input riêng (`35 + 1,793·N + 27 + 40·N +
  MAX_BODY`).
- **Bảo mật:** chữ ký ở level V, nhưng proof gộp vẫn ở 128 bit trong ROM cổ điển (§10). Cái được là key và đường
  verify đơn; giới hạn của bản gộp không đổi cho tới khi có phần việc của §10.
- Đường xây [suy luận]: các patch round-3 dùng chung cho hai bậc (các chỗ framing là cùng các hàm); phía gốc có sẵn
  các hàng catalog Falcon-1024; sau đó là hiệu chuẩn L1 ở mỗi `k`, giới hạn input, vectors, và một kind L2. Là quyết
  định của chủ dự án.
- **Phán quyết của chủ dự án (2026-12-17):** `fndsa1024-multi`, khi xây, phải có soundness của proof trên 128 bit;
  không xây trên bộ tham số 128 bit đã công bố. Mức và mô hình do spec của nó đặt
  ([CTR-UA-0076](../decisions/CTR-UA-0076.md), Change ngày 2026-12-17). Điều kiện kích hoạt không đổi: có nhóm thật
  dùng key Falcon-1024. Vậy kind này chờ phần việc của §10, và của §13 nếu mức đó phải đứng được trong QROM.

## 13. ROM và QROM

Các bài báo nêu trong mục này được dẫn từ tài liệu làm bối cảnh; ghi chú này không kiểm lại các phát biểu của chúng.

**ROM, mô hình random oracle.** Chứng minh coi hàm hash (ở đây là SHAKE256 / cSHAKE256) là một hàm ngẫu nhiên lý
tưởng mà kẻ tấn công chỉ có thể hỏi, mỗi lần một input. Chứng minh được phép **ghi lại** mọi câu hỏi, **lập trình**
câu trả lời, và **tua lại** kẻ tấn công (forking lemma) để rút witness. Fiat–Shamir, biến một proof tương tác thành
non-interactive bằng hash, thường được chứng minh trong ROM. "128 bit trong ROM cổ điển" của Aerie nghĩa là: kẻ tấn
công cổ điển hỏi hash `q` lần thì làm giả proof với xác suất khoảng `q / 2^128`.

**QROM, mô hình random oracle lượng tử** (Boneh, Dagdelen, Fischlin, Lehmann, Schaffner, Zhandry, 2011). Kẻ tấn công
lượng tử có thể chạy mạch hash trên một chồng chập các input, nên oracle trả lời các câu hỏi lượng tử. Hai kỹ thuật
của ROM gãy:

- không ghi lại được câu hỏi: đo chúng làm nhiễu trạng thái, và không sao chép được trạng thái (no-cloning);
- tua lại cũng gãy vì cùng lý do, mà forking lemma dựa vào nó.

Vì vậy chứng minh ROM không tự động đúng trong QROM. Khi có chứng minh QROM, cận thường là bậc hai, `q² / 2^λ` thay
vì `q / 2^λ`, giống mức tăng tốc của Grover: đó là lý do leanVM ghi 128 bit trong ROM và 64 bit trong QROM.

**Hiện trạng từng phần.**

| Phần | QROM |
|---|---|
| Falcon (một chữ ký) | Đã chứng minh: chữ ký hash-and-sign kiểu GPV an toàn trong QROM (Boneh và cộng sự, 2011) |
| ML-DSA | Đã chứng minh (Kiltz, Lyubashevsky, Schaffner, 2018) |
| leanVM | Có claim: 64 bit (README) |
| Aerie / Akita | **Chưa có**: chỉ ROM cổ điển (CTR-PQZ-0048); việc chọn cỡ SIS của Akita dùng mô hình chi phí tấn công lượng tử, không phải chứng minh QROM |
| Lập luận round-3 của mình (CTR-PQZ-0046) | Chỉ ROM |

Khoảng hở này chỉ có ý nghĩa khi có máy lượng tử lớn, chịu lỗi được, chạy SHAKE trên chồng chập. Nhưng nó vẫn là một
khoảng hở trong claim "kháng lượng tử".

**Muốn có bản QROM của Aerie thì cần** [suy luận]:

1. **Chứng minh mới**, với các kỹ thuật đã có:

   | Phần | Kỹ thuật |
   |---|---|
   | Fiat–Shamir nhiều vòng (ba tầng sumcheck) | Measure-and-reprogram (Don, Fehr, Majenz, Schaffner, 2019; bản nhiều vòng, Don, Fehr, Majenz, 2020): một tấn công lên proof non-interactive thành tấn công lên proof tương tác, mất hệ số cỡ `q²` nhân một hệ số theo số vòng |
   | Soundness của PIOP | Round-by-round soundness hoặc state-restoration soundness, mà sumcheck có sẵn; các kết quả QROM cho succinct argument (Chiesa, Manohar, Spooner, 2019) dựa trên nó |
   | Commitment của Akita | Collapse-binding (khái niệm của Unruh); hàm hash dựa trên SIS là collapsing (Liu, Zhandry, 2019) |
   | Rút witness (knowledge soundness) | Tua lại lượng tử hoặc compressed oracle của Zhandry (2019), như trong post-quantum Kilian (Chiesa, Ma, Spooner, Zhandry, 2021); phần khó nhất |

2. **Tham số mới** để bù phần mất bậc hai. 128 bit trong QROM cần mục tiêu khoảng 256 bit theo cách tính cổ điển:
   trường challenge `F_{p⁴}` (khoảng 2^256) thay vì `F_{p²}`, gấp đôi số bit grind, và SIS cùng catalog của Akita ở
   mức tương ứng. Đây là danh sách của §10; QROM 128 bit và ROM 256 bit dùng chung một bộ tham số lớn hơn. Chi phí về
   kích thước proof và thời gian prover chưa ai đo.
3. **Quy trình:** tác giả phía gốc viết chứng minh, một vòng review mật mã kiểm lại, rồi mới đổi tham số và wire
   version.

Với SCaaS: không tham số nào là của mình (CTR-PQZ-0048), nên repository không thể claim an toàn QROM cho
`fndsa512-multi`. Mình theo dõi phía gốc. Một bản QROM sẽ là proof system id mới và kind mới: quyết định của chủ dự án.
