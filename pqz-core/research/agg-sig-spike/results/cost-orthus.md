| Falcon | N | source | load | verify ms | verify gas (PQZ rule) | proof + salts B | calldata gas 16/B (floor 40/B) | aggregate total | per sig | N single verifies (per sig) | ratio | fits 2^24 | verify ms for break-even |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 512 | 64 | Orthus measured orthus-func, AVX2 (SIMDe) | 14.07 | 8,019 | 3,007,125,000 | 115,835 | 1,853,360 (4,633,400) | 3,008,978,360 | 47,015,287 | 1,813,504 (28,336) | 1659.2 | no | 0.0 |
| 512 | 512 | Orthus measured orthus-func, AVX2 (SIMDe) | 14.39 | 9,090 | 3,408,750,000 | 133,755 | 2,140,080 (5,350,200) | 3,410,890,080 | 6,661,895 | 14,508,032 (28,336) | 235.1 | no | 32.98 |
| 512 | 2,048 | Orthus measured orthus-func-big, AVX2 (SIMDe) | 14.34 | 12,873 | 4,827,375,000 | 195,482 | 3,127,712 (7,819,280) | 4,830,502,712 | 2,358,644 | 58,032,128 (28,336) | 83.2 | no | 146.41 |
| 512 | 8,192 | Orthus measured orthus-func-big, AVX2 (SIMDe) | 13.78 | 17,674 | 6,627,750,000 | 441,242 | 7,059,872 (17,649,680) | 6,634,809,872 | 809,913 | 232,128,512 (28,336) | 28.6 | no | 600.18 |
| 512 | 10,000 | Orthus measured orthus-func-10k, AVX2 (SIMDe) | 14.62 | 21,812 | 8,179,500,000 | 515,354 | 8,245,664 (20,614,160) | 8,187,745,664 | 818,775 | 283,360,000 (28,336) | 28.9 | no | 733.64 |
| 512 | 16 | Orthus measured orthus-portable, AVX2 (SIMDe) | 5.8 | 6,922 | 2,595,750,000 | 113,915 | 1,822,640 (4,556,600) | 2,597,572,640 | 162,348,290 | 453,376 (28,336) | 5729.4 | no | 0.0 |
| 512 | 16 | Orthus measured orthus-portable, portable C | 5.68 | 11,101 | 4,162,875,000 | 113,915 | 1,822,640 (4,556,600) | 4,164,697,640 | 260,293,602 | 453,376 (28,336) | 9186.0 | no | 0.0 |
| 512 | 64 | Orthus measured orthus-portable, AVX2 (SIMDe) | 4.18 | 6,631 | 2,486,625,000 | 115,835 | 1,853,360 (4,633,400) | 2,488,478,360 | 38,882,474 | 1,813,504 (28,336) | 1372.2 | no | 0.0 |
| 512 | 64 | Orthus measured orthus-portable, portable C | 4.78 | 11,333 | 4,249,875,000 | 115,835 | 1,853,360 (4,633,400) | 4,251,728,360 | 66,433,256 | 1,813,504 (28,336) | 2344.5 | no | 0.0 |
| 512 | 10,000 | published, native AVX-512 (ethresear.ch 22282) | - | 2,650 | 993,750,000 | 474,070 | 7,585,120 (18,962,800) | 1,001,335,120 | 100,134 | 283,360,000 (28,336) | 3.5 | no | 735.4 |
| 512 | 10,000 | hypothetical: published native / 9 (Orthus claim at 2^17, unverified at 10,000) | - | 294 | 110,417,000 | 515,354 | 8,245,664 (20,614,160) | 118,662,664 | 11,866 | 283,360,000 (28,336) | 0.4 | no | 733.64 |
calldata-only break-even fndsa512, proof 74,070 B: N >= 119
calldata-only break-even fndsa512, proof 109,000 B: N >= 175
fndsa512: at most 592 single verifies fit one 2^24 transaction
calldata-only break-even fndsa1024, proof 74,070 B: N >= 60
calldata-only break-even fndsa1024, proof 109,000 B: N >= 88
fndsa1024: at most 283 single verifies fit one 2^24 transaction
