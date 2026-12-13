| candidate | source | N | verify ms | aggregate B | basis | verify gas | total gas (= cap needed) | per sig | ratio to N singles | fits 2^24 | note |
|---|---|---|---|---|---|---|---|---|---|---|---|
| LaBRADOR (LaZer) | measured here, timed | 64 | 4,976.2 | 116,060 | time | 1,866,077,000 | 1,867,933,960 | 29,186,468 | 1030.014 | no |  |
| LaBRADOR (LaZer) | measured here, timed | 512 | 10,456.6 | 129,577 | time | 3,921,221,000 | 3,923,294,232 | 7,662,684 | 270.422 | no | honest proof rejected in this run (completeness, see note) |
| LaBRADOR (LaZer) | not reachable here | 1,024 | - | - | - | - | - | - | - | - | Dachshund refuses: more than DCH_MAXPARTS = 150 witness parts |
| LaBRADOR (LaZer) | not reachable here | 10,000 | - | - | - | - | - | - | - | - | witness-part limit; prover memory about 1.17 GB per 512 signatures, so about 23 GB |
| LaBRADOR (Dachshund) | published native AVX-512 (ethresear.ch 22282) | 10,000 | 2,650.0 | 474,070 | time | 993,750,000 | 1,001,335,120 | 100,134 | 3.534 | no |  |
| Orthus | measured here, functional | 64 | 8,019.0 | 115,835 | time | 3,007,125,000 | 3,008,978,360 | 47,015,287 | 1659.207 | no | load 14.07 |
| Orthus | measured here, functional | 512 | 9,090.0 | 133,755 | time | 3,408,750,000 | 3,410,890,080 | 6,661,895 | 235.104 | no | load 14.39 |
| Orthus | measured here, functional | 1,024 | 8,349.0 | 156,314 | time | 3,130,875,000 | 3,133,376,024 | 3,059,938 | 107.988 | no | load 2.43 |
| Orthus | measured here, functional | 10,000 | 21,812.0 | 515,354 | time | 8,179,500,000 | 8,187,745,664 | 818,775 | 28.895 | no | load 14.62 |
| Orthus | published, Ryzen 9 9900X AVX-512, 1 core (Aerie Table 6) | 10,000 | 833.1 | 515,405 | time | 312,426,000 | 320,672,480 | 32,067 | 1.132 | no | interpolated between 8K (772 ms) and 16K (1,049 ms) |
| Aerie | measured here, x86-64-v3 (AVX2) build, functional | 64 | 6.5 | 63,337 | time | 2,438,000 | 3,451,392 | 53,928 | 1.903 | yes | load 5.38 |
| Aerie | measured here, x86-64-v3 (AVX2) build, functional | 512 | 10.1 | 83,653 | time | 3,788,000 | 5,126,448 | 10,013 | 0.353 | yes | load 5.38 |
| Aerie | measured here, x86-64-v3 (AVX2) build, functional | 1,024 | 12.3 | 104,253 | time | 4,613,000 | 6,281,048 | 6,134 | 0.216 | yes | load 5.27 |
| Aerie | measured here, x86-64-v3 (AVX2) build, functional | 10,000 | 41.3 | 466,389 | time | 15,488,000 | 22,950,224 | 2,295 | 0.081 | no | load 5.27 |
| Aerie | measured here, x86-64-v3 (AVX2) build, functional (break-even points) | 128 | 6.7 | 66,239 | time | 2,513,000 | 3,572,824 | 27,913 | 0.985 | yes | load 2.62 |
| Aerie | measured here, x86-64-v3 (AVX2) build, functional (break-even points) | 256 | 8.7 | 73,095 | time | 3,263,000 | 4,432,520 | 17,315 | 0.611 | yes | load 2.62 |
| Aerie | measured here, x86-64-v3 build, scalar kernels, functional | 64 | 7.1 | 63,337 | time | 2,663,000 | 3,676,392 | 57,444 | 2.027 | yes | load 4.16 |
| Aerie | measured here, x86-64-v3 build, scalar kernels, functional | 512 | 11.8 | 83,653 | time | 4,425,000 | 5,763,448 | 11,257 | 0.397 | yes | load 4.16 |
| Aerie | measured here, x86-64-v3 build, scalar kernels, functional | 1,024 | 16.9 | 104,253 | time | 6,338,000 | 8,006,048 | 7,818 | 0.276 | yes | load 4.16 |
| Aerie | measured here, x86-64-v3 build, scalar kernels, functional | 10,000 | 74.4 | 466,389 | time | 27,901,000 | 35,363,224 | 3,536 | 0.125 | no | load 4.47 |
| Aerie | measured here, x86-64 baseline build, functional | 64 | 37.4 | 63,337 | time | 14,025,000 | 15,038,392 | 234,975 | 8.292 | yes | load 5.23 |
| Aerie | measured here, x86-64 baseline build, functional | 512 | 100.0 | 83,653 | time | 37,500,000 | 38,838,448 | 75,856 | 2.677 | no | load 6.97 |
| Aerie | measured here, x86-64 baseline build, functional | 1,024 | 167.3 | 104,253 | time | 62,738,000 | 64,406,048 | 62,897 | 2.22 | no | load 6.57 |
| Aerie | measured here, x86-64 baseline build, functional | 10,000 | 1,355.1 | 466,389 | time | 508,163,000 | 515,625,224 | 51,563 | 1.82 | no | load 6.57 |
| Aerie | instruction count here, x86-64-v3 build, one thread (callgrind) | 64 | - | 63,337 | ops | 4,737,908 | 5,751,300 | 89,864 | 3.171 | yes |  |
| Aerie | instruction count here, x86-64-v3 build, one thread (callgrind) | 128 | - | 66,239 | ops | 5,097,112 | 6,156,936 | 48,101 | 1.698 | yes |  |
| Aerie | instruction count here, x86-64-v3 build, one thread (callgrind) | 256 | - | 73,095 | ops | 6,197,867 | 7,367,387 | 28,779 | 1.016 | yes |  |
| Aerie | instruction count here, x86-64-v3 build, one thread (callgrind) | 512 | - | 83,653 | ops | 7,222,113 | 8,560,561 | 16,720 | 0.59 | yes |  |
| Aerie | instruction count here, x86-64-v3 build, one thread (callgrind) | 1,024 | - | 104,253 | ops | 8,324,378 | 9,992,426 | 9,758 | 0.344 | yes |  |
| Aerie | instruction count here, x86-64-v3 build, one thread (callgrind) | 10,000 | - | 466,389 | ops | 26,768,559 | 34,230,783 | 3,423 | 0.121 | no |  |
| Aerie common-salt | derived from the x86-64-v3 run (salts removed from calldata) | 64 | 6.5 | 60,817 | time | 2,438,000 | 3,411,072 | 53,298 | 1.881 | yes |  |
| Aerie common-salt | derived from the x86-64-v3 run (salts removed from calldata) | 512 | 10.1 | 63,213 | time | 3,788,000 | 4,799,408 | 9,374 | 0.331 | yes |  |
| Aerie common-salt | derived from the x86-64-v3 run (salts removed from calldata) | 1,024 | 12.3 | 63,333 | time | 4,613,000 | 5,626,328 | 5,494 | 0.194 | yes |  |
| Aerie common-salt | derived from the x86-64-v3 run (salts removed from calldata) | 10,000 | 41.3 | 66,429 | time | 15,488,000 | 16,550,864 | 1,655 | 0.058 | yes |  |
| Aerie common-salt | published, Apple M4 Max, 1 thread (Aerie Table 2) | 10,000 | 29.0 | 66,600 | time | 10,875,000 | 11,940,600 | 1,194 | 0.042 | yes |  |
| Aerie | published, Apple M4 Max, 1 thread (Aerie Table 2) | 1,024 | 5.5 | 104,448 | time | 2,063,000 | 4,177,920 | 4,080 | 0.144 | yes |  |
| Aerie | published, Apple M4 Max, 1 thread (Aerie Table 2) | 10,000 | 29.0 | 466,560 | time | 10,875,000 | 18,662,400 | 1,866 | 0.066 | no | padded to 16,384 |
| Aerie | published, Ryzen 9 9900X AVX-512, 1 core (Aerie Table 6) | 10,000 | 23.5 | 466,458 | time | 8,813,000 | 18,658,320 | 1,866 | 0.066 | no | padded to 16,384 |

N single Falcon-512 precompile verifies: 28,336 gas each with the signature's calldata; at most 592 fit one 2^24 transaction.
