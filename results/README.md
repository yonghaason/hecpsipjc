# Benchmark results

At $2^{20}$ items per party, the exact-integer OT adaptation used 2.08 times as many bytes and took 2.52 times as long on LAN as the measured AF-CPSI + BGV implementation. Both runs checked the integer result. These ratios describe the measured prototype, whose BGV return path omitted the noise flooding assumed in Theorem 6.1.

| Paper table | Data | Measurement |
| --- | --- | --- |
| 2 | [Modular comparison](table2.csv) | Local runs of KLS26 and AF-CPSI + BGV. The latter used unsigned 16-bit payloads, prime 4,294,475,777 and exactly half overlap. KLS26 used 32-bit words, values $i$ and $-i$, and approximately half overlap. The paper separately cites external results for [9]. |
| 3 | [Modular stage breakdown](table3.csv) | Independent LAN run at $2^{20}$. The CPSI stage before B2A took 10.884480 of 11.517638 seconds (94.5%). Total time includes local share addition and bookkeeping. |
| 4 | [Exact-integer comparison](table4.csv) | Both harnesses used the same unsigned 32-bit payload sequences and match ordering, exactly half overlap, and an independent 128-bit reference sum. KLS26 here denotes the 84-bit arithmetic adaptation of [14]. |

Each row in Tables 2 and 4 represents a single execution. Times include protocol setup. Bytes are the sum of both parties' socket counters, with $10^6$ bytes per MB. The last four CSV columns record counters and times from the baseline harness. Table 3's separate VOLE calibration is excluded from protocol totals.

The parties ran on one host with one protocol thread each (AMD Ryzen Threadripper 9970X, Ubuntu 24.04.4, GCC 13.3, Release). TCP loopback egress was rate-limited in aggregate. LAN used 10 Gbps and a target RTT of 0.2 ms. WAN100 and WAN10 used 100 and 10 Mbps respectively with an 80 ms target RTT.

## Accounting for Table 4

The OT adaptation decomposes the party's own 32-bit payload into choice bits. After silent random OT extension, MultShare transmits one 11-byte correction for each choice. Its accumulator and final result share use arithmetic modulo $2^{84}$. The original shaped LAN run logged 1,184,073 setup bytes and 706,874,658 online bytes. An independent, unshaped TCP run of `pjc ot-integer -n 1048576 -nt 1 -tcp -stages` checked the exact inner product and measured the following two-party socket deltas. Flushing each sender at a stage boundary attributes previously queued bytes to that stage. The paper's runtime comes from the original run.

| OT stage | Measured bytes, both directions |
| --- | ---: |
| Setup | 1,184,073 |
| CPSI | 153,728,642 |
| First clear-out OT | 30,713,302 |
| Second clear-out OT | 30,713,302 |
| MultShare random OT | 5,739,385 |
| MultShare corrections and final result share | 485,980,027 |
| **Total** | **708,058,731** |

The last row of online traffic includes **485,980,000** bytes of corrections (1,380,625 bins × 32 choices × 11 bytes), one 11-byte result share and 16 bytes of framing. The two clear-out stages each send 30,373,750 bytes of paired application messages (two 11-byte words per bin), plus OT and transport overhead. This accounts for the gap with the paper's analytic expression, which decomposes an 84-bit factor and charges two messages per choice.

For AF-CPSI + BGV in the same LAN configuration, the counters give 228,746,290 bytes before B2A, 67,314,228 for B2A, and 44,633,336 for BGV. The total is 340,693,854 bytes in 15.868867 s. These are end-to-end runs with different CPSI paths. Isolating the effect of the final multiplication requires a separate experiment starting from identical arithmetic shares.

The plaintext and ciphertext moduli, encoding widths, and security assumptions are documented in the [parameter notes](../docs/parameters.md).
