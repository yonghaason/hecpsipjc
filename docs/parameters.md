# Parameters used for the reported measurements

The Table 2 and Table 4 measurements cover a benchmark implementation of AF-CPSI followed by packed BGV. Theorem 6.1 assumes circuit privacy of the ciphertext returned to the key holder. That assumption and a protocol-wide statistical error of at most `2^-40` remain unverified for these timings.

| Proposed protocol | Table 2, modular | Table 4, exact integer |
| --- | ---: | ---: |
| Unsigned input width | 16 bits | 32 bits |
| Plaintext modulus or moduli | 4,294,475,777 | 8,796,092,858,369 and 8,796,092,792,833 |
| AF-CPSI payload encoding per residue | 72 sampled bits in 9 bytes | 83 sampled bits in 11 bytes |
| BGV polynomial degree | 4,096 | 8,192 |
| Coefficient-prime bit sizes, including special prime last | 48, 36, 18 | 60, 50, 30 |
| First data level | 48- and 36-bit primes | 60- and 50-bit primes |
| Returned data modulus (chain index 0) | 281,474,976,694,273 (48 bits) | 1,152,921,504,606,830,593 (60 bits) per residue |
| SEAL classical security parameter check | tc128 | tc128 |

Both configurations used 85,196 bins at set size `2^16` and 1,380,625 at `2^20`. The equality tag uses `40 + ceil(log2(bins))` bits, giving 57 and 61 bits respectively. The payload encoder uses a separate fixed 40-bit extension.

## Encoding distance

For an individually uniform masked residue modulo `p`, the encoder samples uniformly from the first `p * floor(2^m / p)` integers. Its exact distance from uniform over **m bits** is `(2^m mod p) / 2^m`. Applying the paper's sum over bins and residues gives the following upper bounds for the encoding term alone.

| Encoding space used in the calculation | 85,196 bins | 1,380,625 bins |
| --- | ---: | ---: |
| One 72-bit field, matching the Table 2 byte layout | ≈ 2^-24.38 | ≈ 2^-20.37 |
| Two logical 83-bit fields, before considering Table 4 serialization | ≈ 2^-22.81 | ≈ 2^-18.79 |

Table 4 serializes each 83-bit representative as 11 bytes with five zero high bits. The proof compares an unprogrammed OPPRF output with a pseudorandom string of the serialized width. The second row therefore gives no bound for the observed 88-bit fields. A revised encoder can sample representatives over its full serialized width and allocate its statistical error across bins and residues. At the larger set size, the conservative bound `bins * sum(p_j / 2^m_j)` allows 96 bits for the modular encoding or 112 bits per RNS residue when rounding up to whole bytes. Performance for those widths requires a new measurement. In B2A-OT the code also reduces a prime-width string from each random OT key modulo the prime. That conversion is biased and requires its own analysis or a uniform field sampler.

The candidate index is part of the lookup key. Each party derives the same three hashers from the cuckoo seed and uses `H_j(identifier)` for candidate `j`. The OPPRF uses that input for both OPRF evaluation and OKVS encoding or decoding. The bin index selects the tag and payload mask.

## BGV return path and correctness

The encrypting party uses SEAL seeded symmetric ciphertexts. For each residue the evaluator multiplies each incoming ciphertext by a plaintext share vector, subtracts per-bin plaintext masks, and sums the chunks. It switches the accumulated ciphertext down one level and serializes it immediately. This path has no noise flooding. No pre-flood noise bound, flooding distribution, or post-flood decryption margin was measured. The tc128 check covers the SEAL parameter selection. A separate full-intersection test with all payloads equal to `2^32 - 1` at `n = 2^20` measured 8 bits of **post-switch, unflooded** invariant noise budget for each residue. This is one diagnostic observation. Establishing circuit privacy requires an argument for the key holder's view at the returned level, including its known input encryption randomness, together with a correctness bound for that construction.

The two 43-bit plaintext primes are each 1 modulo 16,384, as required for batching at degree 8,192. Their product is **77,371,248,996,589,383,127,269,377**. The largest exact sum over at most `2^20` matches is **19,342,813,104,826,867,541,606,400**. Both the CRT reconstruction and the baseline's 84-bit accumulator cover this range.
