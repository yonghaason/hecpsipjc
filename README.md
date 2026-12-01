# Inner-product Private Join and Compute

Research artifact for *Security Analysis and Better Construction for Inner-Product Private Join and Compute*. Two parties have identifiers with associated payloads. The computation joins on the identifiers and sums the products of the matching payloads. This repository includes the AF-CPSI and packed BGV construction (§§5–6), the OT comparison used in §7, and the measurements behind Tables 2–4.

## Where to find the paper's implementation

| Paper | What to read | Source |
| --- | --- | --- |
| §5 · AF-CPSI | The modified VOLE-PSI sender and receiver use candidate-specific keys, encode masked residues for the OKVS, and derive payload shares. | [CPSI adaptation](volePSI/RsCpsi.cpp) |
| §6 · Inner-product PJC | B2A-OT produces arithmetic shares for the packed BGV computation. The integer path evaluates two residues and reconstructs the result by CRT. | [Proposed protocol](pjc/inner_product.cpp) |
| §7 · OT comparison | The modular baseline and the exact-integer adaptation use OT for the final multiplication. The integer adaptation decomposes a 32-bit input and accumulates modulo 2^84. | [OT comparator](baseline/ot_inner_product.cpp) |

The shared OPRF, OKVS and equality-circuit code lives alongside the modified CPSI in `volePSI/`. The two-party workloads and their plaintext reference checks are in [the benchmark driver](bench/main.cpp).

**Scope of the measurements.** Both integer benchmarks check the exact sum against a plaintext reference. The measured BGV implementation returns a modulus-switched ciphertext without noise flooding. Theorem 6.1 assumes circuit privacy for that return step. The measured encoding widths also leave the overall 40-bit statistical target unverified. The harness runs both parties in one process with synthetic inputs and uses fixed protocol seeds for benchmarking. [Parameters and security scope](docs/parameters.md)

## Build and test

Use x86-64 Linux with AES-NI, PCLMUL and AVX2, a C++20 compiler, Git, CMake 3.20 or later, Make, Autoconf, Automake, Libtool and Bash. The first build fetches libOTe, Microsoft SEAL and their dependencies. The measurements used GCC 13.3.

```sh
bash cmake/bootstrap-libote.sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 4
ctest --test-dir build --output-on-failure
```

The bootstrap installs into `build/deps/install`. To reuse an existing installation of the pinned libOTe with the same features, supply its install prefix via `-DCMAKE_PREFIX_PATH=/path/to/prefix` at configure time.

## Run a benchmark

| Command | Computation | Paper |
| --- | --- | --- |
| `modular` | AF-CPSI and packed BGV with 16-bit payloads over a 32-bit prime | Tables 2–3 |
| `ot-modular` | KLS26 modular workload over the ring of 32-bit words | Table 2 |
| `integer` | AF-CPSI and packed BGV over two 43-bit primes, exact 32-bit-input inner product by CRT | Table 4 |
| `ot-integer` | KLS26 adaptation with 32 OT choices per bin and an 84-bit accumulator | Table 4 |

```sh
./build/pjc integer -n 1024 -identical -maxPayload
./build/pjc ot-integer -n 1024 -identical -maxPayload
./build/pjc --help
```

To exercise the paper's problem sizes over TCP loopback, run the following on the desired network profile. A plain `-tcp` run uses the host's loopback settings. Without `-tcp`, both parties communicate over an in-process socket.

```sh
for n in 65536 1048576; do
  for mode in modular ot-modular integer ot-integer; do
    ./build/pjc "$mode" -n "$n" -nt 1 -tcp
  done
done
```

The historical LAN and WAN profiles applied Linux `tc netem` to aggregate loopback egress, with a 100,000-packet limit. The helper below runs one benchmark in a temporary network namespace. It requires permission to create the namespace and configure its loopback device, plus the `iproute2` and `util-linux` tools.

```sh
sudo bash bench/netem.sh LAN    ./build/pjc integer -n 1048576
sudo bash bench/netem.sh WAN100 ./build/pjc integer -n 1048576
sudo bash bench/netem.sh WAN10  ./build/pjc integer -n 1048576
```

The proposed protocol reports per-stage socket byte counts and elapsed seconds. The independent VOLE calibration and the nested OPRF/OPPRF/PEQT diagnostics are excluded when summing the main stages. The OT benchmarks report setup, online and total costs. Divide total bytes by 1,000,000 for the paper's MB. Use `-noise` on either BGV mode to inspect the **unflooded** return budget. Use `-stages` on `ot-integer` for the instrumented communication breakdown. [Historical measurements and accounting](results/README.md)

The OT comparator implements the inner-product construction of Kim, Lee and Son, with a 32-bit-choice adaptation for exact integer results. [Private Set Operations from Circuit-Based PSI](https://opencryptology.org/2024/1560/versions/20260428T172000Z.pdf)

The CPSI building blocks derive from VOLE-PSI. The repository retains its MIT license and original copyright notices. [Upstream VOLE-PSI](https://github.com/Visa-Research/volepsi) · [License](LICENSE)
