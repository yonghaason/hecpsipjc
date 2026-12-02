# Inner-product Private Join and Compute

## Layout

- [volePSI/](volePSI/) contains the circuit-based PSI adapted from [VOLE-PSI](https://github.com/Visa-Research/volepsi).
- [pjc/](pjc/) converts PSI outputs to arithmetic shares and computes the packed BGV inner product with noise flooding.
- [baseline/](baseline/) implements the OT-based inner product.
- [bench/](bench/) contains the command-line benchmarks and plaintext reference checks.
- [results/](results/) and [docs/parameters.md](docs/parameters.md) record the benchmark results and parameters used before noise flooding was added.

## Build

On x86-64 Linux with AES-NI, PCLMUL and AVX2, install a C++20 compiler, CMake 3.20+, Git, Make, Bash, Autoconf, Automake and Libtool. The first build downloads dependencies.

```sh
bash cmake/bootstrap-libote.sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 4
ctest --test-dir build --output-on-failure
```

## Run

```sh
./build/pjc modular -n 1024
./build/pjc integer -n 1024 -identical -maxPayload
./build/pjc ot-integer -n 1024 -identical -maxPayload
./build/pjc --help
```
