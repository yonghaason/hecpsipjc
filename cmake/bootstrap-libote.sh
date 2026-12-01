#!/usr/bin/env bash
# Build the artifact's libOTe configuration and its transitive dependencies.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
deps=${1:-"$root/build/deps"}
mkdir -p "$deps"
deps=$(cd "$deps" && pwd)
src="$deps/src/libOTe"
prefix="$deps/install"
jobs=${CMAKE_BUILD_PARALLEL_LEVEL:-4}
revision=d55867114c78272be7142bd67ebdcb346fec8621

mkdir -p "$deps/src" "$prefix"
if [[ ! -d "$src/.git" ]]; then
    git clone --no-checkout https://github.com/osu-crypto/libOTe.git "$src"
fi
git -C "$src" checkout --detach "$revision"
git -C "$src" submodule update --init --recursive

# This revision of libOTe resolves build-tree includes under out/build/linux.
build_dir="$src/out/build/linux"
cmake -S "$src" -B "$build_dir" -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX="$prefix" -DCMAKE_PREFIX_PATH="$prefix" \
    -DOC_THIRDPARTY_HINT="$prefix" -DFETCH_SODIUM=ON \
    -DOC_THIRDPARTY_INSTALL_PREFIX="$prefix" -DOC_THIRDPARTY_CLONE_DIR="$deps/src" \
    -DFETCH_AUTO=ON -DPARALLEL_FETCH="$jobs" -DLIBOTE_STD_VER=20 \
    -DENABLE_SSE=ON -DENABLE_AVX=ON -DENABLE_BITPOLYMUL=ON \
    -DENABLE_CIRCUITS=ON -DENABLE_MRR=ON -DENABLE_IKNP=ON \
    -DENABLE_SOFTSPOKEN_OT=ON -DENABLE_SILENTOT=ON -DENABLE_SILENT_VOLE=ON \
    -DENABLE_SODIUM=ON -DSODIUM_MONTGOMERY=ON -DENABLE_BOOST=ON
cmake --build "$build_dir" --parallel "$jobs"
cmake --install "$build_dir"
