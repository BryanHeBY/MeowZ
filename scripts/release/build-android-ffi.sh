#!/usr/bin/env bash
# Build and inspect the single Android Full distribution for one ABI.
set -euo pipefail

abi=${1:?usage: build-android-ffi.sh ABI OUTPUT_DIR}
out=${2:?usage: build-android-ffi.sh ABI OUTPUT_DIR}
ndk=${ANDROID_NDK_HOME:?set ANDROID_NDK_HOME to Android NDK r28c}
case $abi in
  arm64-v8a) target=aarch64-linux-android; compiler=$target; machine=AArch64; bits=64 ;;
  armeabi-v7a) target=armv7-linux-androideabi; compiler=armv7a-linux-androideabi; machine=ARM; bits=32 ;;
  x86_64) target=x86_64-linux-android; compiler=$target; machine='Advanced Micro Devices X86-64'; bits=64 ;;
  x86) target=i686-linux-android; compiler=$target; machine='Intel 80386'; bits=32 ;;
  *) printf 'Unknown Android ABI: %s\n' "$abi" >&2; exit 2 ;;
esac
if ! grep -qFx 'Pkg.Revision = 28.2.13676358' "$ndk/source.properties"; then
  echo 'Android FFI requires the pinned NDK 28.2.13676358' >&2
  exit 1
fi
toolchain="$ndk/toolchains/llvm/prebuilt/linux-x86_64"
bin="$toolchain/bin"
min_api=24
target_env=${target//-/_}
export "BINDGEN_EXTRA_CLANG_ARGS_$target_env=--target=${compiler}${min_api} --sysroot=$toolchain/sysroot"
compiler="$bin/$compiler$min_api"
export "CARGO_TARGET_${target_env^^}_LINKER=$compiler-clang"
export "CC_$target_env=$compiler-clang" "CXX_$target_env=$compiler-clang++" "AR_$target_env=$bin/llvm-ar"
export BORING_BSSL_RUST_CPPLIB=c++_static
export CMAKE_GENERATOR=Ninja
export "CARGO_TARGET_${target_env^^}_RUSTFLAGS=-C link-arg=-Wl,-soname,libmeowz_ffi.so -C link-arg=-Wl,-z,max-page-size=16384"
export MEOWZ_SOURCE_SHA
MEOWZ_SOURCE_SHA=$(git rev-parse HEAD)

features=full,zerotier,scoped-dns-ffi
if [[ ${MEOWZ_ANDROID_LINT_ONLY:-false} == true ]]; then
  cargo clippy --locked --release -p meowz-ffi --features "$features" --target "$target" -- -D warnings
  exit
fi

cargo build --locked --release -p meowz-ffi --features "$features" --target "$target"
library="${CARGO_TARGET_DIR:-target}/$target/release/libmeowz_ffi.so"
python3 "$(dirname "$0")/verify-android-ffi.py" "$bin/llvm-readelf" "$library" "$machine" "$bits"
install -Dm755 "$library" "$out/jniLibs/$abi/libmeowz_ffi.so"
