#!/usr/bin/env bash
set -euo pipefail

# Clone, verify exact 40-hex SHAs from bench/competitors.lock, and build all 9
# OSS competitors + 2 suite controls + deterministic workload generator strictly
# inside $OCELOT_COMPETITORS_DIR (default: /tmp/ocelot_competitors).
# ZERO third-party git repos or build artifacts are written inside the ocelot repo.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BENCH_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
LOCK_FILE="$BENCH_DIR/competitors.lock"
SANDBOX="${OCELOT_COMPETITORS_DIR:-/tmp/ocelot_competitors}"
JOBS="${OCELOT_BUILD_JOBS:-8}"
CXX="${CXX:-g++}"
CXXFLAGS="${CXXFLAGS:--O3 -DNDEBUG -march=native}"

export PATH="/home/catid/.cargo/bin:/home/catid/.local/go/bin:$PATH"

V="$SANDBOX/vendor"
B="$SANDBOX/build"
BIN="$SANDBOX/bin"
mkdir -p "$V" "$B" "$BIN" "$SANDBOX/datasets"

echo "=== Ocelot Phase-0 Competitor Sandbox Build ==="
echo "BENCH_DIR=$BENCH_DIR"
echo "SANDBOX=$SANDBOX"
echo "JOBS=$JOBS CXX=$CXX CXXFLAGS=$CXXFLAGS"

# Parse competitors.lock via Python 3.11+ tomllib (stdlib, zero deps) and clone/pin
python3 - "$LOCK_FILE" "$V" << 'PY'
import pathlib, subprocess, sys, tomllib

lock_path = pathlib.Path(sys.argv[1])
vendor_dir = pathlib.Path(sys.argv[2])
data = tomllib.loads(lock_path.read_text())

for comp in data["competitor"]:
    cid = comp["id"]
    url = comp["repo"]
    sha = comp["commit"]
    assert len(sha) == 40 and all(c in "0123456789abcdef" for c in sha), f"bad SHA for {cid}: {sha}"
    target = vendor_dir / cid
    if not (target / ".git").is_dir():
        print(f"[clone] {cid} <- {url}")
        subprocess.run(["git", "clone", "--quiet", url, str(target)], check=True)
    subprocess.run(["git", "-C", str(target), "checkout", "--quiet", "--force", sha], check=True)
    got = subprocess.check_output(["git", "-C", str(target), "rev-parse", "HEAD"], text=True).strip()
    if got != sha:
        raise SystemExit(f"SHA mismatch for {cid}: got {got}, expected {sha}")
    if comp.get("submodules"):
        subprocess.run(["git", "-C", str(target), "submodule", "update", "--init", "--recursive", "--quiet"], check=True)
        for sub_name, sub_sha in comp["submodules"].items():
            got_sub = subprocess.check_output(["git", "-C", str(target / sub_name), "rev-parse", "HEAD"], text=True).strip()
            if got_sub != sub_sha:
                raise SystemExit(f"Submodule SHA mismatch for {cid}/{sub_name}: got {got_sub}, expected {sub_sha}")
    print(f"[verified] {cid:18s} @ {got}")
PY

echo "=== [1/12] Building ocelot-gen-workload ==="
"$CXX" -std=c++20 $CXXFLAGS -Wall -Wextra \
  -I"$BENCH_DIR/common" "$BENCH_DIR/datasets/gen_workload.cpp" \
  -lcrypto -o "$BIN/ocelot-gen-workload"

echo "=== [2/12] Building minisketch + adapter ==="
cmake -S "$V/minisketch" -B "$B/minisketch" -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_CXX_COMPILER="$CXX" \
  -DCMAKE_CXX_FLAGS_RELEASE="$CXXFLAGS" \
  -DBUILD_SHARED_LIBS=OFF \
  -DMINISKETCH_BUILD_TESTS=OFF \
  -DMINISKETCH_BUILD_BENCHMARK=OFF \
  -DMINISKETCH_INSTALL=OFF \
  -DMINISKETCH_FIELDS="32;64" >/dev/null
cmake --build "$B/minisketch" --parallel "$JOBS" >/dev/null
"$CXX" -std=c++20 $CXXFLAGS -Wall -Wextra \
  -I"$BENCH_DIR/common" -I"$V/minisketch/include" \
  "$BENCH_DIR/adapters/minisketch/main.cpp" "$B/minisketch/lib/libminisketch.a" \
  -lcrypto -o "$BIN/ocelot-bench-minisketch"

echo "=== [3/12] Building xyz_sketch adapter ==="
"$CXX" -std=c++20 $CXXFLAGS -mpclmul \
  -I"$BENCH_DIR/common" -I"$V/xyz_sketch/algorithms/XYZ-Sketch-optimized" \
  "$BENCH_DIR/adapters/xyz_sketch/main.cpp" \
  -lcrypto -o "$BIN/ocelot-bench-xyz-sketch"

echo "=== [4/12] Building riblet (golpe setup + in-RAM adapter) ==="
make -C "$V/riblet" setup-golpe >/dev/null
make -C "$V/riblet" -j"$JOBS" CXX="$CXX" OPT="$CXXFLAGS" >/dev/null
"$CXX" -std=c++20 $CXXFLAGS -DDOCOPT_HEADER_ONLY \
  -I"$BENCH_DIR/common" -I"$V/riblet/src" -I"$V/riblet/build" -I"$V/riblet/golpe/external" \
  -I"$V/riblet/golpe/external/hoytech-cpp" -I"$V/riblet/golpe/external/parallel-hashmap" \
  -I"$V/riblet/golpe/external/loguru" -I"$V/riblet/golpe/external/docopt.cpp" \
  "$BENCH_DIR/adapters/riblet/main.cpp" "$V/riblet/golpe/logging.o" \
  -lcrypto -lssl -lpthread -ldl -o "$BIN/ocelot-bench-riblet"

echo "=== [5/12] Building negentropy adapter ==="
"$CXX" -std=c++20 $CXXFLAGS \
  -I"$BENCH_DIR/common" -I"$V/negentropy/cpp" \
  "$BENCH_DIR/adapters/negentropy/main.cpp" \
  -lcrypto -o "$BIN/ocelot-bench-negentropy"

echo "=== [6/12] Building fixed_iblt control ==="
"$CXX" -std=c++20 $CXXFLAGS -Wall -Wextra \
  -I"$BENCH_DIR/common" "$BENCH_DIR/adapters/fixed_iblt/main.cpp" \
  -lcrypto -o "$BIN/ocelot-bench-fixed-iblt"

echo "=== [7/12] Building sorted_exchange control ==="
"$CXX" -std=c++20 $CXXFLAGS -Wall -Wextra \
  -I"$BENCH_DIR/common" "$BENCH_DIR/adapters/sorted_exchange/main.cpp" \
  -lcrypto -o "$BIN/ocelot-bench-sorted-exchange"

echo "=== [8/12] Building riblt_go adapter (CGO_ENABLED=0 GOAMD64=v4) ==="
rm -rf "$B/go_riblt_go"
mkdir -p "$B/go_riblt_go"
cp -f "$BENCH_DIR/adapters/riblt_go/main.go" "$B/go_riblt_go/main.go"
sed "s|/tmp/ocelot_competitors/vendor/riblt_go|$V/riblt_go|g" \
  "$BENCH_DIR/adapters/riblt_go/go.mod" > "$B/go_riblt_go/go.mod"
(cd "$B/go_riblt_go" && go mod tidy && CGO_ENABLED=0 GOAMD64=v4 go build -trimpath -buildvcs=false -o "$BIN/ocelot-bench-riblt-go" .)

echo "=== [9/12] Building self_sizing adapter (CGO_ENABLED=0 GOAMD64=v4) ==="
rm -rf "$B/go_self_sizing"
cp -r "$V/self_sizing/code/e29-sidecar/rateless-vs-self-sizing" "$B/go_self_sizing"
mkdir -p "$B/go_self_sizing/cmd/ocelot_bench_self_sizing"
cp -f "$BENCH_DIR/adapters/self_sizing/main.go" "$B/go_self_sizing/cmd/ocelot_bench_self_sizing/main.go"
(cd "$B/go_self_sizing" && CGO_ENABLED=0 GOAMD64=v4 go build -mod=vendor -trimpath -buildvcs=false -o "$BIN/ocelot-bench-self-sizing" ./cmd/ocelot_bench_self_sizing)

build_rust_adapter() {
  local name="$1"
  local bin_name="$2"
  local vendor_sub="$3"
  local stage="$B/rust_$name"
  rm -rf "$stage"
  mkdir -p "$stage/src"
  cp -f "$BENCH_DIR/common/rust_common.rs" "$stage/src/rust_common.rs"
  sed 's|#\[path = "../../../common/rust_common.rs"\]|#[path = "rust_common.rs"]|' \
    "$BENCH_DIR/adapters/$name/src/main.rs" > "$stage/src/main.rs"
  sed "s|/tmp/ocelot_competitors/vendor/$vendor_sub|$V/$vendor_sub|g" \
    "$BENCH_DIR/adapters/$name/Cargo.toml" > "$stage/Cargo.toml"
  CARGO_BUILD_JOBS="$JOBS" RUSTFLAGS="-C target-cpu=native" RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-stable}" \
    cargo build --release --manifest-path "$stage/Cargo.toml" --target-dir "$B/cargo_adapters" >/dev/null
  cp -f "$B/cargo_adapters/release/$bin_name" "$BIN/$bin_name"
}

echo "=== [10/12] Building bulksketch adapter (RUSTFLAGS=-C target-cpu=native) ==="
build_rust_adapter bulksketch ocelot-bench-bulksketch bulksketch

echo "=== [11/12] Building riblt_rust adapter (RUSTFLAGS=-C target-cpu=native) ==="
build_rust_adapter riblt_rust ocelot-bench-riblt-rust riblt_rust

echo "=== [12/12] Building riblt_rust_stream adapter (RUSTFLAGS=-C target-cpu=native) ==="
build_rust_adapter riblt_rust_stream ocelot-bench-riblt-rust-stream riblt_rust_stream

echo "=== Built Binary Manifest (SHA-256) ==="

echo "=== [13/13] Building native Ocelot benchmark adapter (multi-ISA CMake build) ==="
cmake -S "$BENCH_DIR/.." -B "$BUILD/ocelot_native" -DCMAKE_BUILD_TYPE=Release -DOCELOT_BUILD_TESTS=OFF -DOCELOT_BUILD_BENCH=ON
cmake --build "$BUILD/ocelot_native" -j8
cp -f "$BUILD/ocelot_native/ocelot-bench-ocelot" "$BIN/ocelot-bench-ocelot"

sha256sum "$BIN"/ocelot-* | sort
