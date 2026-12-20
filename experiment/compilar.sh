#!/bin/sh
set -eu
k=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
sh "$k/preparar.sh" "$@"
cmake -S "$3/core" -B "$3/build" -G Ninja -DPQ154_RUST=OFF -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_CXX_FLAGS_RELEASE="-O0 -g0" -DCMAKE_C_FLAGS_RELEASE="-O1 -g0" \
  -DENABLE_IPC=OFF -DENABLE_WALLET=OFF -DBUILD_TESTS=OFF -DBUILD_CLI=OFF \
  -DBUILD_BITCOIN_BIN=OFF -DWITH_EMBEDDED_ASMAP=OFF -DWITH_CCACHE=OFF \
  -DENABLE_EXTERNAL_SIGNER=OFF -DBUILD_DAEMON=ON -DBUILD_GUI=OFF
cmake --build "$3/build" --target bitcoind -j "${JOBS:-3}"
cp "$3/build/bin/bitcoind" "$3/nodeA"
cargo build --manifest-path "$k/rust/Cargo.toml" --target-dir "$3/rust/target" --release --locked
cmake -S "$3/core" -B "$3/build" -DPQ154_RUST=ON
cmake --build "$3/build" --target bitcoind -j "${JOBS:-3}"
cp "$3/build/bin/bitcoind" "$3/nodeB"
sha256sum "$3/nodeA" "$3/nodeB"
