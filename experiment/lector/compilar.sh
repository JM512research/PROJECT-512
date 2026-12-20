#!/bin/sh
set -eu
[ "$#" -eq 2 ] || { echo "Uso: sh compilar.sh sqisign.tar.gz directorio-nuevo" >&2; exit 2; }
k=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
[ "$(sha256sum < "$1" | cut -d' ' -f1)" = 5b421a94dfe42a39a80db9c479ce0be8505da82f5bff46f3509c382d351fc296 ] || { echo "Archivo de SQIsign distinto" >&2; exit 1; }
mkdir -- "$2"
d=$(CDPATH= cd -- "$2" && pwd)
mkdir "$d/lib"
tar -xzf "$1" -C "$d/lib" --strip-components=1
cmake -S "$k/verificador" -B "$d/build" -G Ninja -DCMAKE_BUILD_TYPE=Release -DSQI_PATH="$d/lib"
cmake --build "$d/build" --target verificar156 -j 3
