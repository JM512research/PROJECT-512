#!/bin/sh
# Linux, GCC/binutils, CMake, Ninja. No se descargan dependencias.
set -eu
[ "$#" -eq 2 ] || { echo "Uso: sh compilar.sh FUENTES_SQISIGN BUILD_NUEVO" >&2; exit 2; }
k=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
src=$(CDPATH= cd -- "$1" && pwd)
mkdir "$2"
build=$(CDPATH= cd -- "$2" && pwd)
cd "$build"
cmake -S "$src" -B ref -G Ninja -DCMAKE_BUILD_TYPE=Release -DSQISIGN_BUILD_TYPE=ref \
    -DENABLE_SIGN=OFF -DENABLE_TESTS=OFF -DENABLE_STRICT=ON -DBUILD_SHARED_LIBS=OFF \
    -DCMAKE_INTERPROCEDURAL_OPTIMIZATION_RELEASE=OFF -DCMAKE_C_FLAGS="-ffunction-sections -fdata-sections"
cmake --build ref --target sqisign_p500_27_nistapi -j 2
cc -std=c11 -O2 -fPIC -DSQISIGN_BUILD_TYPE_REF -DSQISIGN_VARIANT=p500_27 \
    -I"$src/src/nistapi/p500_27" -I"$src/include" -c "$k/PQ149.c" -o entry.o
# Ningún símbolo de la biblioteca de referencia se exporta al resto del nodo.
# Este árbol se acaba de crear y solo contiene las dependencias del verificador.
ld -r --gc-sections -e pq149_verify -u pq151_exit_verify -o verifier.o entry.o --start-group \
    $(find ref/src -type f -name 'libsqisign*.a' | LC_ALL=C sort) --end-group
objcopy -G pq149_verify -G pq151_exit_verify verifier.o isolated.o
if nm -u isolated.o | grep -q sqisign; then echo "Faltan dependencias SQIsign" >&2; exit 1; fi
ar crsD libpq149.a isolated.o
