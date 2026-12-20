#!/bin/sh
# Trabajo exclusivo en un directorio nuevo. No toca una instalación existente.
set -eu
[ "$#" -eq 3 ] || { echo "Uso: sh preparar.sh bitcoin-31.3.tar.gz sqisign.tar.gz directorio-nuevo" >&2; exit 2; }
k=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
[ "$(sha256sum < "$1" | cut -d' ' -f1)" = f8fcd5f3dac6bde0b6de7ea3f4b3b72aa2c302d858e20830757df2201d9b3550 ] || { echo "Archivo de Core distinto" >&2; exit 1; }
[ "$(sha256sum < "$2" | cut -d' ' -f1)" = 5b421a94dfe42a39a80db9c479ce0be8505da82f5bff46f3509c382d351fc296 ] || { echo "Archivo de SQIsign distinto" >&2; exit 1; }
mkdir -- "$3"
mkdir -- "$3/core" "$3/upstream"
tar -xzf "$1" -C "$3/core" --strip-components=1
tar -xzf "$2" -C "$3/upstream" --strip-components=1
patch -d "$3/core" --batch --forward --fuzz=0 -p1 < "$k/core-31.3.patch"
sh "$k/sqi/compilar.sh" "$3/upstream" "$3/sqi"
