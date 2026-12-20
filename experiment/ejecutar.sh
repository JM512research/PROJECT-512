#!/bin/sh
set -eu
[ "$#" -eq 3 ] || { echo "Usage: sh ejecutar.sh nodeA nodeB new-record.json" >&2; exit 2; }
k=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec unshare --user --map-root-user --net python3 -I -B "$k/ensayo.py" "$1" "$2" "$3"
