#!/bin/sh
# Decompose verified callback-enabled TURTLE samples into F1, F2, F3, and App
# stage intervals (stages.csv) and per-case medians / delayed-connection
# incidences (stage_summary.csv) using the native C++20 turtle-decompose tool.
set -eu
export LC_ALL=C
umask 077

if [ "$#" != 1 ] || [ "${1-}" = -h ] || [ "${1-}" = --help ]; then
    printf 'Usage: %s RUN_DIRECTORY\n' "$0" >&2
    [ "${1-}" = -h ] || [ "${1-}" = --help ] && exit 0
    exit 2
fi

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
run_dir=$(realpath -e -- "$1") || { printf 'Run directory does not exist: %s\n' "$1" >&2; exit 2; }
[ -f "$run_dir/results.csv" ] || { printf 'Missing results.csv in %s\n' "$run_dir" >&2; exit 2; }

xdg_base() {
    case $1 in /*) printf '%s\n' "$1"; return;; esac
    case ${HOME-} in
        /*) printf '%s/%s\n' "$HOME" "$2";;
        *) echo 'Set an absolute HOME or XDG_CACHE_HOME, or TURTLE_BUILD_DIR.' >&2; return 2;;
    esac
}
if [ -n "${TURTLE_BUILD_DIR-}" ]; then
    fw=$(realpath -m -- "$TURTLE_BUILD_DIR")
else
    cache=$(xdg_base "${XDG_CACHE_HOME-}" .cache)
    key=$(printf '%s' "$root" | sha256sum)
    fw=$(realpath -m -- "$cache/turtle/${key%% *}/submission")
fi

case "$fw/" in
    "$root/"*) echo "Build cache must be outside the checkout: $fw" >&2; exit 2;;
esac

if [ ! -x "$fw/turtle-decompose" ]; then
    cmake -S "$root" -B "$fw" -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF >/dev/null
fi
cmake --build "$fw" --parallel "${CMAKE_BUILD_PARALLEL_LEVEL:-2}" --target turtle-decompose >/dev/null
exec "$fw/turtle-decompose" "$run_dir"
