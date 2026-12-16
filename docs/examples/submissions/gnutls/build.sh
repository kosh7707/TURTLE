#!/bin/sh
set -eu
fail() { printf '%s\n' "$*" >&2; exit 2; }
[ "$#" -ge 2 ] || fail "usage: build.sh ABS_WORK ABS_PREFIX [configure feature options...]"
case $1 in /*) work=$1;; *) fail "WORK must be absolute";; esac
case $2 in /*) prefix=$2;; *) fail "PREFIX must be absolute";; esac
shift 2
jobs=${JOBS:-4}
case $jobs in ''|*[!0-9]*) fail "JOBS must be a positive integer";; esac
[ "$jobs" -gt 0 ] || fail "JOBS must be a positive integer"
for option do
    case $option in
        --disable-shared|--disable-shared=*|--enable-shared=*)
            fail "build.sh requires shared libraries: $option";;
        --enable-*|--disable-*|--with-*|--without-*|CC=*|CFLAGS=*|CPPFLAGS=*|CXX=*|CXXFLAGS=*|LDFLAGS=*|LIBS=*) ;;
        *) fail "pass configure feature options, not work or install overrides: $option";;
    esac
done
src=$(CDPATH='' cd -- ./gnutls && pwd -P)
extra_args=
if [ -d ./leancrypto ]; then
    lc_src=$(CDPATH='' cd -- ./leancrypto && pwd -P)
    meson setup "$work/lc-build" "$lc_src" \
        --prefix="$prefix" --libdir=lib --buildtype=release \
        -Ddefault_library=shared -Dtests=disabled
    ninja -C "$work/lc-build" -j"$jobs"
    DESTDIR= ninja -C "$work/lc-build" install
    PKG_CONFIG_PATH="$prefix/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
    LDFLAGS="-Wl,-rpath,$prefix/lib${LDFLAGS:+ $LDFLAGS}"
    export PKG_CONFIG_PATH LDFLAGS
    extra_args=--with-leancrypto
fi
mkdir -p -- "$work/gnutls-build"
cd "$work/gnutls-build"
"$src/configure" \
    --enable-shared --disable-static --disable-doc --disable-tools --disable-tests \
    --disable-full-test-suite --disable-cxx --disable-nls --with-included-unistring \
    $extra_args "$@" \
    --prefix="$prefix" --libdir="$prefix/lib"
make -j"$jobs"
make DESTDIR= install
