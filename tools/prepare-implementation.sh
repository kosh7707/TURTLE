#!/bin/sh
# Check the submission slot or select a complete example without editing native sources.
set -eu
umask 077
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
slot=$root/implementations
reject() { printf '%s\n' "$*" >&2; exit 2; }
usage() {
    printf '%s\n' 'Usage: tools/prepare-implementation.sh NAME | --check' \
        '  NAME     Install a complete example (such as openssl) into an untouched slot.' \
        '  --check  Check that both submission inputs were prepared; make no changes.' \
        'See docs/examples/submissions/README.md.'
}

# Exact bytes of the two shipped inputs. Keep in sync with those inputs when
# editing the templates; this works for both Git checkouts and source archives.
is_starter() {
    case $1 in
        build.sh) expected=61fc6b17fec7361d885572deef4fa63387f760701cf324f7878dcba1e0ed5846;;
        implementation.cpp) expected=c280a0fbdad54328a1e38af88655a185076175c667b36aaab73975cef888037c;;
    esac
    digest=$(sha256sum < "$2") || reject "Cannot fingerprint implementations/$1."
    digest=${digest%% *}
    case $digest in *[!0-9a-f]*) reject "Cannot fingerprint implementations/$1.";; esac
    [ "${#digest}" = 64 ] || reject "Cannot fingerprint implementations/$1."
    [ "$digest" = "$expected" ]
}

check_inputs() {
    ready=yes
    for file in build.sh implementation.cpp; do
        if [ ! -f "$slot/$file" ]; then
            printf 'Missing submission input: implementations/%s\n' "$file" >&2
        elif [ "$file" = build.sh ] && [ ! -x "$slot/$file" ]; then
            printf '%s\n' 'Recipe is not executable: chmod +x implementations/build.sh' >&2
        elif is_starter "$file" "$slot/$file"; then
            printf 'Starter: implementations/%s still contains the shipped template.\n' "$file" >&2
        else
            continue
        fi
        ready=no
    done
    [ "$ready" = yes ] || reject \
        'Edit the indicated files for your TLS library, then run ./bench.sh --build-only.
Or select an example: tools/prepare-implementation.sh openssl (native source must be supplied separately).
See implementations/README.md. No build or benchmark was started.'
}

[ "$#" = 1 ] || { usage >&2; exit 2; }
case $1 in
    --help) usage; exit 0;;
    --check) check_inputs; exit 0;;
    # Release and test gate: confirm this is the pristine shipped slot.
    --is-starter)
        [ -d "$slot" ] && [ ! -L "$slot" ] || exit 1
        for file in build.sh implementation.cpp; do
            [ -f "$slot/$file" ] && [ ! -L "$slot/$file" ] &&
                is_starter "$file" "$slot/$file" || exit 1
        done
        exit 0;;
    ''|-*|*[!a-zA-Z0-9_-]*) reject 'Invalid example name. See docs/examples/submissions/README.md.';;
esac
name=$1
example=$root/docs/examples/submissions/$name
[ -d "$example" ] && [ ! -L "$example" ] ||
    reject "Unknown example '$name'. See docs/examples/submissions/README.md."
for file in build.sh implementation.cpp; do
    [ -f "$example/$file" ] && [ ! -L "$example/$file" ] ||
        reject "'$name' does not include $file. See docs/examples/submissions/README.md or write your own bridge."
done
[ -d "$slot" ] && [ ! -L "$slot" ] ||
    reject 'implementations/ must be a real directory, not a symlink.'
cd -- "$slot"
# Serialize invocations of this helper without writing a lockfile into the slot.
exec 9< .
flock -n 9 || reject 'Another example selection is in progress.'
[ ! -L "$slot" ] && [ . -ef "$slot" ] ||
    reject 'implementations/ changed during selection; no files installed.'

occupied() { [ -e "$1" ] || [ -L "$1" ]; }
check_slot() {
    for file in build.sh implementation.cpp; do
        if [ -L "$file" ] || { [ -e "$file" ] &&
            { [ ! -f "$file" ] || ! is_starter "$file" "$file"; }; }; then
            reject "Keeping implementations/$file: it is not the untouched starter.
To switch examples, move any existing implementations/build.sh and implementations/implementation.cpp
to a backup directory outside this checkout, then rerun tools/prepare-implementation.sh $name
from the checkout root. Native source directories need not move."
        fi
    done
}
check_slot

stage=$(mktemp -d -- "$root/.submission-example.XXXXXXXX")
finish() {
    rc=$?
    trap - EXIT HUP INT TERM
    recovery=no
    if [ "$rc" != 0 ] && [ -d "$stage/published" ]; then
        for file in build.sh implementation.cpp; do
            # Never remove a file placed or edited by someone else after our rename.
            if [ ! -e "$stage/new/$file" ] && [ -f "$stage/published/$file" ] &&
                [ ! -L "$file" ] && [ "$file" -ef "$stage/published/$file" ] &&
                cmp -s -- "$example/$file" "$file"; then
                rm -- "$file" || recovery=yes
            fi
            if occupied "$stage/old/$file"; then
                if ! mv -nT -- "$stage/old/$file" "$file" ||
                    occupied "$stage/old/$file"; then
                    recovery=yes
                fi
            fi
        done
    fi
    if [ "$recovery" = yes ]; then
        printf 'Could not complete rollback. Preserved staging and any originals at %s.\n' "$stage" >&2
        exit "$rc"
    fi
    rm -rf -- "$stage"
    exit "$rc"
}
trap finish EXIT
trap 'exit 1' HUP INT TERM
[ "$(stat -c %d -- .)" = "$(stat -c %d -- "$stage")" ] ||
    reject 'implementations/ and its checkout must be on the same filesystem.'
mkdir -- "$stage/new" "$stage/old" "$stage/published"
install -m755 -- "$example/build.sh" "$stage/new/build.sh"
install -m644 -- "$example/implementation.cpp" "$stage/new/implementation.cpp"
check_slot
for file in build.sh implementation.cpp; do
    ln -- "$stage/new/$file" "$stage/published/$file"
done
for file in build.sh implementation.cpp; do
    # Move before checking again, so a concurrent replacement is preserved
    # in the original backup, never overwritten by the new file.
    if occupied "$file"; then
        mv -nT -- "$file" "$stage/old/$file"
        old=$stage/old/$file
        [ ! -L "$old" ] && [ -f "$old" ] &&
            is_starter "$file" "$old" ||
            reject "implementations/$file changed during selection; not replacing it."
    fi
    mv -nT -- "$stage/new/$file" "$file"
    [ ! -e "$stage/new/$file" ] ||
        reject "implementations/$file appeared during selection; not replacing it."
done
printf 'Selected %s: installed build.sh and implementation.cpp. Native sources are unchanged.\n' "$name"
printf '%s\n' 'Prepare the native sources as documented, then run ./bench.sh --build-only from the checkout root.'
