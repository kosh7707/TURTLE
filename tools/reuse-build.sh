#!/bin/sh
# Seal exactly the files needed to run one selected build. No CMake cache
# or source checkout is needed to check it. The snapshot is not relocatable.
set -eu
export LC_ALL=C
umask 077
credential_dir() (
    [ -n "$2" ] && CDPATH= cd -P -- "$2/." 2>/dev/null ||
        { printf 'Not a credentials directory: %s\n' "$2" >&2; exit 2; }
    # Check before printing: command substitution strips trailing newlines.
    case $PWD in *[[:cntrl:]]*) echo 'Control character in credentials directory.' >&2; exit 2;; esac
    case $1 in
        server) set -- ca.crt server.crt server.key;;
        both|mtls) set -- ca.crt server.crt server.key client.crt client.key;;
        *) exit 2;;
    esac
    for file do
        [ -f "$file" ] && [ -r "$file" ] ||
            { printf 'Missing or unreadable credential: %s/%s\n' "$PWD" "$file" >&2; exit 2; }
    done
    printf '%s\n' "$PWD"
)
if [ "${1-}" = credential-dir ]; then
    [ "$#" = 3 ] || exit 2
    credential_dir "$2" "$3"
    exit
fi
[ "$#" -ge 2 ] || exit 2
mode=$1
build=$(realpath -e -- "$2") || exit 2
shift 2
generate=
case $mode in
    seal|verify) [ "$#" = 0 ] || exit 2;;
    run|run-generate)
        [ "$#" -ge 10 ] && [ "$#" -le 12 ] || exit 2
        [ -n "$8" ] || { echo 'Benchmark runs require a credentials directory.' >&2; exit 2; }
        if [ "$mode" = run-generate ]; then generate=yes; mode=run; fi;;
    *) exit 2;;
esac
bad() { echo "Incomplete, changed, or relocated submission build: $build (use a freshly linked build job)" >&2; exit 2; }
case "$build" in *'
'*) bad;; esac
receipt=$build/reuse.sha256
version=turtle-submission-reuse-v8
bins='bin/client bin/server runtime/turtle-submission-job'
old_issuer=runtime/turtle-issue-test-leaves.sh
if [ "$mode" != seal ]; then
    [ -f "$receipt" ] && [ ! -L "$receipt" ] &&
        IFS= read -r recorded_version < "$receipt" || bad
    case $recorded_version in
        "$version") ;;
        turtle-submission-reuse-v6|turtle-submission-reuse-v7)
            echo "Build receipt predates the task schema: $build (run --build-only in a fresh job)" >&2
            exit 2;;
        turtle-submission-reuse-v2|turtle-submission-reuse-v3)
            echo "Build receipt predates TLS profile sealing: $build (run --build-only in a fresh job)" >&2
            exit 2;;
        turtle-submission-reuse-v4)
            echo "Build receipt predates the verified latency quota: $build (run --build-only in a fresh job)" >&2
            exit 2;;
        turtle-submission-reuse-v5)
            echo "Build receipt predates application read witnesses: $build (run --build-only in a fresh job)" >&2
            exit 2;;
        *) bad;;
    esac
fi
[ ! -e "$build/$old_issuer" ] && [ ! -L "$build/$old_issuer" ] || bad
for dir in runtime bin prefix; do
    [ -d "$build/$dir" ] && [ ! -L "$build/$dir" ] || bad
done
state= writer= reader= pending= signing= stopped=0 waiting=no
owned_child() {
    while read -r field value rest; do
        if [ "$field" = PPid: ]; then
            [ "$value" = "$$" ]; return
        fi
    done < "/proc/$1/status" 2>/dev/null
    return 1
}
cleanup() {
    trap '' INT TERM
    for pid in "$writer" "$reader"; do
        [ -n "$pid" ] || continue
        if owned_child "$pid"; then
            # The workers start their own sessions. The direct-PID fallback
            # covers cancellation before setsid(2) has run in a worker.
            kill -KILL "-$pid" 2>/dev/null || kill -KILL "$pid" 2>/dev/null || :
        fi
    done
    for pid in "$writer" "$reader"; do
        [ -z "$pid" ] || { wait "$pid" 2>/dev/null || :; }
    done
    [ -z "$pending" ] || rm -f -- "$pending"
    [ -z "$signing" ] || rm -rf -- "$signing"
    [ -z "$state" ] || rm -rf -- "$state"
}
on_stop() {
    stopped=$1
    # Outside wait, defer exit until an asynchronous worker's $! has been
    # recorded. A signal received before wait cannot be lost.
    if [ "$waiting" = yes ]; then exit "$stopped"; fi
}
check_stop() { [ "$stopped" = 0 ] || exit "$stopped"; }
wait_worker() {
    waiting=yes
    check_stop
    code=0
    wait "$1" || code=$?
    waiting=no
    if [ "$1" = "$writer" ]; then writer=; else reader=; fi
    check_stop
    return "$code"
}
trap cleanup EXIT
trap 'on_stop 130' INT
trap 'on_stop 143' TERM
state=$(mktemp -d -- /tmp/turtle-submission-receipt.XXXXXXXX)
check_stop
mkfifo -- "$state/prefix"
setsid sh -c 'exec tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner \
    --exclude-vcs -cf - -C "$1" . > "$2"' tar "$build/prefix" "$state/prefix" &
writer=$!
check_stop
setsid sh -c 'exec sha256sum < "$1" > "$2"' sha256sum \
    "$state/prefix" "$state/prefix.sha256" &
reader=$!
result=0
# A stopped hash reader can leave tar waiting to open the FIFO. On reader
# error the EXIT cleanup stops the writer rather than waiting on that open.
wait_worker "$reader" || bad
wait_worker "$writer" || result=$?
[ "$result" = 0 ] || bad

files='module.txt client.map server.map implementation.d link-evidence.txt
       native.log native.exit native.ok native-arguments native-environment.sha256
       submission.sha256 prefix.sha256 expected-libs.txt expected-libs.sha256 tls-profile'
for required in $bins; do [ -x "$build/$required" ] || bad; done
for required in $bins $files; do
    [ -f "$build/$required" ] && [ ! -L "$build/$required" ] || bad
done
[ "$(cat "$build/native.exit")" = 0 ] || bad
profile_contents() {
    [ "$(wc -c < "$build/tls-profile")" -le 18 ] || return 1
    lines=0
    while IFS= read -r id; do
        lines=$((lines+1))
        case $id in ''|*[!0-9]*|0[0-9]*) return 1;; esac
        [ "${#id}" -le 5 ] && [ "$id" -le 65535 ] || return 1
        [ "$lines" = 3 ] || [ "$id" != 0 ] || return 1
        printf '%s\n' "$id"
    done < "$build/tls-profile"
    [ "$lines" = 3 ]
}
if [ "$mode" = seal ]; then
    profile=$(profile_contents) && printf '%s\n' "$profile" | cmp -s - "$build/tls-profile" || bad
fi
setsid sh -c 'cd -- "$1"; shift; exec sha256sum -- "$@"' sha256sum \
    "$build" $bins $files > "$state/files.sha256" &
reader=$!
wait_worker "$reader" || bad
{
    printf '%s\n' "$version" "$build"
    printf '%s\n' 'timeout-policy=attempt-deadline-v1'
    printf '%s\n' 'sample-policy=verified-latency-quota-v4'
    cat -- "$state/prefix.sha256" "$state/files.sha256"
} > "$state/build-receipt.sha256"
check_stop
case $mode in
    seal)
        # Trusted caller holds the producer lock. Publish only a complete seal.
        [ ! -e "$build/reuse.sha256" ] && [ ! -L "$build/reuse.sha256" ] || bad
        [ ! -e "$build/reuse.sha256.pending" ] && [ ! -L "$build/reuse.sha256.pending" ] || bad
        pending=$build/reuse.sha256.pending
        cp -- "$state/build-receipt.sha256" "$pending"
        check_stop
        mv -T -- "$pending" "$build/reuse.sha256"
        pending=
        ;;
    verify|run)
        [ -f "$receipt" ] && [ ! -L "$receipt" ] && cmp -s -- "$state/build-receipt.sha256" "$receipt" || bad
        ;;
esac
check_stop
if [ "$mode" = run ]; then
    tool_path=/usr/sbin:/usr/bin:/sbin:/bin
    for utility in unshare ip tc ping; do
        PATH=$tool_path command -v "$utility" >/dev/null 2>&1 ||
            { printf 'Benchmark requires %s to configure and check the veth link.\n' "$utility" >&2; exit 2; }
    done
    unshare=$(PATH=$tool_path command -v unshare)
    area=$1; destination=$2; shift 2
    if [ -n "$generate" ]; then
        sig_id=$(sed -n '2p' "$build/tls-profile")
        case $sig_id in
            1027) cred_alg=p256;;
            2309) cred_alg=mldsa65;;
            *) echo 'Test credentials require a build with ECDSA P-256 (1027) or ML-DSA-65 (2309).' >&2; exit 2;;
        esac
        helpers=$(CDPATH= cd -P -- "$(dirname -- "$0")" && pwd -P)
        target=$("$helpers/prepare-credentials.sh" --check-out "$6" "$helpers/.." "${build%/*}" "$destination")
        [ "$target" = "$6" ] || { echo 'Expected an absolute canonical credentials destination.' >&2; exit 2; }
        # A stop directed only at the launcher must also reap the signer.
        # Keep even its unpublished keys inside a directory owned by cleanup.
        parent=${target%/*}
        mkdir -p -- "${parent:-/}"
        signing=$(mktemp -d -- "$parent/.turtle-signing.XXXXXXXX")
        check_stop
        setsid "$helpers/prepare-credentials.sh" --out "$signing/set" --generate --algorithm "$cred_alg" >/dev/null &
        reader=$!
        wait_worker "$reader"
        mv -T -n -- "$signing/set" "$target"
        [ ! -e "$signing/set" ] || { echo "Credentials destination already exists: $target" >&2; exit 2; }
        rmdir -- "$signing"
        signing=
        check_stop
        printf 'Generated test credentials: %s (reuse with --credentials)\n' "$target"
    fi
    actual=$(credential_dir "$3" "$6") || exit 2
    [ "$actual" = "$6" ] || { echo 'Expected an absolute canonical credentials directory.' >&2; exit 2; }
    # Public input provenance, not proof of negotiated peer identity.
    if ! (
        CDPATH= cd -P -- "$actual/." || exit 2
        case $3 in
            server)    set -- ca.crt server.crt;;
            both|mtls) set -- ca.crt server.crt client.crt;;
            *) exit 2;;
        esac
        sha256sum -- "$@"
    ) > "$state/credentials-public.sha256"; then
        echo 'Could not record external public credentials' >&2
        exit 2
    fi
    check_stop
    case $area in
        existing) ;;
        new)
            parent=$(dirname -- "$destination")
            mkdir -p -- "$parent"
            # Serialize the final nonexistence check and creation, not the run.
            (
                flock -x 8 || exit 2
                [ ! -e "$destination" ] && [ ! -L "$destination" ] ||
                    { echo "Run output already exists: $destination" >&2; exit 2; }
                mkdir -- "$destination"
            ) 8<"$parent";;
        default)
            mkdir -p -- "$destination"
            destination=$(mktemp -d -- "$destination/submission-XXXXXXXX");;
        *) exit 2;;
    esac
    for file in credentials-public.sha256 build-receipt.sha256; do
        pending=$(mktemp -- "$destination/.$file.XXXXXXXX")
        cp -- "$state/$file" "$pending"
        check_stop
        mv -T -- "$pending" "$destination/$file"
        pending=
    done
    digest=$(sha256sum < "$state/build-receipt.sha256")
    rm -rf -- "$state"
    state=
    # No worker or scratch remains; from here a stop must exit immediately
    # rather than setting a flag that exec could otherwise forget.
    waiting=yes
    check_stop
    if [ "$area" != existing ]; then
        printf 'Build: %s\nResults: %s\n' "$(dirname -- "$build")" "$destination"
    fi
    TURTLE_BUILD_ID=${digest%% *}
    export TURTLE_BUILD_ID
    set -- "$build/runtime/turtle-submission-job" "$build" "$destination" "$@"
    if [ "$(id -u)" != 0 ]; then
        set -- --user --map-root-user --net -- "$@"
    else
        set -- --net -- "$@"
    fi
    exec env --default-signal=INT,TERM "$unshare" "$@"
fi
