#!/bin/sh
set -eu
export LC_ALL=C
umask 077
root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
xdg_base() {
    case $1 in /*) printf '%s\n' "$1"; return;; esac
    case ${HOME-} in
        /*) printf '%s/%s\n' "$HOME" "$2";;
        *) echo 'Set an absolute HOME or XDG directory, or select explicit build/output paths.' >&2; return 2;;
    esac
}
external_path() {
    path=$(realpath -m -- "$1") || return
    case "$path/" in
        "$root/"*) echo "Default storage must be outside the checkout: $path" >&2; return 2;;
    esac
    printf '%s\n' "$path"
}
default_build_dir() {
    cache=$(xdg_base "${XDG_CACHE_HOME-}" .cache) || return
    key=$(printf '%s' "$root" | sha256sum) || return
    external_path "$cache/turtle/${key%% *}/submission"
}
default_output_dir() {
    data=$(xdg_base "${XDG_DATA_HOME-}" .local/share) || return
    external_path "$data/turtle/runs"
}
usage() {
    printf '%s\n' "Usage: $0 CREDENTIALS [--task S0|S1|S2|S3|S4|all] [--role client|server|both] [--auth server|mtls|both]" \
        '       [--rtt-ms N] [--loss-pct N] [--warmups N] [--repetitions N] [--tcp-nodelay on|off] [--transport-hooks on|off]' \
        '       [--initcwnd N] [--pcap-snaplen N] [--timeout-ms N] [--max-consecutive-timeouts N]' \
        '       [--out NEW_DIRECTORY] [build options] [-- NATIVE_ARGS...]' \
        "       $0 --build-only [--out NEW_DIRECTORY | --resume PREVIOUS_OUTPUT] [build options] [-- NATIVE_ARGS...]" \
        "       $0 --run-from BUILD_JOB CREDENTIALS [--out NEW_RUN] [run options]" \
        '       CREDENTIALS: --credentials DIR or --generate-credentials NEW_DIR (disposable P-256 test set).' \
        '       Build options: [--group NAME|ID] [--signature NAME|ID] [--cipher-suite NAME|ID] [--use MODULE]' \
        '       --build-only links both role binaries without running any connections.' \
        '       --resume reuses the staged TLS settings; pass the same native arguments.' \
        '       --run-from runs a linked build with its sealed TLS settings; no build options.' \
        '       --credentials DIR supplies ca.crt, server.crt and server.key; mtls/both also need client.crt and client.key.' \
        '       TLS defaults: X25519MLKEM768 and ecdsa_secp256r1_sha256; cipher suite not pinned.' \
        '       --rtt-ms adds half of N ms per direction; --loss-pct drops packets with probability N% in each direction.' \
        '       --repetitions targets N verified latency samples; timeouts are recorded, not counted toward N.' \
        '       --timeout-ms is the per-attempt limit including TCP setup, TLS and app I/O (default 65000 ms).' \
        '       --max-consecutive-timeouts stops an incomplete case after N timeouts without a new sample (default 3).' \
        '       Defaults: S3, client, server authentication, 5 warm-ups, 2 samples, zero added RTT and loss, TCP_NODELAY on.' \
        '       Edit implementations/build.sh and implementation.cpp or run ./tools/prepare-implementation.sh openssl.' \
        '       Build cache: XDG_CACHE_HOME/turtle; runs: XDG_DATA_HOME/turtle/runs (or ~/.cache and ~/.local/share).' \
        '       Override with TURTLE_BUILD_DIR or TURTLE_OUTPUT_DIR.'
}
case ${1-} in -h|--help) usage; exit 0;; esac
role=client task=S3 auth=server warmups=5 repetitions=2 rtt=0 loss=0
out= credentials= credential_option= resume= build_only= run_options= nodelay=on hooks=on initcwnd=10 pcap_snaplen=
run_from= use_option= timeout_ms= max_timeouts= group= signature= suite=
unset TURTLE_GROUP_ID TURTLE_SIGNATURE_ID TURTLE_CIPHER_SUITE_ID
bounded_count() {
    case $2 in ''|*[!0-9]*) ;; *)
        n=${2#"${2%%[!0]*}"}
        if [ -n "$n" ] && [ "${#n}" -le "${#3}" ] && [ "$n" -le "$3" ]; then
            printf '%s\n' "$n"; return
        fi;;
    esac
    printf '%s expects an integer from 1 to %s\n' "$1" "$3" >&2
    return 2
}
tls_id() {
    case "$1:$2" in
        --group:X25519MLKEM768) id=4588;;
        --group:SecP256r1MLKEM768) id=4587;;
        --group:SecP384r1MLKEM1024) id=4589;;
        --group:MLKEM512) id=512;;
        --group:MLKEM768) id=513;;
        --group:MLKEM1024) id=514;;
        --group:X25519|--group:x25519) id=29;;
        --group:X448|--group:x448) id=30;;
        --group:secp256r1|--group:P-256) id=23;;
        --group:secp384r1|--group:P-384) id=24;;
        --group:secp521r1|--group:P-521) id=25;;
        --signature:ecdsa_secp256r1_sha256) id=1027;;
        --signature:ecdsa_secp384r1_sha384) id=1283;;
        --signature:ecdsa_secp521r1_sha512) id=1539;;
        --signature:rsa_pss_rsae_sha256) id=2052;;
        --signature:ed25519) id=2055;;
        --signature:ed448) id=2056;;
        --signature:mldsa44) id=2308;;
        --signature:mldsa65) id=2309;;
        --signature:mldsa87) id=2310;;
        --cipher-suite:TLS_AES_128_GCM_SHA256) id=4865;;
        --cipher-suite:TLS_AES_256_GCM_SHA384) id=4866;;
        --cipher-suite:TLS_CHACHA20_POLY1305_SHA256) id=4867;;
        *)
            case $2 in
                0[xX]*)
                    hex=${2#??}
                    case $hex in
                        ''|*[!0-9a-fA-F]*|?????*) id=;;
                        *) id=$(printf '%d' "$2");;
                    esac;;
                ''|*[!0-9]*) id=;;
                *) id=${2#"${2%%[!0]*}"};;
            esac;;
    esac
    if [ -n "$id" ] && [ "${#id}" -le 5 ] && [ "$id" -gt 0 ] && [ "$id" -le 65535 ]; then
        printf '%s\n' "$id"
    else
        printf '%s expects a single TLS name or a code point from 1 to 65535 (decimal or 0x hex)\n' "$1" >&2
        return 2
    fi
}
while [ "$#" != 0 ]; do
    case $1 in
      --) shift; break;;
      --build-only) build_only=yes; shift; continue;;
      --role|--task|--auth|--warmups|--repetitions|--credentials|--generate-credentials|--tcp-nodelay|--transport-hooks|--initcwnd|--pcap-snaplen|--rtt-ms|--loss-pct|--timeout-ms|--max-consecutive-timeouts) run_options=yes;;
    esac
    [ "$#" -ge 2 ] || { usage >&2; exit 2; }
    case $1 in
      --role) role=$2;; --task) task=$2;; --auth) auth=$2;;
      --warmups) warmups=$2;; --repetitions) repetitions=$2;; --out) out=$2;;
      --tcp-nodelay) nodelay=$2;;
      --transport-hooks) hooks=$2;;
      --initcwnd) initcwnd=$(bounded_count "$1" "$2" 1000);;
      --pcap-snaplen)
        case $2 in 0) pcap_snaplen=0;; *) pcap_snaplen=$(bounded_count "$1" "$2" 65535);; esac;;
      --rtt-ms) rtt=$2;; --loss-pct) loss=$2;;
      --timeout-ms) timeout_ms=$(bounded_count "$1" "$2" 2147483647);;
      --max-consecutive-timeouts) max_timeouts=$(bounded_count "$1" "$2" 100000);;
      --resume) resume=$2;;
      --run-from) [ -n "$2" ] || { usage >&2; exit 2; }; run_from=$2;;
      --group) group=$(tls_id "$1" "$2");;
      --signature) signature=$(tls_id "$1" "$2");;
      --cipher-suite) suite=$(tls_id "$1" "$2");;
      --use) use_option=yes; TURTLE_USE_MODULE=$2; export TURTLE_USE_MODULE;;
      --credentials|--generate-credentials)
        [ -z "$credentials" ] && [ -n "$2" ] ||
            { echo 'Specify exactly one of --credentials DIR or --generate-credentials NEW_DIR.' >&2; exit 2; }
        credentials=$2; credential_option=$1;;
      *) printf 'Unknown benchmark argument: %s\n' "$1" >&2; usage >&2; exit 2;;
    esac
    shift 2
done
[ -z "$build_only" ] || [ -z "$run_options" ] || { echo '--build-only does not accept run options' >&2; exit 2; }
case $role in client|server|both) ;; *) usage >&2; exit 2;; esac
case $task in S[0-4]|all) ;; *) usage >&2; exit 2;; esac
case $auth in server|mtls|both) ;; *) usage >&2; exit 2;; esac
case $nodelay in on|off) ;; *) usage >&2; exit 2;; esac
case $hooks in on|off) ;; *) usage >&2; exit 2;; esac
for count in "$warmups" "$repetitions"; do
    case $count in ''|*[!0-9]*) usage >&2; exit 2;; esac
    [ "${#count}" -le 6 ] && [ "$count" -ge 1 ] && [ "$count" -le 100000 ] || { usage >&2; exit 2; }
done
decimal_limit() {
    value=$1 limit=$2
    whole=${value%%.*}
    case $whole in ''|*[!0-9]*) return 1;; esac
    [ "${#whole}" -le 5 ] && [ "$whole" -le "$limit" ] || return 1
    [ "$whole" != "$value" ] || return 0
    fraction=${value#*.}
    case $fraction in ''|*[!0-9]*) return 1;; esac
    [ "${#fraction}" -le 6 ] || return 1
    [ "$whole" -lt "$limit" ] || [ "$fraction" -eq 0 ]
}
decimal_limit "$rtt" 10000 || { echo '--rtt-ms expects 0 to 10000 ms, with up to six decimal places' >&2; exit 2; }
decimal_limit "$loss" 100 || { echo '--loss-pct expects 0 to 100 percent, with up to six decimal places' >&2; exit 2; }

dispatch=run
if [ -z "$build_only" ]; then
    case $credential_option in
        --credentials) credentials=$(sh "$root/tools/reuse-build.sh" credential-dir "$auth" "$credentials");;
        --generate-credentials)
            case ${signature:-1027} in
                1027|2309) dispatch=run-generate;;
                *) echo 'Test credentials require ECDSA P-256 (1027) or ML-DSA-65 (2309).' >&2; exit 2;;
            esac;;
        *) echo 'Benchmark runs require --credentials DIR or --generate-credentials NEW_DIR.' >&2; exit 2;;
    esac
fi
check_generation_path() {
    [ "$dispatch" = run-generate ] || return 0
    credentials=$("$root/tools/prepare-credentials.sh" --check-out "$credentials" "$root" "$slot" "$@")
}

run_locked() {
    build=$1
    area=$2
    destination=$3
    unset LD_PRELOAD LD_AUDIT LD_LIBRARY_PATH LD_DEBUG LD_DEBUG_OUTPUT
    export TURTLE_TCP_NODELAY=$nodelay
    export TURTLE_TRANSPORT_HOOKS=$hooks
    export TURTLE_INITCWND=$initcwnd
    if [ -n "$pcap_snaplen" ]; then export TURTLE_PCAP_SNAPLEN=$pcap_snaplen; else unset TURTLE_PCAP_SNAPLEN; fi
    # Verify with trusted checkout code before handing this PID (and lock)
    # to a sealed binary. The checker owns hashing until it can exec.
    set -- "$role" "$task" "$auth" "$warmups" "$repetitions" "$credentials" "$rtt" "$loss"
    if [ -n "$timeout_ms$max_timeouts" ]; then set -- "$@" "${timeout_ms:-65000}"; fi
    if [ -n "$max_timeouts" ]; then set -- "$@" "$max_timeouts"; fi
    exec env --default-signal=INT,TERM sh "$root/tools/reuse-build.sh" \
        "$dispatch" "$build" "$area" "$destination" "$@"
}
lock_build() {
    [ -d "$1" ] && [ ! -L "$1" ] && [ -f "$1/lock" ] && [ ! -L "$1/lock" ] &&
        [ -f "$1/reuse.sha256" ] && [ ! -L "$1/reuse.sha256" ] || {
        echo "Not a reusable linked submission: $1 (run --build-only in a fresh job)" >&2
        exit 2
    }
    exec 9<"$1/lock"
    flock -sn 9 || { echo "Submission build is being updated: $1" >&2; exit 2; }
}
if [ -n "$run_from" ]; then
    [ -z "$group$signature$suite" ] ||
        { echo '--run-from does not accept --group, --signature, or --cipher-suite; select these when building' >&2; exit 2; }
    [ -z "$resume$build_only$use_option${TURTLE_USE_MODULE-}" ] && [ "$#" = 0 ] ||
        { echo '--run-from does not accept --build-only, --resume, --use or native build arguments' >&2; exit 2; }
    old=$(realpath -e -- "$run_from") ||
        { echo "Build job does not exist: $run_from" >&2; exit 2; }
    # Keep temporary files created by tools outside the reused build.
    case "$(realpath -m -- "${TMPDIR:-/tmp}")/" in
        "$old/"*) echo 'Runtime scratch must be outside the original build job' >&2; exit 2;;
    esac
    lock_build "$old/build"
    slot=$(realpath -m -- "$root/implementations")
    if [ -n "$out" ]; then
        new=$(realpath -m -- "$out")
    else
        new=$(realpath -m -- "${TURTLE_OUTPUT_DIR:-$(default_output_dir)}")
    fi
    case "$new/" in
        "$old/"*|"$slot/"*) echo 'New run must be outside the original build job and implementations/' >&2; exit 2;;
    esac
    if [ -n "$out" ]; then
        [ ! -e "$out" ] && [ ! -L "$out" ] && [ ! -e "$new" ] ||
            { echo "Run output already exists: $out" >&2; exit 2; }
        area=new
    else
        area=default
    fi
    check_generation_path "$old" "$new"
    run_locked "$old/build" "$area" "$new"
fi
# A fresh build needs a customized recipe and bridge; reusing a build does not.
"$root/tools/prepare-implementation.sh" --check
slot=$(realpath -e -- "$root/implementations")
fw=${TURTLE_BUILD_DIR:-$(default_build_dir)}
fw=$(realpath -m -- "$fw")
base=
if [ -z "$resume" ] && [ -z "$out" ]; then
    base=${TURTLE_OUTPUT_DIR:-$(default_output_dir)}
fi
check_generation_path "$fw" "${resume:-${out:-$base}}"
for writable in "$fw" "${resume:-${out:-$base}}"; do
    case "$(realpath -m -- "$writable")/" in "$slot/"*) echo 'Build and output directories must be outside implementations/' >&2; exit 2;; esac
done
if [ -n "$resume" ]; then
    [ -z "$out" ] && [ -f "$resume/build/native.ok" ] && [ ! -e "$resume/runs" ] || { echo 'Resume is for a pending native build without benchmark cases' >&2; exit 2; }
    out=$(realpath -e -- "$resume")
elif [ -n "$out" ]; then
    parent=$(dirname -- "$out")
    mkdir -p -- "$parent"
    # Some mkdir implementations report success to both racing callers.
    (
        flock -x 8 || exit 2
        [ ! -e "$out" ] && [ ! -L "$out" ] ||
            { echo "Build output already exists: $out" >&2; exit 2; }
        mkdir -- "$out"
    ) 8<"$parent"
    out=$(realpath -e -- "$out")
else
    mkdir -p -- "$base"
    out=$(realpath -e -- "$(mktemp -d -- "$base/submission-XXXXXXXX")")
fi
printf 'Submission: %s/implementations\nResults: %s\n' "$root" "$out"
cmake -S "$root" -B "$fw" -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF
cmake --build "$fw" --parallel "${CMAKE_BUILD_PARALLEL_LEVEL:-2}" --target turtle-submission-roles turtle-submission-job
TURTLE_GROUP_ID="$group" TURTLE_SIGNATURE_ID="$signature" TURTLE_CIPHER_SUITE_ID="$suite" \
    "$root/tools/build-implementation.sh" "$root" "$fw" "$out/build" "$@"
if [ -n "$build_only" ]; then
    printf 'Build only: %s/build/bin/{client,server}; no connections were started.\nBuild directory for --run-from: %s\n' "$out" "$out"
    exit 0
fi
lock_build "$out/build"
run_locked "$out/build" existing "$out"
