#!/bin/sh
# Reproduce the entire TURTLE benchmark evaluation (builds, wire-invariance
# checks, RTT slope sweeps, 36 live controller fault-injection trials, lossless
# baselines, initcwnd & record-grouping interventions, and 1% packet-loss
# matrices with packet captures and C++20 stage decomposition).
set -eu
export LC_ALL=C
umask 077

usage() {
    cat <<'EOF'
Usage: tools/reproduce-paper.sh --sources DIR --out DIR [--stage STAGE] [--jobs N] [--cpu-list LIST]

Options:
  --sources DIR    Directory containing unpacked upstream TLS trees:
                     DIR/openssl     (OpenSSL 4.2.0-dev commit 2d1c10a5)
                     DIR/gnutls      (GnuTLS 3.8.14)
                     DIR/leancrypto  (leancrypto 1.9.1)
                     DIR/wolfssl     (wolfSSL 5.9.4)
  --out DIR        Workspace directory outside the TURTLE checkout for builds,
                   credentials, and benchmark outputs.
  --stage STAGE    One of: all, builds, faults, wire, rtt, lossless, cs1, loss
                   (default: all).
  --jobs N         Parallel build jobs for native library compilation (default: 16).
  --cpu-list LIST  Optional CPU affinity list passed to taskset -c for benchmark
                   runs (e.g., 0,2,4,6 to pin onto dedicated physical P-cores).
EOF
}

fail() { printf 'reproduce-paper: %s\n' "$*" >&2; exit 2; }

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
sources= out= stage=all jobs=16 cpu_list=
while [ "$#" -gt 0 ]; do
    case $1 in
        -h|--help) usage; exit 0;;
        --sources)  [ "$#" -ge 2 ] || fail "$1 needs DIR"; sources=$2; shift 2;;
        --out)      [ "$#" -ge 2 ] || fail "$1 needs DIR"; out=$2; shift 2;;
        --stage)    [ "$#" -ge 2 ] || fail "$1 needs STAGE"; stage=$2; shift 2;;
        --jobs)     [ "$#" -ge 2 ] || fail "$1 needs N"; jobs=$2; shift 2;;
        --cpu-list) [ "$#" -ge 2 ] || fail "$1 needs LIST"; cpu_list=$2; shift 2;;
        *) fail "unknown option: $1 (see --help)";;
    esac
done

[ -n "$sources" ] && [ -n "$out" ] || { usage >&2; exit 2; }
case $jobs in ''|*[!0-9]*|0) fail '--jobs expects a positive integer';; esac
case $stage in all|builds|faults|wire|rtt|lossless|cs1|loss) ;; *) fail "invalid --stage: $stage";; esac
if [ -n "$cpu_list" ]; then
    case $cpu_list in *[!0-9,-]*) fail '--cpu-list expects comma/range CPU IDs (e.g., 0,2,4,6)';; esac
    command -v taskset >/dev/null 2>&1 || fail '--cpu-list requires taskset'
fi

run_bench() {
    if [ -n "$cpu_list" ]; then
        taskset -c "$cpu_list" "$root/bench.sh" "$@"
    else
        "$root/bench.sh" "$@"
    fi
}

sources=$(realpath -e -- "$sources") || fail "sources directory not found: $sources"
mkdir -p -- "$out"
out=$(realpath -e -- "$out")
case "$out/" in "$root/"*) fail "--out must be outside the TURTLE checkout: $out";; esac

for tree in openssl gnutls leancrypto wolfssl; do
    [ -d "$sources/$tree" ] || fail "missing upstream source tree: $sources/$tree"
done

fw=$out/fw_build
slots=$out/slots
bjobs=$out/jobs
creds=$out/creds
runs=$out/runs
mkdir -p -- "$slots" "$bjobs" "$creds" "$runs"

export JOBS=$jobs
export CMAKE_BUILD_PARALLEL_LEVEL=$jobs
export TURTLE_BUILD_DIR=$fw

cmake -S "$root" -B "$fw" -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF >/dev/null
cmake --build "$fw" --parallel "$jobs" \
    --target turtle-submission-roles turtle-submission-job turtle-decompose turtle-fault-source >/dev/null

prepare_slot() {
    slot_dir=$1
    example_name=$2
    stack_kind=$3
    rm -rf -- "$slot_dir"
    mkdir -p -- "$slot_dir/implementations"
    for item in CMakeLists.txt bench.sh docs src tools; do
        ln -s -- "$root/$item" "$slot_dir/$item"
    done
    install -m755 -- "$root/docs/examples/submissions/$example_name/build.sh" "$slot_dir/implementations/build.sh"
    install -m644 -- "$root/docs/examples/submissions/$example_name/implementation.cpp" "$slot_dir/implementations/implementation.cpp"
    case $stack_kind in
        openssl)
            ln -s -- "$sources/openssl" "$slot_dir/implementations/openssl";;
        gnutls)
            ln -s -- "$sources/gnutls" "$slot_dir/implementations/gnutls"
            ln -s -- "$sources/leancrypto" "$slot_dir/implementations/leancrypto";;
        wolfssl)
            ln -s -- "$sources/wolfssl" "$slot_dir/implementations/wolfssl";;
        *) fail "unknown stack kind: $stack_kind";;
    esac
}

build_job() {
    job_out=$1
    slot_dir=$2
    grp=$3
    sig=$4
    use_mod=$5
    shift 5
    if [ -f "$job_out/build/reuse.sha256" ]; then
        if sh "$root/tools/reuse-build.sh" verify "$job_out/build" >/dev/null 2>&1; then
            printf '[BUILD CACHED] %s\n' "$job_out"
            return 0
        fi
    fi
    rm -rf -- "$job_out"
    printf '[BUILDING] %s (group=%s sig=%s)\n' "$job_out" "$grp" "$sig"
    if [ -n "$use_mod" ]; then
        TURTLE_BUILD_DIR=$fw "$slot_dir/bench.sh" --build-only --out "$job_out" \
            --group "$grp" --signature "$sig" --cipher-suite TLS_AES_256_GCM_SHA384 \
            --use "$use_mod" "$@"
    else
        TURTLE_BUILD_DIR=$fw "$slot_dir/bench.sh" --build-only --out "$job_out" \
            --group "$grp" --signature "$sig" --cipher-suite TLS_AES_256_GCM_SHA384 "$@"
    fi
}

run_matrix() {
    run_out=$1
    job_dir=$2
    cred_dir=$3
    shift 3
    if [ -f "$run_out/cases.csv" ] && [ -f "$run_out/results.csv" ]; then
        printf '[RUN CACHED] %s\n' "$run_out"
        return 0
    fi
    rm -rf -- "$run_out"
    mkdir -p -- "$(dirname -- "$run_out")"
    rc=0
    run_bench --run-from "$job_dir" --credentials "$cred_dir" --out "$run_out" "$@" || rc=$?
    # Exit code 1 occurs cleanly when a matrix includes known UNSUPPORTED cells (e.g., S2/S4).
    if [ "$rc" != 0 ] && [ "$rc" != 1 ]; then
        fail "bench.sh failed with unexpected exit code $rc on $run_out"
    fi
}

decompose_if_hooked() {
    run_out=$1
    "$fw/turtle-decompose" "$run_out"
}

run_builds() {
    prepare_slot "$slots/openssl" openssl openssl
    prepare_slot "$slots/gnutls" gnutls gnutls
    prepare_slot "$slots/wolfssl" wolfssl wolfssl
    prepare_slot "$slots/wolfssl_grouped" wolfssl-grouped wolfssl

    for impl in openssl gnutls wolfssl; do
        use_mod=
        if [ "$impl" = openssl ]; then use_mod=openssl; fi
        if [ "$impl" = gnutls ]; then use_mod=gnutls; fi
        build_job "$bjobs/${impl}_p1_x25519_p256"      "$slots/$impl" X25519         ecdsa_secp256r1_sha256 "$use_mod"
        build_job "$bjobs/${impl}_p2_mlkem768_p256"    "$slots/$impl" X25519MLKEM768 ecdsa_secp256r1_sha256 "$use_mod"
        build_job "$bjobs/${impl}_p3_mlkem768_mldsa65" "$slots/$impl" X25519MLKEM768 mldsa65                "$use_mod"
    done
    build_job "$bjobs/wolfssl_grouped_p3_mlkem768_mldsa65" "$slots/wolfssl_grouped" X25519MLKEM768 mldsa65 ""

    ossl_bin=$bjobs/openssl_p3_mlkem768_mldsa65/build/prefix/bin/openssl
    ossl_lib=$bjobs/openssl_p3_mlkem768_mldsa65/build/prefix/lib
    if [ ! -d "$creds/p256" ]; then
        LD_LIBRARY_PATH=$ossl_lib TURTLE_TEST_OPENSSL=$ossl_bin \
            "$root/tools/prepare-credentials.sh" --out "$creds/p256" --generate --algorithm p256 >/dev/null
    fi
    if [ ! -d "$creds/mldsa65" ]; then
        LD_LIBRARY_PATH=$ossl_lib TURTLE_TEST_OPENSSL=$ossl_bin \
            "$root/tools/prepare-credentials.sh" --out "$creds/mldsa65" --generate --algorithm mldsa65 >/dev/null
    fi
}

run_faults() {
    froot=$runs/validation_faults
    fslots=$out/fault_slots
    fjobs=$out/fault_jobs
    mkdir -p -- "$froot" "$fslots" "$fjobs"
    summary=$froot/fault_summary.csv
    printf 'implementation,auth,fault,task,state,verified_samples,reason\n' > "$summary"

    for impl in openssl gnutls wolfssl; do
        use_mod=
        if [ "$impl" = openssl ]; then use_mod=openssl; fi
        if [ "$impl" = gnutls ]; then use_mod=gnutls; fi
        for fault in group_mismatch signature_mismatch session_resumption unauthenticated_peer payload_tampering incomplete_callbacks; do
            fslot=$fslots/${impl}_${fault}
            prepare_slot "$fslot" "$impl" "$impl"
            "$fw/turtle-fault-source" "$impl" "$fault" \
                "$root/docs/examples/submissions/$impl/implementation.cpp" \
                "$fslot/implementations/implementation.cpp"
            fjob=$fjobs/${impl}_${fault}
            if [ "$impl" = wolfssl ] && [ "$fault" = session_resumption ]; then
                build_job "$fjob" "$fslot" X25519MLKEM768 mldsa65 "$use_mod" -- -DWOLFSSL_SESSION_TICKET=yes
            else
                build_job "$fjob" "$fslot" X25519MLKEM768 mldsa65 "$use_mod"
            fi

            case $fault in
                group_mismatch|unauthenticated_peer) ftask=S0; fcred=$creds/mldsa65;;
                signature_mismatch)                  ftask=S0; fcred=$creds/p256;;
                session_resumption|payload_tampering) ftask=S3; fcred=$creds/mldsa65;;
                incomplete_callbacks)                ftask=S1; fcred=$creds/mldsa65;;
            esac

            for auth in server mtls; do
                case_out=$froot/${impl}_${auth}_${fault}
                rm -rf -- "$case_out"
                rc=0
                run_bench --run-from "$fjob" --credentials "$fcred" --out "$case_out" \
                    --task "$ftask" --role client --auth "$auth" \
                    --warmups 1 --repetitions 1 --rtt-ms 10 --loss-pct 0 \
                    --timeout-ms 15000 --transport-hooks on >/dev/null 2>&1 || rc=$?
                [ "$rc" = 1 ] || fail "fault $impl/$auth/$fault expected rejection rc=1, got rc=$rc"
                row=$(sed -n '2p' "$case_out/cases.csv")
                # Columns 4, 8, 10 in cases.csv are state, verified_samples, reason.
                state=$(printf '%s\n' "$row" | cut -d, -f4)
                verified=$(printf '%s\n' "$row" | cut -d, -f8)
                reason=$(printf '%s\n' "$row" | cut -d, -f10)
                [ "$verified" = 0 ] && [ "$state" != passed ] || \
                    fail "fault $impl/$auth/$fault was NOT rejected: $row"
                printf '%s,%s,%s,%s,%s,%s,%s\n' "$impl" "$auth" "$fault" "$ftask" "$state" "$verified" "$reason" >> "$summary"
                printf '[FAULT REJECTED] %s %s %s -> state=%s verified=%s\n' "$impl" "$auth" "$fault" "$state" "$verified"
            done
        done
    done
}

run_wire() {
    for impl in openssl gnutls wolfssl; do
        for ptag in p1_x25519_p256 p2_mlkem768_p256 p3_mlkem768_mldsa65; do
            cred=$creds/p256
            if [ "$ptag" = p3_mlkem768_mldsa65 ]; then cred=$creds/mldsa65; fi
            for hooks in on off; do
                out_dir=$runs/validation_wire/${impl}_${ptag}_hooks_${hooks}
                run_matrix "$out_dir" "$bjobs/${impl}_${ptag}" "$cred" \
                    --task all --role both --auth both --warmups 1 --repetitions 1 \
                    --rtt-ms 10 --loss-pct 0 --timeout-ms 15000 \
                    --transport-hooks "$hooks" --pcap-snaplen 0
                if [ "$hooks" = on ]; then decompose_if_hooked "$out_dir"; fi
            done
        done
    done
    for hooks in on off; do
        out_dir=$runs/validation_wire/wolfssl_grouped_p3_mlkem768_mldsa65_hooks_${hooks}
        run_matrix "$out_dir" "$bjobs/wolfssl_grouped_p3_mlkem768_mldsa65" "$creds/mldsa65" \
            --task all --role both --auth both --warmups 1 --repetitions 1 \
            --rtt-ms 10 --loss-pct 0 --timeout-ms 15000 \
            --transport-hooks "$hooks" --pcap-snaplen 0
        if [ "$hooks" = on ]; then decompose_if_hooked "$out_dir"; fi
    done
}

run_rtt() {
    for label in openssl gnutls wolfssl wolfssl_grouped; do
        job=$bjobs/${label}_p3_mlkem768_mldsa65
        for rtt in 0 5 10 25 50; do
            out_dir=$runs/validation_rtt/${label}_p3_rtt_${rtt}
            run_matrix "$out_dir" "$job" "$creds/mldsa65" \
                --task all --role both --auth both --warmups 5 --repetitions 100 \
                --rtt-ms "$rtt" --loss-pct 0 --timeout-ms 15000 --transport-hooks on
            decompose_if_hooked "$out_dir"
        done
    done
    for impl in openssl gnutls wolfssl; do
        for ptag in p1_x25519_p256 p2_mlkem768_p256; do
            out_dir=$runs/validation_rtt/${impl}_${ptag}_rtt_0
            run_matrix "$out_dir" "$bjobs/${impl}_${ptag}" "$creds/p256" \
                --task all --role both --auth both --warmups 5 --repetitions 100 \
                --rtt-ms 0 --loss-pct 0 --timeout-ms 15000 --transport-hooks on
            decompose_if_hooked "$out_dir"
        done
    done
}

run_lossless() {
    for impl in openssl gnutls wolfssl; do
        for ptag in p1_x25519_p256 p2_mlkem768_p256 p3_mlkem768_mldsa65; do
            cred=$creds/p256
            if [ "$ptag" = p3_mlkem768_mldsa65 ]; then cred=$creds/mldsa65; fi
            for hooks in on off; do
                out_dir=$runs/lossless/${impl}_${ptag}_hooks_${hooks}
                run_matrix "$out_dir" "$bjobs/${impl}_${ptag}" "$cred" \
                    --task all --role both --auth both --warmups 5 --repetitions 200 \
                    --rtt-ms 10 --loss-pct 0 --timeout-ms 15000 --transport-hooks "$hooks"
                if [ "$hooks" = on ]; then decompose_if_hooked "$out_dir"; fi
            done
        done
    done
}

run_cs1() {
    for rtt in 0 10; do
        for label in wolfssl wolfssl_grouped; do
            out_dir=$runs/cs1_grouping/${label}_p3_rtt_${rtt}
            run_matrix "$out_dir" "$bjobs/${label}_p3_mlkem768_mldsa65" "$creds/mldsa65" \
                --task all --role both --auth both --warmups 5 --repetitions 200 \
                --rtt-ms "$rtt" --loss-pct 0 --timeout-ms 15000 --transport-hooks on
            decompose_if_hooked "$out_dir"
        done
    done
    for cwnd in 7 8 9 10 11 12; do
        for label in openssl gnutls wolfssl wolfssl_grouped; do
            out_dir=$runs/cs1_initcwnd/${label}_p3_cwnd_${cwnd}
            run_matrix "$out_dir" "$bjobs/${label}_p3_mlkem768_mldsa65" "$creds/mldsa65" \
                --task S0 --role both --auth both --warmups 5 --repetitions 100 \
                --rtt-ms 10 --loss-pct 0 --initcwnd "$cwnd" \
                --timeout-ms 15000 --transport-hooks on
            decompose_if_hooked "$out_dir"
        done
    done
}

run_loss() {
    for ptag in p1_x25519_p256 p2_mlkem768_p256; do
        out_dir=$runs/loss_1pct/openssl_${ptag}_hooks_on
        run_matrix "$out_dir" "$bjobs/openssl_${ptag}" "$creds/p256" \
            --task all --role both --auth both --warmups 10 --repetitions 1000 \
            --rtt-ms 10 --loss-pct 1 --timeout-ms 15000 --max-consecutive-timeouts 15 \
            --transport-hooks on
        decompose_if_hooked "$out_dir"
    done
    # Capture 120 B TCP headers directly on the Table 7 runs for OpenSSL P3 and wolfSSL P3.
    for label in openssl wolfssl; do
        out_dir=$runs/loss_1pct/${label}_p3_mlkem768_mldsa65_hooks_on
        run_matrix "$out_dir" "$bjobs/${label}_p3_mlkem768_mldsa65" "$creds/mldsa65" \
            --task all --role both --auth both --warmups 10 --repetitions 1000 \
            --rtt-ms 10 --loss-pct 1 --timeout-ms 15000 --max-consecutive-timeouts 15 \
            --transport-hooks on --pcap-snaplen 120
        decompose_if_hooked "$out_dir"
    done
    for label in gnutls wolfssl_grouped; do
        out_dir=$runs/loss_1pct/${label}_p3_mlkem768_mldsa65_hooks_on
        run_matrix "$out_dir" "$bjobs/${label}_p3_mlkem768_mldsa65" "$creds/mldsa65" \
            --task all --role both --auth both --warmups 10 --repetitions 1000 \
            --rtt-ms 10 --loss-pct 1 --timeout-ms 15000 --max-consecutive-timeouts 15 \
            --transport-hooks on
        decompose_if_hooked "$out_dir"
    done
}

case $stage in
    builds)   run_builds;;
    faults)   run_builds; run_faults;;
    wire)     run_builds; run_wire;;
    rtt)      run_builds; run_rtt;;
    lossless) run_builds; run_lossless;;
    cs1)      run_builds; run_cs1;;
    loss)     run_builds; run_loss;;
    all)      run_builds; run_faults; run_wire; run_rtt; run_lossless; run_cs1; run_loss;;
esac
printf '=== reproduce-paper (%s) completed cleanly in %s ===\n' "$stage" "$out"
