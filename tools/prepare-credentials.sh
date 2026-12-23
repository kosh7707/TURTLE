#!/bin/sh
set -eu
export LC_ALL=C
umask 077

usage() {
    cat <<'EOF'
Usage: prepare-credentials.sh --out NEW_DIR --generate [--algorithm p256|mldsa65]
       prepare-credentials.sh --out NEW_DIR --ca FILE
           (--server-cert FILE --server-key FILE | --generate-server)
           [--client-cert FILE --client-key FILE | --generate-client]
           [--ca-key FILE] [--algorithm p256|mldsa65]
       prepare-credentials.sh --check-out NEW_DIR [RESERVED_DIR ...]

--generate creates a disposable CA and both role credentials.
--generate-server / --generate-client require the supplied test CA's
unencrypted signing key (--ca-key). Generated certificates use ECDSA P-256
by default (or ML-DSA-65 when --algorithm mldsa65 is passed) and last two days. Supplied credentials are linked, not copied.
--check-out prints a free destination without writing anything. The
destination must not overlap any reserved directory.
EOF
}
fail() { printf 'prepare-credentials: %s\n' "$*" >&2; exit 2; }

check_path() {
    case $1 in *[[:cntrl:]]*) fail 'paths must not contain control characters';; esac
}
canonical() {
    check_path "$2"
    # Keep realpath's final newline separate from bytes in the path itself.
    raw=$(realpath "$1" -- "$2" && printf .) || fail "could not resolve path: $2"
    path=${raw%??}
    check_path "$path"
    printf '%s\n' "$path"
}
check_out() {
    target=$1; shift
    check_path "$target"
    while [ "${target%/}" != "$target" ]; do target=${target%/}; done
    name=${target##*/}
    case $name in ''|.|..) fail 'destination must name a new directory';; esac
    parent=$(canonical -m "$(dirname -- "$target")") || exit 2
    target=${parent%/}/$name
    [ ! -e "$target" ] && [ ! -L "$target" ] || fail "destination already exists: $target"
    for reserved do
        [ -n "$reserved" ] || continue
        reserved=$(canonical -m "$reserved") || exit 2
        case "$target/" in "${reserved%/}/"*) fail "credentials must be outside reserved directory: $reserved";; esac
        case "${reserved%/}/" in "$target/"*) fail "credentials must not contain reserved directory: $reserved";; esac
    done
    printf '%s\n' "$target"
}
case ${1-} in
    -h|--help) usage; exit 0;;
    --check-out)
        [ "$#" -ge 2 ] || fail 'specify --check-out NEW_DIR'
        shift
        check_out "$@"
        exit;;
esac
out= ca= ca_key= server_cert= server_key= client_cert= client_key=
generate= generate_server= generate_client= algorithm=p256 seen=
while [ "$#" -gt 0 ]; do
    case $1 in
        --generate|--generate-server|--generate-client) value=yes; step=1;;
        --out|--ca|--ca-key|--server-cert|--server-key|--client-cert|--client-key|--algorithm)
            [ -n "${2-}" ] || fail "$1 needs a value"
            value=$2; step=2;;
        *) fail "unknown option: $1 (see --help)";;
    esac
    case " $seen " in *" $1 "*) fail "duplicate option: $1";; esac
    seen="$seen $1"
    case $1 in
        --out) out=$value;;
        --ca) ca=$value;;
        --ca-key) ca_key=$value;;
        --server-cert) server_cert=$value;;
        --server-key) server_key=$value;;
        --client-cert) client_cert=$value;;
        --client-key) client_key=$value;;
        --generate) generate=$value;;
        --generate-server) generate_server=$value;;
        --generate-client) generate_client=$value;;
        --algorithm)
            case $value in p256|mldsa65) algorithm=$value;; *) fail 'unsupported --algorithm (expected p256 or mldsa65)';; esac;;
    esac
    shift "$step"
done

input_file() {
    path=$(canonical -e "$1") || exit 2
    [ -f "$path" ] && [ -r "$path" ] || fail "not a readable regular file: $path"
    printf '%s\n' "$path"
}
role_options() {
    if [ -n "$2" ]; then
        [ -z "$3$4" ] || fail "--generate-$1 conflicts with supplied $1 credentials"
    elif [ -n "$3$4" ]; then
        [ -n "$3" ] && [ -n "$4" ] || fail "supply both --$1-cert and --$1-key"
    fi
}

[ -n "$out" ] || fail 'specify --out NEW_DIR'
out=$(check_out "$out") || exit 2
parent=${out%/*}; parent=${parent:-/}

if [ -n "$generate" ]; then
    [ -z "$ca$ca_key$server_cert$server_key$client_cert$client_key$generate_server$generate_client" ] ||
        fail '--generate cannot be combined with supplied credentials or per-role generation'
    generate_server=yes; generate_client=yes
else
    [ -n "$ca" ] || fail 'provide --ca FILE or explicitly opt in with --generate'
    role_options server "$generate_server" "$server_cert" "$server_key"
    role_options client "$generate_client" "$client_cert" "$client_key"
    [ -n "$generate_server$server_cert" ] || fail 'provide server credentials or explicitly use --generate-server'
    if [ -n "$generate_server$generate_client" ]; then
        [ -n "$ca_key" ] || fail 'signing a role requires --ca-key FILE for the supplied test CA'
        ca_key=$(input_file "$ca_key") || exit 2
    else
        [ -z "$ca_key" ] || fail '--ca-key is only for explicit per-role generation'
    fi
    ca=$(input_file "$ca") || exit 2
    if [ -n "$server_cert" ]; then
        server_cert=$(input_file "$server_cert") || exit 2
        server_key=$(input_file "$server_key") || exit 2
    fi
    if [ -n "$client_cert" ]; then
        client_cert=$(input_file "$client_cert") || exit 2
        client_key=$(input_file "$client_key") || exit 2
    fi
    if [ -n "$ca_key" ]; then
        for file in "$ca" "$server_cert" "$server_key" "$client_cert" "$client_key"; do
            [ -z "$file" ] || [ ! "$file" -ef "$ca_key" ] ||
                fail 'the CA signing key cannot also be a supplied credential'
        done
    fi
fi

ossl=${TURTLE_TEST_OPENSSL:-openssl}
openssl_run() { "$ossl" "$@" >/dev/null || fail "OpenSSL $1 failed while preparing credentials"; }
if [ -n "$generate_server$generate_client" ]; then
    command -v "$ossl" >/dev/null 2>&1 || fail 'certificate generation needs the OpenSSL command line'
fi
mkdir -p -- "$parent"
stage=$(mktemp -d -- "${parent%/}/.turtle-credentials.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

if [ "$algorithm" = mldsa65 ]; then
    set_key_args() { printf '%s\n' -newkey mldsa65; }
else
    set_key_args() { printf '%s\n' -newkey ec -pkeyopt ec_paramgen_curve:P-256; }
fi
if [ -n "$generate" ]; then
    ca_key=$stage/ca.key
    # shellcheck disable=SC2046
    openssl_run req -x509 $(set_key_args) -noenc -days 2 \
        -config /dev/null -subj '/CN=TURTLE test CA' -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
        -addext 'keyUsage=critical,keyCertSign,cRLSign' -keyout "$ca_key" -out "$stage/ca.crt"
else
    ln -s -- "$ca" "$stage/ca.crt"
fi
prepare_role() {
    role=$1 gen=$2 cert=$3 key=$4 subject=$5
    if [ -n "$gen" ]; then
        serial=$("$ossl" rand -hex 16) || fail 'OpenSSL failed to generate a certificate serial'
        # shellcheck disable=SC2046
        openssl_run req -new $(set_key_args) -noenc -config /dev/null \
            -subj "/CN=$subject" -keyout "$stage/$role.key" -out "$stage/leaf.csr"
        {
            echo 'basicConstraints=critical,CA:FALSE'
            echo 'keyUsage=critical,digitalSignature'
            echo "extendedKeyUsage=${role}Auth"
            echo "subjectAltName=DNS:$subject"
        } > "$stage/leaf.ext"
        openssl_run x509 -req -in "$stage/leaf.csr" -CA "$stage/ca.crt" -CAkey "$ca_key" -passin pass: \
            -set_serial "0x01$serial" -days 2 -extfile "$stage/leaf.ext" -out "$stage/$role.crt"
        openssl_run verify -CAfile "$stage/ca.crt" -no-CApath -no-CAstore -purpose "ssl$role" \
            -verify_hostname "$subject" "$stage/$role.crt"
        rm -- "$stage/leaf.csr" "$stage/leaf.ext"
    elif [ -n "$cert" ]; then
        ln -s -- "$cert" "$stage/$role.crt"
        ln -s -- "$key" "$stage/$role.key"
    fi
}
prepare_role server "$generate_server" "$server_cert" "$server_key" localhost
prepare_role client "$generate_client" "$client_cert" "$client_key" client.turtle.test

# Same filesystem so the prepared set becomes visible in one rename.
mv -T -n -- "$stage" "$out" || fail "could not publish credentials: $out"
[ ! -e "$stage" ] || fail "destination already exists: $out"
[ -d "$out" ] && [ ! -L "$out" ] || fail "could not publish credentials: $out"
printf '%s\n' "$out"
