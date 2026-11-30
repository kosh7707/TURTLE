#!/bin/sh
# Disposable benchmark CA; refuses to replace an existing directory.
set -eu
umask 077
dir=${1:?usage: generate-test-certs.sh NEW_DIRECTORY [openssl]}
ossl=${2:-openssl}
mkdir -p "$(dirname "$dir")"
mkdir "$dir"
cd "$dir"
"$ossl" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -days 2 \
    -config /dev/null -subj "/CN=TURTLE test CA" -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" -keyout ca.key -out ca.crt
for role in server client; do
    subject="client.turtle.test"; serial=2
    if [ "$role" = server ]; then subject=localhost; serial=1; fi
    "$ossl" req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -config /dev/null \
        -subj "/CN=$subject" -keyout "$role.key" -out "$role.csr"
    {
        echo 'basicConstraints=critical,CA:FALSE'
        echo 'keyUsage=critical,digitalSignature'
        echo "extendedKeyUsage=${role}Auth"
        echo "subjectAltName=DNS:$subject"
    } > "$role.ext"
    "$ossl" x509 -req -in "$role.csr" -CA ca.crt -CAkey ca.key -set_serial "$serial" \
        -days 2 -extfile "$role.ext" -out "$role.crt"
done
