#!/bin/sh
# Create a disposable P-256 test CA and both role credentials.
set -eu
if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
    echo 'Usage: generate-test-certs.sh NEW_DIRECTORY [openssl]' >&2
    exit 2
fi
root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
TURTLE_TEST_OPENSSL=${2:-openssl}
export TURTLE_TEST_OPENSSL
exec "$root/prepare-credentials.sh" --out "$1" --generate >/dev/null
