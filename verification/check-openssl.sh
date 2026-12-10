#!/bin/sh
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
python3 "$here/export-openssl.py" "$tmp/docket"
cd "$tmp/docket"
export LC_ALL=C
openssl version

verify() {
    openssl dgst -sha256 -verify demo-public.pem -signature sample-signature.der "$1"
}

verify original.txt
for changed in altered.txt extra-newline.txt; do
    status=0
    output=$(verify "$changed" 2>&1) || status=$?
    if [ "$status" -ne 1 ] || ! printf '%s\n' "$output" | grep -Fxq 'Verification failure'; then
        printf 'Unexpected outcome for %s (exit %s): %s\n' "$changed" "$status" "$output" >&2
        exit 1
    fi
    printf 'Rejected as expected: %s\n' "$changed"
done
