#!/usr/bin/env bash
set -euo pipefail

origin=${1:?Pass the public HTTPS origin}
ca=${2:?Pass the public CA PEM}
case $origin in
    https://*) ;;
    *) printf 'Expected an HTTPS origin.\n' >&2; exit 2 ;;
esac

expect_status() {
    local expected=$1 method=$2 path=$3 actual
    shift 3
    local method_args=(--request "$method")
    if [[ $method == HEAD ]]; then method_args=(--head); fi
    actual=$(curl --silent --show-error --max-time 10 --noproxy '*' --path-as-is \
        --cacert "$ca" "${method_args[@]}" --output /dev/null \
        --write-out '%{http_code}' "$@" "$origin$path")
    if [[ $actual != "$expected" ]]; then
        printf '%s %s returned %s, expected %s.\n' "$method" "$path" "$actual" "$expected" >&2
        return 1
    fi
}

expect_status 200 GET /login -H 'Accept: text/html'
expect_status 200 GET /a1/upload
expect_status 200 GET /a1/upload.css
expect_status 200 GET /a1/upload.js
expect_status 415 POST /a1 -H 'Content-Type: application/json'
expect_status 415 POST /certificates/a1/grant -H 'Content-Type: application/octet-stream'
expect_status 404 HEAD /a1/upload
expect_status 404 OPTIONS /a1
expect_status 404 POST /a1/delete
expect_status 404 GET '/a1/upload?extra=1'
expect_status 404 GET '/a1/%75pload'
expect_status 404 GET '/a1/../login'
expect_status 404 GET '//a1/upload'
expect_status 404 POST '/sinete.v1.Vault/Sign'
expect_status 404 GET /livez
expect_status 404 GET /readyz
expect_status 421 GET /login -H 'Host: unrelated.example.invalid'
printf 'Public custody gateway routes passed.\n'
