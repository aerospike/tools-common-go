#!/usr/bin/env bash
# Generates the test keys with OpenSSL 3 or later. They protect nothing.
# The password of every encrypted key is key-pw.
set -euo pipefail
cd "$(dirname "$0")"

work=$(mktemp -d)
trap 'rm -rf "${work:?}"' EXIT
pass=(-passout pass:key-pw)

openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 36500 -subj /CN=tools-common-go-test \
	-keyout "$work/rsa.key" -out rsa-cert.pem 2>/dev/null
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -sha256 -days 36500 \
	-subj /CN=tools-common-go-test -keyout "$work/ec.key" -out ec-cert.pem 2>/dev/null

# PKCS#8, as `openssl genrsa -aes256` and `openssl req -newkey` write it.
openssl pkcs8 -topk8 -v2 aes-256-cbc -in "$work/rsa.key" "${pass[@]}" -out rsa-pkcs8-aes256-sha256.pem
openssl pkcs8 -topk8 -v2 aes-128-cbc -v2prf hmacWithSHA1 -in "$work/rsa.key" "${pass[@]}" -out rsa-pkcs8-aes128-sha1.pem
openssl pkcs8 -topk8 -v2 aes-192-cbc -v2prf hmacWithSHA512 -in "$work/rsa.key" "${pass[@]}" -out rsa-pkcs8-aes192-sha512.pem
# OpenSSL before 3.2 wrote 8 byte salts.
openssl pkcs8 -topk8 -v2 aes-256-cbc -v2prf hmacWithSHA384 -saltlen 8 -in "$work/ec.key" "${pass[@]}" \
	-out ec-pkcs8-aes256-sha384-salt8.pem
openssl pkcs8 -topk8 -v2 des3 -in "$work/rsa.key" "${pass[@]}" -out rsa-pkcs8-des3.pem

# PKCS#8 that isn't supported: scrypt, and PKCS#5 version 1.5.
openssl pkcs8 -topk8 -scrypt -in "$work/rsa.key" "${pass[@]}" -out rsa-pkcs8-scrypt.pem
openssl pkcs8 -topk8 -v1 PBE-SHA1-3DES -in "$work/rsa.key" "${pass[@]}" -out rsa-pkcs8-pbes1.pem

# The traditional PEM format, which derives its key with MD5.
openssl rsa -aes256 -traditional -in "$work/rsa.key" "${pass[@]}" -out rsa-traditional-aes256.pem 2>/dev/null

openssl pkcs8 -topk8 -nocrypt -in "$work/ec.key" -out ec-pkcs8-plain.pem
# `openssl ecparam -genkey` writes the curve's parameters before the key.
{
	openssl ecparam -name prime256v1
	cat ec-pkcs8-aes256-sha384-salt8.pem
} >ec-params-then-pkcs8.pem
