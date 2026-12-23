#!/usr/bin/env bash
# Download the OpenBao release the integration tests run against (linux/amd64),
# check its checksum and print the path of the binary.
#   export MOLT_TEST_BAO="$(scripts/get-openbao.sh)"
set -euo pipefail

version=2.7.4 # keep equal to internal/baotest.Version
sha256=07da74902ea02b35acf06dd5e446e02fd8dd982f82ca06a0ae6c4e27a38d0cd4

dir="${1:-${XDG_CACHE_HOME:-$HOME/.cache}/molt-openbao/$version}"
if [ ! -x "$dir/bao" ]; then
  mkdir -p "$dir"
  tmp="$(mktemp -d "$dir/dl.XXXXXX")"
  trap 'rm -rf "$tmp"' EXIT
  curl -fsSL --retry 3 -o "$tmp/bao.tar.gz" \
    "https://github.com/openbao/openbao/releases/download/v$version/openbao_${version}_linux_amd64.tar.gz"
  echo "$sha256  $tmp/bao.tar.gz" | sha256sum -c - >&2
  tar -xzf "$tmp/bao.tar.gz" -C "$tmp" bao
  mv "$tmp/bao" "$dir/bao"
fi
echo "$dir/bao"
