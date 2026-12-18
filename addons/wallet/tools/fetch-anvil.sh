#!/usr/bin/env bash
# Download the pinned Foundry release into vendor/, verify its sha256 and unpack anvil (the wallet door's fork tests,
# tests/test_wallet_fork.py). Unprivileged.
set -euo pipefail
VER="v1.9.0"
SHA="8d17599b42e3139f1a9c171be3798c4ed8e743ae17b84cc3435e57bf2a51ae99"
here="$(cd "$(dirname "$0")/.." && pwd)"
dir="$here/vendor/foundry-$VER"
mkdir -p "$dir"
tgz="$dir/foundry_${VER}_linux_amd64.tar.gz"
if [[ ! -f "$tgz" ]]; then
  echo "downloading foundry $VER ..."
  curl -fsSL -o "$tgz.part" "https://github.com/foundry-rs/foundry/releases/download/$VER/foundry_${VER}_linux_amd64.tar.gz"
  mv "$tgz.part" "$tgz"
fi
got="$(sha256sum "$tgz" | cut -d' ' -f1)"
if [[ "$got" != "$SHA" ]]; then
  echo "CHECKSUM MISMATCH: got $got want $SHA" >&2
  rm -f "$tgz"
  exit 1
fi
tar -xzf "$tgz" -C "$dir" anvil
chmod 0755 "$dir/anvil"
echo "ok: $dir/anvil ($got)"
