#!/usr/bin/env bash
# Download the pinned agentgateway release into vendor/ and verify its sha256. Unprivileged.
set -euo pipefail
VER="v1.7.0"
SHA="1b2fc01a2de29ca113bbb6258b5cae7b1eb3c724071c09d687a449132f2f42f8"
here="$(cd "$(dirname "$0")/.." && pwd)"
dir="$here/vendor/agentgateway-$VER"
mkdir -p "$dir"
bin="$dir/agentgateway-linux-amd64"
if [[ ! -f "$bin" ]]; then
  echo "downloading agentgateway $VER ..."
  curl -fsSL -o "$bin.part" "https://github.com/agentgateway/agentgateway/releases/download/$VER/agentgateway-linux-amd64"
  mv "$bin.part" "$bin"
fi
got="$(sha256sum "$bin" | cut -d' ' -f1)"
if [[ "$got" != "$SHA" ]]; then
  echo "CHECKSUM MISMATCH: got $got want $SHA" >&2
  rm -f "$bin"
  exit 1
fi
chmod 0755 "$bin"
echo "ok: $bin ($got)"
