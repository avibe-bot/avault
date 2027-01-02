#!/usr/bin/env bash
# Install one exact Go toolchain for building op-helper: the official archive for this machine,
# checked against a SHA-256 written in the workflow, unpacked into DEST. Nothing is taken from the
# runner's own Go, and no action of a third party is used.
#
# Usage: install-go.sh VERSION SHA256 DEST      (then put DEST/go/bin first on PATH)
set -euo pipefail

if [[ $# -ne 3 ]]; then
    echo "usage: $0 VERSION SHA256 DEST" >&2
    exit 2
fi
version=$1
sha256=$2
dest=$3

if [[ ! "$version" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?$ ]]; then
    echo "error: VERSION must look like 1.27.5, got '$version'" >&2
    exit 2
fi
if [[ ! "$sha256" =~ ^[0-9a-f]{64}$ ]]; then
    echo "error: SHA256 must be 64 lower-case hex digits" >&2
    exit 2
fi

case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) platform=linux-amd64 ;;
    Linux-aarch64) platform=linux-arm64 ;;
    *)
        echo "error: op-helper is built on Linux only, this is $(uname -s)-$(uname -m)" >&2
        exit 2
        ;;
esac

archive="go${version}.${platform}.tar.gz"
mkdir -p "$dest"
curl --fail --silent --show-error --location --retry 3 \
    --output "$dest/$archive" "https://go.dev/dl/$archive"
echo "$sha256  $dest/$archive" | sha256sum --check --strict
tar -C "$dest" -xzf "$dest/$archive"
rm -f "$dest/$archive"
"$dest/go/bin/go" version
