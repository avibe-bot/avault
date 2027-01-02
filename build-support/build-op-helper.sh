#!/usr/bin/env bash
# Build op-helper (the small program around 1Password's SDK, op-helper/PROTOCOL.md) for every target
# that ships it, from one Linux machine: plain Go, no C, no paths and no build id in the file, the
# module versions and sums of op-helper/go.sum. The Go on PATH is used as it is; install-go.sh puts
# the pinned one there.
#
# Usage: build-op-helper.sh OUTDIR
# Writes OUTDIR/<target>/avault-op and OUTDIR/<target>/avault-op.sha256 for each target.
set -euo pipefail

if [[ $# -ne 1 ]]; then
    echo "usage: $0 OUTDIR" >&2
    exit 2
fi
mkdir -p "$1"
outdir="$(cd "$1" && pwd)"
root="$(cd "$(dirname "$0")/.." && pwd)"

export CGO_ENABLED=0 GOFLAGS=-mod=readonly GOTOOLCHAIN=local

# manifest target, GOOS, GOARCH. Windows is not among them: there the kind does not exist yet.
targets=(
    "macos-arm64 darwin arm64"
    "macos-x64 darwin amd64"
    "linux-x64 linux amd64"
    "linux-arm64 linux arm64"
)

cd "$root/op-helper"
go mod verify
for entry in "${targets[@]}"; do
    read -r target goos goarch <<<"$entry"
    mkdir -p "$outdir/$target"
    GOOS="$goos" GOARCH="$goarch" go build \
        -trimpath -buildvcs=false -ldflags='-s -w -buildid=' \
        -o "$outdir/$target/avault-op" .
    (
        cd "$outdir/$target"
        sha256sum avault-op > avault-op.sha256
        echo "$target $(cut -d' ' -f1 avault-op.sha256) $(stat -c %s avault-op) bytes"
    )
done
