#!/usr/bin/env bash
# Verify that a signed macOS binary carries exactly the entitlements of a given file, or none.
#
# avault itself is signed without any entitlement. op-helper (avault-op) carries exactly one,
# com.apple.security.cs.allow-unsigned-executable-memory, which the WebAssembly runtime inside it
# needs under the hardened runtime. Nothing else may ever ride along: no get-task-allow, no
# disable-library-validation, no allow-jit, no allow-dyld-environment-variables.
#
# Usage: verify-macos-entitlements.sh BINARY (EXPECTED.plist | none)
# Exit status: 0 when they are equal, 1 when they differ, 2 on bad usage.
set -euo pipefail

if [[ $# -ne 2 ]]; then
    echo "usage: $0 BINARY (EXPECTED.plist | none)" >&2
    exit 2
fi
binary=$1
expected=$2

if [[ ! -f "$binary" ]]; then
    echo "error: $binary is not a file" >&2
    exit 2
fi
if [[ "$expected" != "none" && ! -f "$expected" ]]; then
    echo "error: $expected is not a file" >&2
    exit 2
fi

actual="$(mktemp)"
trap 'rm -f "$actual"' EXIT
# A binary without entitlements prints nothing here.
codesign --display --entitlements - --xml "$binary" > "$actual" 2>/dev/null || true

python3 - "$binary" "$actual" "$expected" <<'PY'
import plistlib
import sys

binary, actual_path, expected_path = sys.argv[1:4]
raw = open(actual_path, "rb").read()
actual = plistlib.loads(raw) if raw.strip() else {}
expected = {} if expected_path == "none" else plistlib.load(open(expected_path, "rb"))
if not isinstance(actual, dict) or actual != expected:
    print(f"FAIL: {binary}: entitlements are {actual!r}, expected {expected!r}", file=sys.stderr)
    sys.exit(1)
print(f"ok: {binary}: entitlements are exactly {sorted(expected) or 'none'}")
PY
