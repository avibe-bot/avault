#!/usr/bin/env bash
# Check an unpacked avault archive once more: it holds avault and exactly one op-helper, the helper's
# file name carries the first 12 hex digits of its SHA-256, and that SHA-256 is the one built into
# the avault beside it. avault starts no helper whose sum differs, so an archive that fails here would
# ship a 1Password kind that can never start.
#
# Usage: check-packed-helper.sh DIR        (DIR holds the unpacked archive; avault must run here)
set -euo pipefail

if [[ $# -ne 1 || ! -d "$1" ]]; then
    echo "usage: $0 DIR" >&2
    exit 2
fi
dir="$(cd "$1" && pwd)"

python3 - "$dir" <<'PY'
import hashlib
import json
import os
import re
import subprocess
import sys

directory = sys.argv[1]
names = sorted(os.listdir(directory))
helpers = [name for name in names if re.fullmatch(r"avault-op-[0-9a-f]{12}", name)]
if names != sorted(["avault"] + helpers) or len(helpers) != 1:
    sys.exit(f"FAIL: the archive holds {names}, expected avault and one avault-op-<12 hex>")
helper = helpers[0]
path = os.path.join(directory, helper)
if not os.access(path, os.X_OK) or os.path.islink(path):
    sys.exit(f"FAIL: {helper} is not a plain executable file")
digest = hashlib.sha256(open(path, "rb").read()).hexdigest()
if helper != f"avault-op-{digest[:12]}":
    sys.exit(f"FAIL: {helper} has the SHA-256 {digest}")
said = subprocess.run(
    [os.path.join(directory, "avault"), "source", "helper"],
    stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=True,
)
built_in = json.loads(said.stdout)
if built_in != {"file": helper, "sha256": digest}:
    sys.exit(f"FAIL: avault was built for {built_in}, the archive holds {helper} ({digest})")
print(f"ok: avault and {helper} belong together ({digest})")
PY
