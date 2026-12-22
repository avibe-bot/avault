#!/usr/bin/env bash
# End-to-end check of macOS Keychain upgrade continuity between two signed,
# published avault releases on a fresh temporary Keychain:
#   1. The older released binary creates the master key and seals a probe secret.
#   2. The newer released binary reads that same Keychain master key without a
#      prompt or exit 77 under both `--store keychain` and `--store auto`, and
#      exercises `mail provision/attest/seal/open` when supported.
#   3. Negative control: an ad-hoc re-signed copy of the newer binary fails on
#      that exact same Keychain item with exit 77 (proving ACL enforcement).
#
# Refuses to run outside GitHub Actions because it temporarily replaces the
# user's default Keychain and search list.
#
# Usage:
#   tests/macos-keychain-release-upgrade.sh <from_bin> <from_ver> <to_bin> <to_ver>
set -euo pipefail

if [[ "${GITHUB_ACTIONS:-}" != "true" ]]; then
    echo "refusing to run outside GitHub Actions: this replaces the user's default keychain" >&2
    exit 2
fi
if [[ $# -ne 4 ]]; then
    echo "usage: $0 <from_bin> <from_ver> <to_bin> <to_ver>" >&2
    exit 2
fi

from_bin="$1"
from_ver="$2"
to_bin="$3"
to_ver="$4"
team_id="68B2SQ6YK3"
identifier="bot.avibe.avault"

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
verify_codesign="$repo_root/build-support/verify-macos-codesign.sh"

"$verify_codesign" "$from_bin" "$identifier" "$team_id"
"$verify_codesign" "$to_bin" "$identifier" "$team_id"

reported_from="$("$from_bin" --version)"
reported_to="$("$to_bin" --version)"
if [[ "$reported_from" != "avault ${from_ver}" ]]; then
    echo "FAIL: from_bin reported '${reported_from}', expected 'avault ${from_ver}'" >&2
    exit 1
fi
if [[ "$reported_to" != "avault ${to_ver}" ]]; then
    echo "FAIL: to_bin reported '${reported_to}', expected 'avault ${to_ver}'" >&2
    exit 1
fi
echo "ok: both released binaries verified (${reported_from} -> ${reported_to}, DR ${identifier}/${team_id})"

work="$(mktemp -d "${RUNNER_TEMP:-/tmp}/avault-keychain-upgrade.XXXXXX")"
keychain="$work/test.keychain-db"
unquote() { sed -e 's/^[[:space:]]*"//' -e 's/"$//'; }
original_default="$(security default-keychain -d user | unquote)"
original_search_list=()
while IFS= read -r path; do
    original_search_list+=("$path")
done < <(security list-keychains -d user | unquote)
restore() {
    security list-keychains -d user -s ${original_search_list[@]+"${original_search_list[@]}"}
    security default-keychain -d user -s "$original_default"
    security delete-keychain "$keychain" 2>/dev/null || true
    rm -rf "$work"
}
trap restore EXIT

security create-keychain -p avault-test "$keychain"
security unlock-keychain -p avault-test "$keychain"
security list-keychains -d user -s "$keychain"
security default-keychain -d user -s "$keychain"

export AVAULT_HOME="$work/home"
mkdir -p -m 0700 "$AVAULT_HOME"

# 1. Older released binary creates the master key in the temporary Keychain and seals a secret.
envelope="$(printf 'upgrade-continuity-probe' | "$from_bin" --store keychain seal --name PROBE)"
echo "ok: released ${from_ver} created master key in temporary Keychain and sealed PROBE"

deliver_check() {
    local bin="$1"
    local store="$2"
    local got
    got="$("$bin" --store "$store" deliver run --name PROBE --env PROBE \
        --envelope-file <(printf '%s' "$envelope") -- /bin/sh -c 'printf %s "$PROBE"')"
    if [[ "$got" != "upgrade-continuity-probe" ]]; then
        echo "FAIL: ${bin} --store ${store} delivered unexpected value" >&2
        exit 1
    fi
}

# 2. Newer released binary reads the Keychain master key without a prompt or exit 77.
deliver_check "$to_bin" keychain
echo "ok: released ${to_ver} --store keychain read master key created by ${from_ver} (exit 0, no prompt)"
deliver_check "$to_bin" auto
echo "ok: released ${to_ver} --store auto read master key created by ${from_ver} (exit 0, no prompt)"

# 3. Exercise mail verbs with the Keychain master key created by the older release.
python3 - "$to_bin" <<'PY'
import base64
import json
import subprocess
import sys

avault = sys.argv[1]

def call(op, payload):
    return subprocess.run(
        [avault, "--store", "keychain", "mail", op],
        input=json.dumps(payload, separators=(",", ":")).encode("utf-8"),
        capture_output=True,
        timeout=15,
    )

s_res = call("provision", {"backend_origin": "https://avibe.bot", "instance_id": "inst-upgrade-a"})
assert s_res.returncode == 0 and s_res.stderr == b"", (s_res.returncode, s_res.stderr)
slot_a = json.loads(s_res.stdout)

r_res = call("provision", {"backend_origin": "https://avibe.bot", "instance_id": "inst-upgrade-b"})
assert r_res.returncode == 0 and r_res.stderr == b"", (r_res.returncode, r_res.stderr)
slot_b = json.loads(r_res.stdout)

att = call("attest", {"slot": slot_a})
assert att.returncode == 0 and att.stderr == b""

letter_id = "11111111-2222-4333-8444-555555555555"
body = b"keychain-upgrade-mail-ok"
sealed = call("seal", {
    "slot": slot_a,
    "recipient": {
        "instance_id": slot_b["instance_id"],
        "seal_key": slot_b["seal_key"],
        "sign_key": slot_b["sign_key"],
        "key_id": slot_b["key_id"],
    },
    "letter_id": letter_id,
    "content": base64.urlsafe_b64encode(body).rstrip(b"=").decode("ascii"),
})
assert sealed.returncode == 0 and sealed.stderr == b""
wire = json.loads(sealed.stdout)["sealed"]

opened = call("open", {"slot": slot_b, "letter": {"letter_id": letter_id, "sealed": wire}})
assert opened.returncode == 0 and opened.stderr == b""
doc = json.loads(opened.stdout)
assert doc["status"] == "opened" and doc["kind"] == 1
assert base64.urlsafe_b64decode(doc["content"] + "=" * (-len(doc["content"]) % 4)) == body

tampered = bytearray(base64.urlsafe_b64decode(wire + "=" * (-len(wire) % 4)))
tampered[-1] ^= 1
bad_wire = base64.urlsafe_b64encode(bytes(tampered)).rstrip(b"=").decode("ascii")
rejected = call("open", {"slot": slot_b, "letter": {"letter_id": letter_id, "sealed": bad_wire}})
assert rejected.returncode == 0 and rejected.stderr == b"" and rejected.stdout == b'{"status":"rejected"}'
print("ok: released mail provision/attest/seal/open passed against Keychain master key")
PY

# 4. Negative control: an unauthorized code identity must still fail with exit 77.
other="$work/avault-other"
cp "$to_bin" "$other"
codesign --force --options runtime --identifier bot.avibe.avault.test-other --sign - "$other"

for store in keychain auto; do
    status=0
    stderr="$("$other" --store "$store" deliver run --name PROBE --env PROBE \
        --envelope-file <(printf '%s' "$envelope") -- /usr/bin/true 2>&1 >/dev/null)" || status=$?
    if [[ "$status" -eq 77 && "$stderr" == *'run `avault key authorize`'* ]]; then
        echo "ok: negative control (--store $store, other code identity) exited 77"
    else
        echo "FAIL: negative control (--store $store) exited $status, expected 77: $stderr" >&2
        exit 1
    fi
done
