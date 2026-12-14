#!/usr/bin/env bash
# End-to-end check of the Keychain authorization contract against a real, temporary keychain:
# a binary whose code identity differs from the one that created the master-key item must fail
# without a prompt, with exit status 77 (keychain_authorization_required) and the
# `avault key authorize` hint. See docs/DESIGN.md, Appendix C, "Keychain authorization".
#
# It swaps the user's default keychain and search list for a throwaway keychain while it runs,
# so it refuses to run outside GitHub Actions. It never touches a real bot.avibe.avault item.
#
# Usage: tests/macos-keychain-authorization.sh path/to/avault
set -euo pipefail

if [[ "${GITHUB_ACTIONS:-}" != "true" ]]; then
    echo "refusing to run outside GitHub Actions: this replaces the user's default keychain" >&2
    exit 2
fi
if [[ $# -ne 1 ]]; then
    echo "usage: $0 path/to/avault" >&2
    exit 2
fi

work="$(mktemp -d "${RUNNER_TEMP:-/tmp}/avault-keychain-authorization.XXXXXX")"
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

# Two code identities: the creator owns the item, the other one was never approved.
creator="$work/avault-creator"
other="$work/avault-other"
cp "$1" "$creator"
cp "$1" "$other"
codesign --force --options runtime --identifier bot.avibe.avault.test-creator --sign - "$creator"
codesign --force --options runtime --identifier bot.avibe.avault.test-other --sign - "$other"

export AVAULT_HOME="$work/home"
envelope="$(printf 'not-a-secret' | "$creator" --store keychain seal --name PROBE)"
deliver() {
    "$1" "${@:2}" deliver run --name PROBE --env PROBE \
        --envelope-file <(printf '%s' "$envelope") -- /usr/bin/true
}
deliver "$creator" --store keychain
echo "ok: the creating binary reads the master key"

system_key=sys.im.probe.default.token
system_envelope="$(printf 'not-a-secret' | "$creator" --store keychain system seal --key "$system_key")"

check_denied() {
    local label="$1" status=0 stderr
    shift
    stderr="$("$@" 2>&1 >/dev/null)" || status=$?
    if [[ "$status" -eq 77 && "$stderr" == *'run `avault key authorize`'* ]]; then
        echo "ok: $label without authorization exits 77 with the authorize hint"
    else
        echo "FAIL: $label exited $status, expected 77 with the authorize hint" >&2
        failures=$((failures + 1))
    fi
}
failures=0
for store in keychain auto; do
    check_denied "$store deliver" deliver "$other" --store "$store"
    check_denied "$store system seal" "$other" --store "$store" system seal --key "$system_key" <<< 'not-a-secret'
    check_denied "$store system unseal" "$other" --store "$store" system unseal --key "$system_key" <<< "$system_envelope"
done

# Exercise `rebox-key` (all 3 modes + negative wrong-pubkey + unauthorized exit-77) against the
# real temporary macOS Keychain (never touches machine.key file storage).
if [[ -e "$AVAULT_HOME/machine.key" ]]; then
    echo "FAIL: unexpected file master key $AVAULT_HOME/machine.key exists during keychain test" >&2
    failures=$((failures + 1))
fi

recipient_pk_b64="hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo="

secp_created="$("$creator" --store keychain keypair generate --name KC_SECP --curve secp256k1)"
ed_created="$("$creator" --store keychain keypair generate --name KC_ED --curve ed25519)"
hd_created="$(python3 -c 'import sys; sys.stdout.buffer.write(bytes([0x4b] * 64))' | \
    "$creator" --store keychain keypair import --name KC_HD --type hd-seed --format raw-seed)"

python3 - "$creator" "$other" "$recipient_pk_b64" "$secp_created" "$ed_created" "$hd_created" <<'PY' || failures=$((failures + 1))
import json
import subprocess
import sys

creator, other, recipient_pk_b64, secp_raw, ed_raw, hd_raw = sys.argv[1:7]
secp = json.loads(secp_raw)
ed = json.loads(ed_raw)
hd = json.loads(hd_raw)
acct0 = hd["accounts"][0]

cases = [
    (
        "keypair-secp256k1",
        {
            "request_id": "kc_rk_secp_1",
            "recipient_public_key": recipient_pk_b64,
            "mode": "keypair-secp256k1",
            "name": "KC_SECP",
            "envelope": secp["envelope"],
            "expected_public_key": secp["public_key"],
        },
    ),
    (
        "keypair-ed25519",
        {
            "request_id": "kc_rk_ed_1",
            "recipient_public_key": recipient_pk_b64,
            "mode": "keypair-ed25519",
            "name": "KC_ED",
            "envelope": ed["envelope"],
            "expected_public_key": ed["public_key"],
        },
    ),
    (
        "hd-seed",
        {
            "request_id": "kc_rk_hd_1",
            "recipient_public_key": recipient_pk_b64,
            "mode": "hd-seed",
            "name": "KC_HD",
            "envelope": hd["envelope"],
            "expected_account0": {
                "evm": acct0["evm"],
                "bitcoin": acct0["bitcoin"],
                "solana": acct0["solana"],
            },
        },
    ),
]

for mode, req in cases:
    proc = subprocess.run(
        [creator, "--store", "keychain", "rebox-key"],
        input=json.dumps(req).encode("utf-8"),
        capture_output=True,
    )
    if proc.returncode != 0:
        raise SystemExit(f"FAIL: rebox-key {mode} exited {proc.returncode}: {proc.stderr.decode('utf-8', 'replace')}")
    parsed = json.loads(proc.stdout.decode("utf-8"))
    if parsed.get("name") != req["name"] or parsed.get("mode") != mode:
        raise SystemExit(f"FAIL: rebox-key {mode} unexpected response header: {parsed}")
    bb = parsed.get("blind_box") or {}
    if bb.get("scheme") != "hpke-x25519-hkdfsha256-aes256gcm-v1" or not bb.get("enc") or not bb.get("ct"):
        raise SystemExit(f"FAIL: rebox-key {mode} missing blind_box fields: {parsed}")
    print(f"ok: --store keychain rebox-key {mode} succeeded against real temporary Keychain")

# Negative #1: wrong expected_public_key must fail closed (exit 70, empty stdout)
bad_req = dict(cases[1][1])
bad_req["request_id"] = "kc_rk_ed_bad_pk"
bad_pk = bytearray.fromhex(bad_req["expected_public_key"])
bad_pk[0] ^= 0xFF
bad_req["expected_public_key"] = bad_pk.hex()
bad_proc = subprocess.run(
    [creator, "--store", "keychain", "rebox-key"],
    input=json.dumps(bad_req).encode("utf-8"),
    capture_output=True,
)
if bad_proc.returncode != 70 or bad_proc.stdout:
    raise SystemExit(
        f"FAIL: rebox-key wrong expected_public_key exited {bad_proc.returncode} stdout={bad_proc.stdout!r} stderr={bad_proc.stderr!r}"
    )
print("ok: --store keychain rebox-key rejects wrong expected_public_key (exit 70, empty stdout)")

# Negative #2: unauthorized binary calling rebox-key must exit 77 with authorize hint and empty stdout
for store in ("keychain", "auto"):
    unauth_proc = subprocess.run(
        [other, "--store", store, "rebox-key"],
        input=json.dumps(cases[0][1]).encode("utf-8"),
        capture_output=True,
    )
    unauth_err = unauth_proc.stderr.decode("utf-8", "replace")
    if unauth_proc.returncode != 77 or unauth_proc.stdout or "run `avault key authorize`" not in unauth_err:
        raise SystemExit(
            f"FAIL: unauthorized {store} rebox-key exited {unauth_proc.returncode} stdout={unauth_proc.stdout!r} stderr={unauth_err!r}"
        )
    print(f"ok: --store {store} rebox-key without authorization exits 77 with authorize hint")
PY

exit "$failures"
