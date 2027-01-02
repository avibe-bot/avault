#!/usr/bin/env python3
"""Start a built avault-op the way avault does and see that it lives.

Usage: op-helper-smoke.py PATH-TO-avault-op

It checks two things, without any 1Password account and without the network:
1. With an argument the helper does nothing and exits with status 3.
2. With a token of the right form that no one ever made, `open` answers the fixed code
   `token_refused` with `requests` 0, and the helper ends with status 0. 1Password's core refuses such
   a token by itself, so this answer proves that the WebAssembly runtime inside the helper started.
   On a Mac that is the point: under the hardened runtime it starts only with the one entitlement.
"""
import json
import os
import select
import struct
import subprocess
import sys
import time


def read_exactly(stream, size: int, deadline: float) -> bytes:
    """Read size bytes from the helper's output, or what came before it ended or the deadline passed."""
    data = b""
    while len(data) < size:
        left = deadline - time.monotonic()
        if left <= 0 or not select.select([stream], [], [], left)[0]:
            break
        chunk = os.read(stream.fileno(), size - len(data))
        if not chunk:
            break
        data += chunk
    return data


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    helper = os.path.abspath(sys.argv[1])

    refused = subprocess.run([helper, "--version"], stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
    if refused.returncode != 3 or refused.stdout or refused.stderr:
        print(f"FAIL: with an argument: status {refused.returncode}, {len(refused.stdout)} bytes out", file=sys.stderr)
        return 1
    print("ok: with an argument it does nothing (status 3)")

    request = json.dumps({"op": "open", "id": 1, "token": "ops_" + "a" * 300}).encode()
    process = subprocess.Popen(
        [helper], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env={}, cwd="/"
    )
    # The input stays open until the answer is read: its end is the helper's end, at once.
    deadline = time.monotonic() + 90
    try:
        process.stdin.write(struct.pack(">I", len(request)) + request)
        process.stdin.flush()
        head = read_exactly(process.stdout, 4, deadline)
        size = struct.unpack(">I", head)[0] if len(head) == 4 else 0
        body = read_exactly(process.stdout, size, deadline) if 0 < size <= 1_000_000 else b""
        process.stdin.close()
        status = process.wait(timeout=30)
    except (OSError, subprocess.TimeoutExpired) as error:
        process.kill()
        print(f"FAIL: the helper did not answer and end: {type(error).__name__}", file=sys.stderr)
        return 1
    if not body or len(body) != size:
        process.kill()
        print(f"FAIL: no whole answer within 90 seconds ({len(head)} + {len(body)} bytes)", file=sys.stderr)
        return 1
    answer = json.loads(body)
    expected = {"ok": False, "id": 1, "requests": 0, "code": "token_refused"}
    if answer != expected or status != 0:
        print(f"FAIL: status {status}, answer {answer}", file=sys.stderr)
        return 1
    print("ok: the core started and refused a made-up token (token_refused, nothing sent, status 0)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
