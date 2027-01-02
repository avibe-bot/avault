"""Isolated Windows launch harness: only a pinned Go test peer, no external service."""
import base64
import concurrent.futures
import ctypes
import json
import msvcrt
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time


root = Path(os.environ['AVAULT_PAIR_TEST'])
exe = root / 'avault.exe'
home = root / 'home'
source = secrets.token_hex(16)
approval = {'nonce': base64.b64encode(os.urandom(16)).decode(), 'expires_at_unix': int(time.time()) + 180}


def pipe():
    read, write = os.pipe()
    return os.fdopen(read, 'rb', buffering=0), os.fdopen(write, 'wb', buffering=0)


def call(payload, lifetime=None, command=False):
    env = dict(os.environ, AVAULT_HOME=str(home), AVAULT_STORE='file')
    info = subprocess.STARTUPINFO()
    if command:
        reader, writer = pipe()
    handle = writer if command else lifetime
    if handle is not None:
        h = msvcrt.get_osfhandle(handle.fileno())
        os.set_handle_inheritable(h, True)
        info.lpAttributeList = {'handle_list': [h]}
        env['AVAULT_SOURCE_RESULT' if command else 'AVAULT_OP_LIFETIME'] = str(h)
    try:
        p = subprocess.Popen([exe, 'source', 'exchange'], startupinfo=info, env=env,
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    finally:
        if handle is not None:
            handle.close()
    out, err = p.communicate(json.dumps(payload).encode(), timeout=30)
    assert p.returncode == 0 and not err
    if command:
        assert out == b'child-stream'
        with reader:
            out = reader.read()
    # Only the explicit consumer gets an injected value. No diagnostics even on failure.
    assert b'SECRETVALUE' not in out and b'ops_' not in out
    reply = json.loads(out)
    assert sum(reply['requests_by_source'].values()) == reply['requests']
    assert reply['one_shot_sources'] == []
    return reply


kernel = ctypes.WinDLL('kernel32', use_last_error=True)
kernel.OpenProcess.restype = ctypes.c_void_p


def process(pid):
    h = kernel.OpenProcess(0x100000, 0, pid)  # SYNCHRONIZE only
    assert h
    return ctypes.c_void_p(h)


def ended(h):
    try:
        assert kernel.WaitForSingleObject(h, 5000) == 0
    finally:
        kernel.CloseHandle(h)


def main():
    key = call({'type': 'source.challenge', 'source_id': source, 'approval': approval})['result']
    print(json.dumps({'public_key': key['public_key'], 'approval': approval, 'source_id': source}), flush=True)
    blind = json.loads(sys.stdin.readline())
    request = {'type': 'source.connect', 'source_id': source, 'approval': approval,
               'blind_box': blind, 'protected_receiver': key['protected_receiver']}
    read, life = pipe()
    answer = call(request, read)
    assert answer['ok'] and answer['requests'] == 2
    h = process(answer['result']['pid'])
    sealed = answer['result']['envelope']
    assert sealed['scheme'] == json.loads(sealed['wrap_meta'])['scheme'] == 'machine-dpapi-aesgcm-v1'
    assert kernel.WaitForSingleObject(h, 0) == 258  # captured launcher pipes reached EOF first
    status = {'type': 'source.status', 'envelope': sealed, 'probe': False}
    assert call(status)['result']['vaults'][0]['content_version'] is None
    bad = call(dict(status, probe=True, envelope=dict(sealed, scheme='machine-aesgcm-v1')))
    assert bad['code'] == 'cannot_open' and bad['requests'] == 0
    assert call(dict(status, probe=True))['requests'] == 1
    vault = sealed['vaults'][0]
    listed = call({'type': 'source.list', 'envelope': sealed, 'vault_id': vault})
    item = listed['result']['entries'][0]['id']
    info = call({'type': 'source.item', 'envelope': sealed, 'vault_id': vault, 'item_id': item})
    assert info['ok'] and any(f['id'] == 'password' for f in info['result']['fields'])
    field = {'name': 'LOGIN', 'tier': 'source', 'source_envelope': sealed,
             'vault_id': vault, 'item_id': item, 'field_id': 'password'}
    rejected = call({'type': 'deliver.inject', 'secrets': [field], 'path': str(root/'never')})
    assert rejected['code'] == 'not_to_file' and not (root/'never').exists()
    command = [sys.executable, '-IBS', '-c',
               'import os, sys; assert os.environ["LOGIN"] == "SECRETVALUE"; sys.stdout.write("child-stream")']
    run = {'type': 'deliver.run', 'command': command, 'secrets': [dict(field, env='LOGIN')]}
    for _ in range(10):
        reply = call(run, command=True)
        assert reply['result']['exit_code'] == 0 and reply['requests_by_source'] == {source: 2}
    assert call(dict(field, type='totp', field_id='TOTP_x'))['result']['code'] == '492817'
    assert call({'type': 'source.forget', 'source_id': source})['ok']
    ended(h)
    life.close()
    unavailable = call(dict(status, probe=True))
    assert unavailable['code'] == 'helper_unavailable' and not unavailable['requests']
    ensure = {'type': 'source.ensure', 'envelope': sealed}
    pipes = [pipe(), pipe()]
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as workers:
        jobs = [workers.submit(call, ensure, read) for read, _ in pipes]
        results = [job.result() for job in jobs]
    assert sum(r['requests'] for r in results) == 2
    (winner,) = [i for i, r in enumerate(results) if r['result']['started']]
    h = process(results[winner]['result']['pid'])
    pipes[1 - winner][1].close()
    assert call(dict(status, probe=True))['ok']
    pipes[winner][1].close()
    ended(h)
    assert call(dict(status, probe=True))['code'] == 'helper_unavailable'


if __name__ == '__main__':
    main()
