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


def call(payload, lifetime=None, command=False, private=False):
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
    out, err = p.communicate(json.dumps(payload).encode(), timeout=75)
    assert p.returncode == 0 and not err
    if command:
        assert out == b'child-stream'
        with reader:
            out = reader.read()
    # Only the explicit consumer gets an injected value. No diagnostics even on failure.
    assert b'SECRETVALUE' not in out and b'ops_' not in out
    reply = json.loads(out)
    assert sum(reply['requests_by_source'].values()) == reply['requests']
    if not reply['ok'] and reply.get('code') not in ('cannot_open', 'not_to_file', 'helper_unavailable'):
        raise AssertionError(fixed_failure(reply))
    assert reply['one_shot_sources'] == ([source] if private else [])
    return reply


def fixed_failure(reply):
    # Fixed diagnostics only; never include payloads or responses in assertion errors.
    codes = ('helper_unavailable', 'pipe_untrusted', 'cannot_open', 'session_unavailable',
             'failed', 'busy', 'token_refused', 'unreachable')
    code = reply.get('code')
    stage = {0: 'before open', 1: 'open dispatched', 2: 'open answered'}.get(reply.get('requests'), 'other')
    return (code if code in codes else 'unexpected result', stage)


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


def deny_write():
    # An actual own-SID pipe with READ_CONTROL but no data writes. This is not
    # a simulation of Windows integrity levels; those need a separate machine test.
    class Attributes(ctypes.Structure):
        _fields_ = [('size', ctypes.c_ulong), ('descriptor', ctypes.c_void_p), ('inherit', ctypes.c_int)]

    sid = os.environ['AVAULT_PAIR_TEST_SID']
    descriptor = ctypes.c_void_p()
    security = ctypes.WinDLL('advapi32', use_last_error=True)
    if not security.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            f'O:{sid}D:P(A;;GR;;;{sid})', 1, ctypes.byref(descriptor), None):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        attrs = Attributes(ctypes.sizeof(Attributes), descriptor, 0)
        kernel.CreateNamedPipeW.restype = ctypes.c_void_p
        name = rf'\\.\pipe\avault-op-v1-{sid}-{source}'
        server = kernel.CreateNamedPipeW(name, 0x80003, 8, 1, 4096, 4096, 0, ctypes.byref(attrs))
        if server == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        return ctypes.c_void_p(server)
    finally:
        kernel.LocalFree(descriptor)


def period_change(field, private):
    # Real period rollover (the fixture's period is 60). Start 35 seconds before
    # the boundary. Nothing may hold the sole connection during the wait.
    # The offline peer deliberately spends eight seconds in each SDK open.
    time.sleep(((17 if private else 25) - time.time()) % 60)
    request = dict(field, type='totp', field_id='TOTP_x', min_ttl_secs=40)
    starts = []
    costs = []
    for second in (False, True):
        read, life = pipe()
        denied = deny_write() if private else None
        try:
            ready = call({'type': 'source.ensure', 'envelope': field['source_envelope']}, read, private=private)
        finally:
            if denied:
                kernel.CloseHandle(denied)
        starts.extend(ready['one_shot_sources'])
        costs.append(ready['requests'])
        launch = ready['result']
        assert launch['started'] is private
        payload = dict(request, after_wait=second)
        if private:
            h = process(launch['pid'])
            payload = {'once': {source: launch['once']}, 'request': payload}
        answer = call(payload, private=private)
        costs.append(answer['requests'])
        if private:
            ended(h)  # client EOF alone must retire it, before the service closes its end
        life.close()
        result = answer['result']
        if not second:
            assert set(result) == {'next_period'}
            delay = result['next_period'] - time.time()
            assert 20 < delay <= 40
            time.sleep(delay + 0.025)
        else:
            assert result['code'] == '492817' and result['remaining_seconds'] >= 40
    assert starts == ([source, source] if private else [])
    # A cold private use also lists once. A shared use pays only the two reads.
    assert costs == ([2, 3, 2, 3] if private else [0, 2, 0, 2])


def main():
    key = call({'type': 'source.challenge', 'source_id': source, 'approval': approval})['result']
    print(json.dumps({'public_key': key['public_key'], 'approval': approval, 'source_id': source}), flush=True)
    blind = json.loads(sys.stdin.readline())
    request = {'type': 'source.connect', 'source_id': source, 'approval': approval,
               'blind_box': blind, 'protected_receiver': key['protected_receiver']}
    read, life = pipe()
    answer = call(request, read)
    assert answer['ok'], fixed_failure(answer)
    assert answer['requests'] == 2, 'unexpected discovery cost'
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
    period_change(field, private=False)
    assert call({'type': 'source.forget', 'source_id': source})['ok']
    ended(h)
    life.close()
    period_change(field, private=True)
    unavailable = call(dict(status, probe=True))
    assert unavailable['code'] == 'helper_unavailable' and not unavailable['requests']
    ensure = {'type': 'source.ensure', 'envelope': sealed}
    pipes = [pipe(), pipe()]
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as workers:
        jobs = [workers.submit(call, ensure, read) for read, _ in pipes]
        results = [job.result() for job in jobs]
    for result in results:
        assert result['ok'], fixed_failure(result)
    assert sorted(r['requests'] for r in results) == [0, 2]
    (winner,) = [i for i, r in enumerate(results) if r['result']['started']]
    h = process(results[winner]['result']['pid'])
    pipes[1 - winner][1].close()
    assert call(dict(status, probe=True))['ok']
    pipes[winner][1].close()
    ended(h)
    assert call(dict(status, probe=True))['code'] == 'helper_unavailable'


if __name__ == '__main__':
    main()
