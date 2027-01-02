"""Unit-test pipe peer. No SDK, accounts or network; trace only operation names."""
import base64
import json
import os
from pathlib import Path
import struct
import sys
import time

root = Path(sys.argv[1])
assert os.getcwd() == '/'
# The macOS /usr/bin/python3 launcher adds its own variables after exec.
# Test the exact allowlist at Rust's Command boundary, not inside Python.
assert 'TEST_SOURCE_PARENT' not in os.environ
os.write(2, b'fake-crash-diagnostic\n')
assert os.path.samestat(os.fstat(2), os.stat('/dev/null'))
vault = dict(id='abcdefghijklmnopqrstuvwxyz', title='Example')
item = dict(id='a'*26, title='Login', category='Login', updated='2027-01-02T12:00:00Z',
            hosts=['example.org','bad/host','host?secret'])
noise = 'helper-diagnostic-not-for-user'

def trace(word):
    with (root/'trace').open('a') as f:
        print(word, file=f)

second = False
mismatched = False
seen = {}

def answer(req):
    global second, mismatched
    op = req['op']
    trace(op)
    mode = (root/'mode').read_text()
    version = int((root/'version').read_text())
    if second and mode == 'second:limit' and op == 'read':
        return dict(ok=False, code='limit', requests=1, retry_after_secs=9)
    if second and mode == 'second:pause':
        mode = 'pause:read'
    if mode == 'pause:'+op:
        trace('paused')
        for _ in range(600):
            if (root/'resume').exists():
                mode = (root/'mode').read_text()
                break
            time.sleep(0.01)
    if mode == 'exit-once:'+op and not (root/'exited').exists():
        (root/'exited').touch()
        os._exit(0)
    if mode == 'exit:'+op:
        os._exit(0)
    if mode == 'partial:'+op:
        os.write(1, b'\x00')
        os._exit(0)
    if mode == 'hang:'+op:
        time.sleep(60)
    if mode.startswith(op+':'):
        return dict(ok=False, code=mode.split(':',1)[1], requests=4, retry_after_secs=9,
                    statuses=[403, 429], error=noise)
    other_version = int((root/'other_version').read_text()) if (root/'other_version').exists() else 7
    vaults = [dict(vault,content_version=version,active_items=1),
              dict(id='z'*26,title='Second',content_version=other_version,active_items=2)]
    if mode == 'gone':
        vaults = vaults[1:]
    if mode == 'extra:'+op:
        # Well-formed, sorted, but not a subset of the authenticated ids.
        vaults.insert(1, dict(id='b'*26, title='Unbound', content_version=1, active_items=1))
    if op in ('open', 'version'):
        for v in vaults:
            seen[v['id']] = max(v['content_version'], seen.get(v['id'], 0))
    if op == 'open':
        second = req['token'] == 'ops_second_only'
        assert second or req['token'] == 'ops_synthetic_only'
        assert 'vault' not in req
        if 'vaults' in req:
            assert req['vaults'] == [vault['id'], 'z'*26]
            trace('bound')
        else:
            trace('discover')
        return dict(protocol=1,proof=True,requests=8,vaults=vaults,may_write=None)
    if op == 'version':
        assert set(req) == {'id','op'}
        return dict(vaults=vaults,proof=True)
    assert req['vault'] in (vault['id'], 'z'*26)
    if req['vault'] not in [v['id'] for v in vaults]:
        return dict(ok=False,code='vault_gone')
    if req['vault'] == 'z'*26:
        version = other_version
    if op == 'list':
        seen[req['vault']] = max(version, seen.get(req['vault'], 0))
        title = next(v['title'] for v in vaults if v['id'] == req['vault'])
        return dict(content_version=version, proof=True, entries=[item], title=title, requests=2)
    if req['item'] != item['id']:
        return dict(ok=False,code='not_found')
    if mode == 'higher':
        seen[req['vault']] = version
    proof = 'proven' not in req or req['proven'] < seen.get(req['vault'], 0)
    if not proof:
        assert type(req['proven']) is int
        trace('proven')
        version = req['proven']
        if mode == 'mismatch' and not mismatched:
            version += 1
            mismatched = True
    seen[req['vault']] = max(req.get('proven', version), seen.get(req['vault'], 0))
    if op == 'item':
        return dict(content_version=version,proof=proof,item=dict(item, version=9, fields=[dict(id='password',title='Login password',type='Concealed',value=noise)]))
    assert op == 'read' and 1 <= len(set(req['fields'])) == len(req['fields']) <= 128
    values=[]
    for field in req['fields']:
        if field == 'duplicate':
            values.append(dict(field=field,failed=True))
        elif field=='otp':
            values.append(dict(field=field,type='Totp',code='654321',period=30))
        else:
            value = b'changed' if version == 8 and req['vault'] == 'z'*26 else b'synthetic-field'
            if second:
                value = b'second-field'
            values.append(dict(field=field,type='Concealed',value=base64.b64encode(value).decode()))
    return dict(values=values,content_version=version,proof=proof,item_version=9,requests=2 if proof else 1)

while True:
    prefix=sys.stdin.buffer.read(4)
    if not prefix:
        trace('eof')
        os._exit(0)
    size,=struct.unpack('>I',prefix)
    request=json.loads(sys.stdin.buffer.read(size))
    result=dict(id=request['id'], ok=True, requests=1)
    result.update(answer(request))
    body=json.dumps(result).encode()
    sys.stdout.buffer.write(struct.pack('>I',len(body))+body)
    sys.stdout.buffer.flush()
    if not result['ok'] and (request['op'] == 'open' or
            result['code'] in ('revoked', 'token_refused', 'too_many_vaults') or
            (request['op'] == 'version' and result['code'] == 'vault_gone')):
        trace('ended')
        os._exit(0)
