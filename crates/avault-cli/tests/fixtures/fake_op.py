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
assert not set(os.environ) - {'HTTP_PROXY', 'http_proxy', 'HTTPS_PROXY', 'https_proxy',
                              'NO_PROXY', 'no_proxy', 'LC_CTYPE'}
vault = dict(id='abcdefghijklmnopqrstuvwxyz', title='Example')
item = dict(id='a'*26, title='Login', category='Login', updated='2027-01-02T12:00:00Z',
            hosts=['example.org','bad/host','host?secret'])
noise = 'helper-diagnostic-not-for-user'

def trace(word):
    with (root/'trace').open('a') as f:
        print(word, file=f)

def answer(req):
    op = req['op']
    trace(op)
    mode = (root/'mode').read_text()
    version = int((root/'version').read_text())
    if mode == 'pause:'+op:
        trace('paused')
        for _ in range(600):
            if (root/'resume').exists():
                break
            time.sleep(0.01)
    if mode == 'hang:'+op:
        time.sleep(60)
    if mode.startswith(op+':'):
        return dict(ok=False, code=mode.split(':',1)[1], requests=4, retry_after_secs=9, error=noise)
    if op == 'open':
        assert req['token'] == 'ops_synthetic_only'
        if mode == 'choose' and 'vault' not in req:
            return dict(ok=False,code='choose_vault',vaults=[vault,dict(id='b'*26,title='Another')])
        assert req.get('vault',vault['id']) == vault['id']
        return dict(protocol=1,requests=3,vault=dict(vault,content_version=version,active_items=1),may_write=None)
    if op == 'list':
        return dict(content_version=version, entries=[item], title='Example', requests=2)
    if op == 'item':
        return dict(item=dict(item, fields=[dict(id='password',title='Login password',type='Concealed',value=noise)]))
    if op == 'version':
        return dict(content_version=version,active_items=1,title='Example')
    assert op == 'read' and req['item']==item['id']
    values=[]
    for field in req['fields']:
        if field=='otp':
            values.append(dict(field=field,type='Totp',code='654321',period=30))
        else:
            values.append(dict(field=field,type='Concealed',value=base64.b64encode(b'synthetic-field').decode()))
    return dict(values=values,content_version=version,item_version=9,requests=2)

while True:
    prefix=sys.stdin.buffer.read(4)
    if not prefix:
        trace('eof')
        break
    size,=struct.unpack('>I',prefix)
    request=json.loads(sys.stdin.buffer.read(size))
    result=dict(id=request['id'], ok=True, requests=1)
    result.update(answer(request))
    body=json.dumps(result).encode()
    sys.stdout.buffer.write(struct.pack('>I',len(body))+body)
    sys.stdout.buffer.flush()
