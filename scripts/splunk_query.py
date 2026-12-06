#!/usr/bin/env python3
# usage: q.py earliest latest < spl   (runs on splunk01 as root)
import sys,json,ssl,base64,urllib.request,urllib.parse
pw=open('/root/splunk-admin-password').read().strip()
s=sys.stdin.read().strip(); s=s if s.startswith('|') else 'search '+s
r=urllib.request.Request('https://127.0.0.1:8089/services/search/jobs/export',data=urllib.parse.urlencode(dict(search=s,earliest_time=sys.argv[1],latest_time=sys.argv[2],output_mode='json')).encode(),headers={'Authorization':'Basic '+base64.b64encode(f'admin:{pw}'.encode()).decode()})
for l in urllib.request.urlopen(r,context=ssl._create_unverified_context()):
    d=json.loads(l)
    if 'result' in d and not d.get('preview'): print(json.dumps(d['result'])[:700])
    for m in d.get('messages',[]): print('MSG',m)
