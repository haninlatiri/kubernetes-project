"""Human operator command on the VM: python3 approval.py INCIDENT_ID approve|reject."""
import json
from pathlib import Path
import subprocess
import sys
import uuid

if len(sys.argv) != 3 or sys.argv[2] not in ('approve','reject'):
    raise SystemExit('Usage: python3 approval.py INCIDENT_ID approve|reject')
uuid.UUID(sys.argv[1])
key = Path('/home/ubuntu/kubernetes_project/.response-private/approval-key').read_text().strip()
body = json.dumps({'key':key,'incidentId':sys.argv[1],'decision':sys.argv[2]})
code = '''import json,sys,urllib.request
d=json.load(sys.stdin)
key=d.pop('key')
r=urllib.request.Request('http://127.0.0.1:8080/approve',data=json.dumps(d).encode(),headers={'Content-Type':'application/json','X-Approval-Key':key})
print(urllib.request.urlopen(r).read().decode())
'''
p = subprocess.run(['kubectl','exec','-i','-n','soar','deployment/response-api','--','python','-c',code],input=body,text=True)
raise SystemExit(p.returncode)
