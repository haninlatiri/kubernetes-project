"""Run on the VM. Never prints credential values."""
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess

ROOT = Path('/home/ubuntu/kubernetes_project')
SRC = ROOT / 'workflow_completion'

def run(args, data=None):
    return subprocess.check_output(args, input=data)

os.umask(0o077)
private = ROOT / '.response-private'
private.mkdir(exist_ok=True)
approval = private / 'approval-key'
if not approval.exists():
    approval.write_text(secrets.token_hex(32))
s = json.loads(run(['kubectl','get','secret','n8n-webhook-auth','-n','falco','-o','json']))
header = base64.b64decode(s['data']['webhook-headers']).decode()
key = header.split(':', 1)[1].strip()
if len(key) < 32:
    raise RuntimeError('Webhook secret absent ou invalide')
secret = {'apiVersion':'v1','kind':'Secret','metadata':{'name':'response-api-auth','namespace':'soar'},
          'type':'Opaque','stringData':{'soar-key':key,'approval-key-hash':hashlib.sha256(approval.read_bytes()).hexdigest()}}
run(['kubectl','apply','-f','-'], json.dumps(secret).encode())
cm = run(['kubectl','create','configmap','response-api-code','-n','soar',
          '--from-file=responder.py='+str(SRC/'responder.py'),'--dry-run=client','-o','json'])
run(['kubectl','apply','-f','-'], cm)
print(run(['kubectl','apply','-f',str(SRC/'responder.yaml')]).decode())
print(run(['kubectl','rollout','status','deployment/response-api','-n','soar','--timeout=180s']).decode())
# Preserve the digest and DB_PORT changes in the source manifest without changing its Secret.
dvwa = ROOT/'manifests/dvwa/dvwa.yaml'
text = dvwa.read_text()
text = text.replace('image: ghcr.io/digininja/dvwa:latest', 'image: ghcr.io/digininja/dvwa@sha256:8029450682bd70e2e8cd1ffe8e46dd1885ff2a913296091cebfa8ba0a7d36498')
if 'name: DB_PORT' not in text:
    text = text.replace('            - name: DB_SERVER', '            - name: DB_PORT\n              value: "3306"\n            - name: DB_SERVER')
dvwa.write_text(text)
print('Configuration source DVWA synchronisee. Aucune cle affichee.')
