import json
from pathlib import Path
import subprocess

ROOT = Path('/home/ubuntu/kubernetes_project')
path = ROOT/'manifests/soar/workflow-complete.json'
w = json.loads(path.read_text())[0]
subprocess.run(['kubectl','exec','-i','-n','soar','deployment/n8n','--','tee','/tmp/workflow-complete.json'],input=path.read_bytes(),stdout=subprocess.DEVNULL,check=True)
subprocess.run(['kubectl','exec','-n','soar','deployment/n8n','--','n8n','import:workflow','--input=/tmp/workflow-complete.json'],check=True)
subprocess.run(['kubectl','exec','-n','soar','deployment/n8n','--','n8n','publish:workflow','--id='+w['id']],check=True)
subprocess.run(['kubectl','rollout','restart','deployment/n8n','-n','soar'],check=True)
subprocess.run(['kubectl','rollout','status','deployment/n8n','-n','soar','--timeout=180s'],check=True)
print('Workflow complete importe et publie:',w['id'],len(w['nodes']),'noeuds')
