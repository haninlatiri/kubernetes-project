import copy
import datetime
import json
from pathlib import Path
import subprocess
import uuid

root=Path('/home/ubuntu/kubernetes_project')
previous=json.loads((root/'backups/workflow-before-layout.json').read_text())[0]
subprocess.run(['kubectl','exec','-n','soar','deployment/n8n','--','n8n','export:workflow','--id=ExsGEJYQ25KFZ78y','--output=/tmp/layout-rollback-current.json'],check=True)
raw=subprocess.check_output(['kubectl','exec','-n','soar','deployment/n8n','--','cat','/tmp/layout-rollback-current.json'])
stamp=datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
(root/('backups/workflow-before-layout-rollback-'+stamp+'.json')).write_bytes(raw)
current=json.loads(raw)[0]
restored=copy.deepcopy(current)
old={n['id']:n for n in previous['nodes']}
count=0
for node in restored['nodes']:
    prior=old.get(node['id'])
    if not prior:continue
    node['position']=prior['position']
    if node['type']=='n8n-nodes-base.stickyNote':
        node['parameters']=copy.deepcopy(prior['parameters'])
    count+=1

def logic(w):
    return {'connections':w['connections'],'nodes':[{k:v for k,v in n.items() if k!='position'} for n in w['nodes'] if n['type']!='n8n-nodes-base.stickyNote']}
assert logic(current)==logic(restored),'Modification inattendue de la logique'
restored['active']=False
restored['versionId']=str(uuid.uuid4())
path=root/'manifests/soar/workflow-complete.json'
path.write_text(json.dumps([restored],ensure_ascii=False,indent=2))
subprocess.run(['kubectl','exec','-i','-n','soar','deployment/n8n','--','tee','/tmp/workflow-layout-restored.json'],input=path.read_bytes(),stdout=subprocess.DEVNULL,check=True)
subprocess.run(['kubectl','exec','-n','soar','deployment/n8n','--','n8n','import:workflow','--input=/tmp/workflow-layout-restored.json'],check=True)
subprocess.run(['kubectl','exec','-n','soar','deployment/n8n','--','n8n','publish:workflow','--id='+restored['id']],check=True)
print(json.dumps({'layoutRestored':True,'nodesRestored':count,'logicUnchanged':True}))
