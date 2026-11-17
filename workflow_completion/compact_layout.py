"""Update canvas positions only; verify node logic and graph are unchanged."""
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import uuid

ROOT=Path('/home/ubuntu/kubernetes_project')
original=json.loads((ROOT/'backups/workflow-before-layout.json').read_text())[0]
workflow=copy.deepcopy(original)
rows=[
 ['Recevoir alerte Falco','Valider alerte','Alerte acceptee ?','Lire pod Kubernetes','Identite et UID verifies ?','Evenement ignore'],
 ['Politique dev ou prod','Politique valide ?','Approbation production requise ?','Isoler pod par label','Isoler pod par label - OK ?'],
 ['Verifier quarantaine','Verifier quarantaine - OK ?','Collecter preuves sur volume dedie','Collecter preuves sur volume dedie - OK ?','Verifier empreintes et archiver','Verifier empreintes et archiver - OK ?'],
 ['Remplacer pod - precondition UID','Remplacer pod - precondition UID - OK ?','Verifier nouveau pod et service','Verifier nouveau pod et service - OK ?','Bilan incident termine'],
 ['Attendre approbation humaine','Consulter decision humaine','Approbation accordee ?','Approbation encore en attente ?','Enregistrer echec - conserver preuves','Intervention requise'],
]
positions={name:[col*220,row*220] for row,names in enumerate(rows) for col,name in enumerate(names)}
for node in workflow['nodes']:
    if node['name'] in positions:
        node['position']=positions[node['name']]
    elif node['type']=='n8n-nodes-base.stickyNote':
        node['position']=[-40,-175]
        node['parameters']={'content':'## Réponse Kubernetes — lecture par lignes\n**1. Réception et identité** → **2. Décision et quarantaine** → **3. Vérification et preuves** → **4. Remplacement et service**\n**Ligne du bas :** approbation humaine et traitement des échecs. Compte limité à lab-dev. Les preuves sont vérifiées avant toute suppression.', 'width':1320,'height':145,'color':4}
    else:
        raise RuntimeError('Noeud inattendu : '+node['name'])

def logical(w):
    ns=[]
    for n in w['nodes']:
        if n['type']=='n8n-nodes-base.stickyNote':continue
        v={k:x for k,x in n.items() if k!='position'}
        ns.append(v)
    return {'nodes':ns,'connections':w['connections']}

assert logical(original)==logical(workflow),'La logique a change'
workflow['versionId']=str(uuid.uuid4())
workflow['active']=False
out=ROOT/'manifests/soar/workflow-complete.json'
out.write_text(json.dumps([workflow],ensure_ascii=False,indent=2))
subprocess.run(['kubectl','exec','-i','-n','soar','deployment/n8n','--','tee','/tmp/workflow-compact.json'],input=out.read_bytes(),stdout=subprocess.DEVNULL,check=True)
subprocess.run(['kubectl','exec','-n','soar','deployment/n8n','--','n8n','import:workflow','--input=/tmp/workflow-compact.json'],check=True)
subprocess.run(['kubectl','exec','-n','soar','deployment/n8n','--','n8n','publish:workflow','--id='+workflow['id']],check=True)
print(json.dumps({'nodes':len(workflow['nodes']),'rows':5,'logicUnchanged':True,'widthApprox':1320,'heightApprox':1150},ensure_ascii=False))
