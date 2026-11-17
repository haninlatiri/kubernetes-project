import hashlib
import json
from pathlib import Path
import subprocess

ROOT=Path('/home/ubuntu/kubernetes_project')
out=ROOT/'archives/soar-evidence-export.tar.gz'
with out.open('wb') as f:
    subprocess.run(['kubectl','exec','-n','soar','deployment/response-api','--','tar','czf','-','-C','/data','.'],stdout=f,check=True)
digest=hashlib.sha256(out.read_bytes()).hexdigest()
out.with_name(out.name+'.sha256').write_text(digest+'  '+out.name+'\n')
print(json.dumps({'archive':str(out),'sha256':digest,'bytes':out.stat().st_size}))
for deploy,src,needle in [('response-api',ROOT/'workflow_completion/responder.yaml','python:3.12-alpine'),('n8n',ROOT/'manifests/soar/n8n.yaml','docker.n8n.io/n8nio/n8n:stable')]:
    pods=json.loads(subprocess.check_output(['kubectl','get','pods','-n','soar','-l','app='+deploy,'-o','json']))['items']
    ready=next(p for p in pods if not p['metadata'].get('deletionTimestamp'))
    imageid=ready['status']['containerStatuses'][0]['imageID']
    if '@sha256:' in imageid:
        src.write_text(src.read_text().replace(needle,imageid.removeprefix('docker-pullable://')))
        print('Image source fixee par digest : '+deploy)
