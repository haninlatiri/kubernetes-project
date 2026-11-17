import json
from pathlib import Path
import subprocess

code=r'''
const {DatabaseSync}=require('node:sqlite');
const db=new DatabaseSync('/home/node/.n8n/database.sqlite',{readOnly:true});
const w=db.prepare('SELECT name,active,nodes FROM workflow_entity WHERE id=?').get('ExsGEJYQ25KFZ78y');
const rows=db.prepare('SELECT id,status,mode,startedAt,stoppedAt FROM execution_entity WHERE workflowId=? ORDER BY id DESC LIMIT 400').all('ExsGEJYQ25KFZ78y');
for(const e of rows){const d=db.prepare('SELECT data FROM execution_data WHERE executionId=?').get(e.id);e.details=d?.data;}
console.log(JSON.stringify({workflow:{name:w.name,active:w.active,nodes:JSON.parse(w.nodes).length},executions:rows}));
db.close();
'''
raw=subprocess.check_output(['kubectl','exec','-n','soar','deployment/n8n','--','node','-e',code])
all_data=json.loads(raw)

def unflatten(text):
    a=json.loads(text)
    if not isinstance(a,list): return a
    memo={}
    def value(x):
        if isinstance(x,str) and x.isdigit() and int(x)<len(a): return get(int(x))
        if isinstance(x,list): return [value(v) for v in x]
        if isinstance(x,dict): return {k:value(v) for k,v in x.items()}
        return x
    def get(i):
        if i in memo:return memo[i]
        item=a[i]
        if isinstance(item,dict):
            out={};memo[i]=out;out.update({k:value(v) for k,v in item.items()});return out
        if isinstance(item,list):
            out=[];memo[i]=out;out.extend(value(v) for v in item);return out
        return item
    return get(0)

for e in all_data['executions']:
    text=e.pop('details',None)
    if not text:continue
    details=unflatten(text)
    run=details.get('resultData',{}).get('runData',{})
    e['executedNodes']=list(run)
    e['completedResponse']='Bilan incident termine' in run
    e['error']=details.get('resultData',{}).get('error',{}).get('message')
path=Path('/home/ubuntu/kubernetes_project/reports/n8n-execution-verification.json')
all_data['scannedExecutions']=len(all_data['executions'])
all_data['executions']=[e for e in all_data['executions'] if e.get('completedResponse') or e.get('error')][-12:]
path.write_text(json.dumps(all_data,indent=2,ensure_ascii=False))
print(json.dumps(all_data,indent=2,ensure_ascii=False))
assert all_data['workflow']['nodes']==29
assert any(e['status']=='success' and e.get('completedResponse') for e in all_data['executions']), 'Aucune execution complete reussie observee'
