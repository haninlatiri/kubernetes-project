import copy
import json
from pathlib import Path
import uuid

ROOT = Path('/home/ubuntu/kubernetes_project')
originals = json.loads((ROOT/'backups/workflows-before-completion.json').read_text())
original = next(w for w in originals if w['name'] == 'Kubernetes - Reponse aux incidents')
byname = {n['name']: n for n in original['nodes']}
webhook = copy.deepcopy(next(n for n in original['nodes'] if n['type'] == 'n8n-nodes-base.webhook'))
validator = copy.deepcopy(byname['Valider alerte'])
accepted = copy.deepcopy(byname['Alerte acceptee ?'])
webhook['position'] = [0, 0]
validator['position'] = [240, 0]
accepted['position'] = [480, 0]
header_credential = webhook['credentials']
nodes = [webhook, validator, accepted]
connections = {}


def connect(source, target, output=0):
    con = connections.setdefault(source, {'main': []})['main']
    while len(con) <= output:
        con.append([])
    con[output].append({'node':target,'type':'main','index':0})


def add(name, typ, parameters, position, version=1):
    n = dict(id=str(uuid.uuid4()),name=name,type=typ,typeVersion=version,parameters=parameters,position=position)
    nodes.append(n)
    return n


def api(name, action, x, y, body='={{ JSON.stringify($json) }}'):
    n = add(name,'n8n-nodes-base.httpRequest',{
        'method':'POST','url':'http://response-api.soar.svc.cluster.local:8080/'+action,
        'authentication':'genericCredentialType','genericAuthType':'httpHeaderAuth',
        'sendBody':True,'specifyBody':'json','jsonBody':body,
        'options':{'timeout':200000,'redirect':{'redirect':{'followRedirects':False}}}}, [x,y],4.2)
    n['credentials'] = copy.deepcopy(header_credential)
    n['onError'] = 'continueRegularOutput'
    return n


def branch(name, expression, x, y):
    return add(name,'n8n-nodes-base.if',{
        'conditions':{'options':{'caseSensitive':True,'leftValue':'','typeValidation':'strict','version':2},
        'conditions':[{'id':str(uuid.uuid4()),'leftValue':expression,'rightValue':'',
                       'operator':{'type':'boolean','operation':'true','singleValue':True}}], 'combinator':'and'},
        'options':{}},[x,y],2.2)


connect(webhook['name'],validator['name'])
connect(validator['name'],accepted['name'])
ignored = add('Evenement ignore','n8n-nodes-base.code',{'mode':'runOnceForEachItem',
    'jsCode':"return {json:{status:'ignored', reason:$json.reason || 'Evenement hors perimetre ou doublon', duplicate:$json.duplicate === true, recordedAt:new Date().toISOString()}};"},[750,260],2)
connect(accepted['name'],ignored['name'],1)
read = api('Lire pod Kubernetes','context',720,-100)
connect(accepted['name'],read['name'])
context_ok = branch('Identite et UID verifies ?', '={{ $json.ok === true }}',960,-100)
connect(read['name'],context_ok['name'])
connect(context_ok['name'],ignored['name'],1)

fail_body = "={{ JSON.stringify({incidentId: $('Lire pod Kubernetes').first().json.incidentId, reason: $json.reason || $json.error?.message || $json.error || 'Operation echouee'}) }}"
failure = api('Enregistrer echec - conserver preuves','fail',2400,650,fail_body)
stop = add('Intervention requise','n8n-nodes-base.stopAndError',{
    'errorMessage':"={{ 'Reponse interrompue. Incident: ' + ($json.incidentId || 'inconnu') + ' - ' + ($json.error || $json.reason || 'Consulter les preuves') }}"},[2650,650],1)
connect(failure['name'],stop['name'])
policy = api('Politique dev ou prod','policy',1200,-100)
connect(context_ok['name'],policy['name'])
policy_ok = branch('Politique valide ?', '={{ $json.ok === true }}',1440,-100)
connect(policy['name'],policy_ok['name'])
connect(policy_ok['name'],failure['name'],1)
prod = branch('Approbation production requise ?', '={{ $json.needsApproval === true }}',1680,-100)
connect(policy_ok['name'],prod['name'])

wait = add('Attendre approbation humaine','n8n-nodes-base.wait',
    {'resume':'timeInterval','amount':30,'unit':'seconds'},[1680,-420],1.1)
wait['webhookId'] = str(uuid.uuid4())
poll = api('Consulter decision humaine','approval-status',1920,-420)
approved = branch('Approbation accordee ?', '={{ $json.ok === true && $json.approved === true }}',2160,-420)
pending = branch('Approbation encore en attente ?', '={{ $json.ok === true && $json.waitAllowed === true }}',2400,-420)
connect(prod['name'],wait['name'])
connect(wait['name'],poll['name'])
connect(poll['name'],approved['name'])
connect(approved['name'],pending['name'],1)
connect(pending['name'],wait['name'])
connect(pending['name'],failure['name'],1)

steps = [
    ('Isoler pod par label','isolate'),
    ('Verifier quarantaine','verify-isolation'),
    ('Collecter preuves sur volume dedie','collect'),
    ('Verifier empreintes et archiver','verify-evidence'),
    ('Remplacer pod - precondition UID','replace'),
    ('Verifier nouveau pod et service','verify-service'),
]
previous = None
for index, (name, action) in enumerate(steps):
    x = 1950 + index * 480
    current = api(name,action,x,100)
    check = branch(name+' - OK ?', '={{ $json.ok === true }}',x+240,100)
    connect(current['name'],check['name'])
    connect(check['name'],failure['name'],1)
    if previous:
        connect(previous,current['name'])
    else:
        connect(prod['name'],current['name'],1)
        connect(approved['name'],current['name'])
    previous = check['name']

summary = add('Bilan incident termine','n8n-nodes-base.code',{'mode':'runOnceForEachItem',
    'jsCode':"return {json:{...$json, result:'Incident traite : preuves preservees et service retabli', finishedAt:new Date().toISOString()}};"},[4830,100],2)
connect(previous,summary['name'])
add('Guide de lecture','n8n-nodes-base.stickyNote',{'content':
    '## Reponse a execution Kubernetes\n\nPerimetre : lab-dev / Deployment dvwa.\n\nLe service interne response-api utilise le ServiceAccount soar-responder et relit son jeton projete automatiquement renouvele.\n\nLa suppression exige UID + preuves verifiees + archive intacte. Les doublons sont conserves dans SQLite.\n\nEn prod : attente humaine, delai maximal 30 min. Approbation via approval.py sur la VM ; la cle humaine est distincte du credential n8n.\n\nLimites : verification egress par politique, sans exec ; stockage persistant dans le cluster, a exporter hors VM. Le remplacement ne corrige pas la faille DVWA.',
    'height':500,'width':700},[0,-640],1)
workflow = {k:original[k] for k in ('id','name','settings') if k in original}
workflow.update(nodes=nodes,connections=connections,active=False,pinData={},staticData=None,
                versionId=str(uuid.uuid4()))
workflow.setdefault('settings', {})['executionOrder']='v1'
workflow['settings']['executionTimeout']=3600
out = ROOT/'manifests/soar/workflow-complete.json'
out.write_text(json.dumps([workflow],ensure_ascii=False,indent=2))
print(json.dumps({'workflowId':workflow['id'],'nodes':len(nodes),'output':str(out)},ensure_ascii=False))
