import json
import subprocess

code = r'''
import json, os, urllib.request
def call(action,body,key):
    r=urllib.request.Request('http://127.0.0.1:8080/'+action,data=json.dumps(body).encode(),headers={'Content-Type':'application/json','X-SOAR-Key':key})
    return json.loads(urllib.request.urlopen(r).read())
key=os.environ['SOAR_KEY']
out=call('context',{'rawAlert':{'test':True}},key)
assert out['ok'] is False and 'test' in out['reason']
print('PASS : evenement synthetique refuse')
try:
    call('context',{},'wrong-key')
    raise AssertionError('Une cle incorrecte a ete acceptee')
except urllib.error.HTTPError as e:
    assert e.code == 403
print('PASS : authentification incorrecte refusee')
import sys
sys.path.insert(0,'/app')
import responder
assert responder.policy_valid()['metadata']['name']=='quarantine-soar'
print('PASS : acces API TLS et RBAC lecture de quarantaine')
p=responder.kube('/api/v1/namespaces/lab-dev/pods?labelSelector=app%3Ddvwa')['items']
assert len([x for x in p if not x['metadata'].get('deletionTimestamp')]) == 1
print('PASS : lecture du pod via jeton projete')
try:
    responder.kube('/api/v1/namespaces/lab-dev/secrets')
    raise AssertionError('Lecture des secrets autorisee')
except urllib.error.HTTPError as e:
    assert e.code==403
print('PASS : lecture des secrets toujours interdite')
'''
subprocess.run(['kubectl','exec','-n','soar','deployment/response-api','--','python','-c',code],check=True)
