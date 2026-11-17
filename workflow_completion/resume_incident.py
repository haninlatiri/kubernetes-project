"""Admin recovery after a transport interruption. Keeps original evidence and UID guards."""
import subprocess
import sys
import uuid

if len(sys.argv)!=2:
    raise SystemExit('Usage: python3 resume_incident.py INCIDENT_ID')
uuid.UUID(sys.argv[1])
code=r'''
import json,os,sqlite3,sys,urllib.request
ident=sys.argv[1]
transitions={'authorized':'isolate','isolated':'verify-isolation','isolation_verified':'collect','collected':'verify-evidence','evidence_verified':'replace','replacement_requested':'verify-service'}
for _ in range(8):
 c=sqlite3.connect('/data/incidents.sqlite')
 row=c.execute('SELECT record FROM incidents WHERE id=?',(ident,)).fetchone()
 c.close()
 if not row: raise SystemExit('Incident absent')
 record=json.loads(row[0])
 if record['stage']=='complete': print('Reprise terminee : '+record['newPod']); break
 action=transitions.get(record['stage'])
 if not action: raise SystemExit('Etat non reprenable automatiquement : '+record['stage'])
 req=urllib.request.Request('http://127.0.0.1:8080/'+action,data=json.dumps({'incidentId':ident}).encode(),headers={'Content-Type':'application/json','X-SOAR-Key':os.environ['SOAR_KEY']})
 result=json.loads(urllib.request.urlopen(req,timeout=200).read())
 print(json.dumps(result),flush=True)
 if not result.get('ok'): raise SystemExit('Reprise arretee : '+result.get('reason','erreur'))
else: raise SystemExit('Nombre maximal d etapes depasse')
'''
subprocess.run(['kubectl','exec','-n','soar','deployment/response-api','--','python','-u','-c',code,sys.argv[1]],check=True)
