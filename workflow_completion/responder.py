"""Small lab responder. No shell execution, no exec permission, no supplied URLs."""
import datetime as dt
from contextlib import contextmanager
import hashlib
import hmac
import json
import os
import re
import socket
import sqlite3
import ssl
import tarfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

DATA = Path(os.getenv('DATA_DIR', '/data'))
SA = Path('/var/run/secrets/kubernetes.io/serviceaccount')
API = 'https://kubernetes.default.svc'
NS = 'lab-dev'
RULES = {'Terminal shell in container', 'DVWA reconnaissance by web user'}
LOCK = threading.RLock()


def now():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def timestamp(s):
    return dt.datetime.fromisoformat(s.replace('Z', '+00:00')).timestamp()


def kube(path, method='GET', payload=None, content_type='application/json', text=False):
    # Reread the projected token: kubelet rotates it automatically.
    token = (SA / 'token').read_text().strip()
    req = urllib.request.Request(API + path, method=method,
        data=None if payload is None else json.dumps(payload).encode(),
        headers={'Authorization': 'Bearer ' + token, 'Content-Type': content_type})
    ctx = ssl.create_default_context(cafile=str(SA / 'ca.crt'))
    with urllib.request.urlopen(req, context=ctx, timeout=15) as r:
        body = r.read().decode()
    return body if text else json.loads(body)


def base():
    return '/api/v1/namespaces/' + NS


@contextmanager
def db():
    c = sqlite3.connect(DATA / 'incidents.sqlite', timeout=20)
    c.row_factory = sqlite3.Row
    try:
        with c:
            yield c
    finally:
        c.close()


def initialize():
    DATA.mkdir(parents=True, exist_ok=True)
    with db() as c:
        c.execute('CREATE TABLE IF NOT EXISTS incidents (id TEXT PRIMARY KEY, uid TEXT UNIQUE NOT NULL, stage TEXT NOT NULL, record TEXT NOT NULL)')


def save(rec, stage=None):
    if stage:
        rec['stage'] = stage
    rec['updatedAt'] = now()
    with db() as c:
        c.execute('UPDATE incidents SET stage=?, record=? WHERE id=?',
                  (rec['stage'], json.dumps(rec), rec['id']))
    with (DATA / 'audit.jsonl').open('a') as f:
        f.write(json.dumps({'at':now(), 'incidentId':rec['id'], 'podUid':rec['uid'], 'stage':rec['stage']})+'\n')
        f.flush()
        os.fsync(f.fileno())


def load(data):
    ident = data.get('incidentId', '')
    with db() as c:
        row = c.execute('SELECT record FROM incidents WHERE id=?', (ident,)).fetchone()
    if not row:
        raise ValueError('Incident inconnu')
    return json.loads(row['record'])


def result(rec, **extra):
    return dict(ok=True, incidentId=rec['id'], namespace=NS, pod=rec['pod'],
                podUid=rec['uid'], stage=rec['stage'], **extra)


def target(rec):
    p = kube(base() + '/pods/' + rec['pod'])
    if p['metadata']['uid'] != rec['uid']:
        raise ValueError('UID change : aucune action autorisee sur ce nom reutilise')
    return p


def stage(rec, allowed):
    if rec['stage'] not in allowed:
        raise ValueError('Ordre des etapes incorrect : ' + rec['stage'])


def tcp(host, port, timeout=3):
    try:
        with socket.create_connection((host, port), timeout):
            return True
    except OSError:
        return False


def policy_valid():
    p = kube('/apis/networking.k8s.io/v1/namespaces/' + NS + '/networkpolicies/quarantine-soar')
    s = p['spec']
    if (s.get('podSelector') != {'matchLabels': {'response.quarantine': 'true'}}
        or set(s.get('policyTypes', [])) != {'Ingress', 'Egress'}
        or s.get('ingress', []) or s.get('egress', [])):
        raise ValueError('Politique de quarantaine inattendue')
    return p


def context(data):
    a = data.get('rawAlert', {})
    f = a.get('output_fields', {})
    if a.get('test') or a.get('source') != 'syscall' or a.get('rule') not in RULES:
        raise ValueError('Alerte de test ou regle non autorisee')
    pod = f.get('k8s.pod.name', '')
    if (f.get('k8s.ns.name') != NS or f.get('container.name') != 'dvwa'
            or not re.fullmatch(r'[a-z0-9][a-z0-9.-]{0,251}[a-z0-9]', pod)):
        raise ValueError('Cible hors perimetre')
    event_ts = timestamp(a.get('time', ''))
    if not -30 <= time.time() - event_ts <= 300:
        raise ValueError('Alerte ancienne ou horodatage futur')
    p = kube(base() + '/pods/' + pod)
    m = p['metadata']
    if m.get('deletionTimestamp') or m.get('labels', {}).get('app') != 'dvwa':
        raise ValueError('Pod non eligible')
    owner = next((x for x in m.get('ownerReferences', []) if x.get('controller')), {})
    if owner.get('kind') != 'ReplicaSet':
        raise ValueError('Proprietaire du pod invalide')
    rs = kube('/apis/apps/v1/namespaces/' + NS + '/replicasets/' + owner['name'])
    if rs['metadata']['uid'] != owner['uid']:
        raise ValueError('UID ReplicaSet incoherent')
    ro = next((x for x in rs['metadata'].get('ownerReferences', []) if x.get('controller')), {})
    dep = kube('/apis/apps/v1/namespaces/' + NS + '/deployments/dvwa')
    if ro.get('name') != 'dvwa' or ro.get('uid') != dep['metadata']['uid']:
        raise ValueError('Le pod ne depend pas du Deployment DVWA attendu')
    cs = next((x for x in p['status'].get('containerStatuses', []) if x['name'] == 'dvwa'), {})
    cid = cs.get('containerID', '').split('://')[-1]
    supplied = f.get('container.id', '')
    if not isinstance(supplied, str) or len(supplied) < 12 or not cid.startswith(supplied):
        raise ValueError('Identifiant du conteneur different de celui de l alerte')
    started = cs.get('state', {}).get('running', {}).get('startedAt')
    if not started or event_ts < timestamp(started):
        raise ValueError('Alerte anterieure au conteneur courant')
    image = next(x['image'] for x in dep['spec']['template']['spec']['containers'] if x['name'] == 'dvwa')
    if '@sha256:' not in image:
        raise ValueError('Image du Deployment non fixee par digest')
    policy_valid()
    rec = dict(id=str(uuid.uuid4()), uid=m['uid'], pod=pod, containerId=cid,
               image=image, ip=p['status']['podIP'], stage='context', rawAlert=a,
               createdAt=now(), environment=os.getenv('ENVIRONMENT', 'dev'),
               deploymentUid=dep['metadata']['uid'], baselineTcp=tcp(p['status']['podIP'], 80))
    if rec['environment'] not in ('dev', 'prod'):
        raise ValueError('Environnement non configure')
    with db() as c:
        try:
            c.execute('INSERT INTO incidents VALUES (?,?,?,?)',
                      (rec['id'], rec['uid'], rec['stage'], json.dumps(rec)))
        except sqlite3.IntegrityError:
            return dict(ok=False, duplicate=True, reason='Incident deja enregistre pour cet UID')
    return result(rec, environment=rec['environment'], baselineTcp=rec['baselineTcp'])


def operate(action, data):
    if action == 'context':
        return context(data)
    r = load(data)
    if action == 'policy':
        stage(r, ['context'])
        save(r, 'awaiting_approval' if r['environment'] == 'prod' else 'authorized')
        return result(r, needsApproval=r['environment'] == 'prod')
    if action == 'approval-status':
        if r['stage'] == 'awaiting_approval' and time.time() - timestamp(r['createdAt']) > 1800:
            r['error'] = 'Approbation expiree'
            save(r, 'failed')
        return result(r, approved=r['stage'] == 'authorized',
                      waitAllowed=r['stage'] == 'awaiting_approval')
    if action == 'isolate':
        stage(r, ['authorized'])
        p = target(r)
        if not r['baselineTcp']:
            raise ValueError('Baseline TCP indisponible : verification d isolement impossible')
        policy_valid()
        patch = [dict(op='test', path='/metadata/uid', value=r['uid']),
                 dict(op='test', path='/metadata/resourceVersion', value=p['metadata']['resourceVersion'])]
        if 'labels' not in p['metadata']:
            patch.append(dict(op='add', path='/metadata/labels', value={}))
        patch.append(dict(op='add', path='/metadata/labels/response.quarantine', value='true'))
        kube(base() + '/pods/' + r['pod'], 'PATCH', patch, 'application/json-patch+json')
        save(r, 'isolated')
        return result(r)
    if action == 'verify-isolation':
        stage(r, ['isolated'])
        for _ in range(5):
            p = target(r)
            if p['metadata'].get('labels', {}).get('response.quarantine') == 'true' and not tcp(r['ip'], 80):
                r['isolationVerification'] = dict(ingressTcpBlocked=True, egressPolicyDenyAll=True,
                    egressLiveProbe=False, limitation='Sortie verifiee par configuration, pas par exec dans le pod')
                save(r, 'isolation_verified')
                return result(r, verification=r['isolationVerification'])
            time.sleep(2)
        raise ValueError('Isolement entrant non confirme : suppression interdite')
    if action == 'collect':
        stage(r, ['isolation_verified'])
        p = target(r)
        dest = DATA / r['id']
        dest.mkdir(mode=0o700, exist_ok=False)
        files = {'alert.json': r['rawAlert'], 'pod.json': p, 'quarantine.json': policy_valid(),
                 'incident.json': r, 'collection-start.txt': now()}
        files['deployment.json'] = kube('/apis/apps/v1/namespaces/' + NS + '/deployments/dvwa')
        files['events.json'] = kube(base() + '/events?fieldSelector=' + urllib.parse.quote('involvedObject.uid=' + r['uid']))
        files['dvwa-current.log'] = kube(base() + '/pods/' + r['pod'] + '/log?container=dvwa&timestamps=true', text=True)
        if next(x for x in p['status']['containerStatuses'] if x['name'] == 'dvwa').get('restartCount', 0):
            try:
                files['dvwa-previous.log'] = kube(base() + '/pods/' + r['pod'] + '/log?container=dvwa&previous=true&timestamps=true', text=True)
            except urllib.error.HTTPError as e:
                files['previous-log-unavailable.txt'] = 'HTTP ' + str(e.code)
        files['collection-end.txt'] = now()
        manifest = {}
        for name, body in files.items():
            content = body if isinstance(body, str) else json.dumps(body, indent=2)
            (dest / name).write_text(content)
            manifest[name] = hashlib.sha256((dest / name).read_bytes()).hexdigest()
        (dest / 'SHA256SUMS.json').write_text(json.dumps(manifest, indent=2))
        for path in dest.iterdir():
            with path.open('rb') as f:
                os.fsync(f.fileno())
        r['evidencePath'] = str(dest)
        r['evidenceFiles'] = len(manifest)
        save(r, 'collected')
        return result(r, evidencePath=str(dest), evidenceFiles=len(manifest))
    if action == 'verify-evidence':
        stage(r, ['collected'])
        verify_evidence(r)
        archive = DATA / (r['id'] + '.tar.gz')
        with tarfile.open(archive, 'w:gz') as t:
            t.add(r['evidencePath'], arcname=r['id'])
        with archive.open('rb') as f:
            os.fsync(f.fileno())
        r['archiveSha256'] = hashlib.sha256(archive.read_bytes()).hexdigest()
        r['archivePath'] = str(archive)
        save(r, 'evidence_verified')
        return result(r, evidenceVerified=True, archiveSha256=r['archiveSha256'], archivePath=str(archive))
    if action == 'replace':
        stage(r, ['evidence_verified'])
        verify_evidence(r)
        if hashlib.sha256(Path(r['archivePath']).read_bytes()).hexdigest() != r['archiveSha256']:
            raise ValueError('Archive alteree : suppression interdite')
        p = target(r)
        if p['metadata'].get('labels', {}).get('response.quarantine') != 'true':
            raise ValueError('Quarantaine retiree : suppression interdite')
        dep = kube('/apis/apps/v1/namespaces/' + NS + '/deployments/dvwa')
        if dep['metadata']['uid'] != r['deploymentUid'] or next(x['image'] for x in dep['spec']['template']['spec']['containers'] if x['name'] == 'dvwa') != r['image']:
            raise ValueError('Deployment ou image change depuis la collecte')
        # Record intent before the irreversible request. No forced deletion.
        save(r, 'replacement_requested')
        kube(base() + '/pods/' + r['pod'], 'DELETE',
             {'apiVersion':'v1','kind':'DeleteOptions','preconditions':{'uid':r['uid']}})
        return result(r)
    if action == 'verify-service':
        stage(r, ['replacement_requested'])
        deadline = time.time() + 150
        while time.time() < deadline:
            pods = kube(base() + '/pods?labelSelector=app%3Ddvwa')['items']
            old_exists = any(p['metadata']['uid'] == r['uid'] for p in pods)
            for p in pods:
                m = p['metadata']
                if m['uid'] == r['uid'] or m.get('deletionTimestamp') or m.get('labels', {}).get('response.quarantine') == 'true':
                    continue
                ready = any(c['type'] == 'Ready' and c['status'] == 'True' for c in p['status'].get('conditions', []))
                if not ready or old_exists:
                    continue
                statuses = p['status'].get('containerStatuses', [])
                cs = next((c for c in statuses if c['name'] == 'dvwa'), {})
                if not cs.get('imageID', '').endswith(r['image'].split('@')[-1]):
                    continue
                try:
                    with urllib.request.urlopen('http://dvwa.lab-dev.svc.cluster.local/login.php', timeout=5) as resp:
                        healthy = resp.status == 200
                except (OSError, urllib.error.URLError):
                    healthy = False
                if healthy and tcp('db.lab-dev.svc.cluster.local', 3306):
                    r['newPod'] = m['name']
                    r['newPodUid'] = m['uid']
                    r['serviceVerification'] = dict(httpStatus=200, databaseTcpFromResponder=True,
                        limitation='Test TCP depuis le repondeur ; ne constitue pas une requete SQL depuis DVWA')
                    save(r, 'complete')
                    (DATA / r['id'] / 'response-result.json').write_text(json.dumps(r, indent=2))
                    return result(r, newPod=r['newPod'], newPodUid=r['newPodUid'], serviceVerification=r['serviceVerification'])
            time.sleep(3)
        raise ValueError('Service non retabli dans le delai : intervention requise')
    if action == 'fail':
        if r['stage'] != 'complete':
            r['error'] = str(data.get('reason', 'Echec du workflow'))[:1000]
            save(r, 'failed')
        return result(r, error=r.get('error'))
    raise ValueError('Operation inconnue')


def verify_evidence(r):
    d = Path(r['evidencePath'])
    hashes = json.loads((d / 'SHA256SUMS.json').read_text())
    for name, expected in hashes.items():
        if hashlib.sha256((d / name).read_bytes()).hexdigest() != expected:
            raise ValueError('Integrite des preuves invalide : ' + name)
    if json.loads((d / 'pod.json').read_text())['metadata']['uid'] != r['uid']:
        raise ValueError('Les preuves concernent un autre UID')
    if json.loads((d / 'alert.json').read_text()) != r['rawAlert']:
        raise ValueError('Alerte originale alteree')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        print(json.dumps({'time':now(), 'http':fmt % args}), flush=True)

    def send(self, code, data):
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == '/healthz':
            self.send(200, {'ok':True})
        else:
            self.send(404, {'ok':False})

    def do_POST(self):
        action = self.path.strip('/')
        if action == 'approve':
            supplied = self.headers.get('X-Approval-Key', '')
            expected = os.getenv('APPROVAL_KEY_HASH', '')
            authorized = bool(expected) and hmac.compare_digest(hashlib.sha256(supplied.encode()).hexdigest(), expected)
        else:
            authorized = hmac.compare_digest(self.headers.get('X-SOAR-Key', ''), os.environ['SOAR_KEY'])
        if not authorized:
            return self.send(403, {'ok':False, 'reason':'Authentification refusee'})
        data = {}
        try:
            length = int(self.headers.get('Content-Length', 0))
            if not 0 < length <= 1048576:
                raise ValueError('Taille de requete invalide')
            data = json.loads(self.rfile.read(length))
            with LOCK:
                if action == 'approve':
                    r = load(data)
                    stage(r, ['awaiting_approval'])
                    if time.time() - timestamp(r['createdAt']) > 1800:
                        raise ValueError('Approbation expiree')
                    approved = data.get('decision') == 'approve'
                    r['approval'] = dict(decision='approve' if approved else 'reject', at=now())
                    save(r, 'authorized' if approved else 'rejected')
                    out = result(r, approved=approved)
                else:
                    out = operate(action, data)
            self.send(200, out)
        except Exception as e:
            # Do not return API response bodies, tokens, or credentials.
            reason = ('Kubernetes HTTP ' + str(e.code)) if isinstance(e, urllib.error.HTTPError) else str(e)[:1000]
            print(json.dumps({'time':now(), 'action':action, 'error':reason, 'incidentId':data.get('incidentId')}), flush=True)
            self.send(200, dict(ok=False, incidentId=data.get('incidentId'), failedStep=action, reason=reason))


if __name__ == '__main__':
    os.umask(0o077)
    initialize()
    ThreadingHTTPServer(('0.0.0.0', 8080), Handler).serve_forever()
