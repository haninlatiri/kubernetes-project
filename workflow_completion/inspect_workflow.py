import json
from pathlib import Path
p = Path('/home/ubuntu/kubernetes_project/backups/workflows-before-completion.json')
for w in json.loads(p.read_text()):
    print(json.dumps({'id': w.get('id'), 'name': w.get('name'), 'active': w.get('active'), 'nodes': [{'name': n['name'], 'type': n['type'], 'credentials': n.get('credentials'), 'parameter_keys': list(n.get('parameters', {}))} for n in w['nodes']], 'connections': w.get('connections')}, ensure_ascii=False))
