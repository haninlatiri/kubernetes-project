"""Bootstrap de laboratoire à lancer avec kubectl administrateur, sans afficher les clés."""
import base64
import json
import os
from pathlib import Path
import secrets
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def kubectl(*args, data=None):
    return subprocess.check_output(['kubectl', *args], input=data)


def ensure_namespace(name):
    check = subprocess.run(['kubectl', 'get', 'namespace', name], capture_output=True)
    if check.returncode:
        kubectl('create', 'namespace', name)


def ensure_secret(namespace, name, values):
    check = subprocess.run(
        ['kubectl', 'get', 'secret', name, '-n', namespace, '-o', 'json'],
        capture_output=True,
    )
    if check.returncode == 0:
        print(f'Secret existant conservé : {namespace}/{name}')
        return json.loads(check.stdout)
    obj = {'apiVersion': 'v1', 'kind': 'Secret',
           'metadata': {'name': name, 'namespace': namespace},
           'type': 'Opaque', 'stringData': values}
    kubectl('create', '-f', '-', data=json.dumps(obj).encode())
    print(f'Secret créé : {namespace}/{name}')
    return {'data': {k: base64.b64encode(v.encode()).decode() for k, v in values.items()}}


def main():
    os.umask(0o077)
    private = ROOT / '.response-private'
    private.mkdir(mode=0o700, exist_ok=True)
    for namespace in ('lab-dev', 'falco', 'soar'):
        ensure_namespace(namespace)
    ensure_secret('lab-dev', 'dvwa-db', {
        'database': 'dvwa', 'username': 'dvwa',
        'password': secrets.token_hex(24), 'root-password': secrets.token_hex(32),
    })
    webhook = ensure_secret('falco', 'n8n-webhook-auth', {
        'webhook-headers': 'X-SOAR-Key:' + secrets.token_hex(32),
    })
    header = base64.b64decode(webhook['data']['webhook-headers']).decode()
    name, key = header.split(':', 1)
    if name.lower() != 'x-soar-key' or len(key.strip()) < 32:
        raise SystemExit('Le secret webhook existant doit contenir X-SOAR-Key et une clé valide.')
    key_file = private / 'webhook-key'
    key_file.write_text(key.strip(), encoding='utf-8')
    key_file.chmod(0o600)
    print('Clé pour le credential n8n conservée dans .response-private/webhook-key.')
    print('Aucune valeur de secret affichée. Aucun secret existant remplacé.')


if __name__ == '__main__':
    main()
