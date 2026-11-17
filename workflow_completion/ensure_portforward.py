import socket
import os
import signal
import subprocess
import time
import urllib.request
from pathlib import Path

def ready():
    try:
        with urllib.request.urlopen('http://127.0.0.1:5678/healthz',timeout=3) as response:
            return response.status==200
    except OSError:return False

if not ready():
    for line in subprocess.check_output(['ps','-eo','pid,args'],text=True).splitlines():
        bits=line.strip().split(None,1)
        if len(bits)==2 and bits[1].startswith('kubectl port-forward -n soar service/n8n 5678:5678'):
            os.kill(int(bits[0]),signal.SIGTERM)
    time.sleep(1)
    log=Path('/home/ubuntu/kubernetes_project/reports/n8n-portforward.log').open('ab')
    subprocess.Popen(['kubectl','port-forward','-n','soar','service/n8n','5678:5678','--address','127.0.0.1'],stdin=subprocess.DEVNULL,stdout=log,stderr=log,start_new_session=True)
    for _ in range(10):
        if ready():break
        time.sleep(1)
if not ready():raise SystemExit('Port-forward non disponible')
print('Port-forward VM actif sur 127.0.0.1:5678')
