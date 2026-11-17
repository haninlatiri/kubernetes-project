# Réponse à l’exécution dans Kubernetes

Projet 9 : détecter un comportement anormal dans un conteneur web, isoler son pod sans le supprimer, conserver les preuves, puis remplacer le pod et vérifier le service.

Le laboratoire fonctionne sur une VM AWS Ubuntu avec Docker et un cluster **kind à un nœud**. Deux scénarios ont été validés en développement : un shell interactif et une injection de commande dans le DVWA du laboratoire.

## Architecture

| Composant | Emplacement | Fonction |
|---|---|---|
| Docker et kind | VM Ubuntu | Exécuter le nœud Kubernetes |
| Calico | `calico-system` | Réseau des pods et NetworkPolicies |
| DVWA et MariaDB | `lab-dev` | Application volontairement vulnérable et base persistante |
| Falco | `falco` | Détection des appels système |
| Falcosidekick | `falco` | Envoi des alertes au webhook authentifié |
| n8n | `soar` | Orchestration et historique des exécutions |
| response-api | `soar` | Opérations contrôlées avec le ServiceAccount `soar-responder` |
| PVC `response-evidence` | `soar` | Preuves, archives, audit et dédoublonnage SQLite |

La chaîne applique cet ordre : validation du contexte, politique dev ou prod, approbation si nécessaire, isolement, contrôle, collecte, vérification des empreintes, remplacement avec précondition UID, puis contrôle du service. Les branches d’échec arrêtent les actions suivantes.

## Contenu du dépôt

```text
kind-config.yaml                  Configuration du cluster
manifests/calico/                 Manifestes Calico conservés pour reproductibilité
manifests/dvwa/                   Application et base, sans mots de passe
manifests/falco/                  Configuration Helm et règle personnalisée
manifests/network/                Politiques de quarantaine
manifests/soar/                   n8n, RBAC et export du workflow
workflow_completion/             Contrôleur de réponse, tests et outils
scripts/init_secrets.py           Génération locale des secrets de laboratoire
reports/                         Rapport, présentation et résultats des tests
reports/screenshots/             Captures légendées dans le rapport
```

Les clés SSH, les jetons, les secrets réels, la base n8n et les archives brutes de preuves ne font pas partie du dépôt. Les exports de workflow contiennent des références de credentials à reconfigurer, sans leur valeur. Les captures montrent des états historiques du laboratoire.

## Environnement de référence

Ubuntu 24.04, 2 vCPU, environ 8 Gio de RAM et 50 Gio de disque. Versions observées : kind 0.33.0, Kubernetes 1.37.0, Calico 3.33.0, Helm 4.3.2, chart Falco 9.2.2, Falcosidekick 2.35.1 et n8n 2.48.4. Les images DVWA, n8n et response-api sont identifiées par digest dans les manifestes.

## Installation dans un laboratoire neuf

Docker, kind, kubectl, Helm et Python 3 doivent déjà être installés sur la VM Linux. Les scripts historiques utilisent `/home/ubuntu/kubernetes_project` : cloner avec ce nom de dossier sous le compte Ubuntu.

```bash
cd ~
git clone https://github.com/haninlatiri/kubernetes-project.git kubernetes_project
cd ~/kubernetes_project
kind create cluster --config kind-config.yaml
kubectl apply --server-side -f manifests/calico/crds.yaml
kubectl apply -f manifests/calico/operator.yaml
kubectl apply -f manifests/calico/custom-resources.yaml
kubectl wait --for=condition=Ready node --all --timeout=300s
```

### Application et secrets

Le bootstrap nécessite un contexte kubectl administrateur. Il crée des secrets aléatoires uniquement s’ils sont absents. Il ne remplace pas les mots de passe d’une base existante.

```bash
python3 scripts/init_secrets.py
kubectl apply -f manifests/dvwa/dvwa.yaml
kubectl rollout status deployment/mariadb -n lab-dev --timeout=300s
kubectl rollout status deployment/dvwa -n lab-dev --timeout=300s
kubectl apply -f manifests/soar/rbac.yaml
kubectl apply -f manifests/network/quarantine-soar.yaml
kubectl apply -f manifests/soar/n8n.yaml
kubectl rollout status deployment/n8n -n soar --timeout=300s
```

Le manifeste `quarantine-dvwa.yaml` correspond au test manuel avec `quarantine=manual-test`. Le workflow utilise `quarantine-soar.yaml`, qui sélectionne `response.quarantine=true`.

### Falco

```bash
helm repo add falcosecurity https://falcosecurity.github.io/charts
helm repo update
helm upgrade --install falco falcosecurity/falco --version 9.2.2 -n falco \
  -f manifests/falco/values.yaml \
  -f manifests/falco/custom-rules-values.yaml \
  -f manifests/falco/n8n-output-values.yaml --wait --timeout 5m
```

La sortie webhook peut échouer tant que le workflow n8n n’a pas été importé, configuré et publié.

### Service de réponse et workflow n8n

```bash
python3 workflow_completion/install_response.py
kubectl port-forward -n soar service/n8n 5679:5678 --address 127.0.0.1
```

Depuis Windows, laisser un tunnel ouvert en remplaçant l’adresse et le chemin de clé :

```cmd
ssh -i "C:\chemin\kubernetes-project-key.pem" -N -L 127.0.0.1:5679:127.0.0.1:5679 ubuntu@IP_PUBLIQUE_VM
```

Ouvrir `http://localhost:5679`, créer son compte n8n, puis importer `manifests/soar/workflow-complete.json`. Créer un credential **Header Auth** nommé `SOAR Webhook Header` avec le nom d’en-tête `X-SOAR-Key` et la valeur du fichier local privé `.response-private/webhook-key`. Affecter ce credential au webhook et aux requêtes HTTP vers response-api. Publier le workflow avant de tester Falcosidekick.

La clé reste privée : ne pas l’ajouter à un commit, une capture ou une issue. L’authentification Kubernetes du contrôleur utilise un jeton projeté, automatiquement renouvelé. n8n ne monte pas ce jeton.

Les outils de reconstruction et de mise en page sont des utilitaires de maintenance de l’instance d’origine. L’import du JSON publié suffit pour une nouvelle instance. Consulter [la documentation du contrôleur](workflow_completion/README.md) pour l’approbation, les preuves et la reprise d’incident.

## Démonstration

Exécuter les scénarios uniquement sur le laboratoire DVWA dédié. Les tests de bout en bout provoquent une véritable quarantaine et un remplacement du pod.

```bash
kubectl get nodes
kubectl get pods -n lab-dev
kubectl get pods -n falco
kubectl get pods -n soar
python3 -m unittest discover -s workflow_completion -p test_responder.py -v
python3 workflow_completion/service_checks.py
python3 workflow_completion/test_e2e.py shell
python3 workflow_completion/test_e2e.py web-injection
```

Pour le scénario web, initialiser au préalable la base dans DVWA. Le test utilise le compte pédagogique par défaut de DVWA et une session de sécurité Low dédiée. Vérifier Falco avant chaque démonstration, notamment après le redémarrage de la VM.

## Résultats observés

| Scénario | Exécution n8n | Durée observée | État final |
|---|---:|---:|---|
| Shell interactif | 202 | 28,045 s | Succès |
| Injection HTTP DVWA | 280 | 21,932 s | Succès |

Les deux exécutions atteignent le bilan final avec un nouvel UID et HTTP 200. Les fichiers JSON de `reports/` permettent de vérifier les résultats. Ces deux mesures ne constituent pas un benchmark.

- [Rapport PDF](reports/Rapport_Projet9_Kubernetes.pdf)
- [Présentation PDF](reports/Presentation_Projet9_Kubernetes.pdf)
- [Rapport Word](reports/Rapport_Projet9_Kubernetes_Hanin_Latiri.docx)
- [Présentation PowerPoint](reports/Presentation_Projet9_Kubernetes_Hanin_Latiri.pptx)

## RBAC et limites

Le compte SOAR dispose de `get/list/patch/delete` sur les pods de `lab-dev`, de `get` sur leurs journaux, de `get/list` sur les événements, de `get` sur les ReplicaSets et sur le Deployment `dvwa`. Un droit supplémentaire permet de lire uniquement la politique `quarantine-soar`. Il ne peut pas lire les Secrets, utiliser `pods/exec`, modifier les Deployments ni créer une NetworkPolicy.

Un contrôleur compromis peut toutefois agir sur tous les pods du namespace, y compris MariaDB : les validations applicatives ne remplacent pas RBAC. L’isolement automatisé mesure l’entrée TCP et contrôle la configuration de sortie. La vérification MariaDB automatique part du répondeur et ne constitue pas une requête SQL depuis DVWA. Le PVC conserve les preuves lors du remplacement du pod, mais une sauvegarde hors VM reste nécessaire.

La branche production attend une approbation humaine avec une clé séparée et un délai maximal de 30 minutes. Elle est configurée et ses garde-fous sont testés, mais aucun essai complet en production n’est revendiqué. Kyverno et la rotation des secrets exposés restent des extensions optionnelles. Le remplacement par la même image ne corrige pas la vulnérabilité.

## Origine des composants tiers

DVWA, Calico, Falco, Falcosidekick, kind, Kubernetes et n8n appartiennent à leurs projets respectifs et conservent leurs licences. Les manifestes Calico sous `manifests/calico/` proviennent de la distribution Tigera Calico 3.33.0. Aucun changement de licence de ces composants n’est revendiqué.
