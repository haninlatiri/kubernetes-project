# Workflow SOAR Kubernetes

Le workflow « Kubernetes - Reponse aux incidents » orchestre la reponse et conserve les executions dans n8n. Le service interne `response-api` execute les operations Kubernetes avec `soar-responder`. L'export publie contient les noeuds de traitement et une note de lecture.

## Ordre et controles

1. Webhook POST authentifie par `X-SOAR-Key`.
2. Filtre des deux regles autorisees et du namespace `lab-dev`.
3. Validation cote service : evenement de moins de 5 minutes, conteneur courant correspondant, UID courant, proprietaire ReplicaSet appartenant au Deployment `dvwa`, image du Deployment fixee par digest.
4. Deduplonnage persistant par UID du pod dans SQLite. Une seconde alerte sur ce pod ne lance pas une autre reponse.
5. Politique d'environnement administree par `ENVIRONMENT` sur `response-api`, jamais par une valeur envoyee dans l'alerte.
6. Si `prod`, attente de decision humaine (verification toutes les 30 secondes, expiration apres 30 minutes).
7. Patch JSON du label `response.quarantine=true`, avec tests UID et resourceVersion.
8. Controle de la politique preinstallee et d'un echec TCP entrant apres une baseline reussie.
9. Collecte sur PVC separe : alerte, pod, Deployment, politique, evenements et journaux actuels/precedents disponibles.
10. Verification SHA-256 des fichiers, creation et verification d'une archive avant suppression.
11. Suppression normale avec `DeleteOptions.preconditions.uid`, sans droit de modification des Deployments.
12. Attente du nouveau pod pret, UID different, image attendue, ancien pod absent, HTTP 200 et acces TCP a MariaDB depuis le repondeur.
13. Bilan persistant et sortie n8n. Une erreur arrete les etapes suivantes ; aucune suppression avant preuves verifiees.

## Permissions

Le Role `soar-response` conserve les droits deja justifies : pods get/list/patch/delete, pods/log get, events get/list, replicasets get, deployment dvwa get. Un Role additionnel accorde seulement `get` sur la NetworkPolicy nommee `quarantine-soar` pour verifier sa configuration. Aucun droit de creation/modification des NetworkPolicies, de lecture des Secrets, de creation de pods ou d'execution dans les conteneurs.

Le pod response-api monte le jeton projete du ServiceAccount et le relit a chaque requete. Le kubelet assure sa rotation. Le jeton manuel Bearer du credential de test n'est plus utilise par ce workflow. Le pod n8n garde automountServiceAccountToken=false.

Le RBAC porte sur le namespace : il ne limite pas le patch aux seuls labels ni les pods aux seuls labels app=dvwa. Le controleur ajoute ces validations, mais s'il est compromis, son compte peut encore perturber les autres pods de lab-dev. Une admission restrictive et un namespace cible sans autres applications reduisent ce risque. n8n compromis peut egalement abuser des operations permises par l'API de reponse ; celle-ci doit rester interne.

## Approbation humaine

Le mode reel est `dev`. Pour demonstrer la branche production dans le meme laboratoire, un administrateur peut configurer `ENVIRONMENT=prod` sur response-api puis declencher un nouvel incident. Aucune isolation ne doit avoir lieu avant approbation.

Sur la VM, pour approuver ou refuser l'identifiant visible dans l'execution n8n :

```bash
python3 ~/kubernetes_project/workflow_completion/approval.py INCIDENT_ID approve
python3 ~/kubernetes_project/workflow_completion/approval.py INCIDENT_ID reject
```

Cette commande utilise une cle humaine distincte, stockee sous `.response-private/approval-key` sur la VM, absente du workflow n8n. Ne pas afficher ni exporter cette cle. Le mode prod est une demonstration sur lab-dev : aucun acces a un autre namespace de production n'est accorde.

## Preuves et recuperation

Dans le PVC `response-evidence` monte sous `/data` :

- `incidents.sqlite` : incidents, dedoublonnage et decisions.
- `audit.jsonl` : transitions horodatees.
- `INCIDENT_ID/` : preuves et empreintes.
- `INCIDENT_ID.tar.gz` : archive avant remplacement.
- `INCIDENT_ID/response-result.json` : bilan ajoute apres le remplacement, exterieur a l'archive initiale et a son manifeste d'empreintes.

Exporter les preuves hors du cluster/VM :

```bash
kubectl exec -n soar deployment/response-api -- tar czf - -C /data . > ~/kubernetes_project/archives/soar-evidence-export.tar.gz
sha256sum ~/kubernetes_project/archives/soar-evidence-export.tar.gz
```

Une copie de cette archive sur Windows est necessaire pour une sauvegarde independante de la VM. Le PVC resiste au remplacement de DVWA, mais ne garantit pas la survie a la suppression du cluster ou du disque AWS.

Si une panne de transport a interrompu un incident, l'administrateur peut reprendre une etape persistante autorisee :

```bash
python3 ~/kubernetes_project/workflow_completion/resume_incident.py INCIDENT_ID
```

La reprise respecte les memes controles UID/preuves ; elle ne valide pas une approbation en attente et ne reprend pas automatiquement un etat marque failed/rejected. Une investigation est alors requise.

## Limites de verification

- L'isolement sortant est verifie par la configuration deny-all, sans sonde depuis DVWA. Le test manuel precedent avait demontre les deux sens. La verification automatique ne remplace pas une mesure du trafic sortant.
- Le test MariaDB automatique est un TCP depuis le repondeur, pas une requete SQL depuis DVWA.
- Les connexions preexistantes et le trafic de gestion ne sont pas couverts par la seule sonde TCP. Les politiques allow additionnelles peuvent annuler l'effet attendu de la quarantaine ; surveiller les politiques administrees.
- Les journaux du conteneur peuvent etre incomplets ou alteres. Pas de capture RAM ni d'image forensique complete.
- Le remplacement par la meme image retablit une instance ; il ne corrige pas la vulnerabilite et ne revoque pas les secrets exposes.
- Une reprise VM peut perturber Falco ; valider sa detection avant la demonstration. Ne pas reutiliser une alerte ancienne pour declencher une action.
- La collecte contient potentiellement des donnees sensibles. Restreindre l'acces aux volumes et aux exports.

## Fichiers et restauration

- `backups/workflows-before-completion.json` : sauvegarde du workflow precedent.
- `manifests/soar/workflow-complete.json` : export de configuration des noeuds, references de credentials uniquement.
- `workflow_completion/responder.py`, `responder.yaml` : code et ressources du service.
- `manifests/soar/n8n-api-trust.patch.yaml` : certificat Kubernetes pour le n8n existant.
- `reports/soar-e2e-result.json` : dernier resultat de test.

Les scripts `build_workflow.py` et `deploy_workflow.py` utilisent les IDs de cette instance. Importer un workflow sur une autre instance exige de reconfigurer les credentials. Ne pas exporter `.response-private` ni les Secrets en clair.

## Verification

```bash
python3 -m unittest discover -s ~/kubernetes_project/workflow_completion -p test_responder.py -v
python3 ~/kubernetes_project/workflow_completion/service_checks.py
python3 ~/kubernetes_project/workflow_completion/test_e2e.py
```

Le dernier test declenche une vraie alerte et remplace le pod DVWA : l'executer uniquement dans ce laboratoire.
