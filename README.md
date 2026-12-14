# Équipe dataverse — Chronique de confiance

> Ce dossier a été créé à partir du socle de l'organisation. Remplacez chaque « TODO » avant la remise :
> `preflight-submission.py --stage final` refuse un dossier qui en contient encore.

## Démarrer, arrêter, repartir de zéro

```bash
docker compose build --pull=false
docker compose up -d --pull never      # API : http://localhost:19443  ·  Grafana : http://localhost:19300 (Synthèse du jury)
docker compose down                    # arrêter (les données restent)
docker compose down -v                 # tout effacer
```

TODO : autres commandes nécessaires (aucune intervention manuelle ne doit être requise au démarrage).

## Notre architecture

TODO : 5 à 10 lignes. Ce qui se passe entre la réception d'un lot et son archivage ; les services ajoutés ; les tâches de fond.

## Nos choix de vie privée

TODO : quels champs gardés, lesquels supprimés et pourquoi ; comment les secrets sont détectés ; comment fonctionne le chiffrement par sujet.

**Accès forensique** (`GET /forensics/search`, paramètres `q`, `limit`, `page`) :

- résultats masqués par défaut ; déchiffrement seulement avec les deux approbations. Une approbation manquante ou fausse donne un `403` ;
- **limite d'export** : 100 résultats au plus par page (20 si le contenu est déchiffré), sinon `403` ; 1 000 événements au plus par dossier sur 10 minutes, sinon `429`. La consultation d'un événement précis (`log_id` ou hash de feuille) n'est pas comptée ;
- chaque demande, acceptée ou refusée, est écrite dans le journal d'audit avant la réponse. Dans la justification, tout mot contenant un chiffre ou un `@` est masqué.

**Effacement** (`POST /privacy/erase/{subject_id}`) : la clé du sujet est détruite, les archives et les chaînes restent inchangées. La preuve se consulte avec `GET /audit/access?action=erase`.

## Nos choix techniques

TODO : 2 ou 3 choix argumentés (avec une mesure si possible) et les alternatives écartées.

## Limites connues

TODO : ce qui ne marche pas ou pas encore, ce qui pourrait casser sous charge.

## Outils d'assistance et licences

Assistants de programmation (IA) : Claude Code (Anthropic), utilisé pour l'ingestion (api/app/ingest), le contrôle d'intégrité (api/app/integrity), le journal d'audit (api/app/audit.py), la recherche forensique et l'effacement (api/app/forensics), l'optimisation des performances (api/app/storage, api/app/background.py, migrations 004 et 005). TODO : compléter (autres assistants, code repris, bibliothèques ajoutées et leur licence).
