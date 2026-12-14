# Équipe dataverse — Chronique de confiance

Une API qui reçoit des lots de logs signés, refuse les faux, masque les données personnelles et garde une preuve vérifiable de chaque lot dans quatre stockages. Les essais et leurs résultats sont dans [PREUVES.md](PREUVES.md).

## Ce que nous avons mesuré

- **15 000 événements/s** reçus pendant 60 s avec les limites imposées : 1 800 lots sur 1 800 acceptés, aucune erreur 5xx.
- **Attaque** de 34 500 événements/s à preuve de travail invalide : tous refusés en `429`, `/health` répond en moins de 100 ms.
- **Objet N1 modifié** d'un octet : détecté et réparé depuis N2 en 5 s, sans action humaine.
- **N2 arrêté** pendant l'envoi : 373 lots sur 373 acceptés, copies rattrapées 10 s après son retour.
- **Vie privée** : plus de 600 identifiants et 130 secrets envoyés, aucun retrouvé en clair dans la base, les archives, les métriques ou les logs.
- **Preuve** : racines de Merkle et chaîne de garde recalculées avec `hklib`, toutes identiques, même après un effacement.

## Démarrer, arrêter, repartir de zéro

```bash
docker compose build --pull=false
docker compose up -d --pull never      # API : http://localhost:19443  ·  Grafana : http://localhost:19300 (Synthèse du jury)
docker compose down                    # arrêter (les données restent)
docker compose down -v                 # tout effacer
```

Aucune autre commande n'est nécessaire. Les réglages se font dans `.env` (noms de `.env.example`).

- **Les migrations de `db/migrations` ne s'appliquent qu'à une base vide.** Après une mise à jour du code, lancez une fois `docker compose down -v`, qui efface les données.
- État du service : `GET /health`. Mesures : `GET /metrics`.

## Notre architecture

1. `POST /ingest/batch` fait les 7 contrôles dans l'ordre du sujet. Au premier échec, le lot est refusé et seule une ligne sans contenu est écrite dans `rejections`.
2. Les données personnelles sont pseudonymisées, les secrets masqués, et les feuilles de Merkle calculées sur le lot reçu.
3. Les événements, le maillon de la chaîne de garde et l'archive chiffrée en attente (`replication_outbox`) sont écrits dans **une seule transaction** TimescaleDB. L'API répond `202` après cette écriture sur disque.
4. Un processus par nœud copie ensuite l'archive vers N1, N2 et N3. Si un nœud est arrêté, ses copies attendent en base et repartent à son retour.
5. Toutes les 10 s, un vérificateur relit les objets N1 récents, les compare au hash de `custody` et répare N1 depuis N2. Il recalcule aussi les deux chaînes (garde et audit).

Aucun service n'a été ajouté au socle. Les calculs, les copies et les relectures tournent dans 5 processus enfants du conteneur `api`, pour ne pas ralentir la réception.

## Nos choix de vie privée

| Donnée reçue | Dans `events` | Dans l'archive N1/N2/N3 |
|---|---|---|
| IP, `subject_id`, `actor` | pseudonyme HMAC-SHA-256 (clé `HK_HMAC_KEY`) | pseudonyme, et valeur chiffrée avec la clé du sujet |
| `action`, `source_node` | pseudonyme : ces champs libres peuvent contenir un chemin ou un nom | pseudonyme |
| `free_text` | supprimé ; seuls restent des marqueurs comme `[SECRET-token]` | identique |
| date, type, statut, `log_id` | gardés : nécessaires à l'enquête | gardés |

- **Secrets** : des motifs reconnaissent les jetons, mots de passe, cookies et clés, pour les compter. Le texte libre n'est jamais stocké, donc un secret non reconnu disparaît aussi.
- **Chiffrement par sujet** : chaque sujet a sa clé AES-GCM, elle-même chiffrée par `HK_MASTER_KEY` dans `subject_keys`. Détruire cette clé rend ses données illisibles partout, même dans les archives verrouillées.

**Accès forensique** (`GET /forensics/search`, paramètres `q`, `limit`, `page`) :

- résultats masqués par défaut ; déchiffrement seulement avec les deux approbations. Une approbation manquante ou fausse donne un `403` ;
- **limite d'export** : 100 résultats au plus par page (20 si le contenu est déchiffré), sinon `403` ; 1 000 événements au plus par dossier sur 10 minutes, sinon `429`. La consultation d'un événement précis (`log_id` ou hash de feuille) n'est pas comptée ;
- chaque demande, acceptée ou refusée, est écrite dans le journal d'audit avant la réponse. Dans la justification, tout mot contenant un chiffre ou un `@` est masqué.

**Effacement** (`POST /privacy/erase/{subject_id}`) : la clé du sujet est détruite, les archives et les chaînes restent inchangées. La preuve se consulte avec `GET /audit/access?action=erase`.

## Nos choix techniques

- **Copies vers MinIO après la réponse, via la base.** Avec N2 arrêté, aucun lot n'est perdu ni refusé. Écarté : écrire dans les trois MinIO avant de répondre, car une panne de N2 bloquait la réception.
- **Traitement par lot et non par événement** (une seule sérialisation, `COPY`, un seul aller-retour pour le maillon de garde). Débit mesuré avec les limites imposées : 2 883 événements/s avant (ordinateur portable), environ 15 000 après (serveur de 4 vCPU). Écarté : plusieurs processus uvicorn, car la fenêtre de preuve de travail et l'anti-rejeu doivent rester uniques.
- **Trois index du socle retirés** (migration 005 : `subject`, `action`, `event_type`), qu'aucune route ni aucun tableau de bord n'utilise. Chaque index ralentit l'écriture.
- **Chaîne de garde prolongée un lot à la fois** par un verrou PostgreSQL. Le hash est calculé en SQL dans la même requête ; les essais le recalculent avec `hklib`.

## Limites connues

- Une seule instance de l'API, par choix : la fenêtre de preuve de travail et l'anti-rejeu doivent rester uniques.
- Les événements restent 24 h dans la base ; au-delà, l'enquête s'appuie sur les archives.
- L'état de chaque point à vérifier, avec ses conditions d'essai, est dans [PREUVES.md](PREUVES.md).

## Outils d'assistance et licences

Assistants de programmation (IA) : Claude Code (Anthropic), utilisé pour l'ingestion (api/app/ingest), le contrôle d'intégrité (api/app/integrity), le journal d'audit (api/app/audit.py), la recherche forensique et l'effacement (api/app/forensics), l'optimisation des performances (api/app/storage, api/app/background.py, migrations 004 et 005).

Aucune bibliothèque ajoutée : `api/requirements.txt` est celui du socle (FastAPI, Uvicorn, psycopg, minio, cryptography, prometheus-client). Les images sont celles du kit ; leurs licences figurent dans `IMAGE_LICENSES.txt`, fourni par l'organisation.
