# Preuves — équipe dataverse

Un point est coché seulement si nous l'avons **constaté**. Un point non coché dit ce qui manque.

**Conditions des essais** (14 décembre 2026) : archive de remise décompressée dans un dossier vide sur un serveur Linux de 4 vCPU, `docker-compose.yml` non modifié, limites du socle, générateur de charge du kit lancé depuis une autre machine.

**Réserve importante :** l'image MinIO du kit n'était plus téléchargeable et nous n'avions pas l'archive hors ligne. N1, N2 et N3 étaient donc un **remplaçant qui parle le protocole S3**, sans verrou WORM ni métriques MinIO. Tout le reste est réel. Le détail des résultats est dans [preuves/essais.txt](preuves/essais.txt).

## Partie 1 — Démarrer le socle

- [ ] `docker compose up -d --pull never` démarre les 12 services, réseau coupé
  - Constaté : image construite sans réseau (`docker build --network none`), puis les 11 services permanents démarrés et `storage-init` terminé sans erreur avec `--pull never`. Manque : le vrai MinIO, et un démarrage complet réseau coupé.
- [x] `GET /health` répond `healthy` avec `hot`, `n1`, `n2`, `n3`
  - `curl /health` : `"status":"healthy"` avec les quatre dépendances, 13 s après `docker compose up`.
- [x] Grafana s'ouvre sur `http://localhost:${HK_GRAFANA_PORT}` sans mot de passe
  - API de Grafana lue sans identifiants : page d'accueil et requêtes acceptées.
- [x] Grafana s'ouvre sur la Synthèse du jury ; les 6 tableaux de bord des épreuves sont présents
  - `/api/dashboards/home` : « HK 2026 — Synthèse du jury ». `/api/search` : War Room et épreuves A, B, C, D, F, G.
- [ ] les tests de `api/tests` passent
  - Passent : `test_fast_paths`, `test_integrity`, `test_forensics`, et les 12 tests du stockage. Non lancé : `test_ingest.py`, qui demande pytest. Ses cas sont couverts par les 15 essais sur l'API réelle (partie 2).
- [x] un lot du générateur arrive sur `/ingest/batch`
  - Lot du générateur : `202`.
- [ ] chaque membre de l'équipe sait réinitialiser la plateforme
  - À confirmer par chaque membre : `docker compose down -v`, puis `docker compose up -d --pull never`.

## Partie 2 — Recevoir les lots sans se faire tromper

- [x] un lot valide du générateur est accepté (`202`)
  - Scénarios `normal`, `mixed` et `secret_leak` : `202`.
- [x] chaque lot fautif de `sample-corpus` reçoit le code attendu
  - 04 : `403`, 07 : `429`, 08 : `422`. Les lots 01, 02, 03, 05 et 06 datent de janvier 2026 et sont refusés en `422` (horloge) ; régénérés à la date du jour : `202`, puis `409` au rejeu.
- [x] un lot qui cumule plusieurs défauts reçoit le code du premier contrôle raté
  - structure + PoW : `422` ; PoW + clé : `429` ; clé + horloge : `403` ; rejeu + horloge : `422`.
- [x] un lot signé correctement mais avec une autre clé est refusé en `403`
  - `403`, cause `key`.
- [x] un rejeu est refusé en `409`, un lot décalé de 5 min en `422`
  - Rejeu : `409`. Lot vieux de 5 min et lot en avance de 5 min : `422`.
- [x] après chaque refus : aucune ligne dans `events` ni `custody`, aucun objet MinIO, une ligne dans `rejections`
  - 8 lots refusés : +8 lignes dans `rejections`, aucun changement dans `events`, `custody` ni le nombre d'objets de N1, N2 et N3.
- [x] au-delà de 20 000 événements/s, `hk_pow_difficulty` passe à 8 en moins de 2 s, puis revient à 6
  - 35 000 événements/s pendant 10 s : passage à 8 bits en 0,4 s, retour à 6 dès la fin du pic. Relevé toutes les 0,4 s dans `essais.txt`.
- [x] les 6 métriques de la partie, `hk_rejections_total{cause}` et `hk_pow_window_events` bougent dans Grafana
  - War Room : les 22 requêtes ont des données.
- [ ] tableaux de bord A, B et D : aucune case « pas de mesure » dans la lecture simple
  - D : toutes les cases alimentées. A et B : les cases tirées de cAdvisor restent vides sur notre serveur (le cAdvisor du kit ne lit pas les conteneurs sous Docker 29 avec le stockage containerd).

## Partie 3 — Nettoyer, ranger, prouver

- [x] aucune IP, aucun `subject_id`, aucun `actor` en clair dans `events`, N1, N2, N3 ni dans `docker compose logs`
  - Plus de 600 valeurs des lots envoyés cherchées dans `events`, `custody`, `audit_log`, `rejections`, `subject_keys`, N1, N2, N3, les manifestes, `/metrics` et `docker compose logs` : aucune trouvée.
- [x] aucun secret des lots de test ne se retrouve en clair, nulle part
  - Plus de 130 secrets `HKDEV` envoyés, cherchés aux mêmes endroits : aucun trouvé.
- [x] chaque lot accepté a 1 ligne `custody`, ses lignes `events` et un objet dans N1, N2 et N3 en moins de 5 s
  - 103 lots : événements et maillons complets, objets identiques dans N1, N2 et N3 moins d'une seconde après la dernière réponse.
- [x] racine Merkle et `current_hash` recalculés à la main identiques aux nôtres
  - Recalculés avec `hklib` depuis les lots envoyés : 103 racines et 104 maillons identiques.
- [x] après 100 lots envoyés en parallèle, la chaîne n'a aucune branche
  - 100 lots avec 32 connexions : tous `202`, aucun `previous_hash` en double, chaîne valide.
- [ ] suppression ou écrasement d'un objet N2/N3 avec le compte root refusé
  - Non constaté : demande le vrai MinIO. `storage-init` (socle, non modifié) configure Object Lock COMPLIANCE sur N2 et N3.
- [x] `/storage/status` répond selon le schéma ; zones 3 et 4 de Grafana alimentées
  - `validate.py --base-url` : `live_storage_status` PASS. Zones 3 et 4 de la War Room alimentées.
- [x] tableau de bord G : « secrets suspects restés en clair » reste à 0
  - Requête du détecteur du jury lancée sur toute la table `events` : 0 ligne suspecte sur 184955, dont 9404 avec un secret masqué.

## Partie 4 — Détecter et réparer

- [x] un octet modifié dans un objet N1 : incident en moins de 15 s
  - Octet modifié directement dans le stockage de N1 : incident enregistré et clos en 4 à 5 s.
- [x] objet N1 réparé depuis N2 sans action humaine ; incident clos dans l'audit
  - SHA-256 de N1 de nouveau égal à celui de N2. Audit : `integrity_incident`, puis `restore / success`.
- [x] N2 arrêté : ingestion sans `5xx`, N2 indisponible visible dans Grafana en moins de 30 s
  - N2 arrêté pendant l'envoi : 373 lots, tous `202`. `hk_storage_healthy{node="n2"}` à 0 en 1 s.
- [x] N2 relancé : objets manquants rattrapés en moins de 2 min
  - Rattrapage complet 10 s après le redémarrage, alors que l'envoi continuait.
- [x] âge de la dernière vérification sous 15 s
  - 6 à 7 s pendant les essais.
- [ ] tableaux de bord C et F : toutes les cases de la lecture simple alimentées pendant ces essais
  - Alimentés, sauf les cases lues dans les métriques de MinIO (nombre d'objets et volume), absentes du remplaçant.

## Partie 5 — Enquêter sans surveiller

- [x] sans rôle, dossier ou justification : `403` et une ligne d'audit
  - `403` trois fois, +3 lignes d'audit.
- [x] avec les trois en-têtes : résultat masqué, preuve Merkle valide, historique de garde
  - Réponse en 10 ms environ, sans donnée en clair ; preuve revérifiée avec `hklib.verify_merkle_proof` ; chaîne et signature valides, nœuds n1, n2, n3.
- [x] une seule approbation : pas de contenu déchiffré ; deux : contenu déchiffré, audité
  - Une : `403`. Deux : `200`, contenu déchiffré, ligne `forensic_decrypt` dans l'audit.
- [x] export massif refusé
  - `limit=5000` et `q=*` : `403`.
- [x] après effacement : données du sujet illisibles partout, Merkle et chaîne de garde toujours valides
  - Sujet illisible même avec les deux approbations, clé à `NULL`, preuve et chaîne valides, objets N1, N2 et N3 inchangés.
- [x] l'effacement exige les deux approbations et laisse une preuve consultable
  - Aucune ou une seule approbation : `403`. Deux : `200`. Preuve lue avec `GET /audit/access?action=erase`.
- [x] chaîne `audit_log` recalculée intacte ; zone 5 de Grafana alimentée
  - Chaîne entièrement recalculée : aucun écart. Zone 5 de la War Room alimentée.
- [x] tableau de bord G : accès refusés, exports bloqués, personnes effacées, « journal d'audit intact » affichés
  - Recherches refusées, exports bloqués, 1 personne effacée, journal intact = 1.

## Partie 6 — Tenir la charge et remettre

- [ ] 60 s à 15 000 événements/s : zéro `500`, zéro lot légitime perdu, p99 ≤ 50 ms
  - **p99 non atteint.** 14 998 événements/s pendant 60 s, 1 800 lots sur 1 800 en `202`, aucun `500`, aucun lot perdu. p99 : 496 ms côté client, 0,71 s dans la case du jury (objectif 50 ms).
- [x] pic au-delà de 20 000 événements/s : lots légitimes acceptés, PoW invalides refusés en `429`, `/health` en moins d'1 s
  - 15 000 événements/s valides plus 34 500 invalides : 1 200 lots valides sur 1 200 acceptés, 1 750 lots invalides refusés en `429`, `/health` en 83 ms au pire.
- [x] les 14 métriques obligatoires et les 15 de tableau de bord exposées ; les 5 zones de la War Room avec des données réelles
  - 29 métriques présentes ; War Room : 22 requêtes sur 22 avec données.
- [ ] la Synthèse et les 6 tableaux de bord des épreuves alimentés pendant nos essais (aucune case « pas de mesure »)
  - Alimentés, sauf les cases de cAdvisor et de MinIO (voir parties 2 et 4).
- [ ] `validate.py --base-url` et `preflight-submission.py --stage final` : PASS
  - `validate.py --base-url` : PASS. Le préflight final réussit tous ses contrôles sauf `preuves_cochees`, car nous laissons décochés les points non constatés.
- [ ] archive décompressée dans un dossier neuf : démarre réseau coupé, `healthy` en moins de 5 min
  - Archive décompressée dans un dossier vide : `healthy` en 13 s, avec le remplaçant de MinIO. Manque : le vrai MinIO et le réseau coupé.
- [x] `README.md` complet, aucun `.env` ni clé privée dans l'archive
  - Archive faite avec `remettre.py` ; contrôle `fichiers_secrets` : PASS.
