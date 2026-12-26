<p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/brand/logo-dark.png"><img src="docs/brand/logo-light.png" alt="Logo MedSecure" height="64"></picture></p>

# MedSecure — Sécurité des données de santé : durcissement SQL, chiffrement, ML respectueux de la vie privée
*[English](README.md) · Français*

**[Ouvrir le site](https://medsecure-demo.vercel.app)** &nbsp;|&nbsp; Auteur : **Youssouf SAOULI** &nbsp;|&nbsp; Licence : [MIT](LICENSE)

![screenshot](docs/screenshots/desktop-fr-patients.png)

MedSecure est une petite application web de cabinet médical (patients, consultations, analyses) développée en **Python / Flask** pour montrer comment **sécuriser une application avec base de données et un modèle d'IA** : corrections OWASP Top 10, contrôle d'accès par rôle, hachage des mots de passe, journal d'audit, masquage des données sensibles et pipeline de machine learning respectueux de la vie privée. Toutes les données sont **fictives**. L'interface est disponible en **anglais et en français** (boutons EN/FR en haut).

## Tester en 10 secondes
Ouvrez la démo et connectez-vous avec un compte de démonstration (aussi affiché sur la page de connexion) :

| Identifiant | Mot de passe | Rôle | Ce que vous voyez |
|---|---|---|---|
| `dr.martin` | `lilac-martin-58` | Médecin | Dossiers complets, ajout de notes, modèle IA |
| `sec.dupont` | `amber-dupont-31` | Secrétaire | Données administratives seulement (NIR masqué, pas d'historique médical) |
| `admin.sys` | `cedar-system-74` | Administrateur | Export CSV (masqué), journal d'audit, modèle IA |

À essayer : tapez `' OR '1'='1` en identifiant (injection SQL bloquée), ajoutez la note `<script>alert(1)</script>` en tant que médecin (affichée en texte, non exécutée), ratez la connexion 6 fois (limitation), puis lisez le journal d'audit en admin.

## Mesures de sécurité
| # | Menace (OWASP / RGPD) | Contrôle mis en place |
|---|---|---|
| 1 | Injection SQL (A03) | Requêtes paramétrées partout |
| 2 | XSS (A03) | Échappement automatique Jinja2 + Content-Security-Policy stricte |
| 3 | Stockage des mots de passe (A02) | Hachage salé (scrypt) ; jamais de mot de passe en session |
| 4 | Secrets en dur (A05) | Secrets uniquement en variables d'environnement, `.env.example` fourni, refus de démarrer en production sans `SECRET_KEY` |
| 5 | Contrôle d'accès (A01) | Rôles : export et audit pour l'admin, notes pour les médecins, la secrétaire ne voit ni NIR ni historique |
| 6 | Force brute (A07) | 5 tentatives de connexion par minute et par IP |
| 7 | Minimisation (RGPD) | NIR masqué dans les exports et pour les rôles non médicaux |
| 8 | CSRF | Jeton par session vérifié sur chaque formulaire |
| 9 | Journalisation (A09) | Connexions, échecs, consultations, notes, exports, accès refusés |
| 10 | Session / navigateur | Session régénérée à la connexion, cookies HttpOnly + SameSite (+ Secure en prod), X-Frame-Options, nosniff |
| 11 | Vie privée IA | Identifiants directs supprimés avant l'entraînement ; entrées de prédiction validées |

### Durcissement de la base (version PostgreSQL)
En production, l'application tourne sur **PostgreSQL (Supabase)** et c'est la base elle-même qui applique la sécurité (`sql/001_schema.sql`, `sql/002_security.sql`, construits à partir des scripts d'origine dans `sql/original/`) :
- **Chiffrement au repos** : NIR et email chiffrés avec `pgp_sym_encrypt` ; la clé vient de la variable `MEDSECURE_ENC_KEY`, jamais de la base.
- **Rôles dans la base** : chaque requête fait `SET LOCAL ROLE ms_medecin / ms_secretaire / ms_admin` ; des **droits par colonne** limitent la secrétaire aux données administratives et au NIR masqué.
- **Row-level security** : un médecin ne peut signer une note qu'à son propre nom ; seul l'admin lit le journal d'audit.
- **Audit** : événements applicatifs + **trigger** sur les tables cliniques ; journal **en ajout seul** pour l'application (UPDATE, DELETE et TRUNCATE refusés). Le propriétaire de la base pourrait encore retirer ces protections : une vraie preuve demande une copie ailleurs.
- **Le site ne se connecte jamais en propriétaire** : il utilise `ms_app`, un rôle qui ne possède rien, et refuse de démarrer sinon.
- **Limitation des connexions** (5/min par adresse, stockée sous forme d'empreinte à clé) comptée en base : elle tient entre les instances serverless.
En local et dans les tests, les mêmes tables/vues tournent sur SQLite, sans configuration.

## Modèle d'IA
Une régression logistique prédit le **risque de réhospitalisation à 30 jours** à partir de l'âge, du nombre de visites et du score de comorbidité, entraînée sur un jeu fictif pseudonymisé. **Démo pédagogique, pas un avis médical.**

Le sexe n'est volontairement pas une entrée. Dans les 20 lignes inventées, 9 hommes sur 10 et 0 femme sur 10 sont réhospitalisés, et une première version avait appris ce hasard : à âge, visites et score égaux, elle donnait 32 % à une femme et 90 % à un homme. Sans le sexe, les deux obtiennent 95 %. Le modèle perd une bonne réponse (17/20 au lieu de 18/20 sur des lignes jamais vues). La page montre la comparaison ; aucun de ces chiffres ne vaut pour de vrais patients.

## Notebooks et documentation
| Fichier | Contenu |
|---|---|
| [docs/risk-analysis.fr.md](docs/risk-analysis.fr.md) | Modèle de menaces STRIDE, évaluation des risques, analyse RGPD |
| [notebooks/01_database_hardening.ipynb](notebooks/01_database_hardening.ipynb) | Rôles, hachage, chiffrement de colonnes, trigger d'audit |
| [notebooks/02_privacy_preserving_ml.ipynb](notebooks/02_privacy_preserving_ml.ipynb) | Pseudonymisation, entraînement, k-anonymat, filtre de données personnelles avant un LLM |
| [notebooks/03_owasp_web_fixes.ipynb](notebooks/03_owasp_web_fixes.ipynb) | Chaque attaque OWASP montrée puis prouvée corrigée sur l'application |

Les notebooks (en anglais) sont enregistrés avec leurs résultats : lisibles directement sur GitHub.

## Stack technique
Python 3, Flask, Jinja2, SQLite (local) / PostgreSQL + pgcrypto sur Supabase (production, psycopg 3), Werkzeug, pytest. Déployé sur Vercel (Python serverless).

## Lancer en local
Voir **[INSTALL.fr.md](docs/INSTALL.fr.md)**. En bref : Windows `scripts/run.bat`, macOS/Linux `./scripts/run.sh`, puis ouvrez http://127.0.0.1:5000 .

## Tests
`pip install -r tests/requirements.txt && python -m pytest -q` - 18 tests sur SQLite (connexion, injection SQL, XSS, CSRF, rôles, limitation y compris adresses falsifiées, en-têtes, masquage du NIR, notes privées des visiteurs, modèle IA, bascule EN/FR, cron protégé). `tests/test_postgres.py` en ajoute 12 (chiffrement, droits par colonne, RLS, protection du journal, toutes les pages en secrétaire, médecin et admin, remise à zéro quotidienne). Ils tournent si `TEST_DATABASE_URL` est l'adresse du propriétaire d'une base PostgreSQL **jetable**.

## Le mettre en ligne gratuitement
Supabase se connecte depuis Vercel et la construction du site crée toutes les clés : aucun mot de passe à copier. Étapes : [INSTALL.fr.md](docs/INSTALL.fr.md).

## Données de démonstration
5 patients fictifs. Les dates de consultation sont relatives à aujourd'hui et les rendez-vous sont toujours datés du jour. En local (SQLite), la base est recréée à chaque démarrage.
