# Installer et lancer MedSecure sur votre ordinateur
*[English](INSTALL.md) · Français*

> Le plus simple : aucune installation, ouvrez le lien de la **démo en ligne** dans le README.

## 1. Prérequis
- **Python 3.10 ou plus récent**. Vérifiez en tapant `python --version` (Windows) ou `python3 --version` (macOS/Linux) dans un terminal.
  S'il manque, téléchargez-le sur https://www.python.org/downloads/ . Sous Windows, cochez **« Add Python to PATH »** pendant l'installation.

## 2. Récupérer le code
- Cliquez sur le bouton vert **Code** sur GitHub, puis **Download ZIP**, et décompressez.
- Ou avec Git : `git clone https://github.com/youssouf-saouli/medsecure.git`

## 3. Lancer l'application (une seule commande)
- **Windows :** double-cliquez sur `scripts/run.bat`.
- **macOS / Linux :** ouvrez un terminal dans le dossier et tapez `./scripts/run.sh`

Le script crée un environnement Python isolé (`.venv`), installe les dépendances, crée un fichier `.env` à partir de `.env.example` et démarre le serveur. Le premier lancement prend environ une minute.

## 4. Utiliser l'application
Ouvrez **http://127.0.0.1:5000** dans votre navigateur et connectez-vous avec un compte de démonstration affiché sur la page de connexion :

| Identifiant | Mot de passe | Rôle |
|---|---|---|
| dr.martin | lilac-martin-58 | Médecin |
| sec.dupont | amber-dupont-31 | Secrétaire |
| admin.sys | cedar-system-74 | Administrateur |

Les boutons **EN / FR** en haut de la page changent la langue. Arrêtez le serveur avec **Ctrl + C** dans le terminal.

## 5. Lancer les tests et les notebooks (optionnel)
```bash
pip install -r tests/requirements.txt
python -m pytest -q
pip install -r notebooks/requirements.txt
jupyter notebook notebooks/
```

## Problèmes fréquents
| Problème | Solution |
|---|---|
| `python` n'est pas reconnu | Réinstallez Python en cochant « Add Python to PATH », puis ouvrez un nouveau terminal. |
| `./scripts/run.sh: Permission denied` | Tapez une fois `chmod +x scripts/run.sh`. |
| Port 5000 déjà utilisé (AirPlay sur macOS) | Dans `.env`, mettez `PORT=5001`, puis ouvrez http://127.0.0.1:5001 |
| « Trop de tentatives » | C'est la protection contre la force brute : attendez une minute. |
| Je veux des données neuves | Redémarrez simplement le serveur après avoir supprimé `medsecure_demo.sqlite3` dans le dossier temporaire du système. |

## Mettre en ligne (Vercel + Supabase, gratuit)
Aucun mot de passe à copier : la construction du site les crée.

1. Sur vercel.com, créez un projet à partir de ce dépôt. La première construction s'arrête et demande une base de données : c'est normal.
2. Dans le projet, ouvrez **Storage**, choisissez **Supabase** et l'offre **gratuite**, puis connectez la base au projet.
3. **Déployez à nouveau.** `scripts/vercel_build.py` crée alors les tables et les règles de sécurité, de nouvelles clés aléatoires, chiffre les patients inventés et prépare le site.

Chaque nouveau déploiement change toutes les clés et recrée les données de démo : tout le monde se reconnecte. Le site se connecte en tant que `ms_app`, qui ne possède rien. Limite : Vercel donne quand même l'adresse du propriétaire au projet ; le site l'efface de sa mémoire au démarrage, mais elle reste dans les réglages du projet.

Une visite quotidienne de Vercel (`vercel.json`) garde la base gratuite éveillée, et une GitHub Action hebdomadaire sert de secours.

**Autre hébergeur :** lancez vous-même `scripts/migrate.py` avec l'adresse du propriétaire (voir le début du fichier), puis définissez `SECRET_KEY`, `APP_ENV=production`, `DATABASE_URL` (en tant que `ms_app`, par le pooler) et `MEDSECURE_ENC_KEY`.
