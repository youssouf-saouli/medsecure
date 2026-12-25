# MedSecure - Analyse de risques (STRIDE + RGPD)
*[English version](risk-analysis.md)* · Auteur : Youssouf SAOULI

**Contexte.** Un cabinet médical utilise une application Flask + PostgreSQL développée vite et jamais auditée. Données : utilisateurs, patients (dont le NIR), consultations, analyses. Un seul compte applicatif accède à la base. Rôles prévus : médecin, secrétaire, admin. Route la plus sensible : l'export CSV de tous les patients.

## 1. Menaces identifiées (STRIDE)
| # | STRIDE | Cible | Scénario d'attaque |
|---|---|---|---|
| 1 | Usurpation | Formulaire de connexion | Une injection SQL dans l'identifiant rend la requête toujours vraie : connexion sans mot de passe. |
| 2 | Altération | Notes cliniques | Une note contenant du JavaScript est rendue en HTML (XSS stocké) et s'exécute chez chaque lecteur. |
| 3 | Répudiation | Toutes les tables | Sans journal d'audit, quelqu'un peut modifier un dossier et le nier. |
| 4 | Divulgation | Patients, export | Une injection dans la recherche ou un appel direct à l'export récupère tous les NIR, emails et téléphones. |
| 5 | Divulgation | Mots de passe | Mots de passe en clair en base (et copiés en session) : une fuite expose tous les comptes. |
| 6 | Déni de service | Application et base | Recherches massives, exports répétés ou rafales de connexions saturent le serveur. |
| 7 | Élévation de privilèges | Compte applicatif | Le compte peut tout lire/écrire/supprimer : une seule injection compromet toute la base. |
| 8 | Élévation de privilèges | Route d'export | Tout utilisateur connecté peut exporter, pas seulement l'admin. |
| 9 | Usurpation | Secrets | `SECRET_KEY` faible par défaut et clé API dans le code : forge de sessions ou vol de la clé. |

## 2. Évaluation et corrections
| Menace | Probabilité | Impact | Risque | Correction (où) |
|---|---|---|---|---|
| Injection SQL (connexion, recherche) | Élevée | Critique | **Critique** | Requêtes paramétrées (`app.py`) |
| Fuite des données patients | Élevée | Critique | **Critique** | Contrôle des rôles côté serveur, NIR masqué, chiffrement des colonnes (`sql/002_security.sql`) |
| Mots de passe en clair | Élevée | Critique | **Critique** | Hachage salé et lent (scrypt / bcrypt), rien en session |
| XSS stocké | Moyenne | Élevé | **Élevé** | Échappement Jinja2 + Content-Security-Policy |
| Compte BDD trop puissant | Moyenne | Critique | **Élevé** | Rôles à moindre privilège, droits par colonne |
| Répudiation | Moyenne | Moyen | Moyen | Trigger d'audit + journal applicatif |
| Secrets dans le code | Moyenne | Élevé | Élevé | Variables d'environnement, `.env` ignoré par git |
| Déni de service / force brute | Moyenne | Moyen | Moyen | Limitation des connexions, longueur des saisies bornée |

## 3. Questions RGPD
**Quelles données relèvent de l'article 9 ?** Les données de santé : diagnostics, notes, analyses, et même le fait d'être patient. Le NIR est en plus très encadré en France. Il faut une base légale renforcée, des protections techniques (chiffrement, traçabilité) et en général une AIPD.

**Et si le CSV des patients fuit ?** C'est une violation de données de santé : notification à la CNIL sous 72 h (art. 33), information des patients dans les meilleurs délais car le risque est élevé (art. 34), inscription au registre interne des violations, correction de la cause.

**Première mesure technique ?** Les requêtes paramétrées avec un compte BDD à moindre privilège : l'injection SQL est la porte d'entrée la plus probable et donne accès à tout. Ensuite : hachage des mots de passe et chiffrement des colonnes sensibles, qui limitent les dégâts d'une fuite résiduelle.
