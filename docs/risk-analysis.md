# MedSecure - Risk analysis (STRIDE + GDPR)
*[Version française](risk-analysis.fr.md)* · Author: Youssouf SAOULI

**Context.** A small medical practice runs a Flask + PostgreSQL app built quickly and never audited. Data: users, patients (including social security number "NIR"), consultations, lab results. One application account accesses the database. Planned roles: doctor, secretary, admin. Most sensitive route: the CSV export of all patients.

## 1. Threats found (STRIDE)
| # | STRIDE | Target | How an attacker would do it |
|---|---|---|---|
| 1 | Spoofing | Login form | SQL injection in the username makes the query always true: logged in without a password. |
| 2 | Tampering | Clinical notes | A note containing JavaScript is rendered as HTML (stored XSS) and runs in every reader's browser. |
| 3 | Repudiation | All tables | Without an audit log, someone can change a record and deny it. |
| 4 | Information disclosure | Patients, export | Injection in the search box or calling the export directly dumps every NIR, email and phone. |
| 5 | Information disclosure | Passwords | Passwords in clear text in the database (and copied into the session): one leak exposes every account. |
| 6 | Denial of service | App and database | Massive searches, repeated exports or login floods saturate the server. |
| 7 | Elevation of privilege | Application DB account | The account can read/write/delete everything, so a single injection compromises the whole database. |
| 8 | Elevation of privilege | Export route | Any logged-in user can export, not only the admin. |
| 9 | Spoofing | Secrets | Weak default `SECRET_KEY` and an API key in the code let an attacker forge sessions or steal the key. |

## 2. Scoring and fixes
| Threat | Likelihood | Impact | Risk | Fix (where) |
|---|---|---|---|---|
| SQL injection (login, search) | High | Critical | **Critical** | Parameterised queries (`app.py`) |
| Patient data leak | High | Critical | **Critical** | Server-side role checks, masked NIR, column encryption (`sql/002_security.sql`) |
| Clear-text passwords | High | Critical | **Critical** | Salted slow hashes (scrypt / bcrypt), nothing in session |
| Stored XSS | Medium | High | **High** | Jinja2 autoescaping + Content-Security-Policy |
| Over-privileged DB account | Medium | Critical | **High** | Least-privilege roles and column-level grants |
| Repudiation | Medium | Medium | Medium | Audit trigger + application audit log |
| Secrets in code | Medium | High | High | Environment variables, `.env` git-ignored |
| Denial of service / brute force | Medium | Medium | Medium | Login rate limit, input length limits |

## 3. GDPR questions
**Which data falls under GDPR article 9?** Health data: diagnoses, notes, lab results, and even the fact of being a patient. The NIR has extra legal restrictions in France. This requires a strong legal basis, technical protection (encryption, traceability) and usually a Data Protection Impact Assessment.

**What if the patient CSV leaks?** It is a personal-data breach involving health data: notify the CNIL within 72 hours (art. 33), inform the patients without undue delay because the risk is high (art. 34), record the breach internally, and fix the cause.

**First technical measure?** Parameterised queries together with a least-privilege DB account: SQL injection is the most likely entry point and gives access to everything. Next: password hashing and encryption of sensitive columns, which limit the damage of any remaining leak.
