# MedSecure brand

**EN:** Medical records that stay private by design: roles, audit trail and masked data out of the box.
**FR:** Des dossiers médicaux privés par conception : rôles, journal d'audit et données masquées.

## Logo
A medical record in the shape of a shield: cross, one line of text and four dots for the masked line. The folded corner is lighter.

| file | use |
|---|---|
| `logo-light.svg` / `.png` | full logo on light backgrounds |
| `logo-dark.svg` / `.png` | full logo on dark backgrounds |
| `logo-mono.svg`, `mark-mono.svg` | one colour (`currentColor`) |
| `mark.svg`, `mark-dark.svg` | symbol alone, light and dark backgrounds |
| `favicon.svg`, `favicon-32.png`, `apple-touch-icon.png` | browser tab and home screen |
| `og.png` | social preview, 1200 x 630 |

Wordmarks are outlines, no font needed. Clear space: a quarter of the mark on every side. Minimum: logo 26 px high, icon 16 px. Full board: `brand-board.png`.

## Direction
A care-team workstation, not a SaaS landing page. EHR-grade density (dense tables, patient banner, left nav with current-record context) with human warmth: warm paper background, deep care-green, a coral accent, patient initials avatars and a time-of-day greeting.

## Theme
Light only.

## Palette
| token | hex | use |
|---|---|---|
| --canvas | `#F6F2EA` | warm paper background |
| --surf | `#FFFDF9` | panels, tables |
| --ink | `#1F2B28` | text |
| --muted | `#5C665F` | secondary text (AA on canvas) |
| --line | `#DDD6C9` | borders |
| bar | `#17332E` | top bar (session, env, role) |
| --acc | `#0E6B5C` | the one action colour: buttons, links, current nav |
| --warm | `#C4553B` | human accent: greeting rule, avatar |
| --ok / --warn / --crit | `#1F6E43` / `#8A5300` / `#A8261D` | semantic status only |

## Type
IBM Plex Sans 400/500/600 for UI, IBM Plex Mono 400/500 for IDs, dates, NIR, IPs, audit codes. Tabular numerals everywhere. Section titles: small caps-style uppercase 0.78rem.

## Components
- Top bar: logo, "Demo environment · fictitious data" tag, signed-in user, role tag, EN/FR, log out.
- Patient banner: initials avatar, NAME First, ID · DOB · age, NIR masked with role-gated Reveal; line stating the view was audited.
- Tables: 32-36px rows, sticky header, right-aligned numbers, status as square/dot + word (never colour alone).
- Audit: timeline rail on the time column, flagged rows tinted crit.
- Risk model: compact input grid, score with banded scale (low <20, moderate <50, high), model card.

## Do / Don't
- Do: name every security control in plain words; keep one action colour.
- Don't: hero gradients, pill badges everywhere, emoji/icon clutter, marketing copy, padlock clip-art.
- Motion: one gentle rise on load; disabled under prefers-reduced-motion.
- WCAG AA for all text pairs; visible focus ring (2px accent).
