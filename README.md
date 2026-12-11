# WebGuard

Outil Python d'**analyse passive de la sécurité d'un site web**, avec deux usages prévus :

- **Mode audit** : vérifier les bonnes pratiques de base d'un site (HTTPS, certificat, en-têtes de sécurité, cookies) et produire des recommandations claires, pour des commerces locaux.
- **Mode anti-arnaque** *(à venir)* : estimer un score de risque pour une URL (âge du domaine, typosquatting, redirections).

> **Usage responsable** : WebGuard n'effectue que des requêtes passives, équivalentes à celles d'un navigateur. Ne l'utilisez que sur des sites qui vous appartiennent ou pour lesquels vous avez une autorisation écrite.

https://webguard-7a6r.onrender.com

## État d'avancement

- [x] Vérification du certificat SSL/TLS (validité, expiration, auto-signé, version TLS)
- [x] Redirection HTTP vers HTTPS
- [x] En-têtes de sécurité HTTP (HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy)
- [x] Fuite d'informations (version du serveur, X-Powered-By)
- [x] Attributs de sécurité des cookies
- [x] Interface en ligne de commande, sortie texte ou JSON
- [x] Âge du domaine (via RDAP, le successeur du WHOIS)
- [x] Résolution DNS (le nom existe-t-il, vers quelles adresses pointe-t-il ?)
- [x] Chaîne de redirections (où mène réellement un lien ?)
- [x] Détection d'imitation de marques (typosquatting) et d'adresses suspectes
- [x] Score de risque de fraude de 0 à 100, avec les raisons détaillées
- [x] Rapport HTML en français (autonome, imprimable, avec modes audit et anti-arnaque)
- [x] Interface web (Flask) avec garde-fous de sécurité

## Installation

Aucune dépendance n'est nécessaire pour l'outil lui-même (bibliothèque standard Python 3.9+).

```bash
git clone <url-de-ton-depot>
cd webguard
python -m venv .venv
source .venv/bin/activate        # Windows : .venv\Scripts\activate
pip install -r requirements.txt  # uniquement pytest, pour les tests
```

### Windows

Active l'environnement avec `.venv\Scripts\Activate.ps1` (PowerShell). Si l'analyse affiche
« chaîne de confiance non vérifiable », installe `certifi` (`pip install -r requirements.txt`) :
Windows ne connaît pas toujours toutes les autorités de certification.

## Utilisation

```bash
python -m webguard example.com
python -m webguard example.com --json
python -m webguard example.com --html rapport.html
python -m webguard example.com --mode audit --html audit.html
```

Exemple de sortie :

```
Rapport WebGuard pour : example.com
==================================================
[OK]   Redirection HTTP -> HTTPS : Redirection vers HTTPS (code 301).
[OK]   Certificat SSL : Certificat valide, expire dans 210 jours.
[ATTN] content-security-policy : Absent. Limite les sources de scripts...
         -> Conseil : Définir une politique Content-Security-Policy adaptée au site.
==================================================
Résumé : 5 OK, 3 avertissement(s), 0 échec(s)
```

### Les deux modes

- `--mode arnaque` (par défaut) : « ce site est-il fiable ? » Toutes les vérifications, y compris
  l'imitation de marques et l'âge du domaine, avec un score de risque de fraude.
- `--mode audit` : « ce site est-il bien sécurisé ? » Les vérifications de sécurité seulement, sans
  score de fraude. Prévu pour un rapport destiné à un commerçant (avec son autorisation).

`--html fichier.html` crée en plus un rapport lisible par un non-spécialiste : à ouvrir dans un
navigateur, à imprimer ou à enregistrer en PDF (menu Imprimer du navigateur).

Code de retour : `0` si aucun échec, `1` si au moins un échec, `2` en cas d'erreur d'utilisation.

## Comment est calculé le score de risque

Chaque vérification rapporte des points quand elle détecte un indice (avertissement ou échec),
puis le total est plafonné à 100. Niveau : moins de 20 faible, de 20 à 49 moyen, 50 et plus élevé.

| Indice | Avertissement | Échec |
|---|---|---|
| Imitation d'une marque connue | 20 | 40 |
| Domaine récent (moins de 6 mois / moins de 30 jours) | 15 | 35 |
| Nom de domaine qui n'existe pas | 5 | 30 |
| Redirections vers un autre site, boucle, trop d'étapes | 10 | 25 |
| Adresse inhabituelle (« @ », xn--, nombreux tirets) | 15 | 15 |
| Certificat expiré ou invalide | 0 | 15 |

Les en-têtes de sécurité manquants ne comptent pas : ils mesurent la qualité technique d'un site,
pas le risque d'arnaque. Les poids sont des choix d'ajustement, à affiner avec des cas réels.

**Limites** : la liste de marques connues est courte (`KNOWN_DOMAINS` dans `lookalike.py`) et
les règles peuvent produire de fausses alertes (par exemple un site légitime au nom proche d'une
marque). Le score aide à décider, il ne remplace pas le jugement.

## Version web

```bash
pip install -r requirements.txt
flask --app wsgi run
```

Ouvre ensuite http://127.0.0.1:5000 (dans GitHub Codespaces, l'onglet « Ports » propose un lien).
On colle une adresse, on choisit « Ce site est-il fiable ? » ou « Mon site est-il bien protégé ? »,
et le rapport « En clair » s'affiche dans le navigateur.

Pour la mise en ligne : `gunicorn wsgi:app` (voir `Procfile`). Variables d'environnement facultatives :
`WEBGUARD_TRUST_PROXY=1` (à activer seulement derrière le proxy d'un hébergeur) et
`WEBGUARD_SOURCE_URL=https://...` (lien « Code source » en bas de page).

### Sécurité de la version web

Un site qui visite des adresses à la demande peut être détourné pour atteindre des machines
internes (attaque dite SSRF). Protections en place :

| Risque | Protection |
|---|---|
| Atteindre `localhost`, un réseau privé ou les secrets de l'hébergeur (`169.254.169.254`) | `netguard.py` : connexions uniquement vers des adresses IP publiques, ports 80 et 443 |
| Redirection d'un site public vers une adresse interne | Chaque redirection passe par la même connexion contrôlée |
| « DNS rebinding » (le nom change d'adresse entre le contrôle et la connexion) | Le nom est résolu une seule fois, puis on se connecte à l'adresse vérifiée |
| Abus (analyses en masse) | Limite de 10 analyses par 10 minutes et par visiteur, 4 analyses simultanées |
| Analyse qui ne finit jamais | Vérifications en parallèle, durée maximale de 25 secondes |
| Falsification de l'adresse du visiteur | `X-Forwarded-For` ignoré sauf si `WEBGUARD_TRUST_PROXY=1` |
| Injection dans les pages | Tout texte affiché est échappé, aucun script, politique CSP stricte |
| Audit d'un site qui n'est pas le sien | Case de confirmation d'autorisation obligatoire |

Le mode ligne de commande reste libre (on peut analyser un site de son propre réseau) :
le garde-fou ne s'active que dans l'application web.

## Mise en ligne (exemple : Render, offre gratuite)

Sur Render : « New » puis « Web Service », choisir le dépôt GitHub, puis renseigner :

| Champ | Valeur |
|---|---|
| Language | `Python 3` |
| Build Command | `pip install -r requirements.txt` |
| Start Command | `gunicorn wsgi:app --workers 1 --threads 8 --timeout 60 --bind 0.0.0.0:${PORT:-10000}` |
| Instance Type | `Free` |
| Health Check Path (options avancées) | `/health` |
| Variable `WEBGUARD_TRUST_PROXY` | `1` |
| Variable `WEBGUARD_SOURCE_URL` | `https://github.com/<pseudo>/webguard` |

Points d'attention :

- **Un seul processus** (`--workers 1`) : la limitation du nombre d'analyses est gardée en mémoire.
  Avec plusieurs processus, chacun compterait de son côté.
- **`WEBGUARD_TRUST_PROXY=1`** : derrière le proxy de l'hébergeur, l'adresse du visiteur est lue dans
  `X-Forwarded-For` (dernière valeur, ajoutée par le proxy, donc non falsifiable). Sans cela, tous les
  visiteurs auraient l'adresse du proxy et partageraient la même limite.
- **Version de Python** fixée par le fichier `.python-version` (3.13), la version testée.
- L'offre gratuite de Render met le service en veille après 15 minutes sans visite : le premier
  chargement peut prendre environ une minute.

## Tests

```bash
pytest -v
```

Les tests n'ont pas besoin d'Internet : la logique d'analyse est séparée de la partie réseau.

## Structure

```
webguard/
├── webguard/
│   ├── cli.py            # ligne de commande, rapport texte, modes
│   ├── report.py         # rapport HTML en français
│   ├── webapp.py         # interface web (Flask)
│   ├── netguard.py       # garde-fou réseau de la version web
│   ├── ssl_check.py      # certificat et version TLS
│   ├── headers_check.py  # en-têtes, cookies, redirection HTTPS
│   ├── models.py         # classe Finding (résultat d'une vérification)
│   └── utils.py          # normalisation d'URL
├── wsgi.py               # point d'entrée de la version web
└── tests/
```

## Feuille de route

1. Mettre la démo en ligne et ajouter son lien au README
2. Version anglaise de l'interface et du rapport
3. Agrandir la liste de marques surveillées et affiner les poids du score avec des cas réels

## Licence

MIT (à ajouter dans un fichier LICENSE).
