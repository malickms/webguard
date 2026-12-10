# WebGuard

![Exemple de rapport](docs/rapport.png)

Outil Python d'**analyse passive de la sécurité d'un site web**, avec deux usages prévus :

- **Mode audit** : vérifier les bonnes pratiques de base d'un site (HTTPS, certificat, en-têtes de sécurité, cookies) et produire des recommandations claires, pour des commerces locaux.
- **Mode anti-arnaque** *(à venir)* : estimer un score de risque pour une URL (âge du domaine, typosquatting, redirections).

> **Usage responsable** : WebGuard n'effectue que des requêtes passives, équivalentes à celles d'un navigateur. Ne l'utilisez que sur des sites qui vous appartiennent ou pour lesquels vous avez une autorisation écrite.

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
- [ ] Interface web (Flask)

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
│   ├── ssl_check.py      # certificat et version TLS
│   ├── headers_check.py  # en-têtes, cookies, redirection HTTPS
│   ├── models.py         # classe Finding (résultat d'une vérification)
│   └── utils.py          # normalisation d'URL
└── tests/
```

## Feuille de route

1. Interface web Flask (coller un lien, voir le rapport dans le navigateur)
2. Version anglaise de l'interface et du rapport
3. Agrandir la liste de marques surveillées et affiner les poids du score avec des cas réels

## Licence

MIT (à ajouter dans un fichier LICENSE).
