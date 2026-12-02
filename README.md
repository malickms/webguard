# WebGuard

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
- [ ] Score de risque et détection de typosquatting
- [ ] Rapport HTML/PDF en français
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

Code de retour : `0` si aucun échec, `1` si au moins un échec, `2` en cas d'erreur d'utilisation.

## Tests

```bash
pytest -v
```

Les tests n'ont pas besoin d'Internet : la logique d'analyse est séparée de la partie réseau.

## Structure

```
webguard/
├── webguard/
│   ├── cli.py            # ligne de commande et rapport texte
│   ├── ssl_check.py      # certificat et version TLS
│   ├── headers_check.py  # en-têtes, cookies, redirection HTTPS
│   ├── models.py         # classe Finding (résultat d'une vérification)
│   └── utils.py          # normalisation d'URL
└── tests/
```

## Feuille de route

1. WHOIS / DNS et âge du domaine
2. Détection de typosquatting et score de risque
3. Rapport HTML/PDF en français pour les commerçants
4. Interface web Flask
5. Version anglaise de l'interface et du rapport

## Licence

MIT (à ajouter dans un fichier LICENSE).
