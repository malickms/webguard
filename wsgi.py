"""Point d'entrée de la version web.

En local :       flask --app wsgi run
Hébergement :    gunicorn wsgi:app --workers 1 --threads 8
                 (un seul processus : la limitation du débit est gardée en mémoire)

Variables d'environnement (facultatives) :
    WEBGUARD_TRUST_PROXY=1     à mettre seulement derrière le proxy d'un hébergeur
    WEBGUARD_SOURCE_URL=...    lien « Code source » affiché en bas de page (https://...)
"""
import os

from webguard.webapp import create_app

app = create_app(
    trust_proxy=os.environ.get("WEBGUARD_TRUST_PROXY") == "1",
    source_url=os.environ.get("WEBGUARD_SOURCE_URL"),
)
