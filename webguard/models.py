"""Modèles de données communs aux vérifications."""
from dataclasses import dataclass, asdict


@dataclass
class Finding:
    """Résultat d'une vérification.

    status : "ok", "warning" ou "fail"
    """
    check: str
    status: str
    message: str
    advice: str = ""

    def to_dict(self):
        return asdict(self)
