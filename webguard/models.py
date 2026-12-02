"""Modèles de données communs aux vérifications."""
from dataclasses import dataclass, asdict


@dataclass
class Finding:
    """Résultat d'une vérification.

    status : "ok", "warning" ou "fail"
    inconclusive : True si la vérification n'a pas pu aboutir (réseau coupé, registre
        injoignable...). Un résultat non concluant n'apprend rien sur le site : il
        ne doit pas augmenter le score de risque.
    """
    check: str
    status: str
    message: str
    advice: str = ""
    inconclusive: bool = False

    def to_dict(self):
        return asdict(self)
