"""Score de risque de fraude : regroupe les indices en une note de 0 à 100.

Chaque vérification a un poids. Les en-têtes de sécurité manquants ne comptent pas :
ils concernent la qualité technique d'un site, pas le risque d'arnaque.
Les résultats « non concluants » (réseau coupé, registre injoignable...) ne comptent pas
non plus : ils n'apprennent rien sur le site. On les signale à part.
"""
from dataclasses import dataclass, field

from . import dns_check, domain_check, lookalike, redirect_chain

# nom de la vérification -> (points si avertissement, points si échec)
WEIGHTS = {
    domain_check.CHECK: (15, 35),
    lookalike.CHECK: (20, 40),
    lookalike.CHECK_URL: (15, 15),
    redirect_chain.CHECK: (10, 25),
    dns_check.CHECK: (5, 30),
    "Certificat SSL": (0, 15),
    "Redirection HTTP -> HTTPS": (0, 5),
}

LOW_BELOW = 20
MEDIUM_BELOW = 50


def level_for(score: int) -> str:
    """Niveau de risque correspondant à un score.

    >>> level_for(19), level_for(20), level_for(49), level_for(50)
    ('faible', 'moyen', 'moyen', 'élevé')
    """
    if score < LOW_BELOW:
        return "faible"
    if score < MEDIUM_BELOW:
        return "moyen"
    return "élevé"


@dataclass
class RiskResult:
    score: int
    level: str
    reasons: list = field(default_factory=list)  # [(points, message), ...]
    unverified: int = 0  # nombre de vérifications qui n'ont pas pu aboutir

    def to_dict(self):
        return {
            "score": self.score,
            "level": self.level,
            "unverified": self.unverified,
            "reasons": [{"points": p, "message": m} for p, m in self.reasons],
        }


def compute_risk(findings: list) -> RiskResult:
    """Calcule le score à partir de la liste des résultats."""
    total = 0
    reasons = []
    unverified = 0
    for finding in findings:
        if finding.status == "ok":
            continue
        if finding.inconclusive:
            unverified += 1
            continue
        warning_points, fail_points = WEIGHTS.get(finding.check, (0, 0))
        points = fail_points if finding.status == "fail" else warning_points
        if points > 0:
            total += points
            reasons.append((points, finding.message))
    score = min(total, 100)
    return RiskResult(score, level_for(score), reasons, unverified)
