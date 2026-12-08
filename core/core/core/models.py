
from dataclasses import dataclass, asdict
from typing import Optional


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    description: str
    evidence: str
    recommendation: str
    confidence: str = "HIGH"
    source: str = "WANTAM"
    suppressed: bool = False
    suppression_reason: Optional[str] = None

    def to_dict(self):
        return asdict(self)
