"""Local finding contract for the P2 scanner.

The team should replace this adapter with the shared Finding model once P1/P3
publish its exact schema. The scanner itself only consumes page data.
"""
from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True)
class Finding:
    scanner: str
    check_id: str
    title: str
    severity: str
    page_url: str
    evidence: str
    recommendation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
