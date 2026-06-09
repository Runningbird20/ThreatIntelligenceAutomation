from dataclasses import dataclass, field
from typing import Any, Dict, Optional


@dataclass
class APIResult:
    source: str
    success: bool
    data: Dict[str, Any] = field(default_factory=dict)
    error: Optional[str] = None
    verdict: str = "UNKNOWN"   # BENIGN | SUSPICIOUS | MALICIOUS | UNKNOWN
    key_signal: str = ""
    skipped: bool = False
