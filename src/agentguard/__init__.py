"""AgentGuard: runtime guardrails for AI coding agents.

Three protections in one zero-dependency package:

* secrets and PII that should never reach a model, a tool result, or a commit,
* shell commands and SQL that destroy or exfiltrate,
* token spend that runs away in an agent retry loop.
"""

from .engine import Finding, GuardEngine, ScanResult, mask_value, shannon_entropy
from .rules import Rule, RuleSet

__version__ = "0.3.0"
__all__ = [
    "GuardEngine",
    "ScanResult",
    "Finding",
    "RuleSet",
    "Rule",
    "mask_value",
    "shannon_entropy",
    "__version__",
]
