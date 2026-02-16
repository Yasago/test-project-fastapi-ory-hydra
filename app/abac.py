import json
from pathlib import Path
from typing import Any, Dict, List, Optional


class Decision:
    def __init__(self, allowed: bool, reason: Optional[str] = None):
        self.allowed = allowed
        self.reason = reason


def load_policies(path: str) -> Dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def extract_scopes(token: Dict[str, Any]) -> List[str]:
    scope = token.get("scope") or ""
    if isinstance(scope, str):
        return [s for s in scope.split() if s]
    if isinstance(scope, list):
        return [str(s) for s in scope]
    return []


def evaluate(
        policies: Dict[str, Any],
        resource: str,
        action: str,
        token_introspection: Dict[str, Any],
) -> Decision:
    token_scopes = set(extract_scopes(token_introspection))

    for p in policies.get("policies", []):
        if p.get("resource") != resource or p.get("action") != action:
            continue

        scopes = set(p.get("scopes", []))
        if scopes.issubset(token_scopes):
            return Decision(True)

    return Decision(False, reason="no allow policy matched")
