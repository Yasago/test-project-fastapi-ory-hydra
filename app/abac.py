import json
from pathlib import Path
from typing import Any, Dict, List, Optional


class Decision:
    def __init__(self, allowed: bool, policy: Optional[str] = None, reason: Optional[str] = None):
        self.allowed = allowed
        self.policy = policy
        self.reason = reason


def load_policies(path: str) -> Dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def has_any(values: List[str], required_any: List[str]) -> bool:
    s = set(values or [])
    return any(v in s for v in (required_any or []))


def extract_attrs(introspection: Dict[str, Any]) -> Dict[str, Any]:
    scopes = (introspection.get("scope") or "").split()

    ext = introspection.get("ext") or {}
    roles = ext.get("roles") or introspection.get("roles") or []
    tenant = ext.get("tenant") or introspection.get("tenant")

    return {
        "scope_list": scopes,
        "roles": roles,
        "tenant": tenant,
        "sub": introspection.get("sub"),
        "client_id": introspection.get("client_id"),
        "raw": introspection,
    }


def evaluate(
        policies: Dict[str, Any],
        resource: str,
        action: str,
        token_introspection: Dict[str, Any],
) -> Decision:
    attrs = extract_attrs(token_introspection)
    scopes = attrs["scope_list"]
    roles = attrs["roles"]

    for p in policies.get("policies", []):
        if p.get("resource") != resource:
            continue
        if action not in (p.get("actions") or []):
            continue

        cond = p.get("conditions") or {}
        if "scopes" in cond and not has_any(scopes, cond["scopes"]):
            continue
        if "roles" in cond and not has_any(roles, cond["roles"]):
            continue

        if p.get("effect") == "allow":
            return Decision(True, policy=p.get("name"), reason="matched allow policy")

    return Decision(False, reason="no allow policy matched")
