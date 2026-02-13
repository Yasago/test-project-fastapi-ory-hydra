import os
import httpx
from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse, JSONResponse
from app.middleware import HydraAuthMiddleware
from app.abac import load_policies, evaluate, extract_attrs

app = FastAPI()

HYDRA_HOST = os.getenv("HYDRA_HOST", "hydra")
HYDRA_ADMIN_URL = f"http://{HYDRA_HOST}:4445"
POLICIES_PATH = os.getenv("POLICIES_PATH", "app/policies.json")

policies_doc = load_policies(POLICIES_PATH)

app.add_middleware(
    HydraAuthMiddleware,
    hydra_admin_url=HYDRA_ADMIN_URL,
    public_paths={"/login", "/consent"},
)


@app.get("/login")
async def login(login_challenge: str):
    async with httpx.AsyncClient(timeout=10.0) as c:
        r = await c.put(
            f"{HYDRA_ADMIN_URL}/admin/oauth2/auth/requests/login/accept",
            params={"login_challenge": login_challenge},
            json={"subject": "user", "remember": True, "remember_for": 3600},
        )
        r.raise_for_status()
        return RedirectResponse(r.json()["redirect_to"], status_code=302)


@app.get("/consent")
async def consent(consent_challenge: str, request: Request):
    role = request.headers.get("X-Role") or "public"
    if role not in ("admin", "public"):
        role = "public"

    async with httpx.AsyncClient(timeout=10.0) as c:
        cr = await c.get(
            f"{HYDRA_ADMIN_URL}/admin/oauth2/auth/requests/consent",
            params={"consent_challenge": consent_challenge},
        )
        cr.raise_for_status()
        requested = cr.json().get("requested_scope", [])

        r = await c.put(
            f"{HYDRA_ADMIN_URL}/admin/oauth2/auth/requests/consent/accept",
            params={"consent_challenge": consent_challenge},
            json={
                "grant_scope": requested,
                "remember": True,
                "remember_for": 3600,
                "session": {"access_token": {"roles": [role], "tenant": "acme"}},
            },
        )
        r.raise_for_status()
        return RedirectResponse(r.json()["redirect_to"], status_code=302)


def enforce(request: Request, resource: str, action: str):
    token = getattr(request.state, "token", None) or {}
    decision = evaluate(policies_doc, resource=resource, action=action, token_introspection=token)
    if not decision.allowed:
        return JSONResponse({"detail": "Forbidden", "reason": decision.reason}, status_code=403)
    return None


@app.get("/public")
async def public(request: Request):
    denied = enforce(request, resource="/public", action="GET")
    if denied:
        return denied

    attrs = extract_attrs(request.state.token)
    return {
        "ok": True,
        "endpoint": "public",
        "sub": attrs["sub"],
        "scopes": attrs["scope_list"],
        "roles": attrs["roles"],
        "tenant": attrs["tenant"],
    }


@app.get("/admin")
async def admin(request: Request):
    denied = enforce(request, resource="/admin", action="GET")
    if denied:
        return denied

    attrs = extract_attrs(request.state.token)
    return {
        "ok": True,
        "endpoint": "admin",
        "sub": attrs["sub"],
        "scopes": attrs["scope_list"],
        "roles": attrs["roles"],
        "tenant": attrs["tenant"],
    }
