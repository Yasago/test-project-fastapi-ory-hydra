import os
import httpx
from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse, JSONResponse

app = FastAPI()

HYDRA_ADMIN_URL = os.getenv("HYDRA_ADMIN_URL", "http://hydra:4445")
POLICIES_PATH = os.getenv("POLICIES_PATH", "app/policies.json")

@app.get("/health")
async def health():
    return {"ok": True}

@app.get("/login")
async def login(login_challenge: str):
    async with httpx.AsyncClient(timeout=10.0) as c:
        r = await c.put(
            f"{HYDRA_ADMIN_URL}/admin/oauth2/auth/requests/login/accept",
            params={"login_challenge": login_challenge},
            json={"subject": "demo-user", "remember": True, "remember_for": 3600},
        )
        r.raise_for_status()
        return RedirectResponse(r.json()["redirect_to"], status_code=302)


@app.get("/consent")
async def consent(consent_challenge: str):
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
                "session": {"access_token": {"roles": ["admin"], "tenant": "acme"}},
            },
        )
        r.raise_for_status()
        return RedirectResponse(r.json()["redirect_to"], status_code=302)


def enforce(request: Request):
    token = getattr(request.state, "token", None) or {}
    #decision = evaluate
    if not decision:
        return JSONResponse({"detail": "Forbidden"}, status_code=403)
    return None


# ==== Protected endpoints ====

@app.get("/public")
async def public(request: Request):
    denied = enforce(request)
    if denied:
        return denied

    #return attributes


@app.get("/admin")
async def admin(request: Request):
    denied = enforce(request)
    if denied:
        return denied

    #return attributes
