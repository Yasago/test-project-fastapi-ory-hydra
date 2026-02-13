import os
import uuid
from urllib.parse import urljoin, urlparse, parse_qs
import httpx

HYDRA_HOST = os.getenv("HYDRA_HOST", "hydra")
FASTAPI_HOST = os.getenv("FASTAPI_HOST", "fastapi")
HYDRA_PUBLIC_URL = f"http://{HYDRA_HOST}:4444"
HYDRA_ADMIN_URL = f"http://{HYDRA_HOST}:4445"
FASTAPI_BASE_URL = f"http://{FASTAPI_HOST}:8000"
CALLBACK_URL = f"http://{HYDRA_HOST}:5555/callback"


def create_oauth2_client(client_id: str, client_secret: str, redirect_uri: str) -> None:
    payload = {
        "client_id": client_id,
        "client_secret": client_secret,
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "scope": "openid offline read:public read:admin",
        "redirect_uris": [redirect_uri],
        "token_endpoint_auth_method": "client_secret_basic",
    }

    for path in ("/admin/clients", "/clients"):
        r = httpx.post(f"{HYDRA_ADMIN_URL}{path}", json=payload, timeout=5.0)
        if r.status_code == 404:
            continue
        if r.status_code in (200, 201, 409):
            return
        r.raise_for_status()

    raise RuntimeError("Cannot find Hydra client creation endpoint (tried /admin/clients and /clients)")


def run_authorization_code_flow(*, role: str) -> str:
    client_id = f"test-client-{uuid.uuid4()}"
    client_secret = "secret-" + uuid.uuid4().hex
    redirect_uri = CALLBACK_URL

    create_oauth2_client(client_id, client_secret, redirect_uri)

    browser = httpx.Client(follow_redirects=False, timeout=10.0)

    auth_url = f"{HYDRA_PUBLIC_URL}/oauth2/auth"
    params = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": "openid offline read:public read:admin",
        "state": uuid.uuid4().hex,
        "nonce": uuid.uuid4().hex,
    }

    r = browser.get(auth_url, params=params)

    code = None
    for _ in range(25):
        if r.status_code not in (302, 303, 307, 308):
            raise AssertionError(f"Expected redirect, got {r.status_code}: {r.text}")

        loc = r.headers.get("location")
        if not loc:
            raise AssertionError("Redirect without Location header")

        next_url = urljoin(str(r.url), loc)

        if next_url.startswith(redirect_uri):
            q = parse_qs(urlparse(next_url).query)
            code_list = q.get("code", [])
            if not code_list:
                raise AssertionError(f"Redirect to redirect_uri without code: {next_url}")
            code = code_list[0]
            break

        headers = {}
        if next_url.startswith(f"{FASTAPI_BASE_URL}/consent"):
            headers["X-Role"] = role

        r = browser.get(next_url, headers=headers)

    if not code:
        raise AssertionError("Did not obtain authorization code")

    token_url = f"{HYDRA_PUBLIC_URL}/oauth2/token"
    token_resp = browser.post(
        token_url,
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
        },
        auth=(client_id, client_secret),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    token_resp.raise_for_status()
    token_json = token_resp.json()

    access_token = token_json.get("access_token")
    if not access_token:
        raise AssertionError(f"No access_token in response: {token_json}")

    return access_token


def test_role_allows_admin():
    token = run_authorization_code_flow(role="admin")

    api = httpx.Client(base_url=FASTAPI_BASE_URL, timeout=10.0)
    r_pub = api.get("/public", headers={"Authorization": f"Bearer {token}"})
    assert r_pub.status_code == 200, r_pub.text

    r_adm = api.get("/admin", headers={"Authorization": f"Bearer {token}"})
    assert r_adm.status_code == 200, r_adm.text


def test_role_forbidden_admin():
    token = run_authorization_code_flow(role="public")

    api = httpx.Client(base_url=FASTAPI_BASE_URL, timeout=10.0)
    r_pub = api.get("/public", headers={"Authorization": f"Bearer {token}"})
    assert r_pub.status_code == 200, r_pub.text

    r_adm = api.get("/admin", headers={"Authorization": f"Bearer {token}"})
    assert r_adm.status_code == 403, r_adm.text
