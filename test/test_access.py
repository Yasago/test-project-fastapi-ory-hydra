import os
import uuid
from urllib.parse import urljoin, urlparse, parse_qs
import httpx

VM_IP = os.getenv("VM_IP", "192.168.0.99")
HYDRA_PUBLIC_URL = f"http://{VM_IP}:4444"
FASTAPI_BASE_URL = f"http://{VM_IP}:8000"
CALLBACK_URL = f"http://{VM_IP}:5555/callback"
CLIENT_ID = os.getenv("CLIENT_ID", "fastapi-client")
CLIENT_SECRET = os.getenv("CLIENT_SECRET", "fastapi-secret")
REDIRECT_URI = os.getenv("REDIRECT_URI", "http://127.0.0.1:5555/callback")


def extract_code_from_redirect(redirect_to: str) -> str:
    q = parse_qs(urlparse(redirect_to).query)

    if "error" in q:
        raise AssertionError(f"OAuth2 error redirect: {redirect_to}")

    code_list = q.get("code", [])
    if not code_list:
        raise AssertionError(f"Redirect to callback without code: {redirect_to}")
    return code_list[0]


def run_authorization_code_flow(*, role: str) -> str:
    browser = httpx.Client(follow_redirects=False, timeout=10.0)

    auth_url = f"{HYDRA_PUBLIC_URL}/oauth2/auth"
    params = {
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT_URI,
        "response_type": "code",
        "scope": "openid offline read:public read:admin",
        "state": uuid.uuid4().hex,
        "nonce": uuid.uuid4().hex,
    }

    r = browser.get(auth_url, params=params)

    for _ in range(25):
        if r.status_code not in (302, 303, 307, 308):
            raise AssertionError(f"Expected redirect, got {r.status_code}: {r.text}")

        loc = r.headers.get("location")
        if not loc:
            raise AssertionError("Redirect without Location header")

        next_url = urljoin(str(r.url), loc)

        if next_url.startswith(REDIRECT_URI):
            code = extract_code_from_redirect(next_url)
            break

        headers = {}
        if next_url.startswith(f"{FASTAPI_BASE_URL}/consent"):
            headers["X-Role"] = role

        r = browser.get(next_url, headers=headers)
    else:
        raise AssertionError("Did not obtain authorization code")

    token_url = f"{HYDRA_PUBLIC_URL}/oauth2/token"
    token_resp = browser.post(
        token_url,
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": REDIRECT_URI,
        },
        auth=(CLIENT_ID, CLIENT_SECRET),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    token_resp.raise_for_status()
    token_json = token_resp.json()

    access_token = token_json.get("access_token")
    if not access_token:
        raise AssertionError(f"No access_token in response: {token_json}")

    return access_token


def call_api(path: str, token: str) -> httpx.Response:
    api = httpx.Client(base_url=FASTAPI_BASE_URL, timeout=10.0)
    return api.get(path, headers={"Authorization": f"Bearer {token}"})


def test_role_allows_admin():
    token = run_authorization_code_flow(role="admin")

    r_pub = call_api("/public", token)
    assert r_pub.status_code == 200, r_pub.text

    r_adm = call_api("/admin", token)
    assert r_adm.status_code == 200, r_adm.text


def test_role_forbidden_admin():
    token = run_authorization_code_flow(role="public")

    r_pub = call_api("/public", token)
    assert r_pub.status_code == 200, r_pub.text

    r_adm = call_api("/admin", token)
    assert r_adm.status_code == 403, r_adm.text
