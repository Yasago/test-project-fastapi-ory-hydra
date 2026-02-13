from typing import Optional, Dict, Any, Set

import httpx
from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse


def _extract_bearer(request: Request) -> Optional[str]:
    auth = request.headers.get("authorization") or request.headers.get("Authorization")
    if not auth:
        return None
    parts = auth.split()
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1]
    return None


class HydraAuthMiddleware(BaseHTTPMiddleware):
    def __init__(
            self,
            app,
            hydra_admin_url: str,
            public_paths: Optional[Set[str]] = None
    ):
        super().__init__(app)
        self.hydra_admin_url = hydra_admin_url
        self.public_paths = public_paths or set()

    async def dispatch(self, request: Request, call_next):
        path = request.url.path

        if path in self.public_paths:
            return await call_next(request)

        token = _extract_bearer(request)
        if not token:
            return JSONResponse({"detail": "Missing Bearer token"}, status_code=401)

        url = f"{self.hydra_admin_url}/admin/oauth2/introspect"
        data = {"token": token}

        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                r = await client.post(
                    url,
                    data=data,
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                )
                r.raise_for_status()
                body: Dict[str, Any] = r.json()
        except Exception as e:
            return JSONResponse(
                {"detail": f"Hydra introspection error: {type(e).__name__}"},
                status_code=502,
            )

        if not body.get("active"):
            return JSONResponse({"detail": "Token is not active"}, status_code=401)

        request.state.token = body
        return await call_next(request)
