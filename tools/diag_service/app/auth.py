"""caseToken authentication and an auth-first route that checks the raw body before validation."""

from __future__ import annotations

import hmac
import json

from fastapi.routing import APIRoute
from starlette.requests import Request
from starlette.responses import Response

from .errors import error_response


def extract_case_token(body: bytes) -> object:
    """Read caseToken from a raw JSON body; malformed or non-object bodies have no token."""
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(payload, dict):
        return None
    return payload.get("caseToken")


def token_matches(token: object, expected: str) -> bool:
    """Constant-time comparison; only an exact string token is accepted."""
    if not isinstance(token, str):
        return False
    return hmac.compare_digest(token.encode("utf-8"), expected.encode("utf-8"))


class AuthFirstRoute(APIRoute):
    """Authenticate before FastAPI validates the rest of the request body."""

    def get_route_handler(self):
        original_route_handler = super().get_route_handler()

        async def auth_first_handler(request: Request) -> Response:
            body = await request.body()
            config = request.app.state.config
            if not token_matches(extract_case_token(body), config.case_token):
                request.state.error_code = 4003
                return error_response(401, 4003, "invalid caseToken")
            return await original_route_handler(request)

        return auth_first_handler
