import os
from urllib.parse import urlsplit
from uuid import UUID

import anyio
import jwt
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import AnyHttpUrl
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import PlainTextResponse
from starlette.routing import Route

from . import orders

SCOPE = "Mcp.Access"
READER = "Orders.Reader"
WRITER = "Orders.Writer"


class EntraVerifier:
    def __init__(self, tenant: str, audience: str, *, app_only: bool = False):
        self.tenant = str(UUID(tenant))
        self.audience = str(UUID(audience))
        self.app_only = app_only
        scope_name = ".default" if app_only else SCOPE
        self.required_scope = f"api://{self.audience}/{scope_name}"
        authority = f"https://login.microsoftonline.com/{self.tenant}"
        self.issuer = f"{authority}/v2.0"
        self.jwks = jwt.PyJWKClient(f"{authority}/discovery/v2.0/keys", timeout=3)

    async def verify_token(self, token: str) -> AccessToken | None:
        return await anyio.to_thread.run_sync(self._verify, token)

    def _verify(self, token: str) -> AccessToken | None:
        try:
            header = jwt.get_unverified_header(token)
            if header.get("alg") != "RS256" or not isinstance(header.get("kid"), str):
                return None
            key = self.jwks.get_signing_key(header["kid"])
            # Entra v2 binds the access token to the API app's client ID.
            claims = jwt.decode(
                token, key.key, algorithms=["RS256"], issuer=self.issuer,
                audience=self.audience, options={
                    "require": ["exp", "nbf", "iss", "aud", "sub", "azp"],
                    "strict_aud": True,
                },
            )
        except jwt.PyJWTError:
            return None

        client_id = claims["azp"]
        if not isinstance(client_id, str):
            return None
        try:
            client_id = str(UUID(client_id))
        except ValueError:
            return None
        if (claims.get("tid") != self.tenant or claims.get("ver") != "2.0"
                or client_id == self.audience or not claims["sub"]):
            return None

        delegated = claims.get("scp")
        roles = claims.get("roles")
        can_write = isinstance(roles, list) and WRITER in roles
        can_read = can_write or (isinstance(roles, list) and READER in roles)
        if self.app_only:
            # idtyp is optional. A confidential client token with application
            # roles and no delegated scope also works when Entra omits it.
            authorized_flow = (
                "scp" not in claims
                and claims.get("idtyp", "app") == "app"
                and claims.get("azpacr") in ("1", "2")
            )
        else:
            authorized_flow = (
                claims.get("idtyp") != "app"
                and isinstance(delegated, str)
                and SCOPE in delegated.split()
            )
        permissions = []
        if can_read and authorized_flow:
            permissions.append(self.required_scope)
            if can_write:
                permissions.append(WRITER)
        return AccessToken(
            token=token,
            client_id=client_id,
            subject=claims["sub"],
            scopes=permissions,
            expires_at=int(claims["exp"]),
        )


verifier = EntraVerifier(
    os.environ["ENTRA_TENANT_ID"],
    os.environ["ENTRA_API_CLIENT_ID"],
    app_only=os.getenv("MCP_ENTRA_APP_ONLY") == "1",
)


def require_writer() -> None:
    token = get_access_token()
    if token is None or WRITER not in token.scopes:
        raise ToolError(f"This tool requires the {WRITER} Entra role.")


async def health(_: Request) -> PlainTextResponse:
    return PlainTextResponse("ok")


def create_app() -> Starlette:
    public_url = os.environ.get("MCP_URL")
    if not public_url:
        # ECS assigns the managed HTTPS endpoint after service creation.
        return Starlette(routes=[Route("/health", health)])

    resource = AnyHttpUrl(public_url)
    if resource.path != "/mcp" or any(
        (resource.username, resource.password, resource.query, resource.fragment)
    ):
        raise ValueError("MCP_URL must be the full /mcp URL.")

    mcp = FastMCP(
        "Mock Orders",
        stateless_http=True,
        json_response=True,
        max_request_body_size=64 * 1024,
        token_verifier=verifier,
        auth=AuthSettings(
            issuer_url=AnyHttpUrl(verifier.issuer),
            resource_server_url=resource,
            validate_token_resource=False,
            required_scopes=[verifier.required_scope],
        ),
        transport_security=TransportSecuritySettings(
            allowed_hosts=[urlsplit(str(resource)).netloc],
        ),
    )
    mcp.add_tool(orders.fetch_order, structured_output=False)

    @mcp.tool(structured_output=False)
    def create_order(order_id: str) -> str:
        """Simulate creating an order."""
        require_writer()
        return orders.create_order(order_id)

    mcp.custom_route("/health", methods=["GET"])(health)
    return mcp.streamable_http_app()
