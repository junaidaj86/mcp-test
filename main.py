"""ASGI entrypoint for Vercel."""

import os


def create_vercel_app():
    os.environ.setdefault("MCP_ENTRA_APP_ONLY", "1")
    if not os.environ.get("MCP_URL"):
        hostname = os.environ.get("VERCEL_URL")
        if os.environ.get("VERCEL_ENV") == "production":
            hostname = os.environ.get("VERCEL_PROJECT_PRODUCTION_URL") or hostname
        if hostname:
            os.environ["MCP_URL"] = f"https://{hostname}/mcp"

    # The server reads its Entra configuration during import.
    from app.server import create_app

    return create_app()


app = create_vercel_app()
