"""Bound incoming API bodies before decoding them as JSON."""

import asyncio

from starlette.datastructures import Headers
from starlette.responses import JSONResponse

MAX_API_BODY = 1024 * 1024
BODY_TIMEOUT = 10


class BoundedApiBody:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] != "POST" or not scope["path"].startswith("/api/"):
            await self.app(scope, receive, send)
            return

        headers = Headers(scope=scope)
        lengths = headers.getlist("content-length")
        if lengths and (len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit()):
            await self.reject(scope, receive, send, 400, "Invalid Content-Length.")
            return
        if lengths and (len(lengths[0]) > 10 or int(lengths[0]) > MAX_API_BODY):
            await self.reject(scope, receive, send, 413, "API request exceeds 1 MiB.")
            return
        if headers.get("content-encoding", "identity").lower() != "identity":
            await self.reject(scope, receive, send, 415, "Send an uncompressed API request.")
            return

        body = bytearray()
        try:
            async with asyncio.timeout(BODY_TIMEOUT):
                while True:
                    message = await receive()
                    if message["type"] == "http.disconnect":
                        return
                    chunk = message.get("body", b"")
                    if len(body) + len(chunk) > MAX_API_BODY:
                        await self.reject(scope, receive, send, 413, "API request exceeds 1 MiB.")
                        return
                    body.extend(chunk)
                    if not message.get("more_body", False):
                        break
        except TimeoutError:
            await self.reject(scope, receive, send, 408, "Timed out receiving API request.")
            return

        delivered = False

        async def replay():
            nonlocal delivered
            if delivered:
                return await receive()
            delivered = True
            return {"type": "http.request", "body": bytes(body), "more_body": False}

        await self.app(scope, replay, send)

    @staticmethod
    async def reject(scope, receive, send, status, detail):
        response = JSONResponse({"detail": detail}, status_code=status, headers={"Cache-Control": "no-store"})
        await response(scope, receive, send)


WORKSPACE_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; font-src 'self' data:; worker-src 'self' blob:; "
    "connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
)
DOCS_CSP = (
    "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
    "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; img-src 'self' data: https://fastapi.tiangolo.com; "
    "object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
)
