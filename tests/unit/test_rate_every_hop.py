"""The rate limiter covers every request on the wire, redirects included."""

from __future__ import annotations

from aiohttp import web
from aiohttp.test_utils import TestServer

from sentinel_dast.core.config import NetworkConfig
from sentinel_dast.core.http_client import HTTPClient


async def test_each_redirect_hop_waits_for_the_limiter():
    async def start(request):
        raise web.HTTPFound("/middle")

    async def middle(request):
        raise web.HTTPFound("/end")

    async def end(request):
        return web.Response(text="done")

    app = web.Application()
    app.router.add_get("/start", start)
    app.router.add_get("/middle", middle)
    app.router.add_get("/end", end)
    server = TestServer(app, host="127.0.0.1")
    await server.start_server()

    client = HTTPClient(NetworkConfig(rate_limit=0))
    waits = []

    async def counting_wait():
        waits.append(1)

    client.rate_limiter.wait = counting_wait
    try:
        response = await client.request("GET", str(server.make_url("/start")))
        assert response is not None and response.status == 200
    finally:
        await client.close()
        await server.close()
    assert len(waits) == 3
