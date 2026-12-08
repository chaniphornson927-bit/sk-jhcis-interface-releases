"""RemoteDesk relay server.

Pairs a host (the shared computer) with one browser viewer at a time, using a
9-digit ID and a password, like AnyDesk. It also serves the viewer web page.

    python relay_server.py --port 8080
    python relay_server.py --port 8443 --cert cert.pem --key key.pem   # HTTPS/WSS
"""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import secrets
import ssl
import time
from pathlib import Path

from aiohttp import WSMsgType, web

log = logging.getLogger("relay")
STATIC_DIR = Path(__file__).parent / "viewer"

MAX_FAILS = 5          # wrong passwords before a lockout
LOCKOUT_SECONDS = 60
AUTH_TIMEOUT = 60      # seconds the host has to answer a connection request


class Host:
    def __init__(self, host_id: str, ws: web.WebSocketResponse):
        self.id = host_id
        self.ws = ws
        self.viewer: web.WebSocketResponse | None = None   # active session
        self.pending: web.WebSocketResponse | None = None  # waiting for auth
        self.pending_rid: str | None = None
        self.fails = 0
        self.locked_until = 0.0


hosts: dict[str, Host] = {}


def new_id(preferred: str | None) -> str:
    if preferred and preferred.isdigit() and len(preferred) == 9 and preferred not in hosts:
        return preferred
    while True:
        candidate = str(secrets.randbelow(900_000_000) + 100_000_000)
        if candidate not in hosts:
            return candidate


async def send_json(ws: web.WebSocketResponse | None, data: dict) -> None:
    if ws is not None and not ws.closed:
        try:
            await ws.send_str(json.dumps(data))
        except ConnectionResetError:
            pass


# --------------------------------------------------------------------------- host
async def host_handler(request: web.Request) -> web.WebSocketResponse:
    ws = web.WebSocketResponse(heartbeat=20, max_msg_size=0)
    await ws.prepare(request)

    try:
        first = await ws.receive_json(timeout=10)
    except Exception:
        await ws.close()
        return ws
    if first.get("type") != "register":
        await ws.close()
        return ws

    host = Host(new_id(first.get("preferred_id")), ws)
    hosts[host.id] = host
    log.info("host %s registered from %s", host.id, request.remote)
    await send_json(ws, {"type": "registered", "id": host.id})

    try:
        async for msg in ws:
            if msg.type == WSMsgType.BINARY:
                # Screen frame: forward only to the authenticated viewer.
                if host.viewer is not None and not host.viewer.closed:
                    try:
                        await host.viewer.send_bytes(msg.data)
                    except ConnectionResetError:
                        pass
            elif msg.type == WSMsgType.TEXT:
                data = json.loads(msg.data)
                kind = data.get("type")
                if kind == "auth_result" and data.get("rid") == host.pending_rid:
                    viewer = host.pending
                    host.pending = host.pending_rid = None
                    if viewer is None or viewer.closed:
                        continue
                    if data.get("ok"):
                        host.fails = 0
                        host.viewer = viewer
                        log.info("session started on host %s", host.id)
                        await send_json(viewer, {"type": "connected", "screen": data.get("screen")})
                    else:
                        if data.get("reason") == "bad_password":
                            host.fails += 1
                            if host.fails >= MAX_FAILS:
                                host.locked_until = time.time() + LOCKOUT_SECONDS
                                host.fails = 0
                        await send_json(viewer, {"type": "error", "reason": data.get("reason", "denied")})
                        await viewer.close()
                elif kind in ("screen", "end_session") and host.viewer is not None:
                    await send_json(host.viewer, data)
                    if kind == "end_session":
                        await host.viewer.close()
                        host.viewer = None
    finally:
        hosts.pop(host.id, None)
        for v in (host.viewer, host.pending):
            if v is not None:
                await send_json(v, {"type": "error", "reason": "host_offline"})
                await v.close()
        log.info("host %s disconnected", host.id)
    return ws


# ------------------------------------------------------------------------- viewer
async def viewer_handler(request: web.Request) -> web.WebSocketResponse:
    ws = web.WebSocketResponse(heartbeat=20)
    await ws.prepare(request)

    try:
        first = await ws.receive_json(timeout=10)
    except Exception:
        await ws.close()
        return ws

    host_id = str(first.get("id", "")).replace(" ", "")
    host = hosts.get(host_id)
    if first.get("type") != "connect" or host is None:
        await send_json(ws, {"type": "error", "reason": "host_not_found"})
        await ws.close()
        return ws
    if time.time() < host.locked_until:
        await send_json(ws, {"type": "error", "reason": "locked"})
        await ws.close()
        return ws
    if host.viewer is not None or host.pending is not None:
        await send_json(ws, {"type": "error", "reason": "busy"})
        await ws.close()
        return ws

    rid = secrets.token_hex(8)
    host.pending, host.pending_rid = ws, rid
    await send_json(host.ws, {
        "type": "auth_request",
        "rid": rid,
        "password": str(first.get("password", "")),
        "peer": request.remote,
    })
    await send_json(ws, {"type": "waiting"})

    async def auth_timeout() -> None:
        await asyncio.sleep(AUTH_TIMEOUT)
        if host.pending is ws:
            host.pending = host.pending_rid = None
            await send_json(host.ws, {"type": "auth_cancel", "rid": rid})
            await send_json(ws, {"type": "error", "reason": "timeout"})
            await ws.close()

    timer = asyncio.create_task(auth_timeout())
    try:
        async for msg in ws:
            # Input events go to the host only after the session is accepted.
            if msg.type == WSMsgType.TEXT and host.viewer is ws:
                await host.ws.send_str(msg.data)
    finally:
        timer.cancel()
        if host.pending is ws:
            host.pending = host.pending_rid = None
            await send_json(host.ws, {"type": "auth_cancel", "rid": rid})
        if host.viewer is ws:
            host.viewer = None
            await send_json(host.ws, {"type": "session_end"})
            log.info("session ended on host %s", host.id)
    return ws


async def index(_: web.Request) -> web.FileResponse:
    return web.FileResponse(STATIC_DIR / "index.html")


def main() -> None:
    parser = argparse.ArgumentParser(description="RemoteDesk relay server")
    parser.add_argument("--bind", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--cert", help="TLS certificate (enables HTTPS/WSS)")
    parser.add_argument("--key", help="TLS private key")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    app = web.Application()
    app.router.add_get("/", index)
    app.router.add_get("/ws/host", host_handler)
    app.router.add_get("/ws/viewer", viewer_handler)
    app.router.add_static("/static", STATIC_DIR)

    ssl_ctx = None
    if args.cert and args.key:
        ssl_ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ssl_ctx.load_cert_chain(args.cert, args.key)
    web.run_app(app, host=args.bind, port=args.port, ssl_context=ssl_ctx)


if __name__ == "__main__":
    main()
