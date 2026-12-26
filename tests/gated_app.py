"""A test dashboard in gated auth mode (spec 9: "gated fixture"). Synthetic users; no real Hermes server.

It mimics only the pieces the Console depends on, in the same order the real stack applies them:
  * ``gated_auth_middleware``: bearer leg, session-token-header leg, cookie leg set ``request.state.session``
    without recording which leg did (so the plugin must apply the cookie-only rule itself);
  * ``POST /api/webapp/socket-ticket``: one-use plugin ticket for a cookie session;
  * ``PluginApiWebSocketGate``: redeems the ``hermes-plugin-ticket.<t>`` subprotocol, strips it, and stamps
    ``scope["state"]["plugin_ws_ticket_principal"]``.
The cookie has the name Hermes gives it; the plugin's own check reads it.
"""

from __future__ import annotations

import importlib.util
import itertools
import json
from pathlib import Path
from types import SimpleNamespace

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

PLUGIN_DIR = Path(__file__).resolve().parents[1] / "horos"
COOKIE = "hermes_session_at"
LEGACY_TOKEN = "legacy-shared-session-token"  # stands in for the page-embedded _SESSION_TOKEN
USERS = {  # access token -> (user_id, provider)
    "tok-alice": ("alice", "basic"),
    "tok-bob": ("bob", "basic"),
    "tok-deployment": ("session-token", "session-token"),  # HERMES_DASHBOARD_SESSION_TOKEN sent as the cookie
}

_n = itertools.count(1)


def load_plugin_api():
    spec = importlib.util.spec_from_file_location("horos_plugin_api_under_test",
                                                   PLUGIN_DIR / "dashboard" / "plugin_api.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class PluginWsGate:
    """Pure ASGI stand-in for PluginApiWebSocketGate."""

    def __init__(self, app, tickets):
        self.app, self.tickets = app, tickets

    async def __call__(self, scope, receive, send):
        if scope["type"] != "websocket":
            return await self.app(scope, receive, send)
        protos = list(scope.get("subprotocols") or [])
        tickets = [p for p in protos if p.startswith("hermes-plugin-ticket.")]
        if not tickets:
            return await send({"type": "websocket.close", "code": 4401})
        info = self.tickets.pop(tickets[0].split(".", 1)[1], None)  # one use
        if info is None:
            return await send({"type": "websocket.close", "code": 4401})
        new = dict(scope)
        new["subprotocols"] = [p for p in protos if p not in tickets]
        new["headers"] = [(k, v) for k, v in scope["headers"] if k != b"sec-websocket-protocol"]
        state = dict(scope.get("state") or {})
        state["plugin_ws_ticket_principal"] = {"user_id": info[0], "provider": info[1]}
        new["state"] = state
        return await self.app(new, receive, send)


def make_app(plugin_api, *, gated=True, plugin_tickets=True, auth_required=None):
    """FastAPI app with the Horos router mounted at /api/plugins/horos. Returns (asgi_app, tickets)."""
    app = FastAPI()
    app.state.auth_required = gated if auth_required is None else auth_required
    tickets: dict = {}

    @app.middleware("http")
    async def gate(request: Request, call_next):
        if not gated:  # loopback mode: no auth middleware engaged
            return await call_next(request)
        h = request.headers
        session = None
        auth = h.get("authorization", "")
        if auth.lower().startswith("bearer "):  # bearer leg
            u = USERS.get(auth[7:].strip())
            session = SimpleNamespace(user_id=u[0], provider=u[1]) if u else None
            if session is None:
                return JSONResponse({"detail": "invalid_or_expired_session"}, status_code=401)
        elif not request.cookies.get(COOKIE) and h.get("x-hermes-session-token"):  # header leg
            session = SimpleNamespace(user_id="session-token", provider="session-token")
        else:  # cookie leg
            u = USERS.get(request.cookies.get(COOKIE, ""))
            if u is None:
                return JSONResponse({"detail": "no_cookie"}, status_code=401)
            session = SimpleNamespace(user_id=u[0], provider=u[1])
        request.state.session = session
        if h.get("x-test-principal"):  # what Hermes' token and native legs leave on the request
            setattr(request.state, h["x-test-principal"], True)
        return await call_next(request)

    @app.post("/api/webapp/socket-ticket")
    async def socket_ticket(request: Request):
        # stock shape: the socket kind rides the QUERY (?socket=plugin&plugin=<id>), not a body
        q = request.query_params
        if not plugin_tickets:  # a surface that mints no plugin tickets
            return JSONResponse({"detail": "Not Found"}, status_code=404)
        if q.get("socket") != "plugin" or q.get("plugin") != "horos":
            return JSONResponse({"detail": "bad socket"}, status_code=400)
        s = getattr(request.state, "session", None)
        if s is None and not gated:
            s = SimpleNamespace(user_id="loopback", provider="loopback")
        t = f"t{next(_n)}"
        tickets[t] = (s.user_id, s.provider)
        return {"ticket": t}

    app.include_router(plugin_api.router, prefix="/api/plugins/horos")
    return PluginWsGate(app, tickets), app, tickets


def ws_subprotocols(ticket):
    return ["hermes-plugin-v1", f"hermes-plugin-ticket.{ticket}"]


def dumps(o):
    return json.dumps(o)
